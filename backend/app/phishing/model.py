"""Explainable CPU-only phishing classifier.

Pipeline: TF-IDF (1–2 grams) over normalized subject+body, stacked with scaled
structured header/URL/attachment/linguistic features. Logistic Regression is the
classifier *of record* (every score is explainable via signed coefficient
contributions); Random Forest is trained alongside purely for baseline comparison,
as the directive asks.

Leakage controls (see `train`):
  * exact duplicates removed before splitting,
  * train/test split is by *template group* so no template straddles the split,
  * the TF-IDF vocabulary and the feature scaler are fit on the TRAIN split only,
  * the decision threshold is tuned on TRAIN only.

All training is CPU-only and sub-second at lab scale.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any

import numpy as np
from scipy.sparse import csr_matrix, hstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import MaxAbsScaler

from app.phishing.features import clean_text, feature_names, structured_features
from app.phishing.metrics import compute_metrics
from app.phishing.schema import (
    Dataset,
    EmailMessage,
    FeatureContribution,
    Label,
    Prediction,
)

RANDOM_STATE = 1337


def _dedup(messages: list[EmailMessage]) -> tuple[list[EmailMessage], int]:
    seen: set[str] = set()
    kept: list[EmailMessage] = []
    dups = 0
    for m in messages:
        sig = f"{m.subject}\x00{m.body}".strip().lower()
        if sig in seen:
            dups += 1
            continue
        seen.add(sig)
        kept.append(m)
    return kept, dups


def _split_by_group(
    messages: list[EmailMessage], *, test_frac: float = 0.3, seed: int = RANDOM_STATE
) -> tuple[list[EmailMessage], list[EmailMessage]]:
    """Deterministic, class-stratified split by template group (groups stay disjoint)."""
    groups: dict[str, list[EmailMessage]] = {}
    for m in messages:
        groups.setdefault(m.template_id or m.msg_id, []).append(m)

    # Majority label per group, so we can stratify group assignment.
    by_label: dict[Label, list[str]] = {Label.phishing: [], Label.legit: []}
    for gid, members in groups.items():
        phish = sum(1 for m in members if m.is_phishing)
        maj = Label.phishing if phish * 2 >= len(members) else Label.legit
        by_label[maj].append(gid)

    rng = np.random.RandomState(seed)
    train_ids: set[str] = set()
    test_ids: set[str] = set()
    for _label, gids in by_label.items():
        gids = sorted(gids)
        rng.shuffle(gids)
        n_test = max(1, round(len(gids) * test_frac)) if len(gids) > 1 else 0
        test_ids.update(gids[:n_test])
        train_ids.update(gids[n_test:])

    train = [m for gid in train_ids for m in groups[gid]]
    test = [m for gid in test_ids for m in groups[gid]]
    return train, test


@dataclass
class TrainedModel:
    algorithm: str
    vectorizer: TfidfVectorizer
    scaler: MaxAbsScaler
    columns: list[str]              # tok: + structured feature names (matrix order)
    struct_names: list[str]
    lr: LogisticRegression
    rf: RandomForestClassifier
    threshold: float
    leaderboard: dict[str, dict[str, Any]]
    timings: dict[str, float]
    dataset_quality: dict[str, Any]

    # ---- feature matrix ----
    def _matrix(self, messages: list[EmailMessage]) -> csr_matrix:
        texts = [clean_text(m) for m in messages]
        tfidf = self.vectorizer.transform(texts)
        struct = np.array(
            [[structured_features(m).get(n, 0.0) for n in self.struct_names] for m in messages],
            dtype=float,
        )
        struct_scaled = self.scaler.transform(struct)
        return hstack([tfidf, csr_matrix(struct_scaled)]).tocsr()

    # ---- scoring ----
    def score(self, messages: list[EmailMessage]) -> np.ndarray:
        if not messages:
            return np.zeros(0, dtype=float)
        return self.lr.predict_proba(self._matrix(messages))[:, 1]

    def predict(self, messages: list[EmailMessage], *, top_k: int = 6) -> list[Prediction]:
        if not messages:
            return []
        X = self._matrix(messages)
        scores = self.lr.predict_proba(X)[:, 1]
        coef = self.lr.coef_[0]
        preds: list[Prediction] = []
        for i, m in enumerate(messages):
            row = X.getrow(i)
            contrib = row.multiply(coef).toarray()[0]
            idx = np.argsort(np.abs(contrib))[::-1][:top_k]
            top = [
                FeatureContribution(feature=self.columns[j], weight=round(float(contrib[j]), 4))
                for j in idx
                if contrib[j] != 0.0
            ]
            preds.append(
                Prediction(
                    msg_id=m.msg_id,
                    label_true=m.label,
                    score=round(float(scores[i]), 4),
                    label_pred=Label.phishing if scores[i] >= self.threshold else Label.legit,
                    top_features=top,
                )
            )
        return preds


def _make_vectorizer() -> TfidfVectorizer:
    return TfidfVectorizer(
        ngram_range=(1, 2), min_df=2, max_features=2000, sublinear_tf=True, stop_words="english"
    )


def _struct_matrix(msgs: list[EmailMessage], struct_names: list[str]) -> np.ndarray:
    return np.array(
        [[structured_features(m).get(n, 0.0) for n in struct_names] for m in msgs], dtype=float
    )


def _fit_space(
    msgs: list[EmailMessage], struct_names: list[str]
) -> tuple[TfidfVectorizer, MaxAbsScaler, csr_matrix]:
    vec = _make_vectorizer()
    tfidf = vec.fit_transform([clean_text(m) for m in msgs])
    scaler = MaxAbsScaler()
    struct = scaler.fit_transform(_struct_matrix(msgs, struct_names))
    return vec, scaler, hstack([tfidf, csr_matrix(struct)]).tocsr()


def _transform(
    vec: TfidfVectorizer, scaler: MaxAbsScaler, struct_names: list[str], msgs: list[EmailMessage]
) -> csr_matrix:
    tfidf = vec.transform([clean_text(m) for m in msgs])
    struct = scaler.transform(_struct_matrix(msgs, struct_names))
    return hstack([tfidf, csr_matrix(struct)]).tocsr()


def _best_threshold(y_true: np.ndarray, y_score: np.ndarray) -> float:
    """Threshold maximizing F1 on *validation* scores (carved from train, never test)."""
    best_t, best_f1 = 0.5, -1.0
    for t in np.linspace(0.2, 0.8, 13):
        m = compute_metrics(y_true.tolist(), y_score.tolist(), threshold=float(t))
        # Prefer higher F1; on ties prefer the higher (more conservative) threshold.
        if m["f1"] > best_f1 + 1e-9:
            best_f1, best_t = m["f1"], float(t)
    return round(best_t, 3)


def _tune_threshold(
    train_msgs: list[EmailMessage], struct_names: list[str], class_weight: str | None
) -> float:
    """Fit on a sub-split of train and pick the threshold on the held-out validation slice."""
    fit_msgs, val_msgs = _split_by_group(train_msgs, test_frac=0.25, seed=RANDOM_STATE + 1)
    if not val_msgs or len({m.is_phishing for m in val_msgs}) < 2:
        return 0.5
    vec, scaler, X_fit = _fit_space(fit_msgs, struct_names)
    y_fit = np.array([1 if m.is_phishing else 0 for m in fit_msgs], dtype=int)
    tmp = LogisticRegression(max_iter=1000, class_weight=class_weight, random_state=RANDOM_STATE)
    tmp.fit(X_fit, y_fit)
    X_val = _transform(vec, scaler, struct_names, val_msgs)
    y_val = np.array([1 if m.is_phishing else 0 for m in val_msgs], dtype=int)
    return _best_threshold(y_val, tmp.predict_proba(X_val)[:, 1])


def train(dataset: Dataset, *, tune: bool = True, class_weight: str | None = "balanced") -> TrainedModel:
    """Train the classifier with leakage controls; evaluate LR and RF on a held-out split."""
    messages, dup_count = _dedup(dataset.messages)
    train_msgs, test_msgs = _split_by_group(messages)

    struct_names = feature_names(messages[0]) if messages else []
    vectorizer, scaler, X_train = _fit_space(train_msgs, struct_names)
    y_train = np.array([1 if m.is_phishing else 0 for m in train_msgs], dtype=int)

    columns = [f"tok:{t}" for t in vectorizer.get_feature_names_out()] + list(struct_names)

    # --- train LR (classifier of record) ---
    t0 = time.perf_counter()
    lr = LogisticRegression(max_iter=1000, class_weight=class_weight, random_state=RANDOM_STATE)
    lr.fit(X_train, y_train)
    lr_train_s = time.perf_counter() - t0

    # --- train RF (comparison baseline) ---
    t0 = time.perf_counter()
    rf = RandomForestClassifier(
        n_estimators=120, max_depth=None, class_weight=class_weight, random_state=RANDOM_STATE, n_jobs=1
    )
    rf.fit(X_train, y_train)
    rf_train_s = time.perf_counter() - t0

    # --- threshold tuned on a validation slice of TRAIN (never the test split) ---
    threshold = _tune_threshold(train_msgs, struct_names, class_weight) if tune else 0.5

    # --- evaluate both on the held-out split ---
    def _eval(clf: Any) -> tuple[dict[str, Any], float]:
        X_test = _transform(vectorizer, scaler, struct_names, test_msgs)
        y_test = [1 if m.is_phishing else 0 for m in test_msgs]
        t = time.perf_counter()
        scores = clf.predict_proba(X_test)[:, 1]
        infer_ms = (time.perf_counter() - t) * 1000.0 / max(1, len(test_msgs))
        return compute_metrics(y_test, scores.tolist(), threshold=threshold), infer_ms

    lr_metrics, lr_infer_ms = _eval(lr)
    rf_metrics, rf_infer_ms = _eval(rf)

    leaderboard = {
        "logistic_regression": {
            **lr_metrics, "train_seconds": round(lr_train_s, 4), "infer_ms_per_msg": round(lr_infer_ms, 4)
        },
        "random_forest": {
            **rf_metrics, "train_seconds": round(rf_train_s, 4), "infer_ms_per_msg": round(rf_infer_ms, 4)
        },
    }

    quality = {
        "total": len(dataset.messages),
        "after_dedup": len(messages),
        "duplicates_removed": dup_count,
        "train_count": len(train_msgs),
        "test_count": len(test_msgs),
        "phishing": sum(1 for m in messages if m.is_phishing),
        "legit": sum(1 for m in messages if not m.is_phishing),
    }

    return TrainedModel(
        algorithm="logistic_regression",
        vectorizer=vectorizer,
        scaler=scaler,
        columns=columns,
        struct_names=list(struct_names),
        lr=lr,
        rf=rf,
        threshold=threshold,
        leaderboard=leaderboard,
        timings={"lr_train_seconds": round(lr_train_s, 4), "rf_train_seconds": round(rf_train_s, 4)},
        dataset_quality=quality,
    )
