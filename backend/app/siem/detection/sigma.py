"""Sigma-subset matcher. Evaluates a rule's detection block against one event's fields.

No eval/exec: the condition is tokenized and evaluated by a small recursive-descent
parser over boolean operands (selection names, `all of them`, `any of them`).
"""

from __future__ import annotations

import re
from typing import Any

# Event field accessors. `fields` is a flat dict produced from an Event row.
_MODIFIERS = {"contains", "startswith", "endswith", "re", "gte", "lte", "gt", "lt"}


def _field_value(fields: dict[str, Any], key: str) -> Any:
    if key in fields:
        return fields.get(key)
    if "." in key:  # labels.x / raw.x
        root, _, rest = key.partition(".")
        container = fields.get(root)
        if isinstance(container, dict):
            return container.get(rest)
    # fall back to nested labels/raw
    for container_key in ("labels", "raw"):
        c = fields.get(container_key)
        if isinstance(c, dict) and key in c:
            return c[key]
    return None


def _match_one(ev_val: Any, modifier: str | None, expected: Any) -> bool:
    if ev_val is None:
        return False
    if modifier in ("gte", "lte", "gt", "lt"):
        try:
            a, b = float(ev_val), float(expected)
        except (TypeError, ValueError):
            return False
        return {"gte": a >= b, "lte": a <= b, "gt": a > b, "lt": a < b}[modifier]
    s = str(ev_val).lower()
    e = str(expected).lower()
    if modifier == "contains":
        return e in s
    if modifier == "startswith":
        return s.startswith(e)
    if modifier == "endswith":
        return s.endswith(e)
    if modifier == "re":
        try:
            return re.search(str(expected), str(ev_val), re.IGNORECASE) is not None
        except re.error:
            return False
    return s == e  # default: case-insensitive equality


def _match_field(fields: dict[str, Any], spec_key: str, expected: Any) -> bool:
    name, _, raw_mod = spec_key.partition("|")
    modifier: str | None = raw_mod or None
    if modifier is not None and modifier not in _MODIFIERS:
        modifier = None
    ev_val = _field_value(fields, name)
    values = expected if isinstance(expected, list) else [expected]
    # A list of expected values means OR (any match).
    return any(_match_one(ev_val, modifier, v) for v in values)


def _match_selection(fields: dict[str, Any], selection: Any) -> bool:
    # A selection is a mapping of field->expected (AND over fields). A list of maps is
    # OR over the maps.
    if isinstance(selection, list):
        return any(_match_selection(fields, s) for s in selection)
    if not isinstance(selection, dict):
        return False
    return all(_match_field(fields, k, v) for k, v in selection.items())


# --- condition parsing (recursive descent over boolean operands) -----------------

_TOKEN_RE = re.compile(r"\(|\)|\b(?:and|or|not)\b|[A-Za-z0-9_*]+", re.IGNORECASE)


def _tokenize(condition: str) -> list[str]:
    return _TOKEN_RE.findall(condition)


class _Parser:
    def __init__(self, tokens: list[str], operands: dict[str, bool]):
        self.tokens = tokens
        self.pos = 0
        self.operands = operands

    def _peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def _next(self) -> str | None:
        tok = self._peek()
        if tok is not None:
            self.pos += 1
        return tok

    def parse(self) -> bool:
        return self._or()

    def _or(self) -> bool:
        val = self._and()
        while (self._peek() or "").lower() == "or":
            self._next()
            val = self._and() or val
        return val

    def _and(self) -> bool:
        val = self._unary()
        while (self._peek() or "").lower() == "and":
            self._next()
            val = self._unary() and val
        return val

    def _unary(self) -> bool:
        tok = self._peek()
        if (tok or "").lower() == "not":
            self._next()
            return not self._unary()
        if tok == "(":
            self._next()
            val = self._or()
            if self._peek() == ")":
                self._next()
            return val
        return self._operand()

    def _operand(self) -> bool:
        tok = self._next() or ""
        low = tok.lower()
        if low in ("all", "any", "1"):
            # consume "of them" / "of <prefix>"
            if (self._peek() or "").lower() == "of":
                self._next()
                target = self._next() or "them"
                return self._quantified(low, target)
        if tok.endswith("*"):  # selection prefix wildcard, e.g. selection*
            prefix = tok[:-1]
            vals = [v for k, v in self.operands.items() if k.startswith(prefix)]
            return any(vals)
        return self.operands.get(tok, False)

    def _quantified(self, quant: str, target: str) -> bool:
        if target.lower() == "them":
            vals = list(self.operands.values())
        else:
            prefix = target[:-1] if target.endswith("*") else target
            vals = [v for k, v in self.operands.items() if k.startswith(prefix)]
        if not vals:
            return False
        return all(vals) if quant == "all" else any(vals)


def evaluate(detection: dict[str, Any], fields: dict[str, Any]) -> bool:
    """Evaluate a Sigma-subset `detection` block against event `fields`.

    detection = { <selection_name>: <map|list>, ..., "condition": "<expr>" }
    """
    condition = str(detection.get("condition", "")).strip()
    selections = {k: v for k, v in detection.items() if k != "condition"}
    operands = {name: _match_selection(fields, sel) for name, sel in selections.items()}
    if not condition:
        # default: all selections must match
        return all(operands.values()) if operands else False
    try:
        return _Parser(_tokenize(condition), operands).parse()
    except Exception:  # noqa: BLE001 - a malformed condition never matches
        return False
