"""Authentication service: credential verification + login rate limiting (FR-002)."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from threading import Lock

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.errors import AuthenticationError, RateLimitError
from app.core.security import create_access_token, create_refresh_token, verify_password
from app.db.models.user import User
from app.services import user_service


class _SlidingWindowLimiter:
    """In-process per-key rate limiter (single-node MVP; NFR-003/FR-005).

    Note: resets on restart and is not shared across workers. Adequate for the
    single-node MVP; a shared store (Redis) is a later-phase concern.
    """

    def __init__(self, max_events: int, window_seconds: int = 60):
        self.max_events = max_events
        self.window = window_seconds
        self._hits: dict[str, deque[float]] = defaultdict(deque)
        self._lock = Lock()

    def check(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            dq = self._hits[key]
            while dq and dq[0] <= now - self.window:
                dq.popleft()
            if len(dq) >= self.max_events:
                return False
            dq.append(now)
            return True


_login_limiter = _SlidingWindowLimiter(settings.login_rate_limit_per_minute)


def authenticate(db: Session, username: str, password: str, *, rate_key: str) -> tuple[User, str, str]:
    """Return (user, access_token, refresh_token) or raise an AppError.

    The same generic error is returned for unknown user / bad password / inactive
    account so the API does not reveal which usernames exist.
    """
    if not _login_limiter.check(rate_key):
        raise RateLimitError("Too many login attempts; try again shortly.")

    user = user_service.get_by_username(db, username)
    ok = user is not None and user.is_active and verify_password(password, user.password_hash)
    if not ok or user is None:
        raise AuthenticationError("Invalid username or password")

    access = create_access_token(subject=str(user.id), role=user.role.value)
    refresh = create_refresh_token(subject=str(user.id))
    return user, access, refresh
