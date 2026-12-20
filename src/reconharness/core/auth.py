"""User accounts, roles and sign-in sessions.

Rules enforced here, not in the page:
  * Passwords are stored as salted scrypt hashes; the clear text is never stored or logged.
  * Five wrong passwords in a row lock the account for 15 minutes.
  * A session is a random token. Only its SHA-256 is stored, so a copy of the database does
    not let anyone sign in. Sessions end after 12 hours, or 2 hours without use.
  * Changing a password, disabling a user or changing a role ends that user's sessions.
  * The last enabled admin cannot be disabled or demoted.
Every sign-in, failure and account change is written to the audit log (never the password).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta
from enum import StrEnum
from typing import TYPE_CHECKING

from pydantic import BaseModel, Field

from reconharness.sdk.models import new_id, utcnow

if TYPE_CHECKING:
    from reconharness.core.audit import AuditLog
    from reconharness.core.store import StoreBackend

# scrypt cost (OWASP: N=2^17, r=8, p=1). Tests lower SCRYPT_N to stay fast; stored hashes carry their own cost.
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
MIN_PASSWORD = 12
MAX_PASSWORD = 256
MAX_FAILED = 5
LOCK_FOR = timedelta(minutes=15)
SESSION_LIFETIME = timedelta(hours=12)
SESSION_IDLE = timedelta(hours=2)
_USERNAME = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")


class Role(StrEnum):
    ADMIN = "admin"  # everything, plus managing users
    TESTER = "tester"  # start and cancel scans, read everything
    VIEWER = "viewer"  # read only

    @property
    def can_scan(self) -> bool:
        return self in (Role.ADMIN, Role.TESTER)

    @property
    def can_manage_users(self) -> bool:
        return self is Role.ADMIN


class User(BaseModel):
    id: str = Field(default_factory=lambda: new_id("user"))
    username: str
    password_hash: str
    role: Role = Role.VIEWER
    disabled: bool = False
    created: datetime = Field(default_factory=utcnow)
    last_login: datetime | None = None
    failed_logins: int = 0
    locked_until: datetime | None = None

    def public(self) -> dict[str, object]:
        return {"id": self.id, "username": self.username, "role": self.role.value, "disabled": self.disabled,
                "created": self.created.isoformat(),
                "last_login": self.last_login.isoformat() if self.last_login else None,
                "locked": bool(self.locked_until and self.locked_until > utcnow())}


class Session(BaseModel):
    token_hash: str
    user_id: str
    created: datetime
    expires: datetime
    last_seen: datetime


class AuthError(Exception):
    """A sign-in or account change was refused. The message is safe to show to the user."""


def normalize_username(name: str) -> str:
    name = name.strip().lower()
    if not _USERNAME.match(name):
        raise AuthError("Usernames are 3 to 32 characters: letters, digits, dot, dash or underscore.")
    return name


def check_password_rules(username: str, password: str) -> None:
    if len(password) < MIN_PASSWORD:
        raise AuthError(f"Passwords need at least {MIN_PASSWORD} characters.")
    if len(password) > MAX_PASSWORD:
        raise AuthError(f"Passwords can be at most {MAX_PASSWORD} characters.")
    if username and username.lower() in password.lower():
        raise AuthError("The password must not contain the username.")
    if len(set(password)) < 5:
        raise AuthError("That password is too repetitive.")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=32,
                            maxmem=256 * 1024 * 1024)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        kind, n, r, p, salt, want = stored.split("$")
        if kind != "scrypt" or len(password) > MAX_PASSWORD:
            return False
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                             dklen=32, maxmem=256 * 1024 * 1024)
        return hmac.compare_digest(got, base64.b64decode(want))
    except (ValueError, TypeError):
        return False


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class AuthService:
    def __init__(self, store: StoreBackend, audit: AuditLog) -> None:
        self.store = store
        self.audit = audit
        self._dummy: str | None = None

    # accounts -----------------------------------------------------------------
    def has_users(self) -> bool:
        return bool(self.store.list_users())

    def create_user(self, username: str, password: str, role: Role, *, by: str) -> User:
        username = normalize_username(username)
        check_password_rules(username, password)
        if self.store.get_user(username) is not None:
            raise AuthError(f"A user named {username} already exists.")
        user = User(username=username, password_hash=hash_password(password), role=role)
        self.store.save_user(user)
        self.audit.record("user.created", actor=by, username=username, role=role.value)
        return user

    def _need(self, username: str) -> User:
        user = self.store.get_user(username.strip().lower())
        if user is None:
            raise AuthError("No user with that name.")
        return user

    def _admins_left_without(self, user: User) -> int:
        return sum(1 for u in self.store.list_users()
                   if u.role is Role.ADMIN and not u.disabled and u.id != user.id)

    def set_password(self, username: str, password: str, *, by: str) -> None:
        user = self._need(username)
        check_password_rules(user.username, password)
        user.password_hash = hash_password(password)
        user.failed_logins, user.locked_until = 0, None
        self.store.save_user(user)
        self.store.delete_sessions(user.id)
        self.audit.record("user.password_changed", actor=by, username=user.username)

    def change_own_password(self, user: User, current: str, new: str) -> None:
        if not verify_password(current, user.password_hash):
            self.audit.record("user.password_change_refused", actor=user.username, username=user.username)
            raise AuthError("The current password is not correct.")
        self.set_password(user.username, new, by=user.username)

    def set_role(self, username: str, role: Role, *, by: str) -> User:
        user = self._need(username)
        if user.role is Role.ADMIN and role is not Role.ADMIN and self._admins_left_without(user) == 0:
            raise AuthError("This is the last admin; give another user the admin role first.")
        old, user.role = user.role, role
        self.store.save_user(user)
        self.store.delete_sessions(user.id)
        self.audit.record("user.role_changed", actor=by, username=user.username, old=old.value, new=role.value)
        return user

    def set_disabled(self, username: str, disabled: bool, *, by: str) -> User:
        user = self._need(username)
        if disabled and user.role is Role.ADMIN and self._admins_left_without(user) == 0:
            raise AuthError("This is the last admin; it cannot be disabled.")
        user.disabled = disabled
        if not disabled:
            user.failed_logins, user.locked_until = 0, None
        self.store.save_user(user)
        if disabled:
            self.store.delete_sessions(user.id)
        self.audit.record("user.disabled" if disabled else "user.enabled", actor=by, username=user.username)
        return user

    # sign-in ------------------------------------------------------------------
    def login(self, username: str, password: str, *, source: str = "") -> tuple[User, str]:
        """Check the password and open a session. Returns the user and the session token."""
        name = username.strip().lower()[:64]
        user = self.store.get_user(name)
        now = utcnow()
        refused = AuthError("Wrong username or password.")
        if user is None:
            # spend the same time as a real check, so response time does not reveal which names exist
            self._dummy = self._dummy or hash_password(secrets.token_urlsafe(16))
            verify_password(password, self._dummy)
            self.audit.record("auth.login_failed", actor=name or "-", reason="unknown user", source=source)
            raise refused
        if user.disabled:
            self.audit.record("auth.login_failed", actor=name, reason="disabled", source=source)
            raise refused
        if user.locked_until and user.locked_until > now:
            self.audit.record("auth.login_failed", actor=name, reason="locked", source=source)
            raise AuthError("Too many wrong passwords. Try again in 15 minutes.")
        if not verify_password(password, user.password_hash):
            user.failed_logins += 1
            locked = user.failed_logins >= MAX_FAILED
            if locked:
                user.failed_logins, user.locked_until = 0, now + LOCK_FOR
            self.store.save_user(user)
            self.audit.record("auth.login_failed", actor=name, reason="wrong password", locked=locked, source=source)
            raise refused
        user.failed_logins, user.locked_until, user.last_login = 0, None, now
        self.store.save_user(user)
        self.store.purge_sessions(now.isoformat())
        token = secrets.token_urlsafe(32)
        self.store.save_session(Session(token_hash=token_hash(token), user_id=user.id, created=now,
                                        expires=now + SESSION_LIFETIME, last_seen=now))
        self.audit.record("auth.login", actor=name, source=source)
        return user, token

    def resolve(self, token: str | None) -> User | None:
        """The signed-in user for a session token, or None when it is unknown, expired or idle too long."""
        if not token or len(token) > 200:
            return None
        th = token_hash(token)
        sess = self.store.get_session(th)
        if sess is None:
            return None
        now = utcnow()
        if sess.expires <= now or now - sess.last_seen > SESSION_IDLE:
            self.store.delete_session(th)
            return None
        user = self.store.get_user_by_id(sess.user_id)
        if user is None or user.disabled:
            self.store.delete_session(th)
            return None
        if now - sess.last_seen > timedelta(minutes=1):  # keep writes rare on a busy page
            self.store.touch_session(th, now.isoformat())
        return user

    def logout(self, token: str | None, *, by: str) -> None:
        if token:
            self.store.delete_session(token_hash(token))
            self.audit.record("auth.logout", actor=by)
