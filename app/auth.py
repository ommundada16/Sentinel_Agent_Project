"""Authentication: password hashing, signed session tokens, and the FastAPI dependencies.

WHY stdlib only (hashlib.scrypt + hmac): no extra dependency, and every line is explainable.
Authentication = WHO are you (login). Authorization = WHAT may you do (see app/agent/authz.py).
"""
import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException

from app.config import get_settings
from app.data import db
from app.data import repository as repo

TOKEN_TTL_SECONDS = 8 * 3600
ROLES = ("employee", "approver", "admin")
_RUNTIME_SECRET = secrets.token_hex(32)  # used when SECRET_KEY is not configured (tokens die on restart)
_failed: dict[str, list[float]] = {}  # username -> recent failed-login timestamps (in-memory throttle)
MAX_FAILS, FAIL_WINDOW = 5, 60


@dataclass(frozen=True)
class Principal:
    """The authenticated person. Built from the DB on EVERY request, so role changes apply at once."""

    username: str
    display_name: str
    role: str
    employee_id: int
    department: str


# ---- passwords ---------------------------------------------------------------------
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)
    return f"{salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, digest_hex = stored.split("$")
        digest = hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt_hex), n=2**14, r=8, p=1)
        return hmac.compare_digest(digest.hex(), digest_hex)  # constant-time compare
    except Exception:
        return False


# ---- tokens ------------------------------------------------------------------------
def _secret() -> bytes:
    return (get_settings().secret_key or _RUNTIME_SECRET).encode()


def create_token(username: str, ttl: int = TOKEN_TTL_SECONDS) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"u": username, "exp": time.time() + ttl}).encode()).decode()
    sig = hmac.new(_secret(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def read_token(token: str) -> str | None:
    try:
        payload, sig = token.rsplit(".", 1)
        expected = hmac.new(_secret(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(base64.urlsafe_b64decode(payload.encode()))
        return data["u"] if data["exp"] > time.time() else None
    except Exception:
        return None


# ---- login -------------------------------------------------------------------------
def authenticate(username: str, password: str) -> Principal | None:
    key = username.strip().lower()
    now = time.time()
    recent = [t for t in _failed.get(key, []) if now - t < FAIL_WINDOW]
    if len(recent) >= MAX_FAILS:  # WHY: slows password guessing
        raise HTTPException(429, "Too many failed attempts. Try again in a minute.")
    with db.session_scope() as s:
        row = repo.get_app_user(s, key)
    # WHY verify even for unknown users: same response either way, no username enumeration.
    ok = verify_password(password, row["password_hash"] if row else hash_password("x"))
    if not (row and ok):
        _failed[key] = recent + [now]
        return None
    _failed.pop(key, None)
    return Principal(row["username"], row["display_name"], row["role"], row["employee_id"], row["department"])


def principal_for(username: str) -> Principal | None:
    with db.session_scope() as s:
        row = repo.get_app_user(s, username)
    if not row:
        return None
    return Principal(row["username"], row["display_name"], row["role"], row["employee_id"], row["department"])


# ---- FastAPI dependencies ---------------------------------------------------------------
def current_user(authorization: str | None = Header(default=None)) -> Principal:
    token = authorization.removeprefix("Bearer ").strip() if authorization else ""
    username = read_token(token) if token else None
    principal = principal_for(username) if username else None
    if not principal:
        raise HTTPException(401, "Please log in.")
    return principal


def require_roles(*roles: str):
    def dep(user: Principal = Depends(current_user)) -> Principal:
        if user.role not in roles:
            raise HTTPException(403, f"Your role ({user.role}) cannot do this.")
        return user

    return dep
