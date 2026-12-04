import pytest
from fastapi import HTTPException

from app import auth


def test_password_hash_roundtrip_and_salt():
    h1, h2 = auth.hash_password("secret"), auth.hash_password("secret")
    assert h1 != h2 and auth.verify_password("secret", h1) and not auth.verify_password("Secret", h1)
    assert not auth.verify_password("x", "garbage")


def test_token_roundtrip_expiry_and_tamper():
    t = auth.create_token("meera")
    assert auth.read_token(t) == "meera"
    assert auth.read_token(auth.create_token("meera", ttl=-1)) is None  # expired
    payload, sig = t.rsplit(".", 1)
    assert auth.read_token(payload + "." + "0" * len(sig)) is None       # bad signature
    assert auth.read_token("nonsense") is None


def test_authenticate_and_lockout(seeded):
    auth._failed.clear()
    p = auth.authenticate("Vikram", "demo1234")  # username is case-insensitive
    assert p and p.role == "admin" and p.employee_id == 4 and p.department == "IT"
    assert auth.authenticate("vikram", "nope") is None
    assert auth.authenticate("ghost", "demo1234") is None
    for _ in range(5):
        auth.authenticate("dev", "bad")
    with pytest.raises(HTTPException) as e:
        auth.authenticate("dev", "demo1234")  # locked even with the right password
    assert e.value.status_code == 429
    auth._failed.clear()
