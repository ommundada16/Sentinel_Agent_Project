from fastapi.testclient import TestClient

from app import auth
from app.agent.core import Agent
from app.agent.providers import FakeLLM
from app.data import db
from app.data import repository as repo
from app.main import app, get_agent
from app.mcp_server.client import LocalExecutor

REVOKE = {"tools": [{"name": "revoke_access", "args": {"user_id": 1, "entitlement_id": 3, "reason": "Role change"}}]}


def client_with(script):
    agent = Agent(FakeLLM(script), LocalExecutor())  # ONE agent so the script advances across requests
    app.dependency_overrides[get_agent] = lambda: agent
    return TestClient(app)  # no `with`: skips lifespan, the fixture already built the schema


def login(c, user, pw="demo1234"):
    r = c.post("/auth/login", json={"username": user, "password": pw})
    return {"Authorization": "Bearer " + r.json()["token"]} if r.status_code == 200 else r


def test_health_is_public_but_everything_else_needs_login(seeded):
    c = client_with([])
    assert c.get("/health").json() == {"status": "ok"}
    for method, url in [("post", "/chat"), ("get", "/audit"), ("get", "/approvals"), ("get", "/auth/me")]:
        assert getattr(c, method)(url, **({"json": {"message": "x"}} if method == "post" else {})).status_code == 401


def test_login_and_me(seeded):
    c = client_with([])
    assert login(c, "meera", "wrong").status_code == 401
    h = login(c, "meera")
    me = c.get("/auth/me", headers=h).json()
    assert me["role"] == "employee" and me["can_approve"] is False and me["department"] == "Finance"
    assert c.get("/auth/me", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_chat_read_flow(seeded):
    c = client_with([{"tools": [{"name": "list_entitlements", "args": {"user_id": 5}}]}, {"text": "You hold FinanceApp read."}])
    body = c.post("/chat", json={"session_id": "a1", "message": "what do I have?"}, headers=login(c, "meera")).json()
    assert body["tools_used"] == ["list_entitlements"] and body["pending_approval"] is None


def test_approval_flow_roles_and_audit(seeded):
    c = client_with([REVOKE, {"text": "Revoked."}])
    admin, approver, emp = login(c, "vikram"), login(c, "dev"), login(c, "meera")
    r = c.post("/chat", json={"session_id": "a2", "message": "revoke it"}, headers=admin).json()
    pa = r["pending_approval"]
    assert pa["risk"] == "high" and "Priya Sharma" in pa["summary"]
    assert c.get("/approvals", headers=emp).status_code == 403            # employee cannot see the queue
    queue = c.get("/approvals", headers=approver).json()
    assert queue[0]["id"] == pa["id"] and queue[0]["can_decide"] is True
    assert c.post(f"/approvals/{pa['id']}", json={"decision": "approve"}, headers=emp).status_code == 403
    done = c.post(f"/approvals/{pa['id']}", json={"decision": "approve"}, headers=approver).json()
    assert "Revoked." in done["answer"]
    with db.session_scope() as s:
        assert not repo.user_has_entitlement(s, 1, 3)
    assert c.post(f"/approvals/{pa['id']}", json={"decision": "approve"}, headers=approver).status_code == 404
    assert c.post(f"/approvals/{pa['id']}", json={"decision": "maybe"}, headers=approver).status_code == 422


def test_audit_is_scoped_by_role(seeded):
    c = client_with([{"text": "hi"}, {"text": "hi"}])
    c.post("/chat", json={"session_id": "m1", "message": "hello"}, headers=login(c, "meera"))
    c.post("/chat", json={"session_id": "v1", "message": "hello"}, headers=login(c, "vikram"))
    mine = c.get("/audit", headers=login(c, "meera")).json()
    assert {r["username"] for r in mine} == {"meera"}
    everyone = c.get("/audit", headers=login(c, "dev")).json()
    assert {"meera", "vikram"} <= {r["username"] for r in everyone}


def test_cannot_hijack_another_users_session(seeded):
    c = client_with([{"text": "hi"}, {"text": "hi"}])
    c.post("/chat", json={"session_id": "own", "message": "hello"}, headers=login(c, "meera"))
    r = c.post("/chat", json={"session_id": "own", "message": "hello"}, headers=login(c, "vikram"))
    assert r.status_code == 403


def teardown_module(_):
    app.dependency_overrides.clear()
    auth._failed.clear()
