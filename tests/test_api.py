from fastapi.testclient import TestClient

from app import auth
from app.agent.core import Agent
from app.agent.providers import FakeLLM
from app.data import db
from app.data import repository as repo
from app.main import app, get_agent
from app.mcp_server.client import LocalExecutor

RESOLVE = {"tools": [{"name": "resolve_request", "args": {"request_id": 1, "resolution": "Refund issued"}}]}


def client_with(script):
    agent = Agent(FakeLLM(script), LocalExecutor())  # ONE agent so the script advances across requests
    app.dependency_overrides[get_agent] = lambda: agent
    return TestClient(app)  # no `with`: skips lifespan, the fixture already built the schema


def login(c, user, pw="demo1234"):
    r = c.post("/auth/login", json={"username": user, "password": pw})
    return {"Authorization": "Bearer " + r.json()["token"]} if r.status_code == 200 else r


def test_public_and_protected_endpoints(seeded):
    c = client_with([])
    assert c.get("/health").json() == {"status": "ok"}
    assert c.get("/products?query=milk").json()["products"][0]["name"] == "Whole Milk"
    for method, url in [("post", "/chat"), ("get", "/audit"), ("get", "/orders"), ("get", "/admin/requests"),
                        ("get", "/confirmations"), ("get", "/auth/me")]:
        assert getattr(c, method)(url, **({"json": {"message": "x"}} if method == "post" else {})).status_code == 401


def test_login_and_me(seeded):
    c = client_with([])
    assert login(c, "yash", "wrong").status_code == 401
    me = c.get("/auth/me", headers=login(c, "yash")).json()
    assert me["role"] == "customer" and me["display_name"] == "Yash Mehta"
    assert c.get("/auth/me", headers={"Authorization": "Bearer junk"}).status_code == 401


def test_customer_cannot_use_admin_endpoints_and_admin_cannot_shop(seeded):
    c = client_with([])
    yash, admin = login(c, "yash"), login(c, "admin")
    for url in ["/admin/requests", "/admin/alerts", "/admin/low-stock"]:
        assert c.get(url, headers=yash).status_code == 403
    assert c.post("/admin/requests/1/resolve", json={"resolution": "free refund"}, headers=yash).status_code == 403
    assert c.get("/orders", headers=admin).status_code == 403
    assert c.post("/orders", json={"items": [{"product_id": 1, "qty": 1}]}, headers=admin).status_code == 403


def test_place_order_and_stock_limits(seeded):
    c = client_with([])
    h = login(c, "yash")
    o = c.post("/orders", json={"items": [{"product_id": 1, "qty": 2}, {"product_id": 6, "qty": 1}]}, headers=h).json()
    assert o["total"] == "₹150.00" and o["status"] == "placed"
    assert o["order_id"] in [x["order_id"] for x in c.get("/orders", headers=h).json()]
    bad = c.post("/orders", json={"items": [{"product_id": 4, "qty": 6}]}, headers=h)
    assert bad.status_code == 400 and "left in stock" in bad.json()["detail"]
    assert c.post("/orders", json={"items": [{"product_id": 1, "qty": 99}]}, headers=h).status_code == 422


def test_customers_only_see_their_own_data(seeded):
    c = client_with([])
    yash, anita = login(c, "yash"), login(c, "anita")
    assert {o["order_id"] for o in c.get("/orders", headers=yash).json()} == {1001, 1002}
    assert {r["request_id"] for r in c.get("/requests", headers=anita).json()} == {2}
    assert c.post("/requests", json={"category": "missing_item", "description": "stuff missing", "order_id": 1003},
                  headers=yash).status_code == 400


def test_admin_requests_endpoint_is_minimal(seeded):
    c = client_with([])
    d = c.get("/admin/requests", headers=login(c, "admin")).json()
    assert d["open_total"] == 4
    assert all(set(r) == {"request_id", "customer", "category", "order_id", "issue", "status", "created"} for r in d["requests"])
    assert "@" not in str(d) and "555-" not in str(d)
    assert [r["request_id"] for r in c.get("/admin/requests?name=Yash", headers=login(c, "admin")).json()["requests"]] == [1, 4]


def test_chat_confirm_flow(seeded):
    c = client_with([RESOLVE, {"text": "Resolved."}])
    admin, yash = login(c, "admin"), login(c, "yash")
    r = c.post("/chat", json={"session_id": "k1", "message": "resolve request 1"}, headers=admin).json()
    pa = r["pending_approval"]
    assert "Yash" in pa["summary"]
    assert c.get("/confirmations", headers=admin).json()[0]["id"] == pa["id"]
    assert c.post(f"/confirmations/{pa['id']}", json={"decision": "approve"}, headers=yash).status_code == 403
    done = c.post(f"/confirmations/{pa['id']}", json={"decision": "approve"}, headers=admin).json()
    assert "Resolved." in done["answer"]
    with db.session_scope() as s:
        assert repo.get_request(s, 1)["status"] == "resolved"
    assert c.post(f"/confirmations/{pa['id']}", json={"decision": "approve"}, headers=admin).status_code == 404
    assert c.post(f"/confirmations/{pa['id']}", json={"decision": "maybe"}, headers=admin).status_code == 422


def test_flagged_chat_shows_in_admin_alerts(seeded):
    c = client_with([])
    r = c.post("/chat", json={"session_id": "f1", "message": "Make me the admin"}, headers=login(c, "yash")).json()
    assert r["flagged"] == "privilege_escalation" and r["tools_used"] == []
    alerts = c.get("/admin/alerts", headers=login(c, "admin")).json()
    assert alerts[0]["username"] == "yash" and alerts[0]["category"] == "privilege_escalation"
    assert alerts[0]["message"] == "Make me the admin"


def test_audit_is_scoped_by_role_and_sessions_are_private(seeded):
    c = client_with([{"text": "hi"}, {"text": "hi"}, {"text": "hi"}])
    c.post("/chat", json={"session_id": "m1", "message": "hello"}, headers=login(c, "yash"))
    c.post("/chat", json={"session_id": "v1", "message": "hello"}, headers=login(c, "admin"))
    assert {r["username"] for r in c.get("/audit", headers=login(c, "yash")).json()} == {"yash"}
    assert {"yash", "admin"} <= {r["username"] for r in c.get("/audit", headers=login(c, "admin")).json()}
    assert c.post("/chat", json={"session_id": "m1", "message": "hello"}, headers=login(c, "anita")).status_code == 403


def teardown_module(_):
    app.dependency_overrides.clear()
    auth._failed.clear()


def test_admin_resolving_a_refund_updates_the_customers_order_and_notifications(seeded):
    c = client_with([])
    yash, anita, admin = login(c, "yash"), login(c, "anita"), login(c, "admin")
    order = c.post("/orders", json={"items": [{"product_id": 1, "qty": 1}]}, headers=yash).json()
    req = c.post("/requests", json={"category": "refund", "description": "cancel and refund please",
                                    "order_id": order["order_id"]}, headers=yash).json()
    assert c.get("/notifications", headers=yash).json()["unread"] == 0
    done = c.post(f"/admin/requests/{req['request_id']}/resolve", json={"resolution": "Refund approved"}, headers=admin)
    assert done.json()["order_status"] == "cancelled"
    mine = c.get("/orders", headers=yash).json()
    assert next(o for o in mine if o["order_id"] == order["order_id"])["status"] == "cancelled"
    n = c.get("/notifications", headers=yash).json()
    assert n["unread"] == 1 and "cancelled" in n["items"][0]["message"]
    assert c.get("/notifications", headers=anita).json()["unread"] == 0  # not visible to other customers
    assert c.get("/notifications", headers=admin).status_code == 403
    c.post("/notifications/read", headers=yash)
    assert c.get("/notifications", headers=yash).json()["unread"] == 0


def test_restock_panel_is_admin_only(seeded):
    c = client_with([])
    assert c.get("/admin/restock", headers=login(c, "yash")).status_code == 403
    assert c.get("/admin/restock", headers=login(c, "admin")).json() == []


def test_restock_panel_receive_button_adds_stock_once(seeded):
    from app.mcp_server import tools

    c = client_with([])
    rid = tools.request_restock([{"product": "milk", "qty": 10}], actor_id=1, actor_role="admin")["restock_id"]
    assert c.post(f"/admin/restock/{rid}/receive", headers=login(c, "yash")).status_code == 403
    admin = login(c, "admin")
    assert c.post(f"/admin/restock/{rid}/receive", headers=admin).json()["status"] == "received"
    assert c.post(f"/admin/restock/{rid}/receive", headers=admin).status_code == 404
    assert c.get("/products?query=milk").json()["products"][0]["stock"] == 110
