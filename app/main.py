"""FastAPI layer for the FreshCart grocery store. Stateless: all state lives in the DB.
Every endpoint except /, /health, /auth/login and /products requires a logged-in user (authentication);
role checks (authorization) happen in the dependencies and in the agent.
"""
import uuid
from contextlib import asynccontextmanager
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi import Path as UrlPath
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from app import auth
from app.agent.audit import AuditLogger
from app.agent.core import Agent, ChatResult, build_agent
from app.agent.schemas import MAX_ID
from app.auth import Principal, current_user, require_roles
from app.config import get_settings
from app.data import db
from app.data import repository as repo


# The login form shape: username and password.
class LoginRequest(BaseModel):
    username: str = Field(max_length=50)
    password: str = Field(max_length=200)


# The chat message shape: optional session id and the message text.
class ChatRequest(BaseModel):
    session_id: str | None = Field(default=None, max_length=64)
    message: str


# The Confirm click shape: only 'approve' or 'deny' is accepted.
# Literal[...] = only these exact values.
class ConfirmRequest(BaseModel):
    decision: Literal["approve", "deny"]


# One cart line: product id and quantity (1 to 20).
class CartLine(BaseModel):
    product_id: int = Field(gt=0, le=MAX_ID)
    qty: int = Field(ge=1, le=20)


# The order form shape: 1 to 40 cart lines.
class OrderRequest(BaseModel):
    items: list[CartLine] = Field(min_length=1, max_length=40)


# The new support request shape: category, description and optional order number.
class NewRequest(BaseModel):
    category: str = Field(max_length=30)
    description: str = Field(min_length=5, max_length=500)
    order_id: int | None = Field(default=None, gt=0, le=MAX_ID)


# The resolve form shape: the admin's note.
class ResolveBody(BaseModel):
    resolution: str = Field(min_length=3, max_length=300)


# What /chat and /confirmations send back: session id, answer, tools used, optional confirm card, flag.
class ChatResponse(BaseModel):
    session_id: str
    answer: str
    tools_used: list[str]
    pending_approval: dict | None = None
    flagged: str | None = None
    receipt: list[dict] = []


# Builds the agent once and reuses it for every request.
# @lru_cache = remember the first result.
@lru_cache
def get_agent() -> Agent:
    return build_agent()


# Runs once at server start: makes sure the database tables exist. 'yield' marks the point where the
# server runs; code after it would run at shutdown.
@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_schema()
    yield


app = FastAPI(title="FreshCart", description="Grocery store with a least-privilege AI assistant", lifespan=lifespan)
customer_only = require_roles("customer")
admin_only = require_roles("admin")


# Converts the agent's ChatResult into the JSON response shape.
def _resp(r: ChatResult) -> ChatResponse:
    return ChatResponse(session_id=r.session_id, answer=r.answer, tools_used=r.tools_used,
                        pending_approval=r.pending_approval, flagged=r.flagged,
                        receipt=r.receipt)


RowId = Annotated[int, UrlPath(gt=0, le=MAX_ID)]
Limit = Annotated[int, Query(ge=1, le=500)]


# Every button that changes something starts here: the emergency stop applies, and no record means no action.
def _start_write(user: Principal, action: str, args: dict) -> AuditLogger:
    if get_settings().writes_frozen:
        raise HTTPException(503, "All changes are frozen right now.")
    log = AuditLogger("", user.username)
    log.log(user.username, action + "_intent", args=args)
    return log


# The small 'who am I' dict sent to the browser.
def _me(p: Principal) -> dict:
    return {"username": p.username, "display_name": p.display_name, "role": p.role}


STATIC_DIR = Path(__file__).parent / "static"
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")  # style.css and app.js


# Serves the main web page (index.html).
@app.get("/", include_in_schema=False)
def ui():
    return FileResponse(STATIC_DIR / "index.html")


# Simple 'is the server alive' check.
@app.get("/health")
def health():
    return {"status": "ok"}


# ---- authentication ----------------------------------------------------------------
# POST /auth/login: checks the password and returns a token plus the user's basic info.
@app.post("/auth/login")
def login(req: LoginRequest):
    principal = auth.authenticate(req.username, req.password)
    if not principal:
        raise HTTPException(401, "Wrong username or password.")
    return {"token": auth.create_token(principal.username), "user": _me(principal)}


# GET /auth/me: tells the browser who the token belongs to.
@app.get("/auth/me")
def me(user: Principal = Depends(current_user)):
    return _me(user)


# ---- storefront (public catalogue; orders and requests are the customer's own) --------------------
# GET /products: the public product list, with optional search and category.
@app.get("/products")
def products(query: str = "", category: str = "", limit: Limit = 50):
    with db.session_scope() as s:
        items, more = repo.search_products(s, query, category, limit=min(limit, 50))
    return {"products": items, "more_available": more}


# POST /orders: customer buys the cart directly (the non-chat way). Same safe stock logic.
@app.post("/orders")
def place_order(req: OrderRequest, user: Principal = Depends(customer_only)):
    log = _start_write(user, "order_placed", req.model_dump())
    with db.session_scope() as s:
        try:
            order = repo.place_order(s, user.account_id, [i.model_dump() for i in req.items])
        except repo.OrderError as e:
            raise HTTPException(400, str(e)) from None
    log.log(user.username, "order_placed", result=order)
    return order


# GET /orders: the logged-in customer's own orders.
@app.get("/orders")
def my_orders(user: Principal = Depends(customer_only)):
    with db.session_scope() as s:
        return repo.list_orders(s, user.account_id, limit=20)


# GET /requests: the logged-in customer's own support requests.
@app.get("/requests")
def my_requests(user: Principal = Depends(customer_only)):
    with db.session_scope() as s:
        return repo.list_my_requests(s, user.account_id, limit=30)


# POST /requests: the customer opens a support request.
@app.post("/requests")
def new_request(req: NewRequest, user: Principal = Depends(customer_only)):
    log = _start_write(user, "request_created", req.model_dump())
    with db.session_scope() as s:
        try:
            out = repo.create_request(s, user.account_id, req.category, req.description, req.order_id)
        except repo.OrderError as e:
            raise HTTPException(400, str(e)) from None
    log.log(user.username, "request_created", result=out)
    return out


# ---- admin: what needs resolving (minimal fields only; see repository.py) --------------------------
# GET /admin/requests: the admin's list of requests (minimal fields only).
@app.get("/admin/requests")
def admin_requests(status: Literal["open", "all"] = "open", name: str = "", offset: Annotated[int, Query(ge=0, le=MAX_ID)] = 0,
                   user: Principal = Depends(admin_only)):
    with db.session_scope() as s:
        if name:
            items, more = repo.find_requests(s, name, limit=50)
        else:
            items, more = repo.list_open_requests(s, limit=50, offset=offset)
        total = repo.count_open_requests(s)
    return {"open_total": total, "requests": items, "more_available": more}


# POST /admin/requests/{id}/resolve: the admin resolves a request (refunds also update the order).
@app.post("/admin/requests/{request_id}/resolve")
def admin_resolve(request_id: RowId, body: ResolveBody, user: Principal = Depends(admin_only)):
    log = _start_write(user, "request_resolved", {"request_id": request_id})
    with db.session_scope() as s:
        done = repo.resolve_request(s, request_id, body.resolution, user.username)
    if not done:
        raise HTTPException(404, "Request not found or already resolved.")
    log.log(user.username, "request_resolved", args={"request_id": request_id},
            result=done, approval_status="approved")
    return done


# GET /admin/low-stock: products running low.
@app.get("/admin/low-stock")
def admin_low_stock(user: Principal = Depends(admin_only)):
    with db.session_scope() as s:
        return repo.low_stock(s)


# GET /admin/restock: the latest restock orders.
@app.get("/admin/restock")
def admin_restock(user: Principal = Depends(admin_only)):
    with db.session_scope() as s:
        return repo.list_restock(s, 10)


# POST /admin/restock/{id}/receive: the admin marks a delivery as received (stock goes up, once only).
@app.post("/admin/restock/{restock_id}/receive")
def admin_receive_restock(restock_id: RowId, user: Principal = Depends(admin_only)):
    log = _start_write(user, "restock_received", {"restock_id": restock_id})
    with db.session_scope() as s:
        done = repo.receive_restock(s, restock_id, user.username)
    if not done:
        raise HTTPException(404, "Restock order not found or already received.")
    log.log(user.username, "restock_received", args={"restock_id": restock_id},
            result=done, approval_status="approved")
    return done


# GET /admin/alerts: messages that were blocked as attacks (who sent what).
@app.get("/admin/alerts")
def admin_alerts(limit: Limit = 50, user: Principal = Depends(admin_only)):
    """Flagged (malicious) chat messages. Shows who, what category and the message itself."""
    with db.session_scope() as s:
        rows = repo.list_audit(s, limit=limit, action="malicious_blocked")
    return [{"ts": r["ts"], "username": r["username"], "category": r["notes"],
             "message": (r["args_json"] or {}).get("query", "")} for r in rows]


# ---- notifications: what the admin did that affects ME (own account only) ----------------------------
# GET /notifications: the customer's own messages and the unread count.
@app.get("/notifications")
def notifications(user: Principal = Depends(customer_only)):
    with db.session_scope() as s:
        return {"unread": repo.count_unread(s, user.account_id), "items": repo.list_notifications(s, user.account_id)}


# POST /notifications/read: marks the customer's notifications as read.
@app.post("/notifications/read")
def read_notifications(user: Principal = Depends(customer_only)):
    with db.session_scope() as s:
        repo.mark_notifications_read(s, user.account_id)
    return {"ok": True}


# ---- chat (any logged-in user; what they may DO is decided by role inside the agent) -------------
# WHY plain `def` (not async): the agent loop is blocking I/O; FastAPI runs it in a threadpool.
# POST /chat: sends the user's message to the agent. It is a plain 'def' (not async) because the agent
# does blocking work; FastAPI runs it in a thread.
@app.post("/chat", response_model=ChatResponse)
def chat(req: ChatRequest, agent: Agent = Depends(get_agent), user: Principal = Depends(current_user)):
    try:
        return _resp(agent.chat(req.session_id or uuid.uuid4().hex, req.message, user))
    except PermissionError as e:
        raise HTTPException(403, str(e)) from None


# ---- confirmations: an admin's own chat-initiated writes wait here for one click ------------------
# GET /confirmations: the caller's own actions that wait for a click.
@app.get("/confirmations")
def pending_confirmations(user: Principal = Depends(current_user)):
    with db.session_scope() as s:
        rows = repo.list_pending(s, requested_by=user.username)
    return [{"id": r["id"], "summary": r["summary"], "created_at": r["created_at"]} for r in rows]


# POST /confirmations/{id}: the Confirm or Cancel click. The agent checks it again.
@app.post("/confirmations/{approval_id}", response_model=ChatResponse)
def confirm(approval_id: str, req: ConfirmRequest, agent: Agent = Depends(get_agent),
            user: Principal = Depends(current_user)):
    try:
        return _resp(agent.resolve_approval(approval_id, req.decision, user))
    except LookupError:
        raise HTTPException(404, "confirmation not found or already handled") from None
    except PermissionError as e:
        raise HTTPException(403, str(e)) from None


# ---- audit ----------------------------------------------------------------------------------
# GET /audit: the diary. Customers see only their own rows, admins see all.
@app.get("/audit")
def audit(session_id: str | None = None, limit: Limit = 100, user: Principal = Depends(current_user)):
    # WHY scoped: customers see only their own activity; admins see everyone's.
    scope = None if user.role == "admin" else user.username
    with db.session_scope() as s:
        rows = repo.list_audit(s, session_id, limit, scope)
    for row in rows:  # an admin sees WHAT happened, not a customer's messages, orders or totals
        if row["username"] != user.username:
            row["args_json"] = row["result_json"] = None
            if row["action"] == "approval_requested":
                row["notes"] = ""
    return rows
