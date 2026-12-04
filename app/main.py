"""FastAPI layer. Stateless: all session/approval state lives in the DB.
Every endpoint except /, /health and /auth/login requires a logged-in user (authentication);
role checks (authorization) happen in the dependencies and in the agent.
"""
import uuid
from contextlib import asynccontextmanager
from functools import lru_cache
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from app import auth
from app.agent import authz
from app.agent.core import Agent, ChatResult, build_agent
from app.auth import Principal, current_user, require_roles
from app.data import db
from app.data import repository as repo


class LoginRequest(BaseModel):
    username: str = Field(max_length=50)
    password: str = Field(max_length=200)


class ChatRequest(BaseModel):
    session_id: str | None = Field(default=None, max_length=64)
    message: str


class ApprovalRequest(BaseModel):
    decision: Literal["approve", "deny"]


class ChatResponse(BaseModel):
    session_id: str
    answer: str
    tools_used: list[str]
    pending_approval: dict | None = None


@lru_cache
def get_agent() -> Agent:
    return build_agent()


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_schema()
    yield


app = FastAPI(title="Sentinel", description="Safe, auditable access-governance agent", lifespan=lifespan)


def _resp(r: ChatResult) -> ChatResponse:
    return ChatResponse(session_id=r.session_id, answer=r.answer, tools_used=r.tools_used,
                        pending_approval=r.pending_approval)


def _me(p: Principal) -> dict:
    return {"username": p.username, "display_name": p.display_name, "role": p.role,
            "department": p.department, "can_approve": p.role in authz.APPROVER_ROLES}


@app.get("/", include_in_schema=False)
def ui():
    return FileResponse(Path(__file__).parent / "static" / "index.html")


@app.get("/health")
def health():
    return {"status": "ok"}


# ---- authentication ----------------------------------------------------------------
@app.post("/auth/login")
def login(req: LoginRequest):
    principal = auth.authenticate(req.username, req.password)
    if not principal:
        raise HTTPException(401, "Wrong username or password.")
    return {"token": auth.create_token(principal.username), "user": _me(principal)}


@app.get("/auth/me")
def me(user: Principal = Depends(current_user)):
    return _me(user)


# ---- chat (any logged-in user; what they may DO is decided by role inside the agent) -------------
# WHY plain `def` (not async): the agent loop is blocking I/O; FastAPI runs it in a threadpool.
@app.post("/chat", response_model=ChatResponse)
def chat(req: ChatRequest, agent: Agent = Depends(get_agent), user: Principal = Depends(current_user)):
    try:
        return _resp(agent.chat(req.session_id or uuid.uuid4().hex, req.message, user))
    except PermissionError as e:
        raise HTTPException(403, str(e)) from None


# ---- approvals (approver/admin only) --------------------------------------------------------
@app.get("/approvals")
def pending_approvals(user: Principal = Depends(require_roles("approver", "admin"))):
    with db.session_scope() as s:
        rows = repo.list_pending(s)
    return [{"id": r["id"], "summary": r["summary"], "risk": r["risk"], "requested_by": r["requested_by"],
             "created_at": r["created_at"],
             "can_decide": r["target_user_id"] != user.employee_id}  # no approving your own access
            for r in rows]


@app.post("/approvals/{approval_id}", response_model=ChatResponse)
def decide(approval_id: str, req: ApprovalRequest, agent: Agent = Depends(get_agent),
           user: Principal = Depends(require_roles("approver", "admin"))):
    try:
        return _resp(agent.resolve_approval(approval_id, req.decision, user))
    except LookupError:
        raise HTTPException(404, "approval not found or already resolved") from None
    except PermissionError as e:
        raise HTTPException(403, str(e)) from None


# ---- audit ----------------------------------------------------------------------------------
@app.get("/audit")
def audit(session_id: str | None = None, limit: int = 100, user: Principal = Depends(current_user)):
    # WHY scoped: employees see only their own activity; approvers/admins see everyone's.
    scope = None if user.role in authz.APPROVER_ROLES else user.username
    with db.session_scope() as s:
        return repo.list_audit(s, session_id, limit, scope)
