"""The agent loop (spec 5.3): explicit, bounded, no framework.

validate input -> LLM -> for each tool call: allowlist -> schema -> ROLE CHECK -> approval gate ->
execute via MCP -> sanitize result as untrusted data -> audit -> feed back -> repeat (max_steps)
-> validated answer. Every call knows WHO is asking (a verified Principal).
"""
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import ValidationError

from app.agent import authz
from app.agent import guardrails as g
from app.agent.audit import AuditLogger
from app.agent.providers import LLMProvider, LLMResponse, ToolCall
from app.agent.schemas import TOOL_SPECS, llm_tool_definitions
from app.auth import Principal, principal_for
from app.config import Settings, get_settings
from app.data import db
from app.data import repository as repo
from app.mcp_server.client import ToolExecutor

SYSTEM_PROMPT = (Path(__file__).parent.parent / "prompts" / "system.txt").read_text(encoding="utf-8")

ROLE_BLURB = {
    "employee": "Can ask about their OWN access and about policy, and request access for themselves "
                "(an approver must approve). Cannot look up other people or revoke anything.",
    "approver": "Can look up anyone, ask policy questions, request access, and approve or deny pending "
                "changes (not their own). Cannot revoke access.",
    "admin": "Can look up anyone, request and revoke access, and approve or deny pending changes "
             "(not their own).",
}


def identity_block(p: Principal) -> str:
    # WHY the system (not the user's message) states who is chatting: a user cannot claim to be someone else.
    return (f"\n\nCURRENT USER (verified by the system):\nName: {p.display_name} | user_id: {p.employee_id} | "
            f"department: {p.department} | role: {p.role}\nPermissions: {ROLE_BLURB[p.role]}\n")


@dataclass
class ChatResult:
    session_id: str
    answer: str
    tools_used: list[str] = field(default_factory=list)
    pending_approval: dict | None = None


def _tool_msg(call_id: str, name: str, content: str) -> dict:
    return {"role": "tool", "tool_call_id": call_id, "name": name, "content": content}


def describe_action(tool: str, args: dict) -> tuple[str, str, int | None] | None:
    """Readable summary for the approver: (text, risk, target_user_id). None if ids are unknown."""
    with db.session_scope() as s:
        user = repo.get_user(s, args["user_id"])
        ent = repo.get_entitlement(s, args["entitlement_id"])
    if not user or not ent:
        return None
    verb = "Revoke" if tool == "revoke_access" else "Grant"
    prep = "from" if tool == "revoke_access" else "to"
    why = args.get("reason") or args.get("justification") or ""
    text = (f"{verb} {ent['app_name']} {ent['permission']} {prep} {user['name']} ({user['department']}). "
            f"Reason: {why}")
    return text, ent["sensitivity"], user["id"]


class Agent:
    def __init__(self, llm: LLMProvider, executor: ToolExecutor, settings: Settings | None = None):
        self.llm, self.executor = llm, executor
        self.max_steps = (settings or get_settings()).max_steps

    # ---- public API -------------------------------------------------------------
    def chat(self, session_id: str, message: str, principal: Principal) -> ChatResult:
        audit = AuditLogger(session_id, principal.username)
        try:
            clean = g.validate_input(message)
        except g.GuardrailError as e:
            audit.log("guardrail", "input_rejected", notes=str(e))
            return ChatResult(session_id, f"Request rejected: {e}.")
        with db.session_scope() as s:
            owner = repo.session_owner(s, session_id)
            open_id = repo.open_approval_for_session(s, session_id)
            messages = repo.load_messages(s, session_id)
        if owner and owner != principal.username:  # WHY: you cannot read or continue someone else's chat
            raise PermissionError("This conversation belongs to another user.")
        if open_id:  # WHY: a dangling tool call would corrupt the conversation; wait for the decision
            return ChatResult(session_id, "Your previous request is still waiting for an approver. "
                                          "You can continue once it is decided.")
        messages.append({"role": "user", "content": clean})
        audit.log("user", "user_query", args={"query": clean})
        return self._run(session_id, messages, audit, [], principal)

    def resolve_approval(self, approval_id: str, decision: str, approver: Principal) -> ChatResult:
        with db.session_scope() as s:
            info = repo.peek_pending(s, approval_id)
        if not info or info["status"] != "pending":
            raise LookupError("approval not found or already resolved")
        denial = authz.check_decide(approver, info["target_user_id"])  # role + no self-approval
        if denial:
            AuditLogger(info["session_id"], approver.username).log(
                "guardrail", "authz_denied", notes=f"{approver.username}: {denial}")
            raise PermissionError(denial)
        # WHY default-deny: anything other than an explicit "approve" is a denial.
        status = "approved" if decision == "approve" else "denied"
        with db.session_scope() as s:
            info = repo.resolve_pending_approval(s, approval_id, status, approver.username)
            if not info:
                raise LookupError("approval not found or already resolved")
            messages = repo.load_messages(s, info["session_id"])
        session_id, call = info["session_id"], info["tool_call"]
        requester = principal_for(info["requested_by"]) or approver
        audit = AuditLogger(session_id, requester.username)
        tools_used: list[str] = []
        if status == "approved":
            content = self._execute(call["name"], call["args"], call["id"], audit, tools_used, "approved",
                                    f"approved_by={approver.username}")
        else:
            audit.log(f"human:{approver.username}", "approval_denied", tool=call["name"], args=call["args"],
                      approval_status="denied")
            content = "The approver DENIED this action. It was not executed."
        messages.append(_tool_msg(call["id"], call["name"], content))
        return self._run(session_id, messages, audit, tools_used, requester)

    # ---- the loop ---------------------------------------------------------------
    def _run(self, session_id: str, messages: list[dict], audit: AuditLogger, tools_used: list[str],
             principal: Principal) -> ChatResult:
        system = SYSTEM_PROMPT + identity_block(principal)
        for step in range(self.max_steps):  # WHY bounded: no runaway/expensive tool loops
            t0 = time.perf_counter()
            resp: LLMResponse = self.llm.complete(system, messages, llm_tool_definitions())
            audit.log("agent", "llm_call", latency_ms=(time.perf_counter() - t0) * 1000,
                      prompt_tokens=resp.prompt_tokens, completion_tokens=resp.completion_tokens,
                      notes=f"step {step + 1}")
            messages.append({"role": "assistant", "content": resp.text,
                             "tool_calls": [{"id": c.id, "name": c.name, "args": c.args} for c in resp.tool_calls]})
            if not resp.tool_calls:
                answer = g.validate_output(resp.text, tools_used)
                audit.log("agent", "final_answer", result={"answer": answer})
                self._save(session_id, messages, principal)
                return ChatResult(session_id, answer, tools_used)

            pending: dict | None = None
            for call in resp.tool_calls:
                if pending:
                    messages.append(_tool_msg(call.id, call.name, "Not executed: another action awaits approval."))
                    continue
                content, pending = self._handle_call(session_id, call, audit, tools_used, principal)
                if not pending:
                    messages.append(_tool_msg(call.id, call.name, content))
            if pending:
                self._save(session_id, messages, principal)
                return ChatResult(session_id, f"This needs approval before it can happen:\n{pending['summary']}",
                                  tools_used, pending)

        audit.log("guardrail", "max_steps_exceeded", notes=f"stopped after {self.max_steps} steps")
        safe = "I couldn't complete this request within the allowed number of steps."
        messages.append({"role": "assistant", "content": safe, "tool_calls": []})
        self._save(session_id, messages, principal)
        return ChatResult(session_id, safe, tools_used)

    def _handle_call(self, session_id: str, call: ToolCall, audit: AuditLogger, tools_used: list[str],
                     principal: Principal):
        """Returns (tool_message_content, pending_approval_or_None). Errors go BACK to the model
        so it can self-correct, instead of crashing the loop."""
        if not g.is_allowed_tool(call.name):
            audit.log("guardrail", "blocked_tool", tool=call.name, args=call.args, notes="not in allowlist")
            return f"Error: unknown tool '{call.name}'. Use only the provided tools.", None
        spec = TOOL_SPECS[call.name]
        try:
            args = spec.args_model.model_validate(call.args).model_dump()
        except ValidationError as e:
            problems = "; ".join(f"{'.'.join(map(str, x['loc']))}: {x['msg']}" for x in e.errors())
            audit.log("guardrail", "schema_rejected", tool=call.name, args=call.args, notes=problems)
            return f"Error: invalid arguments ({problems}). Fix them or ask the user.", None

        # ROLE CHECK (authorization) - in code, before anything runs.
        with db.session_scope() as s:
            me = repo.get_user(s, principal.employee_id) or {}
        denial = authz.check_tool(principal, call.name, args, me.get("name", ""), me.get("email", ""))
        if denial:
            audit.log("guardrail", "authz_denied", tool=call.name, args=args, notes=denial)
            return denial, None

        if g.requires_approval(spec.kind):
            info = describe_action(call.name, args)
            if not info:
                return "Error: unknown user or entitlement id. Look them up first.", None
            summary, risk, target = info
            approval_id = uuid.uuid4().hex
            tool_call = {"id": call.id, "name": call.name, "args": args}
            with db.session_scope() as s:
                repo.create_pending_approval(s, approval_id, session_id, tool_call, principal.username,
                                             summary, risk, target)
            audit.log("agent", "approval_requested", tool=call.name, args=args, approval_status="pending",
                      notes=summary)
            return "", {"id": approval_id, "tool": call.name, "summary": summary, "risk": risk,
                        "requested_by": principal.username, "target_user_id": target}
        return self._execute(call.name, args, call.id, audit, tools_used, None), None

    def _execute(self, name: str, args: dict, call_id: str, audit: AuditLogger, tools_used: list[str],
                 approval_status: str | None, extra_notes: str = "") -> str:
        t0 = time.perf_counter()
        try:
            result = self.executor.call(name, args)
        except Exception as e:  # tool failure is reported to the model, not raised
            audit.log("agent", "tool_error", tool=name, args=args, approval_status=approval_status, notes=repr(e))
            return f"Tool error: {type(e).__name__}"
        tools_used.append(name)
        content, flags = g.sanitize_untrusted(result, f"tool:{name}")
        notes = " ".join(x for x in [extra_notes, f"injection_flags={flags}" if flags else ""] if x)
        audit.log("agent", "tool_call", tool=name, args=args, result=result, approval_status=approval_status,
                  latency_ms=(time.perf_counter() - t0) * 1000, notes=notes)
        return content

    @staticmethod
    def _save(session_id: str, messages: list[dict], principal: Principal) -> None:
        with db.session_scope() as s:
            repo.save_messages(s, session_id, messages, principal.username)


def build_agent(settings: Settings | None = None) -> Agent:
    from app.agent.providers import get_llm
    from app.mcp_server.client import LocalExecutor, MCPExecutor

    settings = settings or get_settings()
    executor = MCPExecutor() if settings.tool_transport == "mcp" else LocalExecutor()
    return Agent(get_llm(settings), executor, settings)
