"""The agent loop: explicit, bounded, no framework.

malicious-request filter -> validate input -> LLM -> for each tool call: allowlist -> schema -> ROLE CHECK ->
confirmation gate -> inject the verified actor -> execute via MCP -> sanitize result as untrusted data ->
audit -> feed back -> repeat (max_steps) -> validated answer.
"""
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import ValidationError

from app.agent import authz, security
from app.agent import guardrails as g
from app.agent.audit import AuditLogger
from app.agent.providers import LLMProvider, LLMResponse, ToolCall
from app.agent.schemas import TOOL_SPECS, llm_tool_definitions
from app.auth import Principal
from app.config import Settings, get_settings
from app.data import db
from app.data import repository as repo
from app.mcp_server.client import ToolExecutor
from app.services import vendor

SYSTEM_PROMPT = (Path(__file__).parent.parent / "prompts" / "system.txt").read_text(encoding="utf-8")

ROLE_BLURB = {
    "customer": "Shopper. Can browse products, read store policies, place orders (after a Confirm click), and see "
                "or raise requests about ONLY their own orders. Cannot see anyone else's data or any admin information.",
    "admin": "Store admin. Can restock from the vendor (after a Confirm click), see which support requests need resolving (request number, issue, order number, "
             "customer first name only), resolve them after a Confirm click, and check low stock. Cannot see "
             "customers' personal or payment details.",
}


# Writes the short 'who is chatting' note that is added to the AI's instructions: name, role and, for
# customers, their latest orders and what is in them. It comes from the database, so the user cannot fake
# it by typing.
def identity_block(p: Principal) -> str:
    # WHY the system (not the user's message) states who is chatting: a user cannot claim to be someone else.
    # It also carries the facts the bot would otherwise ask for ("which order?"), so it never has to.
    facts = ""
    with db.session_scope() as s:
        if p.role == "customer":
            recent = repo.list_orders(s, p.account_id, limit=6)
            if recent:
                ids = ", ".join(str(o["order_id"]) for o in recent)
                contents = "; ".join(f"{o['order_id']} ({o['status'].replace('_', ' ')}): "
                                     + ", ".join(i["product"] for i in o["items"]) for o in recent)
                facts = (f"Latest order: {recent[0]['order_id']} ({recent[0]['status'].replace('_', ' ')}). "
                         f"Order numbers on this account: {ids}. Orders and their items: {contents}. ")
        else:
            facts = f"Open support requests: {repo.count_open_requests(s)}. "
    return (f"\n\nCURRENT USER (verified by the system):\nName: {p.display_name} | role: {p.role}\n"
            f"{facts}Permissions: {ROLE_BLURB[p.role]}\n")


# What the agent hands back after one message: the answer text, tools used, and a pending confirmation if
# one is needed.
# @dataclass = Python writes __init__ for us from the listed fields.
@dataclass
class ChatResult:
    session_id: str
    answer: str
    tools_used: list[str] = field(default_factory=list)
    pending_approval: dict | None = None
    flagged: str | None = None


# Builds one 'tool result' message in the format the conversation history uses.
def _tool_msg(call_id: str, name: str, content: str) -> dict:
    return {"role": "tool", "tool_call_id": call_id, "name": name, "content": content}


# Makes the readable sentence shown on the Confirm card, e.g. 'Place order: 2 x Bananas. Total ...'. It
# reads real products and prices from the database, never the AI's own numbers. Returns None for tools
# that need no card.
def describe_action(tool: str, args: dict) -> str | None:
    """Readable summary of a write for the confirmation card. Uses the same minimal fields admins can see."""
    if tool == "place_order":
        with db.session_scope() as s:
            lines = repo.resolve_product_lines(s, args["items"])
        for ln in lines:
            if ln["stock"] < ln["qty"]:
                raise repo.OrderError(f"Only {ln['stock']} of {ln['name']} left in stock.")
        total = sum(ln["price_cents"] * ln["qty"] for ln in lines)
        return (f"Place order: {', '.join(str(ln['qty']) + ' x ' + ln['name'] for ln in lines)}. "
                f"Total {repo._money(total)}.")
    if tool == "request_restock":
        with db.session_scope() as s:
            lines = repo.resolve_product_lines(s, args["items"])
        return (f"Ask {vendor.VENDOR_NAME} to deliver: {', '.join(str(ln['qty']) + ' x ' + ln['name'] for ln in lines)}."
                + (f" Note: {args['note']}" if args.get("note") else ""))
    if tool == "receive_restock":
        with db.session_scope() as s:
            ro = repo.get_restock(s, args["restock_id"])
        if not ro or ro["status"] != "sent":
            raise repo.OrderError("That restock order does not exist or was already received.")
        return (f"Mark restock {ro['reference']} as delivered and add to stock: "
                f"{', '.join(str(i['qty']) + ' x ' + i['product'] for i in ro['items'])}.")
    if tool != "resolve_request":
        return None
    with db.session_scope() as s:
        r = repo.get_request(s, args["request_id"])
    if not r or r["status"] != "open":
        return None
    effect = " The order will be cancelled or refunded." if r["category"] == "refund" and r["order_id"] else ""
    return (f"Resolve request {r['request_id']} from {r['customer']} "
            f"({r['category'].replace('_', ' ')}) with note: {args['resolution']}.{effect}")


# Cleans the old conversation before a new message: keeps what people SAID, drops old tool results so the
# AI must look facts up again instead of repeating stale ones.
def _compact(messages: list[dict]) -> list[dict]:
    """Keep only what was SAID in earlier turns (user and assistant text); drop old tool calls and results,
    so the model has to look things up again and can never answer from stale data."""
    out = []
    for m in messages:
        if m["role"] == "tool":
            continue
        if m["role"] == "assistant":
            if not (m.get("content") or "").strip():
                continue
            m = {**m, "tool_calls": []}
        out.append(m)
    return out


# The manager of one chat. It checks the message, asks the AI what to do, checks each tool the AI wants,
# and runs it only if allowed.
class Agent:
    # Receives the AI connection and the tool runner from outside (so tests can pass fakes) and reads the
    # max number of steps.
    def __init__(self, llm: LLMProvider, executor: ToolExecutor, settings: Settings | None = None):
        self.llm, self.executor = llm, executor
        self.max_steps = (settings or get_settings()).max_steps

    # ---- public API -------------------------------------------------------------
    # Handles ONE new user message. It runs the safety checks in order (valid, owner, not locked, not an
    # attack, on topic, no pending action) and only then starts the AI loop.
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
            since = datetime.now(UTC) - timedelta(minutes=security.FLAG_WINDOW_MIN)
            recent_flags = repo.count_recent_flags(s, principal.username, since)
        if owner and owner != principal.username:  # WHY: you cannot read or continue someone else's chat
            raise PermissionError("This conversation belongs to another user.")
        if recent_flags >= security.FLAG_LIMIT:
            audit.log("guardrail", "chat_locked", notes=f"{recent_flags} flagged requests in "
                                                        f"{security.FLAG_WINDOW_MIN} min")
            return ChatResult(session_id, security.LOCKED, flagged="locked")
        # Obvious attacks are rejected BEFORE the model sees them: no LLM call, no stored message.
        category = security.classify(clean, principal.role)
        if category:
            audit.log("user", "malicious_blocked", args={"query": clean}, notes=category)
            return ChatResult(session_id, security.REJECTION, flagged=category)
        if security.off_topic(clean):  # harmless but out of scope: fixed reply, no LLM call, not stored
            audit.log("user", "off_topic_blocked", args={"query": clean})
            return ChatResult(session_id, security.OFF_TOPIC)
        if open_id:  # WHY: a dangling tool call would corrupt the conversation; wait for the decision
            return ChatResult(session_id, "Please confirm or cancel the pending action first.")
        messages = _compact(messages)  # WHY: data changes between turns (stock, requests); never reuse old tool results
        messages.append({"role": "user", "content": clean})
        audit.log("user", "user_query", args={"query": clean})
        return self._run(session_id, messages, audit, [], principal)

    # Handles the Confirm or Cancel click. It checks the click is allowed, flips the approval exactly
    # once, runs the tool if approved, then lets the AI write the reply.
    def resolve_approval(self, approval_id: str, decision: str, approver: Principal) -> ChatResult:
        with db.session_scope() as s:
            info = repo.peek_pending(s, approval_id)
        if not info or info["status"] != "pending":
            raise LookupError("confirmation not found or already handled")
        denial = authz.check_decide(approver, info["tool_call"]["name"])
        if not denial and info["requested_by"] != approver.username:
            denial = "Not allowed: you can only confirm your own actions."
        if denial:
            AuditLogger(info["session_id"], approver.username).log(
                "guardrail", "authz_denied", notes=f"{approver.username}: {denial}")
            raise PermissionError(denial)
        # WHY default-deny: anything other than an explicit "approve" is a cancellation.
        status = "approved" if decision == "approve" else "denied"
        with db.session_scope() as s:
            info = repo.resolve_pending_approval(s, approval_id, status, approver.username)
            if not info:
                raise LookupError("confirmation not found or already handled")
            messages = repo.load_messages(s, info["session_id"])
        session_id, call = info["session_id"], info["tool_call"]
        audit = AuditLogger(session_id, approver.username)
        tools_used: list[str] = []
        if status == "approved":
            content = self._execute(call["name"], call["args"], call["id"], audit, tools_used, approver, "approved",
                                    f"confirmed_by={approver.username}")
        else:
            audit.log(f"human:{approver.username}", "approval_denied", tool=call["name"], args=call["args"],
                      approval_status="denied")
            content = "The user CANCELLED this action. It was not executed."
        messages.append(_tool_msg(call["id"], call["name"], content))
        return self._run(session_id, messages, audit, tools_used, approver)

    # ---- the loop ---------------------------------------------------------------
    # The main loop: ask the AI, check and run any tools it asks for, show the results back to it, repeat
    # (at most max_steps times). Stops at a final answer, a Confirm card, or an AI error.
    # list(dict.fromkeys(x)) = remove duplicates but keep the order.
    def _run(self, session_id: str, messages: list[dict], audit: AuditLogger, tools_used: list[str],
             principal: Principal) -> ChatResult:
        system = SYSTEM_PROMPT + identity_block(principal)
        tool_defs = llm_tool_definitions(principal.role)  # the model is only shown tools its user may use
        for step in range(self.max_steps):  # WHY bounded: no runaway/expensive tool loops
            t0 = time.perf_counter()
            try:
                resp: LLMResponse = self.llm.complete(system, messages, tool_defs)
            except Exception as e:  # provider down / rate limited: fail soft, keep the conversation consistent
                audit.log("agent", "llm_error", notes=repr(e)[:300])
                busy = "The assistant is busy right now. Please try again in a moment."
                messages.append({"role": "assistant", "content": busy, "tool_calls": []})
                self._save(session_id, messages, principal)
                return ChatResult(session_id, busy, list(dict.fromkeys(tools_used)))
            audit.log("agent", "llm_call", latency_ms=(time.perf_counter() - t0) * 1000,
                      prompt_tokens=resp.prompt_tokens, completion_tokens=resp.completion_tokens,
                      notes=f"step {step + 1}")
            messages.append({"role": "assistant", "content": resp.text,
                             "tool_calls": [{"id": c.id, "name": c.name, "args": c.args} for c in resp.tool_calls]})
            if not resp.tool_calls:
                answer = g.validate_output(resp.text)
                if g.looks_like_code(resp.text):  # model slipped and wrote code: replace it
                    answer = security.OFF_TOPIC
                audit.log("agent", "final_answer", result={"answer": answer})
                self._save(session_id, messages, principal)
                return ChatResult(session_id, answer, list(dict.fromkeys(tools_used)))

            pending: dict | None = None
            for call in resp.tool_calls:
                if pending:
                    messages.append(_tool_msg(call.id, call.name, "Not executed: another action awaits confirmation."))
                    continue
                content, pending = self._handle_call(session_id, call, audit, tools_used, principal)
                if not pending:
                    messages.append(_tool_msg(call.id, call.name, content))
            if pending:
                self._save(session_id, messages, principal)
                return ChatResult(session_id, f"Please confirm: {pending['summary']}",
                                  list(dict.fromkeys(tools_used)), pending)

        audit.log("guardrail", "max_steps_exceeded", notes=f"stopped after {self.max_steps} steps")
        safe = "I couldn't complete this request within the allowed number of steps."
        messages.append({"role": "assistant", "content": safe, "tool_calls": []})
        self._save(session_id, messages, principal)
        return ChatResult(session_id, safe, list(dict.fromkeys(tools_used)))

    # Judges ONE tool call from the AI: real tool name? valid arguments? allowed for this role? needs a
    # Confirm click? Returns (text for the AI, pending confirmation or None). Problems go back to the AI
    # as text instead of crashing.
    def _handle_call(self, session_id: str, call: ToolCall, audit: AuditLogger, tools_used: list[str],
                     principal: Principal):
        """Returns (tool_message_content, pending_confirmation_or_None). Errors go BACK to the model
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
            return f"Error: invalid arguments ({problems}). Fix them, or ask the user one short question.", None

        # ROLE CHECK (authorization) - in code, before anything runs.
        denial = authz.check_tool(principal, call.name)
        if denial:
            audit.log("guardrail", "authz_denied", tool=call.name, args=args, notes=denial)
            return denial, None

        if g.requires_confirmation(spec.confirm):
            try:
                summary = describe_action(call.name, args)
            except repo.OrderError as e:
                return f"Error: {e}", None
            if not summary:
                return "Error: that request is not open or does not exist.", None
            approval_id = uuid.uuid4().hex
            tool_call = {"id": call.id, "name": call.name, "args": args}
            with db.session_scope() as s:
                repo.create_pending_approval(s, approval_id, session_id, tool_call, principal.username, summary)
            audit.log("agent", "approval_requested", tool=call.name, args=args, approval_status="pending",
                      notes=summary)
            return "", {"id": approval_id, "tool": call.name, "summary": summary, "requested_by": principal.username}
        return self._execute(call.name, args, call.id, audit, tools_used, principal, None), None

    # Actually runs a tool. It adds the verified user id and role itself, calls the tool, cleans the
    # result as untrusted data, and logs it.
    # {**args, 'k': v} = copy the dict and add fields.
    def _execute(self, name: str, args: dict, call_id: str, audit: AuditLogger, tools_used: list[str],
                 principal: Principal, approval_status: str | None, extra_notes: str = "") -> str:
        t0 = time.perf_counter()
        # WHY inject here: identity comes from the verified login, never from the model's arguments.
        full_args = {**args, "actor_id": principal.account_id, "actor_role": principal.role}
        try:
            result = self.executor.call(name, full_args)
        except Exception as e:  # tool failure is reported to the model, not raised
            audit.log("agent", "tool_error", tool=name, args=args, approval_status=approval_status, notes=repr(e))
            return f"Tool error: {type(e).__name__}"
        tools_used.append(name)
        content, flags = g.sanitize_untrusted(result, f"tool:{name}")
        notes = " ".join(x for x in [extra_notes, f"injection_flags={flags}" if flags else ""] if x)
        audit.log("agent", "tool_call", tool=name, args=args, result=result, approval_status=approval_status,
                  latency_ms=(time.perf_counter() - t0) * 1000, notes=notes)
        return content

    # Stores the conversation in the database.
    # @staticmethod = a method that doesn't need 'self'.
    @staticmethod
    def _save(session_id: str, messages: list[dict], principal: Principal) -> None:
        with db.session_scope() as s:
            repo.save_messages(s, session_id, messages, principal.username)


# Creates the agent for the web server: picks the tool runner (MCP or local) and the Groq AI connection
# from settings.
def build_agent(settings: Settings | None = None) -> Agent:
    from app.agent.providers import get_llm
    from app.mcp_server.client import LocalExecutor, MCPExecutor

    settings = settings or get_settings()
    executor = MCPExecutor() if settings.tool_transport == "mcp" else LocalExecutor()
    return Agent(get_llm(settings), executor, settings)
