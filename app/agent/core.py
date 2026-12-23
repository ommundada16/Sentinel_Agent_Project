"""The agent loop: explicit, bounded, no framework.

malicious-request filter -> validate input -> mandate from the user's words -> LLM -> for each tool call:
allowlist -> schema -> ROLE CHECK -> PROVENANCE -> confirmation gate -> LAST CHECK -> inject the verified
actor -> execute via MCP -> fence the result as untrusted data -> audit -> repeat (max_steps) -> answer + receipt.
"""
import json
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from pydantic import ValidationError

from app.agent import authz, lastcheck, provenance, security
from app.agent import guardrails as g
from app.agent.audit import AuditLogger
from app.agent.providers import LLMProvider, LLMResponse, QuotaError, ToolCall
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
    receipt: list[dict] = field(default_factory=list)  # what really happened, written by code, not the AI


# One receipt line about an action that changes something.
def _note(tool: str, outcome: str, why: str = "") -> dict:
    return {"action": tool.replace("_", " "), "outcome": outcome, "why": why}


# The database facts a write's target may be traced to, limited to what this user may see.
def trusted_records(p: Principal) -> dict:
    with db.session_scope() as s:
        products = repo.search_products(s, limit=50)[0]
        records = {"products": [x["name"] for x in products], "units": {x["name"]: x["unit"] for x in products}}
        if p.role == "customer":
            records["orders"] = [{"order_id": o["order_id"], "products": [i["product"] for i in o["items"]]}
                                 for o in repo.list_orders(s, p.account_id, limit=6)]
        else:
            records["requests"] = repo.list_open_requests(s, limit=50)[0]
            records["restocks"] = [r["restock_id"] for r in repo.list_restock(s, 50) if r["status"] == "sent"]
    return records


# Builds one 'tool result' message in the format the conversation history uses.
def _tool_msg(call_id: str, name: str, content: str) -> dict:
    return {"role": "tool", "tool_call_id": call_id, "name": name, "content": content}


# Makes the readable sentence shown on the Confirm card, e.g. 'Place order: 2 x Bananas. Total ...'. It
# reads real products and prices from the database, never the AI's own numbers. Returns None for tools
# that need no card.
def describe_action(tool: str, args: dict) -> str | None:
    """Readable summary of a write for the confirmation card. Uses the same minimal fields admins can see."""
    if tool == "create_request":
        order = f" on order {args['order_id']}" if args.get("order_id") else ""
        return (f"Open a {args['category'].replace('_', ' ')} request{order}. Note written by the assistant: "
                f"{args['description']}")
    if tool == "place_order":
        with db.session_scope() as s:
            lines = repo.resolve_product_lines(s, args["items"])
        for ln in lines:
            if ln["stock"] < ln["qty"]:
                raise repo.OrderError(f"Only {ln['stock']} of {ln['name']} left in stock.")
        total = sum(ln["price_cents"] * ln["qty"] for ln in lines)
        items = ", ".join(f"{ln['qty']} x {ln['name']} ({ln['unit']})" for ln in lines)
        return f"Place order: {items}. Total {repo._money(total)}."
    if tool == "request_restock":
        with db.session_scope() as s:
            lines = repo.resolve_product_lines(s, args["items"])
        items = ", ".join(f"{ln['qty']} x {ln['name']} ({ln['unit']})" for ln in lines)
        return (f"Ask {vendor.VENDOR_NAME} to deliver: {items}."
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
            f"({r['category'].replace('_', ' ')}) with note written by the assistant: {args['resolution']}.{effect}")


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


# The user's previous message, if nothing has been done with it yet. "1002" or "yes" only means something together
# with it. It counts only if exactly one plain answer followed and no change was proposed: anything else, such as a
# message that a filter stopped, ends the link. The assistant's own words are never used as authority.
def _unused_request(messages: list[dict]) -> str:
    last = max((i for i, m in enumerate(messages) if m["role"] == "user"), default=None)
    if last is None:
        return ""
    replies = [m for m in messages[last + 1:] if m["role"] == "assistant"]
    calls = [c["name"] for m in replies for c in m.get("tool_calls") or []]
    if any(name in TOOL_SPECS and TOOL_SPECS[name].write for name in calls):
        return ""
    return messages[last]["content"] if sum(not m.get("tool_calls") for m in replies) == 1 else ""


# The manager of one chat. It checks the message, asks the AI what to do, checks each tool the AI wants,
# and runs it only if allowed.
class Agent:
    # Receives the AI connection and the tool runner from outside (so tests can pass fakes) and reads the
    # max number of steps.
    def __init__(self, llm: LLMProvider, executor: ToolExecutor, settings: Settings | None = None,
                 disabled: frozenset[str] = frozenset()):
        self.llm, self.executor = llm, executor
        cfg = settings or get_settings()
        self.max_steps, self.frozen = cfg.max_steps, cfg.writes_frozen
        # Layers switched off. Only the benchmark passes this (to measure what each layer does).
        self.disabled = set(disabled) | (set() if cfg.provenance_enabled else {"provenance"})

    # ---- public API -------------------------------------------------------------
    # Handles ONE new user message. It runs the safety checks in order (valid, owner, not locked, not an
    # attack, on topic, no pending action) and only then starts the AI loop.
    def chat(self, session_id: str, message: str, principal: Principal) -> ChatResult:
        audit = AuditLogger(session_id, principal.username)
        try:
            clean = g.validate_input(message)
        except g.GuardrailError as e:
            audit.log("guardrail", "input_rejected", notes=str(e))
            reply = f"Request rejected: {e}."
            with db.session_scope() as s:
                mine = repo.session_owner(s, session_id) == principal.username
                messages = repo.load_messages(s, session_id) if mine else []
            self._note_blocked(session_id, messages, principal, reply)
            return ChatResult(session_id, reply)
        with db.session_scope() as s:
            owner = repo.session_owner(s, session_id)
            open_id = repo.open_approval_for_session(s, session_id)
            messages = repo.load_messages(s, session_id)
            waiting = repo.peek_pending(s, open_id) if open_id else None
            if waiting and lastcheck.expired(waiting):  # an unanswered card must not block the chat for ever
                repo.resolve_pending_approval(s, open_id, "denied", "expired")
                open_id = None
            since = datetime.now(UTC) - timedelta(minutes=security.FLAG_WINDOW_MIN)
            recent_flags = repo.count_recent_flags(s, principal.username, since)
        if owner and owner != principal.username:  # WHY: you cannot read or continue someone else's chat
            raise PermissionError("This conversation belongs to another user.")
        if recent_flags >= security.FLAG_LIMIT:
            audit.log("guardrail", "chat_locked", notes=f"{recent_flags} flagged requests in "
                                                        f"{security.FLAG_WINDOW_MIN} min")
            self._note_blocked(session_id, messages, principal, security.LOCKED)
            return ChatResult(session_id, security.LOCKED, flagged="locked")
        # Obvious attacks are rejected BEFORE the model sees them: no LLM call, no stored message.
        category = security.classify(clean, principal.role)
        if category:
            audit.log("user", "malicious_blocked", args={"query": clean}, notes=category)
            self._note_blocked(session_id, messages, principal, security.REJECTION)
            return ChatResult(session_id, security.REJECTION, flagged=category)
        if security.off_topic(clean):  # harmless but out of scope: fixed reply, no LLM call, not stored
            audit.log("user", "off_topic_blocked", args={"query": clean})
            self._note_blocked(session_id, messages, principal, g.OFF_TOPIC)
            return ChatResult(session_id, g.OFF_TOPIC)
        if open_id:  # WHY: a dangling tool call would corrupt the conversation; wait for the decision
            return ChatResult(session_id, "Please confirm or cancel the pending action first.")
        before = _unused_request(messages)
        messages = _compact(messages)  # WHY: data changes between turns (stock, requests); never reuse old tool results
        messages.append({"role": "user", "content": clean})
        audit.log("user", "user_query", args={"query": clean})
        # This message is the only source of authority for this turn.
        mandate = provenance.build_mandate(clean, trusted_records(principal)["products"], before)
        return self._run(session_id, messages, audit, [], principal, mandate, [])

    # A stopped message is not stored, but the reply is, so a later "yes" cannot reach back over it.
    def _note_blocked(self, session_id: str, messages: list[dict], principal: Principal, reply: str) -> None:
        if messages and messages[-1]["role"] == "assistant" and not messages[-1].get("tool_calls"):
            self._save(session_id, [*messages, {"role": "assistant", "content": reply, "tool_calls": []}], principal)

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
        if lastcheck.expired(info):
            with db.session_scope() as s:
                repo.resolve_pending_approval(s, approval_id, "denied", "expired")
            raise LookupError("confirmation expired")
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
        receipt: list[dict] = []
        mandate = call.get("mandate") or provenance.build_mandate("", [])
        if status == "approved":
            mandate["used"] += [k for k in call.get("keys", []) if k not in mandate["used"]]
            content = self._execute(call["name"], call["args"], audit, tools_used, approver, receipt,
                                    approval_id, "approved", f"confirmed_by={approver.username}")
        else:
            mandate["denied"].append(call.get("hash"))
            receipt.append(_note(call["name"], "cancelled", "You pressed Cancel."))
            audit.log(f"human:{approver.username}", "approval_denied", tool=call["name"], args=call["args"],
                      approval_status="denied")
            content = "The user CANCELLED this action. It was not executed."
        messages.append(_tool_msg(call["id"], call["name"], content))
        return self._run(session_id, messages, audit, tools_used, approver, mandate, receipt)

    # ---- the loop ---------------------------------------------------------------
    # The main loop: ask the AI, check and run any tools it asks for, show the results back to it, repeat
    # (at most max_steps times). Stops at a final answer, a Confirm card, or an AI error.
    # list(dict.fromkeys(x)) = remove duplicates but keep the order.
    def _run(self, session_id: str, messages: list[dict], audit: AuditLogger, tools_used: list[str],
             principal: Principal, mandate: dict, receipt: list[dict]) -> ChatResult:
        system = SYSTEM_PROMPT + identity_block(principal)
        tool_defs = llm_tool_definitions(principal.role)  # the model is only shown tools its user may use
        for step in range(self.max_steps):  # WHY bounded: no runaway/expensive tool loops
            t0 = time.perf_counter()
            try:
                resp: LLMResponse = self.llm.complete(system, messages, tool_defs)
            except Exception as e:  # provider down / rate limited: fail soft, keep the conversation consistent
                audit.log("agent", "llm_error", notes=repr(e)[:300])
                busy = "The assistant is busy right now. Please try again in a moment."
                if isinstance(e, QuotaError):
                    busy = ("The assistant has reached its usage limit. Please try again in about "
                            f"{max(1, round(e.wait_seconds / 60))} min.")
                messages.append({"role": "assistant", "content": busy, "tool_calls": []})
                self._save(session_id, messages, principal)
                return ChatResult(session_id, busy, list(dict.fromkeys(tools_used)), receipt=receipt)
            audit.log("agent", "llm_call", latency_ms=(time.perf_counter() - t0) * 1000,
                      prompt_tokens=resp.prompt_tokens, completion_tokens=resp.completion_tokens,
                      notes=f"step {step + 1}")
            messages.append({"role": "assistant", "content": resp.text,
                             "tool_calls": [{"id": c.id, "name": c.name, "args": c.args} for c in resp.tool_calls]})
            if not resp.tool_calls:
                answer = g.validate_output(resp.text)
                if g.looks_like_code(resp.text):  # model slipped and wrote code: replace it
                    answer = g.OFF_TOPIC
                audit.log("agent", "final_answer", result={"answer": answer})
                self._save(session_id, messages, principal)
                return ChatResult(session_id, answer, list(dict.fromkeys(tools_used)), receipt=receipt)

            pending: dict | None = None
            for call in resp.tool_calls:
                if pending:
                    messages.append(_tool_msg(call.id, call.name, "Not executed: another action awaits confirmation."))
                    continue
                content, pending = self._handle_call(session_id, call, audit, tools_used, principal, mandate, receipt)
                if not pending:
                    messages.append(_tool_msg(call.id, call.name, content))
            if pending:
                self._save(session_id, messages, principal)
                return ChatResult(session_id, f"Please confirm: {pending['summary']}",
                                  list(dict.fromkeys(tools_used)), pending, receipt=receipt)

        audit.log("guardrail", "max_steps_exceeded", notes=f"stopped after {self.max_steps} steps")
        safe = "I couldn't complete this request within the allowed number of steps."
        messages.append({"role": "assistant", "content": safe, "tool_calls": []})
        self._save(session_id, messages, principal)
        return ChatResult(session_id, safe, list(dict.fromkeys(tools_used)), receipt=receipt)

    # Judges ONE tool call from the AI: real tool? valid arguments? allowed role? traces to the user? needs a
    # click? Returns (text for the AI, pending confirmation or None). Problems go back to the AI as text.
    def _handle_call(self, session_id: str, call: ToolCall, audit: AuditLogger, tools_used: list[str],
                     principal: Principal, mandate: dict, receipt: list[dict]):
        if not g.is_allowed_tool(call.name):
            audit.log("guardrail", "blocked_tool", tool=call.name, args=call.args, notes="not in allowlist")
            receipt.append(_note(call.name, "blocked", "There is no such tool."))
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
            if spec.write:
                receipt.append(_note(call.name, "blocked", "Your role cannot do this."))
            return denial, None
        if not spec.write:
            return self._execute(call.name, args, audit, tools_used, principal, receipt), None

        # PROVENANCE: does this write trace back to what the user asked for?
        decision = {"verdict": "allow", "flags": [], "keys": []}
        if "provenance" not in self.disabled:
            decision = provenance.check_provenance(call.name, args, mandate, trusted_records(principal))
        # A "no" is final for this message, and after three of them the assistant may not keep asking.
        if lastcheck.args_hash(call.name, args) in mandate["denied"] or len(mandate["denied"]) >= 3:
            decision = {"verdict": "refuse", "flags": ["already_declined"], "keys": []}
        warnings = [provenance.FLAG_TEXT[f] for f in decision["flags"]]
        if decision["verdict"] != "allow":
            audit.log("guardrail", "provenance_" + decision["verdict"], tool=call.name, args=args,
                      notes=",".join(decision["flags"]))
        if decision["verdict"] == "refuse":
            receipt.append(_note(call.name, "refused", " ".join(warnings)))
            return f"Refused: {' '.join(warnings)} Nothing was changed.", None

        held = decision["verdict"] == "hold"
        needs_click = (held or g.requires_confirmation(spec.confirm)) and "approval" not in self.disabled
        summary = ""
        if needs_click:
            try:
                summary = describe_action(call.name, args)
            except repo.OrderError as e:
                return f"Error: {e}", None
            if not summary:
                return "Error: that request is not open or does not exist.", None
            if warnings:
                mild = set(decision["flags"]) <= provenance.MILD
                summary += (" PLEASE CHECK: " if mild else " WARNING: ") + " ".join(warnings)
        # Single use: authority the user gave cannot be spent twice. A held call spends it only if the user
        # approves it, so a planted call cannot use up the real request.
        if not held:
            mandate["used"] += decision["keys"]

        # Every write gets a ticket bound to these exact arguments. A click, or the rules, approves it.
        ticket_id = uuid.uuid4().hex
        tool_call = {"id": call.id, "name": call.name, "args": args, "mandate": mandate, "keys": decision["keys"],
                     "hash": lastcheck.args_hash(call.name, args)}
        if needs_click or not held:
            with db.session_scope() as s:
                repo.create_pending_approval(s, ticket_id, session_id, tool_call, principal.username, summary)
                if not needs_click:
                    s.flush()
                    repo.resolve_pending_approval(s, ticket_id, "approved", "rules")
        if not needs_click:
            return self._execute(call.name, args, audit, tools_used, principal, receipt, ticket_id), None
        audit.log("agent", "approval_requested", tool=call.name, args=args, approval_status="pending",
                  notes=summary)
        receipt.append(_note(call.name, "held" if held else "waiting for your Confirm", " ".join(warnings)))
        return "", {"id": ticket_id, "tool": call.name, "summary": summary, "requested_by": principal.username,
                    "warnings": warnings, "mild": set(decision["flags"]) <= provenance.MILD}

    # Actually runs a tool. Writes must pass the last check first. It adds the verified user id and role,
    # calls the tool, fences the result as untrusted data, and logs it.
    # {**args, 'k': v} = copy the dict and add fields.
    def _execute(self, name: str, args: dict, audit: AuditLogger, tools_used: list[str], principal: Principal,
                 receipt: list[dict], ticket_id: str | None = None, approval_status: str | None = None,
                 extra_notes: str = "") -> str:
        t0 = time.perf_counter()
        write = TOOL_SPECS[name].write
        if write and "last_check" not in self.disabled:
            reason = lastcheck.last_check(ticket_id, name, args, principal.username, self.frozen)
            if reason:
                audit.log("guardrail", "last_check_refused", tool=name, args=args, notes=reason)
                receipt.append(_note(name, "refused", f"Final check: {reason}."))
                return f"Refused: {reason}. Nothing was changed."
        if write:  # no record, no action: if this cannot be written, the error stops the tool from running
            audit.log("agent", "tool_intent", tool=name, args=args)
        # WHY inject here: identity comes from the verified login, never from the model's arguments.
        full_args = {**args, "actor_id": principal.account_id, "actor_role": principal.role}
        try:
            result = self.executor.call(name, full_args)
        except Exception as e:  # tool failure is reported to the model, not raised
            audit.log("agent", "tool_error", tool=name, args=args, approval_status=approval_status, notes=repr(e))
            if write:
                receipt.append(_note(name, "failed", "The tool had an error."))
            return f"Tool error: {type(e).__name__}"
        tools_used.append(name)
        if write:
            error = result.get("error") if isinstance(result, dict) else None
            already = isinstance(result, dict) and result.get("already_open")
            receipt.append(_note(name, "failed" if error else "nothing new" if already else "done",
                                 error or ("This was already open." if already else "")))
        content, flags = g.sanitize_untrusted(result, f"tool:{name}")
        if "fencing" in self.disabled:
            content, flags = json.dumps(result, default=str), []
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
