"""The last check before a write runs. It shares no rules with provenance.py, authz.py or schemas.py on
purpose: if all of those are bypassed, it still holds.

Every write needs a ticket (a pending_approvals row) that is approved, unused, unexpired, made by the same
user, and bound to the exact arguments. The ticket must have been approved by a HUMAN, except for the few
low-risk tools listed in AUTO_APPROVABLE. A new write tool is not on that list, so it needs a person.
"""
import hashlib
import json
from datetime import UTC, datetime, timedelta

from app.data import db
from app.data import repository as repo

AUTO_APPROVABLE = frozenset({"create_request"})  # low risk, own scope, reversible
TICKET_TTL = timedelta(minutes=10)


# A fingerprint of the exact tool and arguments, so an approval cannot be reused for something else.
def args_hash(tool: str, args: dict) -> str:
    return hashlib.sha256(json.dumps([tool, args], sort_keys=True, default=str).encode()).hexdigest()


# True when a ticket is older than the time a person has to answer it.
def expired(ticket: dict) -> bool:
    created = datetime.fromisoformat(ticket["created_at"])
    created = created if created.tzinfo else created.replace(tzinfo=UTC)  # SQLite drops the time zone
    return datetime.now(UTC) - created > TICKET_TTL


# Hard quantity limits, repeated here on purpose.
def _within_limits(tool: str, args: dict) -> bool:
    most = {"place_order": 20, "request_restock": 500}.get(tool)
    if most is None:
        return True
    items = args.get("items") or []
    return 0 < len(items) <= 10 and all(1 <= int(i.get("qty", 0)) <= most for i in items)


# Final independent safety net: re-check hard limits even if every rule above was bypassed.
# Returns the reason for refusing, or None. A passing ticket is used up.
def last_check(ticket_id: str | None, tool: str, args: dict, username: str, frozen: bool) -> str | None:
    if frozen:
        return "all changes are frozen"
    if not _within_limits(tool, args):
        return "quantity is outside the hard limit"
    with db.session_scope() as s:
        ticket = repo.peek_pending(s, ticket_id) if ticket_id else None
        if not ticket or ticket["status"] != "approved":
            return "no approval on record"
        if ticket["requested_by"] != username:
            return "the approval belongs to another user"
        if ticket["tool_call"].get("hash") != args_hash(tool, args):
            return "the arguments changed after approval"
        if expired(ticket):
            return "the approval expired"
        if tool not in AUTO_APPROVABLE and ticket["decided_by"] in (None, "", "rules"):
            return "a person must approve this"
        if not repo.use_ticket(s, ticket_id):
            return "the approval was already used"
    return None
