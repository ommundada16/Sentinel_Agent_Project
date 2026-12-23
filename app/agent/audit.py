"""Structured audit logging (spec 5.5). Every turn and tool call becomes a DB row + a JSON log line."""
import json
import logging
import sys
import threading

from app.agent.guardrails import redact_for_audit
from app.config import get_settings
from app.data import db
from app.data import repository as repo

logger = logging.getLogger("sentinel.audit")
_CHAIN_LOCK = threading.Lock()  # SQLite has no table lock, so threads take turns here


# The key that signs the audit chain. Without SECRET_KEY the chain only catches accidental edits.
def audit_key() -> str:
    return get_settings().secret_key or "dev-audit-key-set-SECRET_KEY"


# The diary of the system. Every important step (a question, an AI call, a tool run) is written here as
# one row.
class AuditLogger:
    # Remembers which chat session and which user the next log rows belong to.
    def __init__(self, session_id: str, username: str = ""):
        self.session_id = session_id
        self.username = username

    # Saves one audit row: who did what, which tool, the result, time taken and tokens used. Emails and
    # secrets are masked first. It uses its OWN database transaction, so the row is kept even if the work
    # around it fails later.
    def log(self, actor: str, action: str, tool: str | None = None, args: dict | None = None,
            result: dict | None = None, approval_status: str | None = None, latency_ms: float = 0.0,
            prompt_tokens: int = 0, completion_tokens: int = 0, notes: str = "") -> None:
        cfg = get_settings()
        cost = (prompt_tokens * cfg.price_in_per_m + completion_tokens * cfg.price_out_per_m) / 1_000_000
        fields = {
            "session_id": self.session_id, "username": self.username, "actor": actor, "action": action, "tool": tool,
            "args_json": redact_for_audit(args) if args is not None else None,
            "result_json": redact_for_audit(result) if result is not None else None,
            "approval_status": approval_status, "latency_ms": round(latency_ms, 2),
            "tokens": prompt_tokens + completion_tokens, "cost_usd": cost, "notes": notes,
        }
        # WHY own transaction: the audit row is committed even if the surrounding work later fails.
        with _CHAIN_LOCK, db.session_scope() as s:
            repo.add_audit(s, audit_key(), **fields)
        logger.info(json.dumps({k: v for k, v in fields.items() if v not in (None, "", 0, 0.0)}, default=str))


# Command line check of the audit chain: python -m app.agent.audit
if __name__ == "__main__":
    with db.session_scope() as session:
        found = repo.verify_audit(session, audit_key())
    print("\n".join(found) or "audit chain OK")
    sys.exit(1 if found else 0)
