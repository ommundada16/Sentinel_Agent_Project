"""Authorization (role-based access control), enforced in CODE before any tool runs.

WHY not in the prompt: a prompt is a request to the model, not a security control. A fooled model
can ignore it; it cannot ignore this check. Returns an error string (fed back to the model) or None.

  customer : browse products, policies, and manage ONLY their own orders and requests.
  admin    : see what must be resolved (minimal fields only), resolve requests (after Confirm), low stock.
"""
from app.agent.schemas import TOOL_SPECS
from app.auth import Principal


def check_tool(p: Principal, tool: str) -> str | None:
    spec = TOOL_SPECS.get(tool)
    if not spec or p.role not in spec.roles:
        return f"Not allowed: your role ({p.role}) cannot use {tool}."
    return None


def check_decide(p: Principal) -> str | None:
    if p.role != "admin":
        return f"Not allowed: your role ({p.role}) cannot confirm store actions."
    return None
