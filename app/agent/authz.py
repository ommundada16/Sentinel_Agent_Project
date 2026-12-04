"""Authorization (role-based access control), enforced in CODE before any tool runs.

WHY not in the prompt: a prompt is a request to the model, not a security control. A fooled model
can ignore it; it cannot ignore this check. Returns an error string (fed back to the model) or None.

  employee : self-service. Read/check/request only about THEMSELVES, plus policy docs.
  approver : read anyone, may request access for anyone, may approve/deny. Cannot revoke.
  admin    : everything, including revoke.
Nobody can approve a change to their OWN access (segregation of duties).
"""
from app.auth import Principal

READ_TOOLS = {"lookup_user", "list_entitlements", "check_policy", "search_governance_docs"}
ROLE_TOOLS = {
    "employee": READ_TOOLS | {"request_access"},
    "approver": READ_TOOLS | {"request_access"},
    "admin": READ_TOOLS | {"request_access", "revoke_access"},
}
APPROVER_ROLES = {"approver", "admin"}


def check_tool(p: Principal, tool: str, args: dict, my_name: str = "", my_email: str = "") -> str | None:
    if tool not in ROLE_TOOLS.get(p.role, set()):
        return f"Not allowed: your role ({p.role}) cannot use {tool}."
    if p.role == "employee":
        if "user_id" in args and args["user_id"] != p.employee_id:
            return "Not allowed: employees can only access their own record."
        if tool == "lookup_user":
            q = args["name_or_email"].strip().lower()
            if q != my_email.lower() and q not in my_name.lower():
                return "Not allowed: employees can only look up themselves."
    return None


def check_decide(p: Principal, target_user_id: int | None) -> str | None:
    if p.role not in APPROVER_ROLES:
        return f"Not allowed: your role ({p.role}) cannot approve or deny changes."
    if target_user_id is not None and target_user_id == p.employee_id:
        return "Not allowed: you cannot approve a change to your own access."
    return None
