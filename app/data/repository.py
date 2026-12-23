"""ALL database access lives here.

WHY: one auditable place; SQLAlchemy parameterises every query (no SQL injection surface);
every read is filtered + LIMITed; and PRIVACY is enforced here with column whitelists:
the admin-facing functions below can only ever return request id, category, order id, the issue text,
status, date and the customer's FIRST NAME. Email, phone, address and payment data are simply never selected.
"""
import hashlib
import hmac
import json
import math
from datetime import UTC, datetime

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.orm import Session

from app.data.models import (
    Account,
    AuditLog,
    AuditSeal,
    ChatSession,
    DocChunk,
    Notification,
    Order,
    OrderItem,
    PendingApproval,
    Product,
    RestockOrder,
    SupportRequest,
)

MAX_ROWS = 50
CATEGORIES = ("missing_item", "damaged_item", "late_delivery", "wrong_item", "refund", "other")


# Copies the named fields of a database object into a plain dict.
# getattr(obj, f) = read the attribute whose name is in f.
def _row(obj, *fields):
    return {f: getattr(obj, f) for f in fields}


# Formats paise as rupees, e.g. 6000 becomes '₹60.00'.
def _money(cents: int) -> str:
    return f"₹{cents / 100:,.2f}"


# ---------- accounts ----------
# Finds a login by username (lowercased). Returns id, name, role and password hash, or None.
def get_account(s: Session, username: str) -> dict | None:
    a = s.scalar(select(Account).where(Account.username == username.strip().lower()))
    return _row(a, "id", "username", "name", "password_hash", "role") if a else None


# Returns only the first word of a name. Admins see only first names.
def first_name(name: str) -> str:
    return name.split()[0] if name.strip() else ""


# ---------- products ----------
PRODUCT_FIELDS = ("id", "name", "category", "price_cents", "unit", "stock", "description", "image_url")


# Converts a Product row to a dict and adds a readable price.
def _product(p: Product) -> dict:
    return {**_row(p, *PRODUCT_FIELDS), "price": _money(p.price_cents)}


# Finds products whose name or description contains the text, optionally in a category. Returns (products,
# more_available). It fetches limit+1 rows to know if there are more.
def search_products(s: Session, query: str = "", category: str = "", limit: int = 10) -> tuple[list[dict], bool]:
    stmt = select(Product).order_by(Product.category, Product.name)
    q = query.strip().lower()
    if q:
        stmt = stmt.where(func.lower(Product.name).like(f"%{q}%") | func.lower(Product.description).like(f"%{q}%"))
    if category.strip():
        stmt = stmt.where(func.lower(Product.category) == category.strip().lower())
    rows = list(s.scalars(stmt.limit(min(limit, MAX_ROWS) + 1)))
    return [_product(p) for p in rows[:limit]], len(rows) > limit


# Returns one product by id, or None.
def get_product(s: Session, product_id: int) -> dict | None:
    p = s.get(Product, product_id)
    return _product(p) if p else None


# Lists products whose stock is at or below a limit, lowest first (for the admin).
def low_stock(s: Session, threshold: int = 10, limit: int = 20) -> list[dict]:
    stmt = select(Product).where(Product.stock <= threshold).order_by(Product.stock, Product.name).limit(
        min(limit, MAX_ROWS))
    return [{"id": p.id, "name": p.name, "stock": p.stock, "unit": p.unit} for p in s.scalars(stmt)]


# ---------- orders ----------
# The error used for normal order problems (out of stock, bad quantity, not your order).
class OrderError(ValueError):
    pass


# Creates an order safely. Prices come from the database. Each product's stock is reduced with one guarded
# UPDATE ('... WHERE stock >= qty'), so two shoppers can't both buy the last unit. Products are locked in
# sorted id order so two orders can't block each other.
def place_order(s: Session, account_id: int, items: list[dict]) -> dict:
    """Prices come from the DB, never from the client. Stock is decremented with a guarded UPDATE
    so two shoppers cannot both buy the last unit."""
    if not items:
        raise OrderError("Your cart is empty.")
    merged: dict[int, int] = {}
    for it in items:
        qty = int(it["qty"])
        if qty < 1 or qty > 20:
            raise OrderError("Quantity must be between 1 and 20.")
        merged[int(it["product_id"])] = merged.get(int(it["product_id"]), 0) + qty
    if len(merged) > 40:
        raise OrderError("Too many different items in one order.")
    order = Order(account_id=account_id, status="placed", total_cents=0, eta="Tomorrow, 9am-1pm")
    s.add(order)
    s.flush()
    total = 0
    for pid, qty in sorted(merged.items()):  # fixed lock order => concurrent orders cannot deadlock
        p = s.get(Product, pid)
        if not p:
            raise OrderError(f"Product {pid} does not exist.")
        res = s.execute(update(Product).where(Product.id == pid, Product.stock >= qty).values(stock=Product.stock - qty))
        if res.rowcount != 1:
            raise OrderError(f"Sorry, only {p.stock} of {p.name} left in stock.")
        s.add(OrderItem(order_id=order.id, product_id=pid, qty=qty, price_cents=p.price_cents))
        total += p.price_cents * qty
    order.total_cents = total
    s.flush()
    return {"order_id": order.id, "total": _money(total), "status": order.status, "eta": order.eta}


# Returns the product names, quantities and prices of one order. The join links each line to its product
# to get the name.
def _order_items(s: Session, order_id: int) -> list[dict]:
    stmt = (select(OrderItem, Product.name).join(Product, Product.id == OrderItem.product_id)
            .where(OrderItem.order_id == order_id).order_by(OrderItem.id))
    return [{"product": n, "qty": i.qty, "price": _money(i.price_cents)} for i, n in s.execute(stmt)]


# Converts an Order row to the dict a customer sees (status, total, date, items).
def _order(s: Session, o: Order) -> dict:
    return {"order_id": o.id, "status": o.status, "total": _money(o.total_cents), "eta": o.eta,
            "placed_on": o.created_at.date().isoformat(), "items": _order_items(s, o.id)}


# Lists one customer's latest orders. The caller passes the verified account id, never an AI-given one.
def list_orders(s: Session, account_id: int, limit: int = 5) -> list[dict]:
    """Only the given account's orders (callers pass the verified actor, never an LLM-supplied id)."""
    stmt = select(Order).where(Order.account_id == account_id).order_by(Order.id.desc()).limit(min(limit, MAX_ROWS))
    return [_order(s, o) for o in s.scalars(stmt)]


# Returns one order. For a customer: only if it is theirs, with items. For an admin (account_id=None):
# only status and delivery time plus the support requests on it, with no items or totals.
def get_order(s: Session, order_id: int, account_id: int | None) -> dict | None:
    """account_id=None is the admin view: status/eta plus the support requests raised on that order (no items, totals or contact details)."""
    o = s.get(Order, order_id)
    if not o or (account_id is not None and o.account_id != account_id):
        return None
    if account_id is None:
        rows = s.execute(select(SupportRequest, Account.name).join(Account, Account.id == SupportRequest.account_id)
                         .where(SupportRequest.order_id == o.id).order_by(SupportRequest.id))
        return {"order_id": o.id, "status": o.status, "eta": o.eta, "placed_on": o.created_at.date().isoformat(),
                "requests": [_admin_request(r, n) for r, n in rows]}
    return _order(s, o)


# ---------- support requests ----------
# Creates a support request for the customer's own order. If the same problem is already open on that
# order, it returns the existing one instead of making a duplicate.
def create_request(s: Session, account_id: int, category: str, description: str, order_id: int | None) -> dict:
    if category not in CATEGORIES:
        category = "other"
    if order_id is not None:
        o = s.get(Order, order_id)
        if not o or o.account_id != account_id:  # you can only raise a request about YOUR order
            raise OrderError("That order is not on your account.")
        # same problem on the same order, still open: do not create a duplicate
        dup = s.scalar(select(SupportRequest).where(
            SupportRequest.account_id == account_id, SupportRequest.order_id == order_id,
            SupportRequest.category == category, SupportRequest.status == "open").order_by(SupportRequest.id))
        if dup:
            return {"request_id": dup.id, "status": dup.status, "category": dup.category, "already_open": True}
    r = SupportRequest(account_id=account_id, order_id=order_id, category=category,
                       description=description.strip()[:1000], status="open")
    s.add(r)
    s.flush()
    return {"request_id": r.id, "status": r.status, "category": r.category}


# Converts a support request to the dict its owner sees.
def _my_request(r: SupportRequest) -> dict:
    return {"request_id": r.id, "category": r.category, "order_id": r.order_id, "description": r.description,
            "status": r.status, "resolution": r.resolution_note, "created": r.created_at.date().isoformat()}


# Lists one customer's own support requests, newest first.
def list_my_requests(s: Session, account_id: int, limit: int = 10) -> list[dict]:
    stmt = (select(SupportRequest).where(SupportRequest.account_id == account_id)
            .order_by(SupportRequest.id.desc()).limit(min(limit, MAX_ROWS)))
    return [_my_request(r) for r in s.scalars(stmt)]


# Admin view: WHITELISTED columns only. Joined to the account solely for the first name.
# Converts a support request to the SMALL dict an admin sees: id, first name, category, order, issue,
# status, date. No email, phone or address.
def _admin_request(r: SupportRequest, customer_name: str) -> dict:
    return {"request_id": r.id, "customer": first_name(customer_name), "category": r.category,
            "order_id": r.order_id, "issue": r.description, "status": r.status,
            "created": r.created_at.date().isoformat()}


# Shared query for admin lists: optional filter by status or customer name, with paging. The join to
# Account is only used to get the name.
def _admin_requests(s: Session, status: str | None, name: str | None, limit: int, offset: int):
    stmt = (select(SupportRequest, Account.name).join(Account, Account.id == SupportRequest.account_id)
            .order_by(SupportRequest.id).limit(min(limit, MAX_ROWS) + 1).offset(offset))
    if status:
        stmt = stmt.where(SupportRequest.status == status)
    if name:
        n = name.strip().lower()
        stmt = stmt.where(func.lower(Account.name).like(f"%{n}%"))
    rows = list(s.execute(stmt))
    return [_admin_request(r, n) for r, n in rows[:limit]], len(rows) > limit


# Admin: the requests still waiting to be resolved.
def list_open_requests(s: Session, limit: int = 10, offset: int = 0) -> tuple[list[dict], bool]:
    return _admin_requests(s, "open", None, limit, offset)


# Admin: requests from customers whose name contains the given text.
def find_requests(s: Session, customer_name: str, limit: int = 10) -> tuple[list[dict], bool]:
    return _admin_requests(s, None, customer_name, limit, 0)


# Admin: one request by number, or None.
def get_request(s: Session, request_id: int) -> dict | None:
    row = s.execute(select(SupportRequest, Account.name).join(Account, Account.id == SupportRequest.account_id)
                    .where(SupportRequest.id == request_id)).first()
    return _admin_request(*row) if row else None


# How many requests are still open.
def count_open_requests(s: Session) -> int:
    return s.scalar(select(func.count()).select_from(SupportRequest).where(SupportRequest.status == "open")) or 0


# When a refund is approved, fixes the order too: not yet delivered means cancelled and stock goes back;
# already delivered means refunded. Returns the new status, or None if nothing changed.
def _refund_order(s: Session, order_id: int) -> str | None:
    """Approving a refund changes the ORDER too, so the customer's Orders screen matches the request.
    Not yet delivered -> cancelled and the stock goes back on the shelf; already delivered -> refunded."""
    o = s.get(Order, order_id)
    if not o or o.status in ("cancelled", "refunded"):
        return None
    if o.status in ("placed", "packed"):
        for it in s.scalars(select(OrderItem).where(OrderItem.order_id == order_id)):
            s.execute(update(Product).where(Product.id == it.product_id).values(stock=Product.stock + it.qty))
        o.status = "cancelled"
    else:
        o.status = "refunded"
    s.flush()
    return o.status


# Marks an open request resolved. The guarded UPDATE ('... WHERE status = open') makes sure it can only
# happen once. For refunds it also fixes the order and adds a notification for the customer.
def resolve_request(s: Session, request_id: int, note: str, resolved_by: str) -> dict | None:
    """Guarded UPDATE: only an open request can be resolved, and only once. Also updates the order for a
    refund and leaves a notification for the customer (one transaction, so they cannot disagree)."""
    res = s.execute(update(SupportRequest)
                    .where(SupportRequest.id == request_id, SupportRequest.status == "open")
                    .values(status="resolved", resolution_note=note.strip()[:500], resolved_by=resolved_by,
                            resolved_at=datetime.now(UTC)))
    if res.rowcount != 1:
        return None
    r = s.get(SupportRequest, request_id)
    out = {"request_id": request_id, "status": "resolved"}
    msg = f"Your request {request_id} ({r.category.replace('_', ' ')}) was resolved: {r.resolution_note}."
    if r.category == "refund" and r.order_id:
        new_status = _refund_order(s, r.order_id)
        if new_status:
            out["order_status"] = new_status
            msg += f" Order {r.order_id} is now {new_status}."
    s.add(Notification(account_id=r.account_id, message=msg))
    return out


# ---------- restock orders to the vendor (admin) ----------
# Saves a restock order (vendor, product lines, note, who sent it).
def create_restock(s: Session, sent_by: str, vendor: str, lines: list[dict], note: str = "") -> dict:
    ro = RestockOrder(vendor=vendor, items_json=[{"product": ln["name"], "qty": ln["qty"], "product_id": ln["product_id"]} for ln in lines],
                      note=note[:300], sent_by=sent_by)
    s.add(ro)
    s.flush()
    return {"restock_id": ro.id}


# Returns one restock order, or None.
def get_restock(s: Session, restock_id: int) -> dict | None:
    r = s.get(RestockOrder, restock_id)
    return None if not r else {"restock_id": r.id, "reference": r.reference, "status": r.status, "items": r.items_json}


# Marks a restock as delivered and adds its quantities to stock. The guarded UPDATE ('... WHERE status =
# sent') means a delivery can be booked only once.
def receive_restock(s: Session, restock_id: int, received_by: str) -> dict | None:
    """The vendor delivered: stock goes up. Guarded UPDATE (sent -> received) so a delivery can be booked only once
    even if two admins click at the same moment, and in the same transaction as the stock increase."""
    res = s.execute(update(RestockOrder).where(RestockOrder.id == restock_id, RestockOrder.status == "sent")
                    .values(status="received"))
    if res.rowcount != 1:
        return None
    ro = s.get(RestockOrder, restock_id)
    added = []
    for it in ro.items_json:
        s.execute(update(Product).where(Product.id == it["product_id"]).values(stock=Product.stock + int(it["qty"])))
        added.append({"product": it["product"], "qty": it["qty"]})
    return {"restock_id": restock_id, "reference": ro.reference, "status": "received", "stock_added": added,
            "received_by": received_by}


# Stores the vendor's reference number on a restock order.
def set_restock_reference(s: Session, restock_id: int, reference: str) -> None:
    s.execute(update(RestockOrder).where(RestockOrder.id == restock_id).values(reference=reference))


# Lists the latest restock orders (admin).
def list_restock(s: Session, limit: int = 10) -> list[dict]:
    rows = s.scalars(select(RestockOrder).order_by(RestockOrder.id.desc()).limit(min(limit, MAX_ROWS)))
    return [{"restock_id": r.id, "vendor": r.vendor, "reference": r.reference, "items": r.items_json,
             "note": r.note, "status": r.status, "sent_by": r.sent_by, "created": r.created_at.date().isoformat()}
            for r in rows]


# ---------- notifications (customer-facing, own account only) ----------
# Lists a customer's own notifications, newest first.
def list_notifications(s: Session, account_id: int, limit: int = 20) -> list[dict]:
    rows = s.scalars(select(Notification).where(Notification.account_id == account_id)
                     .order_by(Notification.id.desc()).limit(min(limit, MAX_ROWS)))
    return [{"id": n.id, "message": n.message, "read": n.read, "created_at": n.created_at.isoformat()} for n in rows]


# Counts a customer's unread notifications.
def count_unread(s: Session, account_id: int) -> int:
    return s.scalar(select(func.count()).select_from(Notification)
                    .where(Notification.account_id == account_id, Notification.read.is_(False))) or 0


# Marks all of a customer's notifications as read.
def mark_notifications_read(s: Session, account_id: int) -> None:
    s.execute(update(Notification).where(Notification.account_id == account_id).values(read=True))


# Turns the names a person said ('bananas', 2) into real products. Tries the exact name first, then one
# unique partial match. Raises OrderError if none or several match.
def resolve_product_lines(s: Session, items: list[dict]) -> list[dict]:
    """Turn what the customer SAID ('bananas', 2) into real products. Exact name first, then one unambiguous match."""
    lines = []
    for it in items:
        name = it["product"].strip().lower()
        rows = list(s.scalars(select(Product).where(func.lower(Product.name) == name)))
        if not rows:
            rows = list(s.scalars(select(Product).where(func.lower(Product.name).like(f"%{name.rstrip('s')}%"))))
        if not rows:
            raise OrderError(f"We do not sell '{it['product']}'.")
        if len(rows) > 1:
            raise OrderError(f"Several products match '{it['product']}': {', '.join(p.name for p in rows)}. Which one?")
        p = rows[0]
        lines.append({"product_id": p.id, "qty": int(it["qty"]), "name": p.name, "price_cents": p.price_cents,
                      "stock": p.stock, "unit": p.unit})
    return lines


# ---------- vector search ----------
# Finds the policy pieces closest in meaning to the query vector. On Postgres it uses the pgvector index
# (<=> operator); on SQLite it computes similarity in Python.
def search_doc_chunks(s: Session, query_vec: list[float], k: int = 4) -> list[dict]:
    k = min(k, 10)
    if s.get_bind().dialect.name == "postgresql":
        dist = DocChunk.embedding.cosine_distance(query_vec)  # pgvector <=> operator, HNSW-indexed
        stmt = select(DocChunk, (1 - dist).label("score")).order_by(dist).limit(k)
        return [
            {"doc_id": c.doc_id, "title": c.doc_title, "chunk_index": c.chunk_index,
             "content": c.content, "score": round(float(sc), 4)}
            for c, sc in s.execute(stmt)
        ]
    # SQLite fallback (dev/tests only): brute-force cosine in Python. Postgres path is the real one.
    scored = []
    for c in s.scalars(select(DocChunk)):
        a, b = query_vec, c.embedding
        dot = sum(x * y for x, y in zip(a, b, strict=False))
        den = (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b))) or 1.0
        scored.append((dot / den, c))
    scored.sort(key=lambda t: -t[0])
    return [
        {"doc_id": c.doc_id, "title": c.doc_title, "chunk_index": c.chunk_index,
         "content": c.content, "score": round(sc, 4)}
        for sc, c in scored[:k]
    ]


# Saves new policy chunks.
def add_doc_chunks(s: Session, rows: list[dict]) -> None:
    s.add_all(DocChunk(**r) for r in rows)


# Deletes all stored policy chunks (before reloading them).
def clear_doc_chunks(s: Session) -> None:
    s.execute(delete(DocChunk))


# ---------- sessions / confirmations / audit ----------
# Returns the saved conversation of a chat session (empty if new).
def load_messages(s: Session, session_id: str) -> list[dict]:
    row = s.get(ChatSession, session_id)
    return list(row.messages_json) if row else []


# Returns which user owns a chat session, or None.
def session_owner(s: Session, session_id: str) -> str | None:
    row = s.get(ChatSession, session_id)
    return row.username if row else None


# Saves the conversation, updating the existing row or creating one.
def save_messages(s: Session, session_id: str, messages: list[dict], username: str = "") -> None:
    row = s.get(ChatSession, session_id)
    if row:
        row.messages_json = messages
    else:
        s.add(ChatSession(id=session_id, messages_json=messages, username=username))


# Saves an action that is waiting for a Confirm click.
def create_pending_approval(s: Session, approval_id: str, session_id: str, tool_call: dict,
                            requested_by: str = "", summary: str = "") -> None:
    s.add(PendingApproval(id=approval_id, session_id=session_id, tool_call_json=tool_call,
                          requested_by=requested_by, summary=summary))


# Converts a pending approval to a plain dict.
def _pending_dict(p: PendingApproval) -> dict:
    return {"id": p.id, "session_id": p.session_id, "tool_call": p.tool_call_json, "status": p.status,
            "requested_by": p.requested_by, "summary": p.summary, "decided_by": p.decided_by, "created_at": p.created_at.isoformat()}


# Reads a pending approval without changing it.
def peek_pending(s: Session, approval_id: str) -> dict | None:
    p = s.get(PendingApproval, approval_id)
    return _pending_dict(p) if p else None


# Lists approvals still waiting, optionally only the ones a given user asked for.
def list_pending(s: Session, requested_by: str | None = None, limit: int = 50) -> list[dict]:
    stmt = (select(PendingApproval).where(PendingApproval.status == "pending")
            .order_by(PendingApproval.created_at).limit(min(limit, MAX_ROWS)))
    if requested_by:
        stmt = stmt.where(PendingApproval.requested_by == requested_by)
    return [_pending_dict(p) for p in s.scalars(stmt)]


# Returns the id of an approval still waiting in this chat, or None.
def open_approval_for_session(s: Session, session_id: str) -> str | None:
    stmt = select(PendingApproval.id).where(
        PendingApproval.session_id == session_id, PendingApproval.status == "pending").limit(1)
    return s.scalar(stmt)


# Changes pending to approved or denied with one guarded UPDATE ('... WHERE status = pending'), so two
# clicks can't both win.
def resolve_pending_approval(s: Session, approval_id: str, new_status: str, decided_by: str = "") -> dict | None:
    """Atomically flip pending -> approved/denied. WHY a conditional UPDATE: two concurrent
    confirmations of the same action cannot both win, so a write never runs twice."""
    res = s.execute(update(PendingApproval)
                    .where(PendingApproval.id == approval_id, PendingApproval.status == "pending")
                    .values(status=new_status, decided_by=decided_by))
    if res.rowcount != 1:
        return None
    return _pending_dict(s.get(PendingApproval, approval_id))


# Marks an approved ticket as used, with a guarded UPDATE so it can be used only once.
def use_ticket(s: Session, ticket_id: str) -> bool:
    res = s.execute(update(PendingApproval)
                    .where(PendingApproval.id == ticket_id, PendingApproval.status == "approved")
                    .values(status="executed"))
    return res.rowcount == 1


# The signature of one audit row: it covers the row's content and the signature before it.
def _seal(key: str, previous: str, row: AuditLog) -> str:
    ts = row.ts.astimezone(UTC) if row.ts.tzinfo else row.ts  # SQLite drops the time zone
    body = [previous, ts.replace(tzinfo=None).isoformat(), row.session_id, row.username, row.actor, row.action,
            row.tool, row.args_json, row.result_json, row.approval_status, row.notes]
    return hmac.new(key.encode(), json.dumps(body, sort_keys=True, default=str).encode(), hashlib.sha256).hexdigest()


# Adds one audit-log row and chains its signature to the previous one.
def add_audit(s: Session, key: str, **fields) -> None:
    if s.get_bind().dialect.name == "postgresql":
        s.execute(text("LOCK TABLE audit_seals IN EXCLUSIVE MODE"))  # one writer at a time, even across servers
    row = AuditLog(ts=datetime.now(UTC), **fields)
    s.add(row)
    s.flush()
    previous = s.scalar(select(AuditSeal.mac).order_by(AuditSeal.id.desc()).limit(1)) or ""
    s.add(AuditSeal(audit_id=row.id, mac=_seal(key, previous, row)))


# Recomputes the whole chain. Returns a list of problems; empty means no row was edited, removed or slipped in.
def verify_audit(s: Session, key: str) -> list[str]:
    problems, previous, sealed = [], "", set()
    if not s.scalar(select(func.count(AuditSeal.id))) and s.scalar(select(func.count(ChatSession.session_id))):
        problems.append("there are chats but no signed audit rows")
    for seal in s.scalars(select(AuditSeal).order_by(AuditSeal.id)):
        row = s.get(AuditLog, seal.audit_id)
        if row is None:
            problems.append(f"audit row {seal.audit_id} was deleted")
        elif not hmac.compare_digest(seal.mac, _seal(key, previous, row)):
            problems.append(f"audit row {seal.audit_id} does not match its signature")
        previous = seal.mac
        sealed.add(seal.audit_id)
    if sealed:
        extra = set(s.scalars(select(AuditLog.id).where(AuditLog.id >= min(sealed)))) - sealed
        problems += [f"audit row {i} was added without a signature" for i in sorted(extra)]
    return problems


# Lists audit rows, newest first, filtered by session, user or action.
def list_audit(s: Session, session_id: str | None = None, limit: int = 100,
               username: str | None = None, action: str | None = None) -> list[dict]:
    stmt = select(AuditLog).order_by(AuditLog.id.desc()).limit(min(limit, 500))
    if session_id:
        stmt = stmt.where(AuditLog.session_id == session_id)
    if username:
        stmt = stmt.where(AuditLog.username == username)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    return [
        {**_row(a, "id", "session_id", "username", "actor", "action", "tool", "args_json", "result_json",
                "approval_status", "latency_ms", "tokens", "cost_usd", "notes"), "ts": a.ts.isoformat()}
        for a in s.scalars(stmt)
    ]


# Counts how many of a user's messages were blocked as attacks since a given time. Used to lock the chat
# after too many.
def count_recent_flags(s: Session, username: str, since: datetime) -> int:
    stmt = select(func.count()).select_from(AuditLog).where(
        AuditLog.username == username, AuditLog.action == "malicious_blocked", AuditLog.ts >= since)
    return s.scalar(stmt) or 0
