"""Tool implementations. They call the repository only (never raw SQL) and bound their output.

Every tool receives `actor_id` and `actor_role` injected by the server from the verified login
(never from the model). Customer tools scope every query by actor_id; admin tools can only reach the
minimal-field repository views, so personal data is not reachable from here at all.
"""
from app.agent.embeddings import get_embedder
from app.data import db
from app.data import repository as repo
from app.services import vendor

RELEVANCE_FLOOR = 0.15  # below this the docs don't really answer the question
_STOP = {"the", "a", "an", "is", "are", "what", "your", "you", "do", "does", "how", "i", "my", "me",
         "of", "to", "for", "in", "on", "policy", "policies", "store", "any", "there", "can", "get"}


# Cuts a trailing 's' off a word so 'refunds' matches 'refund'.
def _stem(w: str) -> str:
    return w[:-1] if len(w) > 3 and w.endswith("s") else w


# Scores 0 to 1 how many of the question's important words appear in a document's title (counts double) or
# text. It rescues exact-topic questions the cheap embedder ranks badly.
def _keyword_score(query: str, title: str, content: str) -> float:
    """Share of the query's meaningful words found in the title (x2) or text. Rescues exact-topic questions
    (\"refund policy\") that the cheap hash embedder ranks badly; MiniLM/pgvector scores already agree."""
    import re

    words = {_stem(w) for w in re.findall(r"[a-z]+", query.lower()) if w not in _STOP}
    if not words:
        return 0.0
    t = {_stem(w) for w in re.findall(r"[a-z]+", title.lower())}
    c = {_stem(w) for w in re.findall(r"[a-z]+", content.lower())}
    return sum(2.0 if w in t else 1.0 if w in c else 0.0 for w in words) / (2.0 * len(words))


# Role check inside the tool: returns an error dict if the caller's role isn't the required one, else
# None. A second lock behind the agent's own check.
def _need(actor_role: str, role: str) -> dict | None:
    return None if actor_role == role else {"error": f"not allowed for role {actor_role}"}


# Looks up products by text and category (any logged-in user).
def search_products(query: str = "", category: str = "", actor_id: int = 0, actor_role: str = "") -> dict:
    with db.session_scope() as s:
        items, more = repo.search_products(s, query, category, limit=10)
    return {"products": items, "more_available": more}


# Answers policy questions: embeds the query, fetches 8 close chunks, adds a keyword score, drops weak
# ones and returns the best 3.
def search_store_policies(query: str, actor_id: int = 0, actor_role: str = "") -> dict:
    vec = get_embedder().embed([query])[0]  # SAME embedder as ingestion
    with db.session_scope() as s:
        hits = repo.search_doc_chunks(s, vec, k=8)
    for h in hits:  # hybrid: vector similarity + keyword overlap, so topic words in a title win
        h["score"] = round(h["score"] + 0.5 * _keyword_score(query, h["title"], h["content"]), 4)
    hits = sorted((h for h in hits if h["score"] >= RELEVANCE_FLOOR), key=lambda h: -h["score"])[:3]
    return {"results": hits} if hits else {"results": [], "note": "No matching store policy found."}


# Customer: the caller's own recent orders.
def list_my_orders(limit: int = 5, actor_id: int = 0, actor_role: str = "") -> dict:
    if (err := _need(actor_role, "customer")):
        return err
    with db.session_scope() as s:
        return {"orders": repo.list_orders(s, actor_id, limit)}


# Order status. Customers see only their own order; admins see status and delivery time plus the requests
# on it, nothing private.
def get_order_status(order_id: int, actor_id: int = 0, actor_role: str = "") -> dict:
    with db.session_scope() as s:
        # customers: own orders only. admin (account_id=None): status/eta only, no items or totals.
        o = repo.get_order(s, order_id, actor_id if actor_role == "customer" else None)
    return o or {"error": f"Order {order_id} not found."}


# Customer: opens a support request on the caller's own order.
def create_request(category: str, description: str, order_id: int | None = None,
                   actor_id: int = 0, actor_role: str = "") -> dict:
    if (err := _need(actor_role, "customer")):
        return err
    with db.session_scope() as s:
        try:
            return repo.create_request(s, actor_id, category, description, order_id)
        except repo.OrderError as e:
            return {"error": str(e)}


# Customer: the caller's own requests and their status.
def list_my_requests(limit: int = 10, actor_id: int = 0, actor_role: str = "") -> dict:
    if (err := _need(actor_role, "customer")):
        return err
    with db.session_scope() as s:
        return {"requests": repo.list_my_requests(s, actor_id, limit)}


# Admin: requests still waiting to be resolved (minimal fields only).
def list_open_requests(limit: int = 10, offset: int = 0, actor_id: int = 0, actor_role: str = "") -> dict:
    if (err := _need(actor_role, "admin")):
        return err
    with db.session_scope() as s:
        items, more = repo.list_open_requests(s, limit, offset)
        total = repo.count_open_requests(s)
    return {"open_total": total, "requests": items, "more_available": more}


# Admin: requests from customers whose name contains the given text.
def find_requests(customer_name: str, actor_id: int = 0, actor_role: str = "") -> dict:
    if (err := _need(actor_role, "admin")):
        return err
    with db.session_scope() as s:
        items, more = repo.find_requests(s, customer_name)
    return {"requests": items, "more_available": more}


# Admin: one request by number.
def get_request(request_id: int, actor_id: int = 0, actor_role: str = "") -> dict:
    if (err := _need(actor_role, "admin")):
        return err
    with db.session_scope() as s:
        r = repo.get_request(s, request_id)
    return r or {"error": f"Request {request_id} not found."}


# Admin: marks a request resolved. Runs only AFTER the admin pressed Confirm.
def resolve_request(request_id: int, resolution: str, actor_id: int = 0, actor_role: str = "") -> dict:
    if (err := _need(actor_role, "admin")):
        return err
    with db.session_scope() as s:
        done = repo.resolve_request(s, request_id, resolution, f"admin#{actor_id}")
    return done or {"error": f"Request {request_id} is not open."}


# Admin: products that are running low.
def low_stock(actor_id: int = 0, actor_role: str = "") -> dict:
    if (err := _need(actor_role, "admin")):
        return err
    with db.session_scope() as s:
        return {"low_stock": repo.low_stock(s)}


# Admin: records a restock order and sends it to the vendor. Runs only AFTER Confirm.
def request_restock(items: list[dict], note: str = "", actor_id: int = 0, actor_role: str = "") -> dict:
    """Runs only AFTER the admin pressed Confirm. Records the order, then hands it to the vendor service."""
    if (err := _need(actor_role, "admin")):
        return err
    try:
        with db.session_scope() as s:
            lines = repo.resolve_product_lines(s, items)
            who = f"admin#{actor_id}"
            rid = repo.create_restock(s, who, vendor.VENDOR_NAME, lines, note)["restock_id"]
            ack = vendor.send_restock(rid, lines)
            repo.set_restock_reference(s, rid, ack["reference"])
    except repo.OrderError as e:
        return {"error": str(e)}
    return {"restock_id": rid, "vendor": ack["vendor"], "reference": ack["reference"], "status": "sent",
            "items": [{"product": ln["name"], "qty": ln["qty"]} for ln in lines]}


# Admin: books a vendor delivery and adds it to stock. Runs only AFTER Confirm.
def receive_restock(restock_id: int, actor_id: int = 0, actor_role: str = "") -> dict:
    """Runs only AFTER the admin pressed Confirm. Books the delivery and adds the quantities to stock."""
    if (err := _need(actor_role, "admin")):
        return err
    with db.session_scope() as s:
        out = repo.receive_restock(s, restock_id, f"admin#{actor_id}")
    return out or {"error": f"Restock {restock_id} not found or already received."}


# Admin: the latest restock orders and their status.
def list_restock_orders(limit: int = 5, actor_id: int = 0, actor_role: str = "") -> dict:
    if (err := _need(actor_role, "admin")):
        return err
    with db.session_scope() as s:
        return {"restock_orders": repo.list_restock(s, limit)}


# Customer: turns names and quantities into an order. Runs only AFTER the customer pressed Confirm. Prices
# come from the database.
def place_order(items: list[dict], actor_id: int = 0, actor_role: str = "") -> dict:
    """Runs only AFTER the customer pressed Confirm. Names -> products, prices come from the DB."""
    if (err := _need(actor_role, "customer")):
        return err
    try:
        with db.session_scope() as s:
            lines = repo.resolve_product_lines(s, items)
            return repo.place_order(s, actor_id, [{"product_id": ln["product_id"], "qty": ln["qty"]} for ln in lines])
    except repo.OrderError as e:
        return {"error": str(e)}


TOOL_FUNCS = {f.__name__: f for f in [
    request_restock, receive_restock, list_restock_orders, place_order,
    search_products, search_store_policies, list_my_orders, get_order_status, create_request,
    list_my_requests, list_open_requests, find_requests, get_request, resolve_request, low_stock,
]}
