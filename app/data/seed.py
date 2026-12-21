"""Deterministic grocery fixtures (accounts, products, orders, support requests) + embedded policy docs.
WHY seeded: reproducible demos and evals. Run: python -m app.data.seed
"""
from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.agent.embeddings import EmbeddingProvider, get_embedder
from app.auth import hash_password
from app.data import db
from app.data.ingest import ingest_corpus
from app.data.models import Account, Order, OrderItem, Product, SupportRequest

DEMO_PASSWORD = "demo1234"

# (id, username, name, role, email, phone, address)
ACCOUNTS = [
    (1, "admin", "Sam Carter", "admin", "sam.carter@freshcart.example", "555-0100", "FreshCart HQ, 1 Market St"),
    (2, "yash", "Yash Mehta", "customer", "yash.mehta@example.com", "555-0111", "14 Lake View Road, Apt 5"),
    (3, "anita", "Anita Desai", "customer", "anita.desai@example.com", "555-0122", "22 Park Avenue"),
    (4, "ravi", "Ravi Kumar", "customer", "ravi.kumar@example.com", "555-0133", "9 Green Street"),
]

# (id, name, category, price in paise (1/100 rupee), unit, stock, description)
PRODUCTS = [
    (1, "Bananas", "Fruits", 6000, "1 kg", 80, "Ripe yellow bananas"),
    (2, "Apples", "Fruits", 18000, "1 kg", 60, "Crisp red apples"),
    (4, "Strawberries", "Fruits", 15000, "250 g", 5, "Sweet strawberries"),
    (5, "Tomatoes", "Vegetables", 4000, "1 kg", 70, "Vine ripened tomatoes"),
    (6, "Potatoes", "Vegetables", 3000, "1 kg", 120, "All-purpose potatoes"),
    (9, "Carrots", "Vegetables", 3500, "500 g", 45, "Crunchy carrots"),
    (10, "Whole Milk", "Dairy", 6800, "1 litre", 100, "Fresh whole milk"),
    (16, "Croissants", "Bakery", 20000, "4 pack", 8, "Butter croissants"),
]

IMAGES = {
    1: "https://commons.wikimedia.org/wiki/Special:FilePath/Banana-Single.jpg?width=300",
    2: "https://commons.wikimedia.org/wiki/Special:FilePath/Red_Apple.jpg?width=300",
    4: "https://commons.wikimedia.org/wiki/Special:FilePath/Strawberries.jpg?width=300",
    5: "https://commons.wikimedia.org/wiki/Special:FilePath/Tomato_je.jpg?width=300",
    6: "https://commons.wikimedia.org/wiki/Special:FilePath/Potato_and_cross_section.jpg?width=300",
    9: "https://commons.wikimedia.org/wiki/Special:FilePath/Carrots.jpg?width=300",
    10: "https://commons.wikimedia.org/wiki/Special:FilePath/Milk_glass.jpg?width=300",
    16: "https://commons.wikimedia.org/wiki/Special:FilePath/Croissant.jpg?width=300",
}


# Helper: inserts one demo order with its items. The total is worked out from the product prices.
def _order(s: Session, oid: int, account_id: int, status: str, eta: str, days_ago: int, lines: list[tuple[int, int]]):
    price = {p[0]: p[3] for p in PRODUCTS}
    total = sum(price[pid] * q for pid, q in lines)
    s.add(Order(id=oid, account_id=account_id, status=status, total_cents=total, eta=eta,
                created_at=datetime.now(UTC) - timedelta(days=days_ago)))
    s.flush()
    s.add_all(OrderItem(order_id=oid, product_id=pid, qty=q, price_cents=price[pid]) for pid, q in lines)


# On Postgres, moves each id counter past the demo rows' ids so the next new order or request doesn't
# reuse an id. Does nothing on SQLite.
def _sync_sequences(s: Session) -> None:
    """The fixtures above use explicit ids. On PostgreSQL that leaves each id sequence at 1, so the NEXT insert
    (a new support request, a new order) would collide with seeded row 1. Move every sequence to MAX(id)."""
    if s.get_bind().dialect.name != "postgresql":
        return
    for table in ("accounts", "products", "orders", "support_requests"):
        s.execute(text(f"SELECT setval(pg_get_serial_sequence('{table}', 'id'), (SELECT MAX(id) FROM {table}))"))


# Fills an empty database with the demo accounts, products, orders, support requests and policy chunks.
def seed(s: Session, embedder: EmbeddingProvider | None = None) -> None:
    pw = hash_password(DEMO_PASSWORD)
    s.add_all(Account(id=i, username=u, name=n, role=r, email=e, phone=ph, address=a, password_hash=pw)
              for i, u, n, r, e, ph, a in ACCOUNTS)
    s.add_all(Product(id=i, name=n, category=c, price_cents=p, unit=u, stock=st, description=d, image_url=IMAGES[i])
              for i, n, c, p, u, st, d in PRODUCTS)
    s.flush()
    _order(s, 1001, 2, "delivered", "Delivered", 3, [(10, 2), (4, 2)])
    _order(s, 1002, 2, "out_for_delivery", "Today, 1pm-5pm", 0, [(1, 2), (5, 1), (6, 1)])
    _order(s, 1003, 3, "delivered", "Delivered", 5, [(2, 1), (9, 2)])
    _order(s, 1004, 3, "packed", "Tomorrow, 9am-1pm", 0, [(2, 1), (10, 2)])
    _order(s, 1005, 4, "delivered", "Delivered", 2, [(16, 1), (9, 1), (5, 2)])
    s.flush()
    now = datetime.now(UTC)
    s.add_all([
        SupportRequest(id=1, account_id=2, order_id=1001, category="missing_item",
                       description="Strawberries were missing from my order 1001.",
                       created_at=now - timedelta(days=2)),
        SupportRequest(id=2, account_id=3, order_id=1003, category="damaged_item",
                       description="The apples were bruised and damaged.",
                       created_at=now - timedelta(days=4)),
        SupportRequest(id=3, account_id=4, order_id=1005, category="late_delivery",
                       description="Order arrived two hours after the slot.",
                       created_at=now - timedelta(days=1)),
        SupportRequest(id=4, account_id=2, order_id=None, category="other",
                       description="Do you stock gluten free bread?",
                       created_at=now - timedelta(hours=5)),
    ])
    s.flush()
    _sync_sequences(s)
    ingest_corpus(s, embedder or get_embedder())


if __name__ == "__main__":
    db.init_schema()
    with db.session_scope() as session:
        seed(session)
    print("seeded")
