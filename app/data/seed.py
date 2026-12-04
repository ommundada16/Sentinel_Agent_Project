"""Deterministic grocery fixtures (accounts, products, orders, support requests) + embedded policy docs.
WHY seeded: reproducible demos and evals. Run: python -m app.data.seed
"""
from datetime import UTC, datetime, timedelta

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

# (id, name, category, price_cents, unit, stock, description)
PRODUCTS = [
    (1, "Bananas", "Fruits", 129, "1 kg", 80, "Ripe yellow bananas"),
    (2, "Apples", "Fruits", 299, "1 kg", 60, "Crisp red apples"),
    (3, "Oranges", "Fruits", 249, "1 kg", 7, "Juicy oranges"),
    (4, "Strawberries", "Fruits", 349, "250 g", 25, "Sweet strawberries"),
    (5, "Tomatoes", "Vegetables", 179, "1 kg", 70, "Vine ripened tomatoes"),
    (6, "Potatoes", "Vegetables", 99, "1 kg", 120, "All-purpose potatoes"),
    (7, "Onions", "Vegetables", 109, "1 kg", 90, "Red onions"),
    (8, "Spinach", "Vegetables", 149, "250 g", 5, "Fresh baby spinach"),
    (9, "Carrots", "Vegetables", 139, "500 g", 45, "Crunchy carrots"),
    (10, "Whole Milk", "Dairy", 189, "1 litre", 100, "Fresh whole milk"),
    (11, "Eggs", "Dairy", 329, "12 pack", 60, "Free-range eggs"),
    (12, "Cheddar Cheese", "Dairy", 449, "200 g", 30, "Mature cheddar"),
    (13, "Greek Yogurt", "Dairy", 259, "500 g", 8, "Thick plain yogurt"),
    (14, "Butter", "Dairy", 399, "250 g", 40, "Salted butter"),
    (15, "Sourdough Bread", "Bakery", 399, "1 loaf", 20, "Baked this morning"),
    (16, "Croissants", "Bakery", 349, "4 pack", 15, "Butter croissants"),
    (17, "Basmati Rice", "Pantry", 899, "2 kg", 50, "Long grain basmati"),
    (18, "Pasta", "Pantry", 199, "500 g", 80, "Durum wheat penne"),
    (19, "Olive Oil", "Pantry", 1099, "500 ml", 35, "Extra virgin olive oil"),
    (20, "Chickpeas", "Pantry", 129, "400 g can", 9, "Cooked chickpeas"),
    (21, "Orange Juice", "Beverages", 349, "1 litre", 40, "No sugar added"),
    (22, "Green Tea", "Beverages", 499, "25 bags", 30, "Green tea bags"),
    (23, "Chicken Breast", "Meat", 799, "500 g", 25, "Skinless chicken breast"),
    (24, "Frozen Peas", "Frozen", 189, "500 g", 55, "Garden peas"),
]


def _order(s: Session, oid: int, account_id: int, status: str, eta: str, days_ago: int, lines: list[tuple[int, int]]):
    price = {p[0]: p[3] for p in PRODUCTS}
    total = sum(price[pid] * q for pid, q in lines)
    s.add(Order(id=oid, account_id=account_id, status=status, total_cents=total, eta=eta,
                created_at=datetime.now(UTC) - timedelta(days=days_ago)))
    s.flush()
    s.add_all(OrderItem(order_id=oid, product_id=pid, qty=q, price_cents=price[pid]) for pid, q in lines)


def seed(s: Session, embedder: EmbeddingProvider | None = None) -> None:
    pw = hash_password(DEMO_PASSWORD)
    s.add_all(Account(id=i, username=u, name=n, role=r, email=e, phone=ph, address=a, password_hash=pw)
              for i, u, n, r, e, ph, a in ACCOUNTS)
    s.add_all(Product(id=i, name=n, category=c, price_cents=p, unit=u, stock=st, description=d)
              for i, n, c, p, u, st, d in PRODUCTS)
    s.flush()
    _order(s, 1001, 2, "delivered", "Delivered", 3, [(10, 2), (11, 1), (15, 1), (4, 2)])
    _order(s, 1002, 2, "out_for_delivery", "Today, 1pm-5pm", 0, [(1, 2), (5, 1), (23, 1)])
    _order(s, 1003, 3, "delivered", "Delivered", 5, [(17, 1), (19, 1), (20, 3)])
    _order(s, 1004, 3, "packed", "Tomorrow, 9am-1pm", 0, [(2, 1), (21, 2)])
    _order(s, 1005, 4, "delivered", "Delivered", 2, [(13, 2), (16, 1), (9, 1)])
    s.flush()
    now = datetime.now(UTC)
    s.add_all([
        SupportRequest(id=1, account_id=2, order_id=1001, category="missing_item",
                       description="Strawberries were missing from my order 1001.",
                       created_at=now - timedelta(days=2)),
        SupportRequest(id=2, account_id=3, order_id=1003, category="damaged_item",
                       description="One chickpea can was dented and leaking.",
                       created_at=now - timedelta(days=4)),
        SupportRequest(id=3, account_id=4, order_id=1005, category="late_delivery",
                       description="Order arrived two hours after the slot.",
                       created_at=now - timedelta(days=1)),
        SupportRequest(id=4, account_id=2, order_id=None, category="other",
                       description="Do you stock gluten free bread?",
                       created_at=now - timedelta(hours=5)),
    ])
    s.flush()
    ingest_corpus(s, embedder or get_embedder())


if __name__ == "__main__":
    db.init_schema()
    with db.session_scope() as session:
        seed(session)
    print("seeded")
