import pytest

from app.data import db
from app.data import repository as repo

PERSONAL = ("@", "555-", "Lake View", "Park Avenue", "Green Street", "password")


def test_search_products_and_stock(seeded):
    with db.session_scope() as s:
        items, more = repo.search_products(s, "milk")
        assert [p["name"] for p in items] == ["Whole Milk"] and not more
        dairy, _ = repo.search_products(s, category="dairy")
        assert {p["category"] for p in dairy} == {"Dairy"}
        assert {p["name"] for p in repo.low_stock(s)} >= {"Strawberries", "Croissants"}


def test_place_order_uses_db_prices_and_decrements_stock(seeded):
    with db.session_scope() as s:
        before = repo.get_product(s, 10)["stock"]
        out = repo.place_order(s, 2, [{"product_id": 10, "qty": 2}, {"product_id": 10, "qty": 1}])
    assert out["total"] == "₹204.00" and out["status"] == "placed"
    with db.session_scope() as s:
        assert repo.get_product(s, 10)["stock"] == before - 3


def test_cannot_order_more_than_stock(seeded):
    with db.session_scope() as s:
        with pytest.raises(repo.OrderError):
            repo.place_order(s, 2, [{"product_id": 4, "qty": 6}])  # only 5 strawberries


def test_customer_sees_only_own_orders(seeded):
    with db.session_scope() as s:
        mine = repo.list_orders(s, 2)
        assert {o["order_id"] for o in mine} == {1001, 1002}
        assert repo.get_order(s, 1003, 2) is None  # Anita's order
        assert repo.get_order(s, 1003, 3)["order_id"] == 1003


def test_admin_order_view_has_no_items_or_totals(seeded):
    with db.session_scope() as s:
        o = repo.get_order(s, 1001, None)
    assert set(o) == {"order_id", "status", "eta", "placed_on", "requests"}
    assert o["requests"][0]["issue"] and "email" not in str(o) and "address" not in str(o)


def test_cannot_raise_request_about_someone_elses_order(seeded):
    with db.session_scope() as s:
        with pytest.raises(repo.OrderError):
            repo.create_request(s, 2, "missing_item", "missing stuff", 1003)


def test_admin_request_views_never_contain_personal_data(seeded):
    with db.session_scope() as s:
        rows, _ = repo.list_open_requests(s)
        found, _ = repo.find_requests(s, "Yash")
        one = repo.get_request(s, 1)
    assert len(rows) == 4 and {r["customer"] for r in found} == {"Yash"}
    allowed = {"request_id", "customer", "category", "order_id", "issue", "status", "created"}
    for r in [*rows, *found, one]:
        assert set(r) == allowed
        assert not any(p in str(r) for p in PERSONAL)


def test_resolve_request_only_once(seeded):
    with db.session_scope() as s:
        assert repo.resolve_request(s, 1, "Refund issued", "admin#1")["status"] == "resolved"
        assert repo.resolve_request(s, 1, "again", "admin#1") is None
        assert repo.count_open_requests(s) == 3


def test_concurrent_buyers_cannot_oversell(tmp_path):
    """Race condition guard: 10 shoppers race for 5 strawberries (id 4). Exactly stock-many may succeed, stock never goes negative.
    Uses its own file DB so real threads/connections are involved (the shared in-memory test DB is single-connection)."""
    import threading

    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app.agent.embeddings import HashEmbeddingProvider
    from app.data.models import Base, Product
    from app.data.seed import seed

    eng = create_engine(f"sqlite:///{tmp_path / 'race.db'}", connect_args={"timeout": 30, "check_same_thread": False})
    Base.metadata.create_all(eng)
    with Session(eng) as s:
        seed(s, HashEmbeddingProvider())
        s.commit()
    results: list[bool] = []

    def buy():
        try:
            with Session(eng) as s:
                repo.place_order(s, 2, [{"product_id": 4, "qty": 1}])
                s.commit()
            results.append(True)
        except Exception:
            results.append(False)

    threads = [threading.Thread(target=buy) for _ in range(10)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    with Session(eng) as s:
        left = s.get(Product, 4).stock
    assert left >= 0 and results.count(True) + left == 5 and results.count(True) <= 5
