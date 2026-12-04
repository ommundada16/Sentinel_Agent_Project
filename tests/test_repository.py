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
        assert {p["name"] for p in repo.low_stock(s)} >= {"Spinach", "Oranges"}


def test_place_order_uses_db_prices_and_decrements_stock(seeded):
    with db.session_scope() as s:
        before = repo.get_product(s, 10)["stock"]
        out = repo.place_order(s, 2, [{"product_id": 10, "qty": 2}, {"product_id": 10, "qty": 1}])
    assert out["total"] == "$5.67" and out["status"] == "placed"
    with db.session_scope() as s:
        assert repo.get_product(s, 10)["stock"] == before - 3


def test_cannot_order_more_than_stock(seeded):
    with db.session_scope() as s:
        with pytest.raises(repo.OrderError):
            repo.place_order(s, 2, [{"product_id": 8, "qty": 6}])  # only 5 spinach


def test_customer_sees_only_own_orders(seeded):
    with db.session_scope() as s:
        mine = repo.list_orders(s, 2)
        assert {o["order_id"] for o in mine} == {1001, 1002}
        assert repo.get_order(s, 1003, 2) is None  # Anita's order
        assert repo.get_order(s, 1003, 3)["order_id"] == 1003


def test_admin_order_view_has_no_items_or_totals(seeded):
    with db.session_scope() as s:
        o = repo.get_order(s, 1001, None)
    assert set(o) == {"order_id", "status", "eta", "placed_on"}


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
