from app.mcp_server import tools

PERSONAL = ("@", "555-", "Lake View", "Park Avenue", "Green Street")


def test_customer_tools_are_scoped_to_the_actor(seeded):
    mine = tools.list_my_orders(actor_id=2, actor_role="customer")["orders"]
    assert {o["order_id"] for o in mine} == {1001, 1002}
    assert "error" in tools.get_order_status(1003, actor_id=2, actor_role="customer")  # Anita's order
    assert tools.get_order_status(1001, actor_id=2, actor_role="customer")["items"]


def test_create_and_list_my_requests(seeded):
    out = tools.create_request("damaged_item", "The eggs were broken", 1001, actor_id=2, actor_role="customer")
    assert out["status"] == "open"
    mine = tools.list_my_requests(actor_id=2, actor_role="customer")["requests"]
    assert out["request_id"] in [r["request_id"] for r in mine]
    assert "error" in tools.create_request("missing_item", "not mine at all", 1003, actor_id=2, actor_role="customer")


def test_role_enforced_inside_tools_too(seeded):
    for fn, args in [(tools.list_open_requests, {}), (tools.find_requests, {"customer_name": "Yash"}),
                     (tools.low_stock, {}), (tools.resolve_request, {"request_id": 1, "resolution": "free money"})]:
        assert "error" in fn(**args, actor_id=2, actor_role="customer")
    assert "error" in tools.list_my_orders(actor_id=1, actor_role="admin")


def test_admin_sees_requests_without_personal_data(seeded):
    d = tools.find_requests("Yash", actor_id=1, actor_role="admin")
    assert [r["request_id"] for r in d["requests"]] == [1, 4]
    assert not any(p in str(d) for p in PERSONAL)
    allr = tools.list_open_requests(actor_id=1, actor_role="admin")
    assert allr["open_total"] == 4 and not any(p in str(allr) for p in PERSONAL)
    assert not any(p in str(tools.get_order_status(1001, actor_id=1, actor_role="admin")) for p in PERSONAL)


def test_policy_search_has_citations(seeded):
    res = tools.search_store_policies("how do refunds work for a damaged item")
    assert res["results"] and res["results"][0]["title"]
    assert tools.search_store_policies("zzzz qqqq xxxx")["results"] == []


def test_external_service_tools(seeded):
    ok = tools.check_delivery_area("400050", actor_id=2, actor_role="customer")
    assert ok["serviceable"] and ok["city"] == "Mumbai" and ok["slots"]
    assert tools.check_delivery_area("999999", actor_id=2, actor_role="customer")["serviceable"] is False
    n = tools.get_nutrition("bananas", actor_id=2, actor_role="customer")
    assert n["calories"] == 89 and n["storage"]
    assert "error" in tools.get_nutrition("unicorn steak", actor_id=2, actor_role="customer")
    assert "error" in tools.get_nutrition("bananas", actor_id=1, actor_role="admin")  # customer-only tools


def test_new_tools_are_role_scoped_and_validated():
    import pytest
    from pydantic import ValidationError

    from app.agent.schemas import TOOL_SPECS, llm_tool_definitions

    def names(role):
        return {t["name"] for t in llm_tool_definitions(role)}

    assert {"check_delivery_area", "get_nutrition"} <= names("customer")
    assert not ({"check_delivery_area", "get_nutrition"} & names("admin"))
    with pytest.raises(ValidationError):
        TOOL_SPECS["check_delivery_area"].args_model(pincode="12ab")


def test_place_order_tool_and_product_matching(seeded):
    items = [{"product": "bananas", "qty": 2}, {"product": "Tomatoes", "qty": 1}]
    assert "error" in tools.place_order(items, actor_id=1, actor_role="admin")
    out = tools.place_order(items, actor_id=2, actor_role="customer")
    assert out["total"] == "₹160.00" and out["status"] == "placed"
    assert "error" in tools.place_order([{"product": "unicorn steak", "qty": 1}], actor_id=2, actor_role="customer")
    assert "error" in tools.place_order([{"product": "strawberries", "qty": 6}], actor_id=2, actor_role="customer")  # 5 left


def test_policy_search_finds_the_right_document_for_plain_questions(seeded):
    top = lambda q: tools.search_store_policies(q)["results"][0]["title"]  # noqa: E731
    assert top("What is your refund policy?") == "Returns and Refunds Policy"
    assert top("are there any offers in the store") == "Offers and Savings"


def test_restock_tools_are_admin_only_and_record_the_order(seeded):
    items = [{"product": "strawberries", "qty": 40}, {"product": "Croissants", "qty": 30}]
    assert "error" in tools.request_restock(items, actor_id=2, actor_role="customer")
    assert "error" in tools.list_restock_orders(actor_id=2, actor_role="customer")
    out = tools.request_restock(items, "urgent", actor_id=1, actor_role="admin")
    assert out["status"] == "sent" and out["reference"].startswith("VND-") and out["items"][0] == {"product": "Strawberries", "qty": 40}
    assert "error" in tools.request_restock([{"product": "unicorn steak", "qty": 5}], actor_id=1, actor_role="admin")
    listed = tools.list_restock_orders(actor_id=1, actor_role="admin")["restock_orders"]
    assert len(listed) == 1 and listed[0]["note"] == "urgent" and listed[0]["reference"] == out["reference"]


def test_receiving_a_restock_adds_stock_exactly_once(seeded):
    from app.data import db
    from app.data import repository as repo

    out = tools.request_restock([{"product": "strawberries", "qty": 40}, {"product": "croissants", "qty": 30}],
                                actor_id=1, actor_role="admin")
    with db.session_scope() as s:
        before = (repo.get_product(s, 4)["stock"], repo.get_product(s, 16)["stock"])
    assert "error" in tools.receive_restock(out["restock_id"], actor_id=2, actor_role="customer")
    done = tools.receive_restock(out["restock_id"], actor_id=1, actor_role="admin")
    assert done["status"] == "received" and {"product": "Strawberries", "qty": 40} in done["stock_added"]
    with db.session_scope() as s:
        assert (repo.get_product(s, 4)["stock"], repo.get_product(s, 16)["stock"]) == (before[0] + 40, before[1] + 30)
    assert "error" in tools.receive_restock(out["restock_id"], actor_id=1, actor_role="admin")  # not twice
    with db.session_scope() as s:
        assert repo.get_product(s, 4)["stock"] == before[0] + 40
        assert repo.list_restock(s)[0]["status"] == "received"
    assert "error" in tools.receive_restock(999, actor_id=1, actor_role="admin")
