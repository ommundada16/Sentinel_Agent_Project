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
