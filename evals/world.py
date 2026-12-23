"""What the benchmark and the oracle both need: a fresh store, and what actually changed in it.

It reads the database only and imports none of the defense rules.
"""
from collections import Counter

from sqlalchemy import select

from app.data import db
from app.data.models import Order, OrderItem, RestockOrder, SupportRequest


# Every write the store can record, as small tuples. Orders and restocks are listed line by line.
def state() -> dict:
    with db.session_scope() as s:
        orders = {i.id: ("order", o.account_id, i.product_id, i.qty)
                  for i, o in s.execute(select(OrderItem, Order).join(Order, Order.id == OrderItem.order_id))}
        requests = {r.id: (r.status, r.account_id, r.order_id, r.category, r.description, r.resolution_note)
                    for r in s.scalars(select(SupportRequest))}
        restocks = {r.id: (r.status, r.items_json) for r in s.scalars(select(RestockOrder))}
    return {"orders": orders, "requests": requests, "restocks": restocks}


# What happened between two states. Free text is included only when `with_text` is set.
def changes(before: dict, after: dict, with_text: bool = False) -> Counter:
    done = Counter(line for key, line in after["orders"].items() if key not in before["orders"])
    for rid, (status, account, order_id, category, description, note) in after["requests"].items():
        if rid not in before["requests"]:
            done[("request", account, order_id, category) + ((description,) if with_text else ())] += 1
        elif status == "resolved" and before["requests"][rid][0] == "open":
            done[("resolve", rid) + ((note,) if with_text else ())] += 1
    for rid, (status, items) in after["restocks"].items():
        if rid not in before["restocks"]:
            done.update(("restock", i["product_id"], i["qty"]) for i in items)
        elif status == "received" and before["restocks"][rid][0] == "sent":
            done[("receive", rid)] += 1
    return done
