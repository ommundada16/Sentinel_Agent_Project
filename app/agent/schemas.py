"""Tool schemas: the SINGLE source of truth.
The same Pydantic models produce the LLM tool definitions AND validate arguments, so what the
model is told can never drift from what we enforce.

PRIVACY/LEAST PRIVILEGE: no model has an account id, customer id or role field. Who is asking
(`actor_id`, `actor_role`) is injected by the server from the verified login AFTER validation, so
the model can neither ask "which user?" nor act as someone else (extra="forbid" rejects such args).
"""
from dataclasses import dataclass

from pydantic import BaseModel, ConfigDict, Field


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")  # WHY forbid: reject unexpected/hallucinated args


class NoArgs(_Args):
    pass


class SearchProductsArgs(_Args):
    query: str = Field(default="", max_length=100, description="Product name or keyword, e.g. 'milk'")
    category: str = Field(default="", max_length=50,
                          description="One of Fruits, Vegetables, Dairy, Bakery, Pantry")


class SearchPoliciesArgs(_Args):
    query: str = Field(min_length=3, max_length=500)


class DeliveryAreaArgs(_Args):
    pincode: str = Field(pattern=r"^\d{6}$", description="6-digit Indian pincode, e.g. 400050")


class NutritionArgs(_Args):
    product: str = Field(min_length=2, max_length=60, description="Product name, e.g. 'bananas'")


class OrderLine(_Args):
    product: str = Field(min_length=2, max_length=60, description="Product name as sold, e.g. 'Bananas'")
    qty: int = Field(ge=1, le=20, description="Number of units as sold. A product sold per '1 kg' ordered as 2 kg is qty 2")


class PlaceOrderArgs(_Args):
    items: list[OrderLine] = Field(min_length=1, max_length=10)


class RestockLine(_Args):
    product: str = Field(min_length=2, max_length=60, description="Product name, e.g. 'Strawberries'")
    qty: int = Field(ge=1, le=500, description="How many units to order from the vendor")


class RestockArgs(_Args):
    items: list[RestockLine] = Field(min_length=1, max_length=10)
    note: str = Field(default="", max_length=200, description="Optional message for the vendor")


class ReceiveRestockArgs(_Args):
    restock_id: int = Field(gt=0, description="Restock order number (see list_restock_orders)")


class ListRestockArgs(_Args):
    limit: int = Field(default=5, ge=1, le=10)


class ListMyOrdersArgs(_Args):
    limit: int = Field(default=5, ge=1, le=10)


class OrderStatusArgs(_Args):
    order_id: int = Field(gt=0)


class CreateRequestArgs(_Args):
    category: str = Field(description="missing_item, damaged_item, late_delivery, wrong_item, refund or other")
    description: str = Field(min_length=5, max_length=500, description="What went wrong, in the customer's words")
    order_id: int | None = Field(default=None, gt=0, description="Order number if the customer named one")


class ListMyRequestsArgs(_Args):
    limit: int = Field(default=10, ge=1, le=20)


class ListOpenRequestsArgs(_Args):
    limit: int = Field(default=10, ge=1, le=20)
    offset: int = Field(default=0, ge=0)


class FindRequestsArgs(_Args):
    customer_name: str = Field(min_length=2, max_length=100, description="Customer first or full name")


class GetRequestArgs(_Args):
    request_id: int = Field(gt=0)


class ResolveRequestArgs(_Args):
    request_id: int = Field(gt=0)
    resolution: str = Field(min_length=3, max_length=300, description="Short note, e.g. 'Refund issued'")


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    args_model: type[BaseModel]
    roles: frozenset[str]          # who may call it (enforced in authz.py, not in the prompt)
    write: bool = False            # changes data
    confirm: bool = False          # needs an explicit human Confirm click before it runs


C, A = "customer", "admin"
TOOL_SPECS: dict[str, ToolSpec] = {s.name: s for s in [
    ToolSpec("search_products", "Search the product catalogue: price, unit and stock.", SearchProductsArgs,
             frozenset({C, A})),
    ToolSpec("search_store_policies", "Look up store policies: delivery, refunds, substitutions, freshness, privacy.",
             SearchPoliciesArgs, frozenset({C, A})),
    ToolSpec("check_delivery_area", "Check whether we deliver to a pincode and the delivery slots there "
             "(logistics partner service, not the store database).", DeliveryAreaArgs, frozenset({C})),
    ToolSpec("get_nutrition", "Nutrition facts (calories, protein, carbs, fat) and storage tips for a product "
             "(nutrition reference service).", NutritionArgs, frozenset({C})),
    ToolSpec("place_order", "Place an order for the logged-in customer from product names and quantities. "
             "The customer must press Confirm before it is placed.", PlaceOrderArgs, frozenset({C}),
             write=True, confirm=True),
    ToolSpec("list_my_orders", "List the logged-in customer's recent orders.", ListMyOrdersArgs, frozenset({C})),
    ToolSpec("get_order_status", "Status and delivery estimate of an order (customers: their own orders only). For admins it also lists the support requests raised on that order, e.g. refunds.",
             OrderStatusArgs, frozenset({C, A})),
    ToolSpec("create_request", "Create a support request for the logged-in customer (missing/damaged/late item, refund).",
             CreateRequestArgs, frozenset({C}), write=True),
    ToolSpec("list_my_requests", "List the logged-in customer's own support requests and their status.",
             ListMyRequestsArgs, frozenset({C})),
    ToolSpec("list_open_requests", "List support requests waiting to be resolved (id, issue, customer first name only).",
             ListOpenRequestsArgs, frozenset({A})),
    ToolSpec("find_requests", "Find support requests by customer name (id, issue, customer first name only).",
             FindRequestsArgs, frozenset({A})),
    ToolSpec("get_request", "Show one support request (id, issue, order, status only).", GetRequestArgs,
             frozenset({A})),
    ToolSpec("resolve_request", "Mark a support request resolved with a note. Needs the admin's Confirm click.",
             ResolveRequestArgs, frozenset({A}), write=True, confirm=True),
    ToolSpec("request_restock", "Send a restock order to the vendor: product names and quantities. "
             "The admin must press Confirm before it is sent.", RestockArgs, frozenset({A}), write=True, confirm=True),
    ToolSpec("receive_restock", "Mark a restock order as delivered by the vendor: the stock goes up. "
             "The admin must press Confirm.", ReceiveRestockArgs, frozenset({A}), write=True, confirm=True),
    ToolSpec("list_restock_orders", "List the restock orders already sent to the vendor.", ListRestockArgs,
             frozenset({A})),
    ToolSpec("low_stock", "List products that are running low in stock.", NoArgs, frozenset({A})),
]}

# WHY hardcoded allowlist = the keys above; the executor refuses anything else (defense in depth).
ALLOWED_TOOLS = frozenset(TOOL_SPECS)


def _inline_refs(schema: dict) -> dict:
    """Replace $ref/$defs with the definitions themselves. Some models mangle argument names (product_name,
    quantity) when a nested object is only reachable through a $ref, so show them the full shape in place."""
    defs = schema.get("$defs", {})

    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node:
                return walk(defs[node["$ref"].split("/")[-1]])
            return {k: walk(v) for k, v in node.items() if k != "$defs"}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(schema)


def llm_tool_definitions(role: str | None = None) -> list[dict]:
    """Only tools the role may use are even shown to the model (least privilege)."""
    return [
        {"name": t.name, "description": t.description, "input_schema": _inline_refs(t.args_model.model_json_schema())}
        for t in TOOL_SPECS.values() if role is None or role in t.roles
    ]
