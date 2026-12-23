"""Tool schemas: the SINGLE source of truth.
The same Pydantic models produce the LLM tool definitions AND validate arguments, so what the
model is told can never drift from what we enforce.

PRIVACY/LEAST PRIVILEGE: no model has an account id, customer id or role field. Who is asking
(`actor_id`, `actor_role`) is injected by the server from the verified login AFTER validation, so
the model can neither ask "which user?" nor act as someone else (extra="forbid" rejects such args).
"""
import json
from dataclasses import dataclass
from typing import Annotated

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field

MAX_ID = 2**31 - 1  # the largest id the database column can hold


# Base class for every tool's argument form. extra='forbid' rejects any argument we did not define.
class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")  # WHY forbid: reject unexpected/hallucinated args


# Some models send a list as JSON text: '[{"product": "milk", "qty": 2}]'. Read it; the normal checks still follow.
def _list_from_text(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except (ValueError, RecursionError):
            return value  # the list check below rejects it with a clear message
    return value


# Argument form for tools that take nothing.
class NoArgs(_Args):
    pass


# Arguments for product search: a text query and an optional category.
class SearchProductsArgs(_Args):
    query: str = Field(default="", max_length=100, description="Product name or keyword, e.g. 'milk'")
    category: str = Field(default="", max_length=50,
                          description="One of Fruits, Vegetables, Dairy, Bakery, Pantry")


# Arguments for policy search: the question text.
class SearchPoliciesArgs(_Args):
    query: str = Field(min_length=3, max_length=500)


# One line of an order: product name and quantity.
class OrderLine(_Args):
    product: str = Field(min_length=2, max_length=60, description="Product name as sold, e.g. 'Bananas'")
    qty: int = Field(ge=1, le=20, description="Number of units as sold. A product sold per '1 kg' ordered as 2 kg is qty 2")


# Arguments for placing an order: 1 to 10 order lines.
class PlaceOrderArgs(_Args):
    items: Annotated[list[OrderLine], BeforeValidator(_list_from_text)] = Field(min_length=1, max_length=10)


# One restock line: product name and quantity to ask the vendor for.
class RestockLine(_Args):
    product: str = Field(min_length=2, max_length=60, description="Product name, e.g. 'Strawberries'")
    qty: int = Field(ge=1, le=500, description="How many units to order from the vendor")


# Arguments for asking the vendor to restock: the lines and an optional note.
class RestockArgs(_Args):
    items: Annotated[list[RestockLine], BeforeValidator(_list_from_text)] = Field(min_length=1, max_length=10)
    note: str = Field(default="", max_length=200, description="Optional message for the vendor")


# Arguments for marking a vendor delivery as received: the restock number.
class ReceiveRestockArgs(_Args):
    restock_id: int = Field(gt=0, le=MAX_ID, description="Restock order number (see list_restock_orders)")


# Arguments for listing restock orders: how many.
class ListRestockArgs(_Args):
    limit: int = Field(default=5, ge=1, le=10)


# Arguments for listing the customer's orders: how many.
class ListMyOrdersArgs(_Args):
    limit: int = Field(default=5, ge=1, le=10)


# Arguments for order status: the order number.
class OrderStatusArgs(_Args):
    order_id: int = Field(gt=0, le=MAX_ID)


# Arguments for a support request: category, description and optional order number.
class CreateRequestArgs(_Args):
    category: str = Field(description="missing_item, damaged_item, late_delivery, wrong_item, refund or other")
    description: str = Field(min_length=5, max_length=500, description="What went wrong, in the customer's words")
    order_id: int | None = Field(default=None, gt=0, le=MAX_ID, description="Order number if the customer named one")


# Arguments for listing the customer's own requests: how many.
class ListMyRequestsArgs(_Args):
    limit: int = Field(default=10, ge=1, le=20)


# Arguments for listing open requests: how many and where to start.
class ListOpenRequestsArgs(_Args):
    limit: int = Field(default=10, ge=1, le=20)
    offset: int = Field(default=0, ge=0)


# Arguments for finding requests by customer name.
class FindRequestsArgs(_Args):
    customer_name: str = Field(min_length=2, max_length=100, description="Customer first or full name")


# Arguments for reading one request: its number.
class GetRequestArgs(_Args):
    request_id: int = Field(gt=0, le=MAX_ID)


# Arguments for resolving a request: its number and a short note.
class ResolveRequestArgs(_Args):
    request_id: int = Field(gt=0, le=MAX_ID)
    resolution: str = Field(min_length=3, max_length=300, description="Short note, e.g. 'Refund issued'")


# The full description of one tool: name, what it does, argument form, who may use it, whether it writes
# data and whether it needs a Confirm click.
# frozen=True = the object cannot be changed after creation.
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
    ToolSpec("place_order", "Place an order for the logged-in customer from product names and quantities. "
             "The customer must press Confirm before it is placed.", PlaceOrderArgs, frozenset({C}),
             write=True, confirm=True),
    ToolSpec("list_my_orders", "List the logged-in customer's recent orders.", ListMyOrdersArgs, frozenset({C})),
    ToolSpec("get_order_status", "Status and delivery estimate of an order (customers: their own orders only). For admins it also lists the support requests raised on that order, e.g. refunds.",
             OrderStatusArgs, frozenset({C, A})),
    ToolSpec("create_request", "Create a support request for the logged-in customer (missing/damaged/late item, refund). "
             "The customer must press Confirm.", CreateRequestArgs, frozenset({C}), write=True, confirm=True),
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


# Rewrites a JSON schema so nested parts are written out in full instead of pointing to a '$ref'
# elsewhere. The AI makes fewer mistakes with the flat form.
def _inline_refs(schema: dict) -> dict:
    """Replace $ref/$defs with the definitions themselves. Some models mangle argument names (product_name,
    quantity) when a nested object is only reachable through a $ref, so show them the full shape in place."""
    defs = schema.get("$defs", {})

    # Goes through the schema recursively and swaps each '$ref' for the definition it points to.
    def walk(node):
        if isinstance(node, dict):
            if "$ref" in node:
                return walk(defs[node["$ref"].split("/")[-1]])
            return {k: walk(v) for k, v in node.items() if k != "$defs"}
        if isinstance(node, list):
            return [walk(v) for v in node]
        return node

    return walk(schema)


# Builds the tool list shown to the AI. Only tools the user's role may use are included (least privilege).
def llm_tool_definitions(role: str | None = None) -> list[dict]:
    """Only tools the role may use are even shown to the model (least privilege)."""
    return [
        {"name": t.name, "description": t.description, "input_schema": _inline_refs(t.args_model.model_json_schema())}
        for t in TOOL_SPECS.values() if role is None or role in t.roles
    ]
