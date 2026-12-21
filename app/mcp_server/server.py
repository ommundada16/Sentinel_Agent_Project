"""MCP server exposing the store tools over stdio. Run: python -m app.mcp_server.server
WHY MCP: standard, decoupled tool layer; a reviewer can audit tools without reading the agent.
actor_id/actor_role are injected by the agent from the verified login, never chosen by the model.
"""
from mcp.server.fastmcp import FastMCP

from app.mcp_server import tools

mcp = FastMCP("freshcart-tools")

# MCP tool: product search. Forwards to tools.py. (@mcp.tool() publishes this function as a tool.)
@mcp.tool()
def search_products(query: str = '', category: str = '', actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.search_products(query, category, actor_id, actor_role)

# MCP tool: policy search. Forwards to tools.py.
@mcp.tool()
def search_store_policies(query: str, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.search_store_policies(query, actor_id, actor_role)

# MCP tool: ask the vendor to restock. Forwards to tools.py.
@mcp.tool()
def request_restock(items: list[dict], note: str = '', actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.request_restock(items, note, actor_id, actor_role)

# MCP tool: book a vendor delivery. Forwards to tools.py.
@mcp.tool()
def receive_restock(restock_id: int, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.receive_restock(restock_id, actor_id, actor_role)

# MCP tool: list restock orders. Forwards to tools.py.
@mcp.tool()
def list_restock_orders(limit: int = 5, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.list_restock_orders(limit, actor_id, actor_role)

# MCP tool: place a customer order. Forwards to tools.py.
@mcp.tool()
def place_order(items: list[dict], actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.place_order(items, actor_id, actor_role)

# MCP tool: list the customer's orders. Forwards to tools.py.
@mcp.tool()
def list_my_orders(limit: int = 5, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.list_my_orders(limit, actor_id, actor_role)

# MCP tool: order status. Forwards to tools.py.
@mcp.tool()
def get_order_status(order_id: int, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.get_order_status(order_id, actor_id, actor_role)

# MCP tool: create a support request. Forwards to tools.py.
@mcp.tool()
def create_request(category: str, description: str, order_id: int | None = None, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.create_request(category, description, order_id, actor_id, actor_role)

# MCP tool: list the customer's requests. Forwards to tools.py.
@mcp.tool()
def list_my_requests(limit: int = 10, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.list_my_requests(limit, actor_id, actor_role)

# MCP tool: list open requests (admin). Forwards to tools.py.
@mcp.tool()
def list_open_requests(limit: int = 10, offset: int = 0, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.list_open_requests(limit, offset, actor_id, actor_role)

# MCP tool: find requests by customer name (admin). Forwards to tools.py.
@mcp.tool()
def find_requests(customer_name: str, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.find_requests(customer_name, actor_id, actor_role)

# MCP tool: read one request (admin). Forwards to tools.py.
@mcp.tool()
def get_request(request_id: int, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.get_request(request_id, actor_id, actor_role)

# MCP tool: resolve a request (admin). Forwards to tools.py.
@mcp.tool()
def resolve_request(request_id: int, resolution: str, actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.resolve_request(request_id, resolution, actor_id, actor_role)

# MCP tool: list low-stock products (admin). Forwards to tools.py.
@mcp.tool()
def low_stock(actor_id: int = 0, actor_role: str = '') -> dict:
    return tools.low_stock(actor_id, actor_role)


if __name__ == "__main__":
    mcp.run(transport="stdio")
