"""Vendor ordering, standing in for the wholesaler's API or an email to the vendor.
Replace the body of `send_restock` with a real call; nothing else in the app changes."""
VENDOR_NAME = "FreshFarm Wholesale"


# Stand-in for sending the order to the vendor. It just returns an acknowledgement with a reference like
# VND-00007. Replace its body with a real API call or email later.
def send_restock(restock_id: int, lines: list[dict]) -> dict:
    """Pretend to transmit the order. Returns the vendor's acknowledgement."""
    return {"vendor": VENDOR_NAME, "reference": f"VND-{restock_id:05d}", "accepted": bool(lines)}
