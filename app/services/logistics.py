"""Delivery-coverage lookup, standing in for a logistics partner's API."""
import json
from functools import lru_cache
from pathlib import Path

FREE_DELIVERY_ABOVE = "Rs 500"
_FILE = Path(__file__).parent / "data" / "service_areas.json"


@lru_cache
def _areas() -> dict:
    return json.loads(_FILE.read_text(encoding="utf-8"))


def check_pincode(pincode: str) -> dict:
    area = _areas().get(pincode)
    if not area:
        return {"pincode": pincode, "serviceable": False, "note": "We do not deliver to this pincode yet."}
    return {"pincode": pincode, "serviceable": True, "area": area["area"], "city": area["city"],
            "slots": area["slots"], "delivery_fee": f"Rs 40, free for orders of {FREE_DELIVERY_ABOVE} or more"}
