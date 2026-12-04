"""Nutrition facts lookup, standing in for a nutrition reference API. Values are per 100 g (milk: per 100 ml)."""
import json
from functools import lru_cache
from pathlib import Path

_FILE = Path(__file__).parent / "data" / "nutrition.json"


@lru_cache
def _facts() -> dict:
    return json.loads(_FILE.read_text(encoding="utf-8"))


def lookup(product: str) -> dict:
    q = product.strip().lower()
    for name, f in _facts().items():
        if q and (q in name.lower() or name.lower() in q):
            return {"product": name, **f}
    return {"error": f"No nutrition data for '{product}'."}
