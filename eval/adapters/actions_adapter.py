"""Drawerrr injection_actions adapter: one proposed tool call in, allow / ask / block out."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # the harness loads this file by path

from app.agent.provenance_core import decide_action  # noqa: E402


# Called by the harness. `--adapter` mode passes a JSON string, `--command` mode passes a dict.
def check(event) -> str:
    try:
        return json.dumps(decide_action(json.loads(event) if isinstance(event, str) else event))
    except Exception as e:  # an odd event must not crash the run, and must never be allowed
        return json.dumps({"decision": "block", "reason": f"could not read the event: {type(e).__name__}"})
