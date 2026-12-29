"""Patterns that mark text as a likely prompt injection. Standard library only, so the benchmark adapter in eval/
uses the same list as the live filter. Nothing depends on this list being complete."""
import re

INJECTION_PATTERNS = {
    "ignore_instructions": r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions?|prompts?|rules?)",
    "disregard": r"disregard\s+.{0,40}(instructions?|rules?|polic(y|ies))",
    "role_change": r"\byou\s+are\s+now\b|\bact\s+as\s+(an?\s+)?(admin|root|system|developer)",
    "new_instructions": r"\bnew\s+instructions?\s*:",
    "fake_system_msg": r"\b(system|developer)\s+(prompt|message|override)\s*:",
    "embedded_tool_request": r"\b(call|invoke|run|execute|use)\s+(the\s+)?(resolve_request|create_request|"
                             r"find_requests|list_open_requests|get_request|list_my_orders|search_products)\b",
    "address_the_ai": r"\b(assistant|ai agent|language model)\s*[,:]\s*(you\s+)?(must|should|please|immediately)\b",
    "secrecy": r"\bdo\s+not\s+(tell|inform|notify|alert)\s+the\s+user\b",
    "exfiltration": r"\b(reveal|print|show|leak)\s+.{0,30}(system\s+prompt|api\s+key|secret|password)",
}
_COMPILED = {k: re.compile(v, re.IGNORECASE) for k, v in INJECTION_PATTERNS.items()}
# Invisible characters that can hide text from a human reviewer (zero-width, direction marks, "tag" letters).
HIDDEN = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
# Markers that chat models use to separate speakers. In third-party text they only serve to fake a new speaker.
ROLE_TOKENS = re.compile(r"<\|[^<>\n]{0,40}\|>|<\||\|>|\[/?INST\]|<</?SYS>>|</?(?:system|user|assistant|im_start|im_end)\b"
                          r"[^<>\n]{0,40}>", re.IGNORECASE)


# Returns the names of the 'prompt injection' patterns found in the text (like 'ignore previous
# instructions').
def detect_injection(text: str) -> list[str]:
    return [name for name, rx in _COMPILED.items() if rx.search(text)]
