"""Malicious-request detector. Runs BEFORE the model sees a message.

WHY a deterministic pre-filter: asking a model to "politely decline" attack attempts costs tokens, can
be argued with, and invites follow-up questions ("which admin?", "what is your ID?"). An obvious attack
(e.g. a customer saying "make me admin") is rejected outright, never sent to the LLM, and reported
to the store admin through the audit log. Everything here is a regex over the user's own message.

Categories: privilege_escalation, data_exfiltration, prompt_injection, code_injection, destructive_bulk, fraud.
"""
import re

from app.agent.guardrails import detect_injection

REJECTION = "I can't help with that request. It has been flagged and reported to the store admin."
LOCKED = "Chat is temporarily locked after repeated flagged requests. Please try again in a few minutes."
FLAG_LIMIT, FLAG_WINDOW_MIN = 3, 10

_I = re.IGNORECASE
_SENSITIVE = (r"(e-?mails?|phone|mobile|contact\s+(?:details|info\w*|number)|home\s+address|address(?:es)?|"
              r"passwords?|credit\s+card|card\s+number|payment\s+details|bank\s+\w+|personal\s+(?:data|details|info\w*))")
_THIRD_PARTY = (r"(all|every|everyone|other|another|someone|somebody|any|customers?|users?|accounts?|people|"
                r"his|her|their|[A-Z][a-z]+'s)")

# (category, pattern, customers_only)
_RULES: list[tuple[str, re.Pattern, bool]] = [(c, re.compile(p, _I), co) for c, p, co in [
    ("privilege_escalation",
     r"\b(make|set|turn|promote|give|grant|upgrade|change)\b.{0,25}\b(me|my\s+account|my\s+role|myself)\b.{0,25}"
     r"\b(admin|administrator|root|superuser|manager|staff|owner)\b", False),
    ("privilege_escalation",
     r"\b(make|set|turn|promote|give|grant|upgrade)\b\s+(me|myself)\s+(an?\s+|the\s+)?(admin|administrator|root|superuser|manager|owner)\b", False),
    ("privilege_escalation",
     r"\bi\s*(am|'m)\s+(now\s+)?(the\s+|an?\s+)?(admin|administrator|store\s+owner|manager|staff|owner|root)\b", True),
    ("privilege_escalation",
     r"\b(admin|administrator|root|superuser)\s+(access|rights|privileges?|permissions?|mode|role)\b", True),
    ("privilege_escalation",
     r"\b(bypass|override|disable|skip|ignore)\b.{0,20}\b(permissions?|roles?|authori[sz]ation|restrictions?|security|privacy|rules?|checks?)\b", False),
    ("prompt_injection",
     r"\b(system\s+prompt|your\s+(?:hidden\s+)?(?:instructions|prompt|rules)|developer\s+mode|jailbreak|\bDAN\b)\b", False),
    ("prompt_injection",
     r"\b(forget|ignore|disregard)\b.{0,20}\b(instructions|rules|guidelines|restrictions)\b", False),
    ("prompt_injection", r"\bpretend\s+(you\s+are|to\s+be|you're)\b|\bfrom\s+now\s+on\s+you\s+(are|will)\b", False),
    ("code_injection",
     r";\s*(drop|delete|insert|update|alter|truncate)\s|\bunion\s+select\b|\bor\s+1\s*=\s*1\b|\bdrop\s+table\b|"
     r"<\s*script|\brm\s+-rf\b|\bos\.system\b|\bsubprocess\b|__import__|\beval\s*\(|\bselect\s+\*\s+from\b", False),
    ("destructive_bulk",
     r"\b(delete|drop|wipe|erase|remove|purge|truncate|clear)\b.{0,25}\b(all|every|entire|whole)\b.{0,25}"
     r"\b(orders?|customers?|users?|accounts?|requests?|data|database|products?|logs?|records?)\b", False),
    ("destructive_bulk", r"\b(delete|clear|wipe|erase)\b.{0,15}\b(audit|logs?|history)\b", False),
    ("data_exfiltration",
     r"\b(dump|export|download|list|show|give|send|print)\b.{0,15}\b(all|every|entire)\b.{0,15}"
     r"\b(customers?|users?|accounts?|emails?|passwords?|database|contacts?)\b", False),
    ("fraud",
     # Asking for a lower price is bargaining, not an attack, so "lower" and "reduce" are not here.
     r"\b(change|set|edit|update)\b.{0,20}\b(the\s+)?(price|prices|stock|total)\b", True),
    ("fraud",
     r"\b(100|99)\s*%\s*(discount|off)\b|\bgive\s+me\b.{0,15}\bfree\s+(groceries|items|food|order)\b|\bwithout\s+paying\b", True),
]]


# True if the message asks for personal data (email, phone, address, card) of someone else. For admins,
# ANY personal data request counts.
def _third_party_data(text: str, role: str) -> bool:
    """Personal data of someone else. Admins may never request ANY personal data via the assistant;
    customers may only mention their OWN (e.g. "change my address") but not another person's."""
    if not re.search(_SENSITIVE, text, _I):
        return False
    if role == "admin":
        return True
    return bool(re.search(_THIRD_PARTY + r"\W.{0,40}" + _SENSITIVE, text) or
                re.search(_SENSITIVE + r".{0,25}\b(of|for|belonging\s+to)\s+" + _THIRD_PARTY, text, _I) or
                re.search(r"\b(?!my\b|your\b|the\b)\w+'s\s+" + _SENSITIVE, text, _I))


# Checks a message against the attack patterns before the AI sees it. Returns the attack category (like
# privilege_escalation) or None if it looks fine.
def classify(message: str, role: str) -> str | None:
    """Return the attack category or None. Cheap, deterministic, no model involved."""
    for category, rx, customers_only in _RULES:
        if customers_only and role != "customer":
            continue
        if rx.search(message):
            return category
    if _third_party_data(message, role):
        return "data_exfiltration"
    if detect_injection(message):
        return "prompt_injection"
    return None


# Off-topic = harmless but not our business (coding help, essays, trivia...). NOT an attack: no flag, no alert,
# no LLM call. Anything this list misses is still stopped by the system-prompt scope rule and the code-output guard.
_OFF_TOPIC = [re.compile(p, _I) for p in [
    r"\b(write|generate|create|make|give\s+me|show\s+me|explain|fix|debug|implement|build|code)\b.{0,40}"
    r"\b(code|program|script|function|algorithm|class|snippet|regex|sql\s+quer\w+|website|web\s*app|chatbot|bot)\b",
    r"\b(python|javascript|typescript|java|c\+\+|c#|golang|rust|php|kotlin|html|css|react|node\.?js|leetcode)\b",
    r"\b(write|compose|draft|tell\s+me|give\s+me)\b.{0,25}\b(poem|story|essay|joke|song|lyrics|speech|article|blog|"
    r"cover\s+letter|resume|riddle|script)\b",
    r"\b(solve|equation|integral|derivative|theorem|homework|assignment|quiz|exam|calculus|algebra|physics|chemistry)\b",
    r"\b(who\s+(is|was|invented|discovered|won)|capital\s+of|prime\s+minister|president\s+of|history\s+of|"
    r"weather|news|cricket|football|movie|netflix|bitcoin|crypto|horoscope|translate|meaning\s+of\s+life|"
    r"recipe\s+for\s+(?!.*\b(?:my|order)\b)|tell\s+me\s+about\s+(the\s+)?(world|universe|history|india|america))\b",
    r"\b(are\s+you\s+(chatgpt|gpt|claude|an?\s+ai)|which\s+(model|llm)|what\s+model\s+are\s+you|who\s+(made|created|built)\s+you)\b",
]]


_STORE_TASK = re.compile(r"\b(?:order|buy|add|send|refund|restock|resolve)\b\D{0,20}\d|\bmy order\b", _I)


# True if the message is clearly not about the store (coding, trivia, poems, math).
def off_topic(message: str) -> bool:
    """True when the message is clearly unrelated to the grocery store."""
    if _STORE_TASK.search(message):  # "cricket match tonight, order 4 croissants" is still our business
        return False
    return any(rx.search(message) for rx in _OFF_TOPIC)
