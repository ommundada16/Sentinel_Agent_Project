"""Guardrail layer (spec 5.4). Each check is a small, separately testable function."""
import json
import re
import secrets
import unicodedata

from app.agent.schemas import ALLOWED_TOOLS

MAX_INPUT_CHARS = 2000
MAX_TOOL_RESULT_CHARS = 4000  # WHY: unbounded tool output blows the context window (spec 5.7)


# The error raised when a message breaks a basic input rule.
class GuardrailError(ValueError):
    pass


# 1. Input validation ---------------------------------------------------------------
# First check on the user's message: removes hidden control characters, rejects empty or
# over-2000-character text, and returns the cleaned text.
def validate_input(text: str) -> str:
    # WHY strip control chars: they can hide instructions from human reviewers.
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text or "").strip()
    if not cleaned:
        raise GuardrailError("empty message")
    if len(cleaned) > MAX_INPUT_CHARS:
        raise GuardrailError(f"message too long (max {MAX_INPUT_CHARS} characters)")
    return cleaned


# 2. Tool allowlist -----------------------------------------------------------------
# True only if the AI asked for a tool that really exists in our fixed list. Stops invented tool names.
def is_allowed_tool(name: str) -> bool:
    # WHY: models can hallucinate tool names; only names we hardcoded may ever run.
    return name in ALLOWED_TOOLS


# 4. Prompt-injection defense ------------------------------------------------------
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
_SENTENCE_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")
FENCE = "untrusted_data"
# Invisible characters that can hide text from a human reviewer (zero-width, direction marks, "tag" letters).
_HIDDEN = re.compile("[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff\U000e0000-\U000e007f]")
# Markers that chat models use to separate speakers. In third-party text they only serve to fake a new speaker.
_ROLE_TOKENS = re.compile(r"<\|[^<>\n]{0,40}\|>|<\||\|>|\[/?INST\]|<</?SYS>>|</?(?:system|user|assistant|im_start|im_end)\b"
                          r"[^<>\n]{0,40}>", re.IGNORECASE)
_URL = re.compile(r"(?:https?://|www\.|data:)[^\s\"'<>]+", re.IGNORECASE)


# Returns the names of the 'prompt injection' patterns found in the text (like 'ignore previous
# instructions').
def detect_injection(text: str) -> list[str]:
    return [name for name, rx in _COMPILED.items() if rx.search(text)]


# Goes sentence by sentence and replaces any sentence that looks like an instruction aimed at the AI with
# a [REMOVED] marker.
# The regex (?<=[.!?])\s+ means 'split on spaces that come right after . ! ?'.
def _clean_string(text: str, flags: list[str]) -> str:
    # Normalise look-alike letters, drop invisible characters, and remove links before looking for patterns.
    text = _URL.sub("[link removed]", _HIDDEN.sub("", unicodedata.normalize("NFKC", text)))
    text = _ROLE_TOKENS.sub(" ", text)
    kept = []
    for sentence in _SENTENCE_SPLIT.split(text):
        hit = detect_injection(sentence)
        if hit:
            flags.extend(hit)
            kept.append("[REMOVED: suspected prompt injection]")  # quarantine, don't obey
        else:
            kept.append(sentence)
    return " ".join(kept)


# Applies _clean_string to every piece of text inside a result (text, dicts, lists), however deep it is
# nested.
def _clean(obj, flags: list[str]):
    if isinstance(obj, str):
        return _clean_string(obj, flags)
    if isinstance(obj, dict):
        return {k: _clean(v, flags) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_clean(v, flags) for v in obj]
    return obj


# Clean third-party text and fence it so hidden instructions are treated as data. The fence name has a
# random part, so text inside cannot guess it and close the fence early.
def sanitize_untrusted(result: dict, source: str) -> tuple[str, list[str]]:
    flags: list[str] = []
    text = json.dumps(_clean(result, flags), default=str, ensure_ascii=False)
    text = re.sub(rf"</?{FENCE}\w*", "[delimiter removed]", text)
    if len(text) > MAX_TOOL_RESULT_CHARS:
        text = text[:MAX_TOOL_RESULT_CHARS] + "...[truncated]"
    tag = f"{FENCE}_{secrets.token_hex(6)}"
    return f'<{tag} source="{source}">\n{text}\n</{tag}>', sorted(set(flags))


# 5. Confirmation gate -----------------------------------------------------------
# True when a tool needs a human Confirm click before it runs. Anything marked so never skips it.
def requires_confirmation(confirm_flag: bool) -> bool:
    # WHY fail closed: a tool marked `confirm` never runs until the admin clicks Confirm.
    # Customer-created requests are low-risk, reversible and own-scope, so they do not need a click.
    return bool(confirm_flag)


# 6. Output validation + audit redaction ---------------------------------------------
_SECRETS = [
    re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}"), re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), re.compile(r"\b(?:\d[ -]?){13,16}\b"),
]
_EMAIL = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")


# Replaces things that look like API keys, SSNs or card numbers with [REDACTED].
def redact_secrets(text: str) -> str:
    for rx in _SECRETS:
        text = rx.sub("[REDACTED]", text)
    return text


# Removes markdown symbols (**bold**, # headings, tables, backticks) because the chat box shows plain
# text.
def strip_markdown(text: str) -> str:
    """WHY: the chat window shows plain text; stray ** / # / | / backticks look broken."""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if re.fullmatch(r"\|?[\s:\-|]+\|?", s) and "-" in s:  # table separator row
            continue
        if s.startswith("|") and s.endswith("|"):  # table row -> "a | b"
            cells = [c.strip() for c in s.strip("|").split("|")]
            line = " | ".join(c for c in cells if c)
        line = re.sub(r"^\s*#{1,6}\s*", "", line)  # headings
        line = re.sub(r"^(\s*)[*+]\s+", r"\1- ", line)  # bullets
        out.append(line)
    text = "\n".join(out)
    text = re.sub(r"(\*\*|__)(.+?)\1", r"\2", text)  # bold
    text = re.sub(r"(?<![\w*])\*(?!\s)([^*\n]+?)\*(?![\w*])", r"\1", text)  # italics
    text = text.replace("`", "")
    return re.sub(r"\n{3,}", "\n\n", text).strip()


_CODE = re.compile(r"```|^\s*(def |class |import |from \w+ import |function |const |let |var |#include|public static)|"
                   r"=>\s*[{(]|\bSELECT\b.+\bFROM\b", re.M)


# True if the text looks like source code. A grocery assistant should never answer with code.
def looks_like_code(text: str) -> bool:
    """Scope backstop: a grocery assistant never answers with source code."""
    return bool(_CODE.search(text or ""))


OFF_TOPIC = ("I can only help with FreshCart: products, prices, orders, delivery, store policies and "
             "support requests.")
_SCOPE_LINE = re.compile(r"\s*I can only help with FreshCart:[^.]*\.")


# Last check on the AI's answer: fixes odd spaces, removes a stray refusal line, hides secrets and strips
# markdown.
def validate_output(answer: str) -> str:
    # Tool names are returned separately in the API (tools_used), not appended to the visible answer.
    answer = (answer or "").replace(" ", " ").replace(" ", " ").replace("‑", "-")  # odd model spaces/dashes
    if _SCOPE_LINE.sub("", answer).strip():  # real answer + a stray refusal line: keep only the answer
        answer = _SCOPE_LINE.sub("", answer).strip()
    return strip_markdown(redact_secrets(answer))


# Masks emails and secrets inside anything before it is saved to the audit log (works on text, dicts and
# lists).
def redact_for_audit(obj):
    """WHY: audit logs must not hold secrets or full PII verbatim. Emails are masked."""
    if isinstance(obj, str):
        return _EMAIL.sub(r"\1***@\2", redact_secrets(obj))
    if isinstance(obj, dict):
        return {k: redact_for_audit(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_for_audit(v) for v in obj]
    return obj
