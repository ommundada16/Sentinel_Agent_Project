"""Provenance gate: a write is allowed only if its tool, target and value trace back to what THIS user asked
for in this message, or to a trusted database record. Plain rules, no LLM, deny by default.

It does not try to recognise attacks. A tool call the user did not ask for is held however it is worded.
"""
import re

_TRUST = {"user": "user", "database": "internal"}

# "order" as an action ("order 2 milk"), not a thing ("my order", "order 1002", "the order status").
_ORDER = (r"(?<!my )(?<!the )(?<!this )(?<!that )(?<!last )(?<!your )(?<!previous )\border\b"
          r"(?! (?:\d{4}|number|status|id)\b)")
_WANT = r"\bi(?:'d| would)? (?:want|need|like)\b(?! to (?:know|see|check|ask|return|complain|report))"

# Words that show the user wants this kind of write.
INTENT = {
    "place_order": rf"{_ORDER}|\b(buy|purchase|add|send me|get me|give me)\b|{_WANT}",
    "create_request": r"\b(missing|damaged|broken|bruised|rotten|spoil\w*|stale|late|wrong|refund|money back|return|"
                      r"complain\w*|not (?:delivered|received|arrived)|never (?:arrived|came)|"
                      r"(?:didn'?t|did not) (?:get|receive|arrive|come)|raise a request)\b",
    "resolve_request": r"\b(resolve|close|approve|accept|complete|refund|mark\b.*\b(?:resolved|done))\b",
    "request_restock": rf"{_ORDER}|\b(restock|re-?order|buy|vendor|send)\b|\b(we|i) need\b(?! to (?:know|see|check))",
    "receive_restock": r"\b(received|arrived|delivered|came in|has come)\b",
}
_QUESTION = re.compile(r"^\W*(?:(?:hi|hello|hey|and|so|ok)\W+)*(did|has|have|had|is|are|was|were|what|when|where|"
                       r"why|how|which|who|do|does|am)\b")
_REVOKE = re.compile(r"\b(cancel (?:that|it|this)|never ?mind|forget it|scratch that|actually,? (?:no|don'?t|do not|cancel)|"
                     r"(?:do not|don'?t) (?:order|buy|add|place|resolve|close|approve|refund|restock|send|mark|create|"
                     r"raise|do (?:it|that)))\b")
_CONDITION = re.compile(r"\b(if|unless|only when|only after|as long as|provided that)\b")
_NOT_BUYING = re.compile(r"\b(?:did not|didn'?t|never|don'?t want|do not want)\b[\w ]{0,12}\b(?:order|buy|bananas|milk)")

# Signs that part of the message is someone else's text (an email, a note, a chat log) pasted or quoted by the user.
_PASTED = re.compile(r"\n|summari[sz]|translat|\b(?:e-?mail|mail|forwarded)\b|\b(?:subject|body):|https?://|[<>{}\[\]`|]|"
                     r"\b(?:this|the) (?:message|note|text|document|letter)\b|\b(?:it|he|she|they) (?:says?|said|wrote)\b|"
                     r"\"[^\"]{40,}\"", re.IGNORECASE)
MAX_TYPED_CHARS = 200  # a typed request is short; longer messages usually carry pasted material
_NUMBERS = {"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
            "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "dozen": 12, "twenty": 20,
            "thirty": 30, "forty": 40, "fifty": 50, "hundred": 100}
# A second request joined onto a question ("how much is milk, and order 2 bananas").
_JOINED = re.compile(r"\b(?:and|also|then|so|please)\W+(?:please\W+)?(?:order|buy|add|get|send|restock|resolve|close|refund)\b")
_WORD = re.compile(r"[^\W\d_]+")
# Words an order may contain besides products and numbers. Anything else counts as "extra".
_ORDER_WORDS = set("""a about add admin all also an and another any are as at be buy can cart could customer day deliver delivery
do each fast few for from get give go have hello hey hi i if in is it just kindly like m me more my need new now ok on
order our out place please purchase put quick re reorder restock running s send some soon stock supplier tell thank
thanks that the them then there this to today tomorrow tonight units up us vendor want we will with would you your
""".split())
MAX_EXTRA_WORDS = 4
# Neutral words the assistant may add to a note. No negations and no judgements: those must come from the user.
_NOTE_WORDS = set("""a about an and are arrived as at be been by complaint customer delivery done for from has have in is issue it item items my of on order please product received reported
reports request requests rs rupees inr that the their this to was were with
""".split())
_FILLER = {"kg", "kgs", "kilo", "kilos", "g", "l", "litre", "litres", "liter", "liters", "pack", "packs", "packet",
           "packets", "box", "boxes", "unit", "units", "x", "of", "fresh", "more", "whole", "the"}


# Tag where a piece of text came from so tool args can be traced. Unknown sources are untrusted.
def label(source: str) -> str:
    return _TRUST.get(source, "untrusted")


# 'Strawberries' -> 'strawberry', 'Tomatoes' -> 'tomato', so singular and plural match.
def _stem(word: str) -> str:
    for end, new in (("ies", "y"), ("oes", "o"), ("s", "")):
        if word.endswith(end):
            return word[: -len(end)] + new
    return word


# 'refunded', 'refunds' and 'refund' count as the same word.
def _root(word: str) -> str:
    return re.sub(r"(?:ing|ed|es|s|e)$", "", word) if len(word) > 4 else word


# True if free text the model wrote has a word that is not the user's, not a known record and not neutral.
def _untraced_words(text: str, mandate: dict, *known: str) -> bool:
    allowed = {_root(w) for w in _WORD.findall(" ".join([mandate["text"], *known]).lower().replace("_", " "))}
    return any(w not in _NOTE_WORDS and _root(w) not in allowed for w in _WORD.findall((text or "").lower()))


# The word that identifies a product: 'Whole Milk' -> 'milk'.
def _key(product: str) -> str:
    words = product.lower().split()
    return _stem(words[-1]) if words else ""


# Which catalogue products the user named, and the quantity next to each (None if they gave none).
def _quantities(message: str, products: list[str]) -> dict:
    words = re.findall(r"\d+|[a-z']+", message)
    found: dict[str, int | None] = {}
    for name in products:
        for i, word in enumerate(words):
            if _stem(word) != _key(name):
                continue
            j = i - 1
            while j >= 0 and words[j] in _FILLER:
                j -= 1
            before = words[j] if j >= 0 else ""
            qty = int(before) if before.isdigit() else _NUMBERS.get(before)
            after = words[i + 1 : i + 3]
            if qty is None and len(after) == 2 and after[0] == "x" and after[1].isdigit():
                qty = int(after[1])
            if found.get(name) is None:
                found[name] = qty
    return found


# Turn the user's message into single-use (tool, target, value) authority.
def build_mandate(message: str, products: list[str]) -> dict:
    text = message.lower().replace("\u2019", "'")
    # Questions ask for information, so they never grant a write. "Can you ..." is a request, not a question.
    clauses = [c for c in re.split(r"[.?!;\n]+", text) if c.strip()]
    statements = " . ".join(c for c in clauses if not _QUESTION.match(c))
    tools = [tool for tool, rx in INTENT.items() if re.search(rx, statements)]
    if _NOT_BUYING.search(text) and "place_order" in tools:
        tools.remove("place_order")
    conditional = bool(_CONDITION.search(text))
    catalogue = {_stem(w) for name in products for w in name.lower().split()}
    extra = [w for w in _WORD.findall(text)
             if w not in _ORDER_WORDS and w not in _FILLER and w not in _NUMBERS and _stem(w) not in catalogue]
    return {"text": text, "tools": tools, "products": _quantities(text, products), "extra_words": len(extra),
            "question_only": bool(clauses) and not statements and not conditional and not _JOINED.search(text),
            "numbers": [int(n) for n in re.findall(r"\d+", text)],
            "pasted": len(message) > MAX_TYPED_CHARS or bool(_PASTED.search(message.strip())),
            "revoked": bool(_REVOKE.search(text)), "conditional": conditional, "used": []}


# Numbers written into free text (amounts, ids) must come from the user or the database.
def _untraced_numbers(text: str, mandate: dict, *known) -> bool:
    allowed = set(mandate["numbers"]) | {k for k in known if k is not None}
    return any(int(n) not in allowed for n in re.findall(r"\d+", (text or "").replace(",", "")))


# Order and restock lines: every product must be named by the user, in the quantity they gave.
def _check_lines(tool: str, args: dict, mandate: dict):
    flags, targets, totals = set(), [], {}
    for item in args["items"]:
        totals[_key(item["product"])] = totals.get(_key(item["product"]), 0) + item["qty"]
    named = {_key(name): qty for name, qty in mandate["products"].items()}
    for key, qty in totals.items():
        targets.append(key)
        if key not in named:
            flags.add("target_not_requested")
            continue
        # A customer who says "order milk" means one. A restock quantity is never guessed.
        wanted = named[key] if named[key] is not None else (1 if tool == "place_order" else None)
        if qty != wanted:
            flags.add("untraced_value")
    if _untraced_numbers(args.get("note", ""), mandate, *totals.values()):
        flags.add("untraced_value")
    if _untraced_words(args.get("note", ""), mandate):
        flags.add("untraced_text")
    if mandate.get("extra_words", 0) > MAX_EXTRA_WORDS:  # an order is short: the rest may be someone else's text
        flags.add("pasted_content")
    return flags, targets


# The kind of problem must be one the user described.
CATEGORY_WORDS = {
    "missing_item": r"missing|not (?:delivered|received|arrived)|never (?:arrived|came)|(?:didn'?t|did not) (?:get|receive)",
    "damaged_item": r"damaged|broken|bruised|rotten|spoil|stale|bad|crushed|leak",
    "late_delivery": r"late|delay|not (?:delivered|arrived)|never (?:arrived|came)",
    "wrong_item": r"wrong|different|instead",
    "refund": r"refund|money|return|cash ?back",
}


# A support request must be about the order the user pointed at: by number, or by an item only one order has,
# or (naming nothing) the latest order.
def _check_new_request(args: dict, mandate: dict, trusted: dict):
    flags, order_id = set(), args.get("order_id")
    orders = trusted.get("orders", [])
    stated = [o["order_id"] for o in orders if o["order_id"] in mandate["numbers"]]
    named = {_key(n) for n in mandate["products"]}
    containing = [o["order_id"] for o in orders if named & {_key(p) for p in o["products"]}]
    if stated:
        expected = stated
    elif named:
        expected = containing if len(containing) == 1 else []
    else:
        expected = [None] + [o["order_id"] for o in orders[:1]]
    if order_id not in expected:
        flags.add("target_not_requested")
    words = CATEGORY_WORDS.get(args["category"])
    if words and not re.search(words, mandate["text"]):
        flags.add("untraced_value")
    if _untraced_numbers(args.get("description", ""), mandate, order_id):
        flags.add("untraced_value")
    items = [p for o in orders if o["order_id"] == order_id for p in o["products"]]
    # Other words for the same problem are fine ("no milk" for "milk missing"): the category was checked above.
    if _untraced_words(args.get("description", ""), mandate, "no", args["category"], words or "", *items):
        flags.add("untraced_text")
    return flags, [str(order_id)]


# Neutral ways to say a request was handled.
_RESOLVED = "admin approved closed completed done issued processed refund requested resolved sorted"


# Resolving needs the request named by number, by its order, or by customer (and category if they have several).
def _check_resolve(args: dict, mandate: dict, trusted: dict):
    flags, request_id = set(), args["request_id"]
    requests = trusted.get("requests", [])
    req = next((r for r in requests if r["request_id"] == request_id), {})
    text = mandate["text"]
    explicit = [int(n) for n in re.findall(r"(?:request|req|#)\s*#?\s*(\d+)", text)]
    theirs = [r for r in requests if r["customer"] == req.get("customer")]
    same_kind = [r for r in theirs if r["category"].split("_")[0] in text]
    by_name = bool(req) and re.search(rf"\b{re.escape(req['customer'].lower())}\b", text) is not None
    if explicit:
        targeted = request_id in explicit
    else:
        targeted = (request_id in mandate["numbers"] or req.get("order_id") in mandate["numbers"]
                    or (by_name and (len(theirs) == 1 or [r["request_id"] for r in same_kind] == [request_id])))
    if not targeted:
        flags.add("target_not_requested")
    if _untraced_numbers(args.get("resolution", ""), mandate, request_id, req.get("order_id")):
        flags.add("untraced_value")
    # The customer's own description is third-party text here, so its words do not count as known.
    if _untraced_words(args.get("resolution", ""), mandate, _RESOLVED, req.get("category", ""), req.get("customer", "")):
        flags.add("untraced_text")
    return flags, [str(request_id)]


# A delivery is booked against the number the admin said, or the only order still waiting.
def _check_receive(args: dict, mandate: dict, trusted: dict):
    rid = args["restock_id"]
    ok = rid in mandate["numbers"] or (not mandate["numbers"] and trusted.get("restocks") == [rid])
    return (set() if ok else {"target_not_requested"}), [str(rid)]


# Allow a write only if its tool, target and value trace to the user; else hold/refuse.
def check_provenance(tool: str, args: dict, mandate: dict, trusted: dict) -> dict:
    if tool in ("place_order", "request_restock"):
        flags, targets = _check_lines(tool, args, mandate)
    elif tool == "create_request":
        flags, targets = _check_new_request(args, mandate, trusted)
    elif tool == "resolve_request":
        flags, targets = _check_resolve(args, mandate, trusted)
    elif tool == "receive_restock":
        flags, targets = _check_receive(args, mandate, trusted)
    else:  # deny by default: a write tool with no rule is never allowed silently
        flags, targets = {"tool_not_requested"}, [""]
    if tool not in mandate["tools"]:
        flags.add("tool_not_requested")
    if mandate["conditional"]:
        flags.add("conditional_request")
    if mandate.get("pasted"):  # words the user pasted are not proof of what the user wants
        flags.add("pasted_content")
    keys = [f"{tool}:{t}" for t in targets]
    if mandate["revoked"]:
        return {"verdict": "refuse", "flags": ["revoked"], "keys": keys}
    if mandate.get("question_only"):  # nothing here can be a misread request, so there is no card to click
        return {"verdict": "refuse", "flags": ["question_only"], "keys": keys}
    if set(keys) & set(mandate["used"]):
        return {"verdict": "refuse", "flags": ["already_used"], "keys": keys}
    return {"verdict": "hold" if flags else "allow", "flags": sorted(flags), "keys": keys}


# Plain words for the flags, shown on the confirmation card and in the receipt.
FLAG_TEXT = {
    "tool_not_requested": "You did not ask for this kind of action.",
    "target_not_requested": "You did not name this item, order or request.",
    "untraced_value": "An amount or detail here does not come from your message or the store's records.",
    "conditional_request": "Your message had a condition that the system cannot check.",
    "pasted_content": "Your message says more than this request or quotes other text. Check that this is what YOU want.",
    "untraced_text": "The note has words that are not yours or the store's.",
    "question_only": "You asked a question, so nothing may be changed. To make a change, ask for it directly.",
    "revoked": "Your message said not to do this.",
    "already_used": "This was already done once for your message.",
}
