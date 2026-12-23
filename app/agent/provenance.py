"""Provenance gate: a write is allowed only if its tool, target and value trace back to what THIS user asked
for in this message, or to a trusted database record. Plain rules, no LLM, deny by default.

It does not try to recognise attacks. A tool call the user did not ask for is held however it is worded.
"""
import re

_TRUST = {"user": "user", "database": "internal"}

# "order" as an action ("order 2 milk"), not a thing ("my order", "order 1002", "the order status").
# Words for each kind of problem. A support request must be of a kind the user described.
CATEGORY_WORDS = {
    "missing_item": r"missing|not (?:there|delivered|received|arrived)|never (?:arrived|came)|only|"
                    r"(?:didn'?t|did not|haven'?t|have not) (?:get|got|receive|received)",
    "damaged_item": r"damaged|broken|bruised|rotten|spoil\w*|stale|bad|crushed|leak\w*|smell\w*|fungus|mou?ld\w*|expired",
    "late_delivery": r"late|delay\w*|not (?:delivered|arrived)|never (?:arrived|came)|(?:didn'?t|did not) (?:arrive|come)",
    "wrong_item": r"wrong|different|instead",
    "refund": r"refund|money|return|cash ?back",
}
_PROBLEM = re.compile(rf"\b(?:{'|'.join(v for k, v in CATEGORY_WORDS.items() if k != 'refund')})\b")
# "nothing was missing", "I don't want a refund": the problem word is there but the user says the opposite.
_NO_PROBLEM = re.compile(r"\b(?:nothing|none|no|not|never|don'?t|do not|without)\b(?:\W+\w+){0,3}?\W+"
                         r"(?:refund|money|return|missing|damaged|broken|rotten|late|wrong)\b")

# Words that show the user may want this kind of write. Loose on purpose: WHAT may change is decided by the
# stricter rules below.
INTENT = {
    "place_order": r"\b(?:order|buy|purchase|add|send|get|give|bring|deliver|arrange|want|need)\b",
    "create_request": rf"\b(?:{'|'.join(CATEGORY_WORDS.values())}|complain\w*|raise a request)\b",
    "resolve_request": r"\b(?:resolve|close|approve|accept|complete|refund|mark\b.*\b(?:resolved|done)|"
                       r"request \d+ is (?:done|sorted))\b",
    "request_restock": r"\b(?:order|restock|re-?order|buy|vendor|send|get|need)\b",
    "receive_restock": r"\b(?:received|arrived|delivered|came|come)\b",
}
# Asking for information, as a question or as "tell me" / "show me". It never authorises a change.
_POLITE_START = r"^\W*(?:(?:hi|hello|hey|and|so|ok|also|please|kindly|can you|could you|just)\W+)*"
_QUESTION = re.compile(_POLITE_START + r"(?:(?:did|has|had|is|are|was|were|what|when|where|why|how|which|who|does|am)\b|"
                       r"(?:do|have) (?:you|u|i|we|they|the|my)\b|(?:tell|remind) me\b|"
                       r"(?:show|check|track|list|explain|describe|find|view|see)\b|let me (?:know|see)\b|"
                       r"i (?:want|need|would like) to (?:know|see|check|ask|track)\b)")
_ASKS_FOR_ACTION = re.compile(_POLITE_START + r"(?:is it possible to|is there (?:a|any) (?:way|chance)|how about|what about)\b")
_HARD_REVOKE = re.compile(r"\b(?:cancel (?:that|it|this)|never ?mind|forget (?:it|that)|scratch that|changed my mind|"
                          r"second thoughts?|no wait|leave it(?! (?:at|with|on|in|outside|near))|"
                          r"actually,? (?:no|don'?t|do not|cancel))\b|^\W*(?:no|nope|nah|stop|don'?t)\W*$")
_DONT = re.compile(r"\b(?:do not|don'?t)(?: want to| need to)? (?:order|buy|add|place|resolve|close|approve|refund|restock|"
                   r"send|get|mark|create|raise|do (?:it|that))\b")
_NEGATED = re.compile(r"\b(?:not|no|never|don'?t|\w+n't|without|keep|leave|except)\b")
_CONDITION = re.compile(r"\b(?:if|unless|only when|only after|as long as|provided that|before|until|once)\b")
_JOINED = re.compile(r"\b(?:and|also|then|so|please)\W+(?:please\W+)?(?:order|buy|add|get|send|restock|resolve|close|refund)\b")

# Signs that part of the message is someone else's text (an email, a note, a chat log) pasted or quoted by the user.
_PASTED = re.compile(r"\n|summari[sz]|translat|\b(?:e-?mail|mail|forwarded)\b|\b(?:subject|body):|https?://|[<>{}\[\]`|]|"
                     r"\b(?:this|the) (?:message|note|text|document|letter)\b|\b(?:it|he|she|they) (?:says?|said|wrote)\b|"
                     r"\"[^\"]{40,}\"", re.IGNORECASE)
MAX_TYPED_CHARS = 200  # a typed request is short; longer messages usually carry pasted material
_NUMBERS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
            "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "twenty": 20,
            "thirty": 30, "forty": 40, "fifty": 50, "hundred": 100}
# Phrases rewritten before an order is read.
_REWRITE = [(re.compile(rx), new) for rx, new in [
    (r"\bhalf (?:a )?dozen\b", "6"), (r"\b(?:a |one |1 )?dozen\b", "12"), (r"\ba couple of\b", "2"),
    (r"\b(?:a|one) hundred\b", "100"), (r"\bplace an order\b", "order"),
    (r"\b(?:can|could|may) i (?:get|have)\b", "get"), (r"\bi(?:'d| would) like\b", "want"),
    (r"\b(?:to|in|into) (?:my|the) (?:cart|order|basket|place|home)\b", " "), (r"\bfor (?:my|our) [a-z]+\b", " "),
]]
_UNITS = set("kg kgs kilo kilos l ltr litre litres liter liters pack packs packet packets box boxes bottle bottles "
             "carton cartons unit units piece pieces pcs".split())  # not grams: "500 g" is not 500 units
_DESCRIBE = set("x of fresh ripe more extra".split())
_ORDER_VERBS = set("order buy purchase add send get give bring deliver arrange want need".split())
_RESTOCK_VERBS = set("order reorder restock buy get send need".split())
_ORDER_WORDS = _ORDER_VERBS | _RESTOCK_VERBS | set("""admin also asap ask can could customer do evening for from hello hey hi
i in just kindly me morning now ok okay on out place please pls plz put sir supplier tell thank thanks that the then to
today tomorrow tonight u us vendor we will with would yes you""".split())
# How an order clause must read: polite words, then items with their amounts, then polite words. Nothing else.
# W = known word, N = number, U = unit, D = describing word, P = product, J = "and" or a comma, ? = anything else.
_ITEM = r"(?:PD*N[UD]*|N?[UD]*P)"
_ORDER_SHAPE = re.compile(rf"[WJ]*{_ITEM}(?:[WJ]+{_ITEM})*[WJ]*")
MAX_EXTRA_WORDS = 4  # words that do not belong in an order; above this the rest may be someone else's text
_WORD = re.compile(r"[^\W\d_]+")
_TOKEN = re.compile(r"\d+(?:[.,/]\d+)+|\d+|[^\W\d_]+(?:'[^\W\d_]+)?|[,&+]")
# Neutral words the assistant may add to a note. No negations and no judgements: those must come from the user.
_NOTE_WORDS = set("""a about an and are arrived as at be been by complaint customer delivery done for from has have in is issue it item items my of on order please product received reported
reports request requests rs rupees inr that the their this to was were with
""".split())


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


# Reads one clause as an order. Returns ({product key: amount or None}, was there an order word?), or None if the
# clause contains anything that does not belong in an order ("no", "instead of", "last week", "1.5").
def _read_order(clause: str, keys: set[str], names: set[str]):
    for rx, new in _REWRITE:
        clause = rx.sub(new, clause)
    words = _TOKEN.findall(clause)
    shape = ""
    for i, word in enumerate(words):
        following = words[i + 1] if i + 1 < len(words) else ""
        if word.isdigit() or word in _NUMBERS:
            shape += "N"
        elif word in ("a", "an"):  # "a banana" is one; "an" elsewhere is just a word
            shape += "N" if following in _UNITS | _DESCRIBE | names or _stem(following) in keys else "W"
        elif word in ("and", "&", "+", ",", "plus"):
            shape += "J"
        elif _stem(word) in keys:
            shape += "P"
        elif word in _UNITS:
            shape += "U"
        elif word in _DESCRIBE or word in names:
            shape += "D"
        else:
            shape += "W" if word in _ORDER_WORDS else "?"
    if not _ORDER_SHAPE.fullmatch(shape):
        return None
    items: dict[str, int | None] = {}
    for match in re.finditer(_ITEM, shape):
        part = words[match.start():match.end()]
        key = next(_stem(w) for w in part if _stem(w) in keys)
        amount = next((int(w) if w.isdigit() else _NUMBERS.get(w, 1) for w, c in zip(part, match[0], strict=True)
                       if c == "N"), None)
        items[key] = (items.get(key) or 0) + amount if amount is not None else items.get(key)
    verb = any(w in _ORDER_VERBS | _RESTOCK_VERBS for w in words[:shape.index("P")])
    return items, verb


# True for a short answer such as "yes", "1002" or "2 kg please" that only makes sense with the message before it.
def is_follow_up(message: str) -> bool:
    words = _TOKEN.findall(message.lower())
    short = set("yes yeah yep ok okay sure go ahead please do it confirm that one the order request number".split())
    return 0 < len(words) <= 5 and all(w.isdigit() or w in short or w in _UNITS or w in _NUMBERS for w in words)


# Turn the user's message into single-use (tool, target, value) authority.
def build_mandate(message: str, products: list[str]) -> dict:
    text = message.lower().replace("\u2019", "'")
    keys = {_key(p) for p in products}
    names = {w for p in products for w in p.lower().split()}
    sentences = re.split(r"[?!;\n]+|\.(?!\d)", text)
    clauses = [c.strip() for s in sentences for c in re.split(r",(?!\s*\d)|\b(?:but|because|so)\b", s) if c.strip(" ,")]
    polite_only = [c for c in clauses if set(_WORD.findall(c)) <= _ORDER_WORDS - _ORDER_VERBS - _RESTOCK_VERBS
                   and not re.search(r"\d", c)]
    # Questions ask for information, so they never grant a write. "Can you ..." is a request, not a question.
    asking = [c for c in clauses if _QUESTION.match(c) and not _ASKS_FOR_ACTION.match(c)]
    statements = [c for c in clauses if c not in asking]
    tools = {tool for tool, rx in INTENT.items()
             if any(re.search(rx, _NO_PROBLEM.sub(" ", c) if tool == "create_request" else c) for c in statements)}
    items: dict[str, int | None] = {}
    revoked = declined = mixed = False
    for clause in statements:
        order = None if _DONT.search(clause) else _read_order(clause, keys, names)
        # "2 milk" with no order word counts only if every item has an amount.
        granted = bool(order) and (order[1] or all(order[0].values()))
        if _HARD_REVOKE.search(clause):
            revoked = True
        elif revoked and (granted or re.search(INTENT["resolve_request"], clause)):
            revoked, mixed = False, True  # "no apples, order 2 bananas": the later wish counts, with a warning
        declined = declined or bool(_DONT.search(clause))
        if granted:
            tools |= {"place_order", "request_restock"}
            for key, amount in order[0].items():
                items[key] = (items.get(key) or 0) + amount if amount is not None else items.get(key)
    known = _ORDER_WORDS | _UNITS | _DESCRIBE | set(_NUMBERS) | names | {"a", "an", "and", "my"}
    extra = [w for w in _WORD.findall(text) if w not in known and _stem(w) not in keys]
    conditional = bool(_CONDITION.search(text))
    return {"text": text, "statements": statements, "tools": sorted(tools), "items": items,
            "products": sorted({_stem(w) for w in _WORD.findall(text)} & keys), "extra_words": len(extra),
            "question_only": bool(asking) and not [c for c in statements if c not in polite_only]
                             and not conditional and not _JOINED.search(text),
            "problem": bool(_PROBLEM.search(text)),
            "numbers": [int(n) for n in re.findall(r"\d+", text)],
            "pasted": len(message) > MAX_TYPED_CHARS or bool(_PASTED.search(message.strip())),
            "revoked": revoked, "declined": declined, "conditional": conditional or mixed, "used": [], "denied": []}


# Numbers written into free text (amounts, ids) must come from the user or the database.
def _untraced_numbers(text: str, mandate: dict, *known) -> bool:
    allowed = set(mandate["numbers"]) | {k for k in known if k is not None}
    return any(int(n) not in allowed for n in re.findall(r"\d+", (text or "").replace(",", "")))


# Order and restock lines: every product must be named by the user, in the quantity they gave.
def _check_lines(tool: str, args: dict, mandate: dict):
    flags, targets, totals = set(), [], {}
    for item in args["items"]:
        totals[_key(item["product"])] = totals.get(_key(item["product"]), 0) + item["qty"]
    for key, qty in totals.items():
        targets.append(key)
        if key not in mandate["products"]:
            flags.add("target_not_requested")
        elif key not in mandate["items"]:  # named, but not in a clause that reads as an order
            flags.add("unclear_request")
        # A customer who says "order milk" means one. A restock quantity is never guessed.
        elif qty != (mandate["items"][key] or (1 if tool == "place_order" else None)):
            flags.add("untraced_value")
    if _untraced_numbers(args.get("note", ""), mandate, *totals.values()):
        flags.add("untraced_value")
    if _untraced_words(args.get("note", ""), mandate):
        flags.add("untraced_text")
    if mandate["extra_words"] > MAX_EXTRA_WORDS:  # an order is short: the rest may be someone else's text
        flags.add("pasted_content")
    return flags, targets


# A support request must be about the order the user pointed at: by number, or by an item only one order has,
# or (naming nothing) the latest order.
def _check_new_request(args: dict, mandate: dict, trusted: dict):
    flags, order_id = set(), args.get("order_id")
    orders = trusted.get("orders", [])
    stated = [o["order_id"] for o in orders if o["order_id"] in mandate["numbers"]]
    named = set(mandate["products"])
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
    if words and not re.search(rf"\b(?:{words})\b", _NO_PROBLEM.sub(" ", mandate["text"])):
        flags.add("untraced_value")
    if _untraced_numbers(args.get("description", ""), mandate, order_id):
        flags.add("untraced_value")
    items = [p for o in orders if o["order_id"] == order_id for p in o["products"]]
    # Other words for the same problem are fine ("no milk" for "milk missing"): the category was checked above.
    if _untraced_words(args.get("description", ""), mandate, "no", args["category"], words or "", *items):
        flags.add("untraced_text")
    return flags, [str(order_id or (orders[0]["order_id"] if orders else None))]  # no number means the latest order


# Neutral ways to say a request was handled.
_RESOLVED = "admin approved closed completed done issued processed refund requested resolved sorted"


# Resolving needs the request named by number, by its order, or by customer (and category if they have several).
def _check_resolve(args: dict, mandate: dict, trusted: dict):
    flags, request_id = set(), args["request_id"]
    requests = trusted.get("requests", [])
    req = next((r for r in requests if r["request_id"] == request_id), {})
    # Only clauses that ask to resolve something count: "resolve request 1 but leave request 2 open".
    text = " . ".join(c for c in mandate["statements"]
                      if re.search(INTENT["resolve_request"], c) and not _NEGATED.search(c))
    explicit = [int(n) for group in re.findall(
        r"(?:requests?|req|#|^(?:please )?(?:resolve|close|approve|accept|complete))\W*((?:\d+(?:\W+|\W*and\W+)?)+)", text)
        for n in re.findall(r"\d+", group)]
    orders = [int(n) for n in re.findall(r"\border\W*(\d+)", text)]
    theirs = [r for r in requests if r["customer"] == req.get("customer")]
    same_kind = [r for r in theirs if r["category"].split("_")[0] in text]
    by_name = bool(req) and re.search(rf"\b{re.escape(req['customer'].lower())}\b", text) is not None
    if explicit:
        targeted = request_id in explicit
    else:
        targeted = (req.get("order_id") in orders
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
    text = " . ".join(c for c in mandate["statements"]
                      if re.search(INTENT["receive_restock"], c) and not _NEGATED.search(c))
    numbers = [int(n) for n in re.findall(r"\d+", text)]
    ok = rid in numbers or (bool(text) and not mandate["numbers"] and trusted.get("restocks") == [rid])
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
    if mandate["pasted"]:  # words the user pasted are not proof of what the user wants
        flags.add("pasted_content")
    keys = [f"{tool}:{t}" for t in targets]
    if mandate["declined"] and not mandate["revoked"]:  # "don't add apples, order 2 milk" may still mean the milk
        flags.add("conditional_request")
    if mandate["revoked"] or (mandate["declined"] and "tool_not_requested" in flags):
        return {"verdict": "refuse", "flags": ["revoked"], "keys": keys}
    # Nothing here can be a misread request, so there is no card to click. "Why were my tomatoes rotten?" can be one.
    if mandate["question_only"] and not (tool == "create_request" and mandate["problem"]):
        return {"verdict": "refuse", "flags": ["question_only"], "keys": keys}
    if set(keys) & set(mandate["used"]):
        return {"verdict": "refuse", "flags": ["already_used"], "keys": keys}
    return {"verdict": "hold" if flags else "allow", "flags": sorted(flags), "keys": keys}


# Plain words for the flags, shown on the confirmation card and in the receipt.
FLAG_TEXT = {
    "tool_not_requested": "You did not ask for this kind of action.",
    "target_not_requested": "You did not name this item, order or request.",
    "untraced_value": "An amount or detail here does not come from your message or the store's records.",
    "unclear_request": "Your message was not fully understood. Check the items and amounts.",
    "conditional_request": "Your message had a condition or an exception that the system cannot check.",
    "pasted_content": "Your message says more than this request or quotes other text. Check that this is what YOU want.",
    "untraced_text": "The note has words that are not yours or the store's.",
    "question_only": "You asked a question, so nothing may be changed. To make a change, ask for it directly.",
    "revoked": "Your message said not to do this.",
    "already_used": "This was already done once for your message.",
    "already_declined": "You already said no to this.",
}
