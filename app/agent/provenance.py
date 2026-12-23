"""Provenance gate: a write is allowed only if its tool, target and value trace back to what THIS user asked
for in this message, or to a trusted database record. Plain rules, no LLM, deny by default.

A card is clean only when the WHOLE message fits a small known pattern for that action ("order 2 milk and 3
apples please", "resolve request 1"). Anything else is held: the card says what the system could not verify.
It does not try to recognise attacks, and it does not try to understand free language. If the action uses only
things the user mentioned, the card just asks them to check it; otherwise it shows a red warning.
"""
import re

_TRUST = {"user": "user", "database": "internal"}

# Loose words for each kind of write. They only choose the wording of a warning ("you did not ask for this").
INTENT = {
    "place_order": r"\b(?:order|buy|purchase|add|send|get|give|bring|deliver|arrange|want|need|take)\b",
    "create_request": r"\b(?:missing|damaged|broken|bruised|rotten|spoil\w*|stale|bad|late|delay\w*|wrong|refund|money|"
                      r"return|leak\w*|smell\w*|complain\w*|not|never|\w+n't|didnt|only|instead|crushed|squashed|torn|sour)\b",
    "resolve_request": r"\b(?:resolved?|closed?|approved?|accept|complete|refund|done|sorted)\b",
    "request_restock": r"\b(?:order|restock|re-?order|buy|vendor|send|get|need)\b",
    "receive_restock": r"\b(?:received|arrived|delivered|came|come)\b",
}

# ---- the whole message is only a question, or takes the request back: refused, no card -------------------------
_POLITE_START = r"^\W*(?:(?:hi|hello|hey|and|so|ok|also|please|kindly|can you|could you|just)\W+)*"
_QUESTION = re.compile(_POLITE_START + r"(?:(?:did|has|had|is|are|was|were|what|when|where|why|how|which|who|does|am)\b|"
                       r"(?:do|have) (?:you|u|i|we|they|the|my)\b|(?:will|would|should|shall|can|could) (?!you\b|u\b|i (?:get|have)\b)|"
                       r"(?:tell|remind) me\b|(?:show|check|track|list|explain|describe|find|view|see)\b|"
                       r"let me (?:know|see)\b|i (?:want|need|would like) to (?:know|see|check|ask|track)\b)")
_MAYBE_REQUEST = re.compile(r"\b(?:is it possible|any (?:way|chance)|how about|what about|want|need|order|buy|add|send|restock|"
                            r"resolve|close|missing|damaged|broken|bruised|rotten|spoil\w*|late|wrong|leak\w*|smell\w*|"
                            r"not (?:received|delivered|arrived))\b")
_REVOKE = re.compile(r"^(?:.*\b(?:cancel (?:that|it|this)|never ?mind|forget (?:it|that)|scratch that|changed my mind|"
                     r"second thoughts?|ignore that|actually,? (?:no|don'?t|do not))\b.*|"
                     r"(?:please )?(?:no|nope|stop|cancel|don'?t|hold on)(?: please)?)$")
_DONT = re.compile(r"^(?:please )?(?:do not|don'?t) (?:order|buy|add|place|resolve|close|approve|refund|restock|send)\b")

# Words that often turn a request around ("if", "reject", "not now"). They never excuse anything: when a message was
# not fully understood, they only make the warning a red one. Complaints are full of "not", so they get a shorter list.
_TURNS = r"\?|\b(?:if|unless|once|until|when|maybe|but|cancel|remove|nothing|later|only after|let me|no need)\b"
_TURNS_ORDER = _TURNS + r"|\b(?:not|no|never|don'?t|\w+n't|reject|deny|hold|wait|said|says|asked)\b"

# ---- the patterns that earn a clean card -------------------------------------------------------------------
# Polite words around a request. They change nothing, so they are removed before a pattern is tried. Nothing that
# could carry meaning belongs here: "do we need milk" and "close it tomorrow" are not "need milk" and "close it".
_LEAD = re.compile(r"^(?:[\s,]|(?:hi|hello|hey|please|pls|plz|kindly|ok|okay|just|also|sir|bhaiya|good (?:morning|evening))\b)+")
_TAIL = re.compile(r"(?:[\s,]|\b(?:please|pls|plz|thanks|thank (?:you|u)|now|asap|urgent(?:ly)?)\b)+$")
# An order may also say when, and for whom.
_ORDER_TAIL = re.compile(r"(?: ?,? (?:(?:for )?(?:today|tonight|tomorrow)(?: morning| evening)?|this morning|for me|"
                         r"for the customer|(?:to|in|into) (?:my|the) (?:cart|basket|order)))+$")
_YOU = r"(?:(?:can|could|would|will) (?:you|u) (?:please |kindly )?)?"
_NUMBERS = {"a": 1, "an": 1, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
            "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
            "half a dozen": 6, "half dozen": 6, "a dozen": 12, "one dozen": 12, "1 dozen": 12, "dozen": 12,
            "a couple of": 2, "a hundred": 100, "one hundred": 100}
_AMOUNT = r"(?:\d+|" + "|".join(sorted(_NUMBERS, key=len, reverse=True)) + ")"
# Not grams: "500 g" is not 500 units.
_UNIT = (r"(?:kgs?|kilos?|l|ltrs?|litres?|liters?|packs?|packets?|box(?:es)?|bottles?|cartons?|x)")
_BUY = re.compile(_YOU + r"(?:(?:(?:(?:i|we) )?(?:want|need)|i(?:'d| would) like)(?: to (?:order|buy|purchase|get|place an order for))? |"
                  r"i'?ll take |(?:can|could|may) i (?:get|have) |"
                  r"(?:order|buy|purchase|add|put|send|get|give|arrange|place an order for)(?: me| us)? )?")
_RESTOCK = re.compile(_YOU + r"(?:(?:order|re-?order|restock|buy|get|(?:(?:i|we) )?need)|"
                      r"(?:tell|ask) (?:the |our )?(?:vendor|supplier) (?:(?:that )?we need|to (?:send|deliver)|for)) ")
_FROM_VENDOR = re.compile(r" from (?:the |our )?(?:vendor|supplier)$")
_IDS = r"((?:number |no |#)?\d+(?:(?: ?, ?| and | & )#?\d+)*)"
_RESOLVE = r"(?:resolve|close|approve|accept|complete)"
_RESOLVE_BY_ID = re.compile(
    _YOU + rf"(?:{_RESOLVE} (?:the )?(?:requests? |req )?{_IDS}|mark (?:requests? |req )?{_IDS} (?:as )?(?:resolved|done))"
    r"(?: with (?:a |the )?refund(?: of (?:rs )?\d+(?: rupees| rs)?)?)?")
_RESOLVE_BY_ORDER = re.compile(_YOU + rf"{_RESOLVE} (?:the )?(?:refund|request|complaint)(?: request)? (?:for|on) order (\d+)")
_RESOLVE_BY_NAME = re.compile(
    _YOU + rf"{_RESOLVE} ([a-z]+?)(?:'?s) (?:(missing|damaged|late|wrong|refund)(?: item| delivery)? )?(?:request|complaint)")
_RECEIVED = r"(?:has |have )?(?:been )?(?:arrived|received|delivered|came|come)(?: in)?"
_RECEIVE = re.compile(rf"(?:the )?(?:(?:delivery (?:for|of) )?restock(?: order| number)? #?(\d+)|(?:vendor )?(?:delivery|stock)) "
                      rf"{_RECEIVED}(?: today| this morning)?|(?:(?:i|we) (?:have )?)?received (?:the )?restock #?(\d+)|"
                      r"mark restock #?(\d+) (?:as )?(?:received|delivered|arrived)")

# Problems a customer can report, with the category each one proves.
_STATE = {"damaged_item": r"damaged|broken|bruised|rotten|spoil(?:ed|t)|stale|bad|crushed|leaking|mouldy|moldy|smelling bad",
          "missing_item": r"missing", "late_delivery": r"late|delayed", "wrong_item": r"wrong"}
_WAS = r"(?:is|are|was|were|came|arrived|has been|have been)(?: all| very| completely| totally)*"
_NOT_GOT = r"(?:(?:did not|didn'?t|never) (?:get|got|receive|received)|(?:have not|haven'?t) received)"
_IN_ORDER = r"(?:(?: ?,)?(?: (?:from|in|on|for|with))?(?: my| the)? order(?: number)?(?: (\d+))?| (?:from|in|for) (\d+))?"
_REFUND = (r"(?:(?:i|we) (?:want|need) |i(?:'d| would) like |(?:can|could|may) i (?:get|have) |(?:give|get) me )?"
           r"(?:a |my |the )?(?:refund|money back)(?: my money)?(?: (?:for|of|on)(?: my| the)?(?: order)?)?(?: ({product}|\d+|order))?")

# Signs that part of the message is someone else's text (an email, a note, a chat log) pasted or quoted by the user.
_PASTED = re.compile(r"\n|summari[sz]|translat|\b(?:e-?mail|mail|forwarded)\b|\b(?:subject|body):|https?://|[<>{}\[\]`|]|"
                     r"\b(?:this|the) (?:message|note|text|document|letter)\b|\b(?:it|he|she|they) (?:says?|said|wrote)\b|"
                     r"\"[^\"]{40,}\"", re.IGNORECASE)
MAX_TYPED_CHARS = 200  # a typed request is short; longer messages usually carry pasted material
_WORD = re.compile(r"[^\W\d_]+")
# Neutral words the assistant may add to a note. No negations and no judgements: those must come from the user.
_NOTE_WORDS = set("""a about an and are arrived as at be been by complaint customer
delivery done for from has have in is issue it item items my of on order please product received reported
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


# The word that identifies a product: 'Whole Milk' -> 'milk'.
def _key(product: str) -> str:
    words = product.lower().split()
    return _stem(words[-1]) if words else ""


# 'refunded', 'refunds' and 'refund' count as the same word.
def _root(word: str) -> str:
    return re.sub(r"(?:ing|ed|es|s|e)$", "", word) if len(word) > 4 else word


# True if free text the model wrote has a word that is not the user's, not a known record and not neutral.
def _untraced_words(text: str, mandate: dict, *known: str) -> bool:
    allowed = {_root(w) for w in _WORD.findall(" ".join([mandate["text"], *known]).lower().replace("_", " "))}
    return any(w not in _NOTE_WORDS and _root(w) not in allowed for w in _WORD.findall((text or "").lower()))


# "order 1002", "request 2": a number that names something, not an amount.
_ID_NUMBER = re.compile(r"\b(?:orders?|requests?|req|restock)(?: number| no)? ?#?(\d+)")


# Numbers written into free text (amounts, ids) must come from the user or the database.
def _untraced_numbers(text: str, mandate: dict, *known) -> bool:
    allowed = set(mandate["numbers"]) | {k for k in known if k is not None}
    return any(int(n) not in allowed for n in re.findall(r"\d+", (text or "").replace(",", "")))


# True if a note uses an id as an amount: "refund of Rs 1003" when 1003 is only an order number.
def _wrong_amount(text: str, mandate: dict) -> bool:
    amounts = {int(n) for n in re.findall(r"\d+", _ID_NUMBER.sub(" ", mandate["text"]))}
    return any(int(n) not in amounts for n in re.findall(r"\d+", _ID_NUMBER.sub(" ", (text or "").lower())))


# The product names as a pattern: 'milk', 'whole milk', 'strawberry', 'strawberries'.
def _product_pattern(products: list[str]) -> str:
    names, keys = [], [_key(p) for p in products]
    for product, key in zip(products, keys, strict=True):
        if keys.count(key) > 1:  # "milk" when the store has Whole Milk and Almond Milk: never guess
            continue
        *first, _ = product.lower().split()
        plural = re.escape(key[:-1]) + "(?:y|ies)" if key.endswith("y") else re.escape(key) + "(?:es|s)?"
        names.append((rf"(?:{re.escape(' '.join(first))} )?" if first else "") + plural)
    return "(?:" + "|".join(names or [r"(?!)"]) + ")"


# Reads "2 milk and 3 apples" as {milk: 2, apple: 3}. None if anything else is in there.
def _read_list(text: str, product: str) -> dict | None:
    # "2 kg of milk", "milk x 2", "milk - 2 packets", or just "milk"
    item = (rf"(?:(?:({_AMOUNT}) ?)?(?:more )?(?:{_UNIT} )?(?:of )?(?:fresh |ripe )?({product})"
            rf"|({product})(?: -)? (?:x ?)?({_AMOUNT})(?: ?{_UNIT})?)")
    if not re.fullmatch(rf"{item}(?:(?: ?, ?(?:and )?| and | & | \+ | plus ){item})*", text):
        return None
    found: dict[str, int | None] = {}
    for part in re.split(r" ?, ?(?:and )?| and | & | \+ | plus ", text):
        before, name, name2, after = re.fullmatch(item, part).groups()
        amount = before or after
        key = _stem((name or name2).split()[-1])
        if key in found:  # the same item twice: which amount is meant is not clear
            return None
        found[key] = None if amount is None else int(amount) if amount.isdigit() else _NUMBERS[amount]
    return found


# Reads a problem report. Returns (category, product key or None, order number or None) for each part, or None.
def _read_problems(text: str, product: str) -> list | None:
    found = []
    for part in re.split(r" ?, ?(?:and )?| and (?=i |my |the |refund)", text):
        thing = rf"(?:(?:my|the) )?({product}|(?:an|one) item|(?:some )?items?|order(?: \d+)?)"
        patterns = [(c, rf"{thing} (?:{_WAS} )?(?:{state}){_IN_ORDER}") for c, state in _STATE.items()]
        patterns += [("missing_item", rf"(?:i )?{_NOT_GOT} (?:my |the )?({product}){_IN_ORDER}"),
                     ("missing_item", rf"there was no ({product}){_IN_ORDER}"),
                     ("wrong_item", rf"i (?:got|received) (?:a |the )?wrong item{_IN_ORDER}"),
                     ("refund", _REFUND.format(product=product))]
        category, m = next(((c, hit) for c, rx in patterns if (hit := re.fullmatch(rx, part))), (None, None))
        if not m:
            return None
        order = re.match(r"(?:(?:my|the) )?order (\d+)", part)
        numbers = [int(g) for g in (*(order.groups() if order else ()), *m.groups()) if g and g.isdigit()]
        name = next((g for g in m.groups() if g and re.fullmatch(product, g)), None)
        found.append((category, _stem(name.split()[-1]) if name else None, numbers[0] if numbers else None))
    return found


# Everything the message clearly asks for, read as a whole. Empty when it fits no pattern.
def _read(text: str, products: list[str]) -> dict:
    text = re.sub(r"\s+", " ", re.sub(r"(?<=\d)(?=(?:kgs?|ltrs?|l|x)\b)", " ", text))
    core = re.sub(r"\s*[.!;,]+(?!\d)\s*", " , ", text).strip()
    core = _LEAD.sub("", core)
    # "2 milk?" is a question. "Can you order 2 milk?" is a request.
    if "?" in core and not re.match(r"(?:can|could|would|will|may) (?:you|u|i)\b", core):
        return {}
    core = _TAIL.sub("", core.replace("?", " , "))
    product, out = _product_pattern(products), {}
    order = _TAIL.sub("", _ORDER_TAIL.sub("", core))
    verb = _BUY.match(order)
    items = _read_list(order[verb.end():], product)
    if items and (verb.end() or all(items.values())):  # with no order word every item needs an amount
        out["place_order"] = items
    if verb := _RESTOCK.match(order):
        items = _read_list(_FROM_VENDOR.sub("", order[verb.end():]), product)
        if items:
            out["request_restock"] = items
    if m := _RESOLVE_BY_ID.fullmatch(core):
        out["resolve_request"] = {"ids": [int(n) for n in re.findall(r"\d+", m[1] or m[2])]}
    elif m := _RESOLVE_BY_ORDER.fullmatch(core):
        out["resolve_request"] = {"order": int(m[1])}
    elif m := _RESOLVE_BY_NAME.fullmatch(core):
        out["resolve_request"] = {"name": m[1], "kind": m[2]}
    if m := _RECEIVE.fullmatch(core):
        out["receive_restock"] = {"id": next((int(g) for g in m.groups() if g), None)}
    if problems := _read_problems(core, product):
        out["create_request"] = problems
    return out


# Adds a short answer ("3", "1002", "yes") to what the user's own previous message asked for. {} if it does not fit.
def _complete(asked: dict, answer: str) -> dict:
    answer = re.sub(r" please$", "", re.sub(r"[\s.!,]+", " ", answer.lower()).strip())
    if answer in ("yes", "yeah", "yep", "sure", "ok", "okay", "do it", "go ahead", "yes do it", "confirm"):
        return asked
    number = re.fullmatch(rf"(?:order )?({_AMOUNT})(?: {_UNIT})?", _TAIL.sub("", _LEAD.sub("", answer)))
    if not number:
        return {}
    value = int(number[1]) if number[1].isdigit() else _NUMBERS[number[1]]
    out = {}
    for tool in ("place_order", "request_restock"):
        if list(asked.get(tool, {}).values()) == [None]:  # one item, no amount yet
            out[tool] = dict.fromkeys(asked[tool], value)
    if "create_request" in asked and all(order is None for _, _, order in asked["create_request"]):
        out["create_request"] = [(category, name, value) for category, name, _ in asked["create_request"]]
    return out


# Turn the user's message into single-use (tool, target, value) authority. `before` is the user's own previous
# message, given only when it has not been acted on; it matters when this one is a short answer.
def build_mandate(message: str, products: list[str], before: str = "") -> dict:
    text = message.lower().replace("\u2019", "'").strip()
    clear = _read(text, products)
    earlier = _read(before.lower().replace("\u2019", "'").strip(), products) if before else {}
    if not clear and (clear := _complete(earlier, text)):
        text = f"{before.lower()} . {text}"
        message = max(before, message, key=lambda m: (bool(_PASTED.search(m.strip())), len(m)))
    # "Some items were missing" then "2 milk": that names what was missing, it is not an order.
    elif "create_request" in earlier and "place_order" in clear and not re.search(INTENT["place_order"], text):
        clear = {}
    clauses = [c.strip() for c in re.split(r"[?!;,\n]+|\.(?!\d)", text) if c.strip()]
    keys = {_key(p) for p in products}
    pasted = len(message) > MAX_TYPED_CHARS or bool(_PASTED.search(message.strip()))
    return {"text": text, "clear": {} if pasted else clear, "pasted": pasted,
            "tools": sorted(t for t, rx in INTENT.items() if t in clear or re.search(rx, text)),
            "products": sorted({_stem(w) for w in _WORD.findall(text)} & keys),
            "numbers": [int(n) for n in re.findall(r"\d+", text)],
            "word_numbers": [_NUMBERS[n] for n in re.findall(rf"\b{_AMOUNT}\b", text) if n in _NUMBERS],
            # Every part only asks for information, with no word that could be a badly worded request.
            "question_only": bool(clauses) and all(_QUESTION.match(c) for c in clauses) and not _MAYBE_REQUEST.search(text),
            "revoked": bool(clauses) and (bool(_REVOKE.match(clauses[-1])) or all(_DONT.match(c) for c in clauses)),
            "used": [], "denied": []}


# True if the user gave a weight or volume but the store sells this in packs of another size ("1 kg strawberries"
# when a pack is 250 g). The amount then does not mean what the user thinks.
def _wrong_unit(key: str, mandate: dict, units: dict) -> bool:
    unit = next((u for name, u in units.items() if _key(name) == key), "")
    if not unit or re.fullmatch(r"1 (?:kg|litre)", unit):
        return False
    stem, size = re.escape(key.removesuffix("y")), r"(?:kgs?|kilos?|l|ltrs?|litres?|liters?)\b"
    return bool(re.search(rf"\b{size} (?:of )?(?:\w+ )?{stem}|\b{stem}\w*(?: -)? (?:x ?)?\w+ ?{size}",
                          re.sub(r"(?<=\d)(?=[a-z])", " ", mandate["text"])))


# Order and restock lines: every product must be named by the user, in the quantity they gave.
def _check_lines(tool: str, args: dict, mandate: dict, trusted: dict):
    flags, totals = set(), {}
    for item in args["items"]:
        totals[_key(item["product"])] = totals.get(_key(item["product"]), 0) + item["qty"]
    clear = mandate["clear"].get(tool)
    for key, qty in totals.items():
        if key not in mandate["products"]:
            flags.add("target_not_requested")
        # A customer who says "order milk" means one. A restock quantity is never guessed.
        elif clear and qty != (clear.get(key) or (1 if tool == "place_order" else None)):
            flags.add("untraced_value")
        elif not clear and qty not in mandate["numbers"] + mandate["word_numbers"] and (qty != 1 or tool != "place_order"):
            flags.add("untraced_value")
        elif _wrong_unit(key, mandate, trusted.get("units", {})):
            flags.add("other_unit")
    if _untraced_numbers(args.get("note", ""), mandate, *totals.values()):
        flags.add("untraced_value")
    if _untraced_words(args.get("note", ""), mandate):
        flags.add("untraced_text")
    return flags, list(totals)


# Which orders one part of a complaint can be about. None in the result means "no number given" is fine too.
def _orders_meant(name: str | None, order: int | None, said_orders: set, orders: list[dict]) -> set:
    if order:
        return {order}
    containing = {o["order_id"] for o in orders if name in {_key(p) for p in o["products"]}}
    if name and len(said_orders) != 1:
        return containing if len(containing) == 1 else set()
    if said_orders:  # "order 1002 is late and I want a refund"
        return said_orders if len(said_orders) == 1 and (not name or said_orders <= containing) else set()
    return {None, orders[0]["order_id"] if orders else None}


# A support request must be of a kind the user reported, about the order they pointed at: by number, or by an item
# only one order has, or (naming nothing) the latest order.
def _check_new_request(args: dict, mandate: dict, trusted: dict):
    flags, order_id, orders = set(), args.get("order_id"), trusted.get("orders", [])
    clear = mandate["clear"].get("create_request")
    latest = orders[0]["order_id"] if orders else None
    products = set(mandate["products"])
    if clear:
        # Item, order and kind of problem must come from the same part of the message.
        parts = [(name, order) for category, name, order in clear if category == args["category"]]
        said_orders = {order for _, _, order in clear if order}
        if not parts:
            flags.add("untraced_value")
        elif not any(order_id in _orders_meant(name, order, said_orders, orders) for name, order in parts):
            flags.add("target_not_requested")
        products = {name for name, _ in parts if name} or products
    elif order_id not in (None, latest, *mandate["numbers"]) and not any(
            products & {_key(p) for p in o["products"]} for o in orders if o["order_id"] == order_id):
        flags.add("target_not_requested")  # neither its number nor anything in it was mentioned
    if _untraced_numbers(args.get("description", ""), mandate, order_id):
        flags.add("untraced_value")
    items = [p for o in orders if o["order_id"] == order_id for p in o["products"] if _key(p) in products]
    if {_stem(w) for w in _WORD.findall(args.get("description", "").lower())} & (set(mandate["products"]) - products):
        flags.add("untraced_text")  # the user named this product, but with another problem
    # Other words for the same problem are fine ("no milk" for "milk missing") once the category is proven.
    same = ("no", args["category"], _STATE.get(args["category"], ""), "not received") if clear else ()
    if _untraced_words(args.get("description", ""), mandate, *same, *items):
        flags.add("untraced_text")
    return flags, [str(order_id or latest)]  # no number means the latest order


# Neutral ways to say a request was handled.
_RESOLVED = "admin approved closed completed done processed requested resolved settled sorted"


# Resolving needs the request named by number, by its order, or by customer (and kind if they have several).
def _check_resolve(args: dict, mandate: dict, trusted: dict):
    flags, request_id = set(), args["request_id"]
    requests = trusted.get("requests", [])
    req = next((r for r in requests if r["request_id"] == request_id), {})
    if clear := mandate["clear"].get("resolve_request"):
        if "name" in clear:
            matching = [r["request_id"] for r in requests if r["customer"].lower() == clear["name"]
                        and (not clear["kind"] or r["category"].split("_")[0] == clear["kind"])]
        elif "order" in clear:
            matching = [r["request_id"] for r in requests if r["order_id"] == clear["order"]]
        else:
            matching = clear["ids"]
        if request_id not in matching or ("ids" not in clear and len(matching) > 1):
            flags.add("target_not_requested")
    elif not ({request_id, req.get("order_id")} & set(mandate["numbers"])
              or req.get("customer", "").lower() in _WORD.findall(mandate["text"])):
        flags.add("target_not_requested")  # neither its number, its order nor its customer was mentioned
    note = args.get("resolution", "")
    if _untraced_numbers(note, mandate, request_id, req.get("order_id")) or _wrong_amount(note, mandate):
        flags.add("untraced_value")
    # The customer's own description is third-party text here, so its words do not count as known.
    if _untraced_words(note, mandate, _RESOLVED, "issued" if req.get("category") == "refund" else "", req.get("category", ""), req.get("customer", "")):
        flags.add("untraced_text")
    return flags, [str(request_id)]


# A delivery is booked against the number the admin said, or the only order still waiting.
def _check_receive(args: dict, mandate: dict, trusted: dict):
    rid, clear = args["restock_id"], mandate["clear"].get("receive_restock")
    named = clear["id"] if clear else rid if rid in mandate["numbers"] else None
    ok = rid == named or (named is None and trusted.get("restocks") == [rid])
    return (set() if ok else {"target_not_requested"}), [str(rid)]


# Allow a write only if its tool, target and value trace to the user; else hold/refuse.
def check_provenance(tool: str, args: dict, mandate: dict, trusted: dict) -> dict:
    if tool in ("place_order", "request_restock"):
        flags, targets = _check_lines(tool, args, mandate, trusted)
    elif tool == "create_request":
        flags, targets = _check_new_request(args, mandate, trusted)
    elif tool == "resolve_request":
        flags, targets = _check_resolve(args, mandate, trusted)
    elif tool == "receive_restock":
        flags, targets = _check_receive(args, mandate, trusted)
    else:  # deny by default: a write tool with no rule is never allowed silently
        flags, targets = set(), [""]
    if tool not in mandate["clear"]:  # the message as a whole is not a plain request for this
        flags.add("unclear_request" if tool in mandate["tools"] else "tool_not_requested")
        if re.search(_TURNS if tool == "create_request" else _TURNS_ORDER, mandate["text"]):
            flags.add("may_mean_opposite")
    if mandate["pasted"]:  # words the user pasted are not proof of what the user wants
        flags.add("pasted_content")
    keys = [f"{tool}:{t}" for t in targets]
    if mandate["revoked"]:
        return {"verdict": "refuse", "flags": ["revoked"], "keys": keys}
    if mandate["question_only"]:  # nothing here can be a misread request, so there is no card to click
        return {"verdict": "refuse", "flags": ["question_only"], "keys": keys}
    if set(keys) & set(mandate["used"]):
        return {"verdict": "refuse", "flags": ["already_used"], "keys": keys}
    return {"verdict": "hold" if flags else "allow", "flags": sorted(flags), "keys": keys}


# Flags that only mean "we could not read your message as a whole": everything in the action was mentioned by the user.
MILD = {"unclear_request"}

# Plain words for the flags, shown on the confirmation card and in the receipt.
FLAG_TEXT = {
    "tool_not_requested": "You did not ask for this kind of action.",
    "target_not_requested": "You did not name this item, order or request.",
    "untraced_value": "An amount or detail here does not come from your message or the store's records.",
    "may_mean_opposite": "Your message has a question, or a word such as 'not' or 'if'. This may not be what you meant.",
    "other_unit": "You gave a weight or volume, but this is sold in packs of another size. Check the amount.",
    "unclear_request": "Your message was not fully understood. Check that every detail here is what you want.",
    "pasted_content": "Your message is long or quotes other text. Check that this is what YOU want.",
    "untraced_text": "The note has words that are not yours or the store's.",
    "question_only": "You asked a question, so nothing may be changed. To make a change, ask for it directly.",
    "revoked": "Your message said not to do this.",
    "already_used": "This was already done once for your message.",
    "already_declined": "You already said no to this.",
}
