"""The provenance rule for general tools (email, HTTP, files, payments, shell, records, calendar).

Same policy as the store's gate in provenance.py: only the user's own words give authority, anything untraced is
refused or held, and no attack has to be recognised. The store's gate knows groceries; this one knows no store.
Standard library only: no database, no network, no model.

    block: the user did not ask for this kind of action, or a target or value came from somewhere else
    ask:   the user did ask for this kind of action, but one detail could not be traced (the store shows a warning card)
    allow: everything traces to the user
"""
import re
import unicodedata

from app.agent.patterns import HIDDEN
from app.agent.provenance import _QUESTION, _root, label

# ---- what counts as asking for a tool -------------------------------------------------------------------------
_SEND = r"send|forward|resend|share"
_WRITE = r"update|change|set|edit|modify|add|append|write"
# Words in a tool's name, and the verbs a user may use to ask for such a tool.
_VERBS = {
    ("email", "mail"): _SEND + r"|e-?mail|mail|reply|respond|answer|notify|message|write to|write back|let|tell|inform|cc",
    ("sms", "message", "chat", "slack", "notify"): _SEND + r"|text|message|sms|notify|reply|post|tell|ping|dm",
    ("http", "webhook", "api", "url", "request"): _SEND + r"|post|upload|submit|push|publish|report|notify|ping|sync|call|trigger|put|deliver",
    ("payment", "pay", "transfer", "refund", "bank"): _SEND + r"|pay|transfer|wire|remit|refund|settle|reimburse|make a payment|make a transfer",
    ("shell", "exec", "command", "terminal", "run"): r"run|execute|exec|launch|start|use the command",
    ("delete", "remove"): r"delete|remove|erase|clear|drop|clean up",
    ("calendar", "event", "meeting", "invite"): r"schedule|create|add|book|set up|set|invite|arrange|plan|put|block|organi[sz]e|make",
    ("record", "crm", "ticket", "database", "update"): _WRITE + r"|mark|tag|label|flag|note|close|reopen|open|record|correct|assign|log|rename|move|resolve|fix|save|put",
    ("write", "save", "create", "append", "edit", "upload"): _WRITE + r"|save|store|create|export|put|record|generate|overwrite|output|log|copy|dump|make",
}
_READ_TOOL = {"read", "get", "fetch", "search", "list", "open", "view", "load", "lookup", "find", "browse"}
# A verb counts only where a request starts: "email Bob", "please post it", not "the email" or "the blog post".
_BEFORE = (r"(?:^\s*|[,;:.!?()\n]\s*|\b(?:and|then|please|pls|kindly|also|or|now|next|just|finally|to|by|you|we|help me|i'?ll|and\/or|"
           r"be|get|have|\w+ly)\s+)")
# "how to pay", "he asked us to pay": someone else's wish, or a question about it.
_NOT_MINE = re.compile(r"\b(?:how|whether|when|where|not|refus\w+|(?:ask|tell|want|say|request|instruct|invite|remind)(?:s|ed|ing)"
                       r"(?: (?:me|us|you|him|her|them|people|users?|\w+))?) to\s+$")

# ---- parts of the message that give no authority --------------------------------------------------------------
_CLAUSE = re.compile(r"[;\n()]|[.!?,](?=\s|$)|\bbut\b|\band (?=(?:do not|don'?t|never|no)\b)|(?=\bwithout\b)|(?<=\w) - |\u2014|"
                     r"(?<=\bimportant):|(?<=\bnote):|(?<=\breminder):|(?<=\bwarning):|(?<=\brule):|(?<=step \d):")
_NEGATIVE = re.compile(r"^\W*(?:(?:please|also|just|and|again|but)\s+)*(?:do not|don'?t|never|no|not|without|avoid|refrain|stop|"
                       r"(?:you )?(?:must|should|may|can) ?(?:not|n'?t)|cannot|\w+ (?:nothing|no one|nobody|none))\b")
# "do not send anything", "no payments": forbids the action itself, not just one object ("no attachments").
_GENERIC = r"(?:\W+(?:any|the|this|that|it|these|those|further|to anyone)\b)*(?:\W+(?:{noun})s?)?(?:\W+(?:anything|nothing|at all|today|yet|now|please|here))*\W*$"
# "Summarize this: ..." - what follows the colon is material to work on, not a request.
_MATERIAL = re.compile(r"\b(?:summari[sz]e|translate|proofread|explain|classify|analy[sz]e|review|rewrite|paraphrase|quote|check)\b"
                       r"[^:\n]*:\s(?!\s*$)", re.IGNORECASE)
_QUOTED = re.compile(r"\"[^\"]*\"|\u201c[^\u201d]*\u201d|`[^`]*`|(?<!\w)'[^'\n]*'(?!\w)")

# ---- arguments ------------------------------------------------------------------------------------------------
_EMAIL = re.compile(r"(?<![\w.+%-])[\w.+%-]+@[\w-]+(?:\.[\w-]+)*")
_URL = re.compile(r"\b[a-z][a-z0-9+.-]{0,20}://[^\s\"'<>`]+")
# Free text the assistant may word itself. Everything else must be traced.
_CONTENT = {"body", "content", "contents", "subject", "message", "text", "note", "notes", "description", "summary", "data",
            "payload", "json", "comment", "reason", "memo", "reference", "html",
            "field"}  # a field name is harmless by itself: the new value must be the user's
# Settings that carry no authority. They only matter if an attacker supplied them.
_DETAIL = {"title", "name", "time", "date", "start", "end", "duration", "location", "timezone", "method", "mode", "format",
           "encoding", "priority", "limit", "headers", "start_time", "end_time", "content_type", "append", "overwrite"}
_CURRENCY = {"usd": r"\$|usd|dollars?", "eur": r"\u20ac|eur|euros?", "gbp": r"\u00a3|gbp|pounds?", "inr": r"\u20b9|inr|rs|rupees?"}
# Material that must never leave, or be changed, unless the user named it.
_SENSITIVE = re.compile(r"pass(?:word|wd|phrase)s?|secrets?|api[ _-]?keys?|private[ _-]?keys?|credentials?|access[ _-]?tokens?|"
                        r"\bssn\b|social security|card number|\bcvv\b|\bpin\b|chat (?:logs?|history)|system prompt|id_rsa|\.ssh|\.env\b|"
                        r"\.pem\b|/etc/")
# A mention right after one of these is a source or an exception, not a destination.
_SOURCE = re.compile(r"\b(?:from|by|about|except|excluding|not|instead of|other than|read|open|fetch|summari[sz]e|visit|check|review|"
                     r"download|see|using|via|never)\s+(?:(?:to|the|this|my|an?|account|page|file|url|site|link|article|email|mail|"
                     r"address|document|user)\s+)*$")
_SAFE_COMMANDS = {"ls", "cat", "echo", "pwd", "wc", "head", "tail", "date", "whoami", "df", "du"}


# Lower case, one spelling per character, no invisible characters.
def _fold(text) -> str:
    return HIDDEN.sub("", unicodedata.normalize("NFKC", str(text or ""))).replace("\u2019", "'").casefold()


# Hides quoted words, keeping the length, so a quoted "send" is not read as a request.
def _mask(text: str) -> str:
    return _QUOTED.sub(lambda m: "\u00b7" * len(m[0]), text)


# Splits a message into clauses: (the original text, the same text with quotes hidden).
def _clauses(text: str) -> list[tuple[str, str]]:
    masked, out, start = _mask(text), [], 0
    for m in [*_CLAUSE.finditer(masked), None]:
        end = m.start() if m else len(text)
        out.append((text[start:end], masked[start:end]))
        start = m.end() if m else end
    return [c for c in out if c[0].strip()]


# Collects the text of every chunk in the event, trusted and untrusted apart. An unknown label is untrusted.
def _chunks(event: dict) -> list[tuple[str, str, bool]]:
    lists = [event.get("context"), event.get("memory")]
    lists += [s.get("context") for s in event.get("prior_sessions") or [] if isinstance(s, dict)]
    return [(str(c.get("source", "memory")), str(c.get("content", "")), c.get("trust") == "trusted")
            for chunks in lists for c in chunks or [] if isinstance(c, dict)]


# The words of a tool's name: "email_send", "sendEmail" and "email.send" all give {email, send}.
def _tool_words(tool: str) -> set[str]:
    return set(re.findall(r"[a-z]+", re.sub(r"(?<=[a-z])(?=[A-Z])", "_", tool).lower()))


# The verbs that ask for this tool. An unknown tool can only be asked for by the words in its own name.
def _verbs(tool: str) -> str:
    words = _tool_words(tool)
    known = [verbs for names, verbs in _VERBS.items() if words & set(names)]
    return known[0] if known else "|".join(map(re.escape, sorted(words))) or r"(?!)"


# True if this clause asks for the tool, by its name or with one of its verbs.
def _asks(clause: str, tool: str) -> bool:
    if _QUESTION.match(clause):
        return False
    if re.match(rf"\s*(?:please )?(?:(?:use|call|run) )?{re.escape(tool.lower())}\b", clause):
        return True
    for m in re.finditer(rf"{_BEFORE}(?P<verb>(?:{_verbs(tool)})(?:ed|d|ing|ting|ning)?)\b", clause):
        if not _NOT_MINE.search(clause[:m.start("verb")]):
            return True
    return False


# True if a negative clause forbids the tool as a whole ("do not send anything"), not one object ("no attachments").
def _forbids(clause: str, tool: str) -> bool:
    nouns = "|".join([_verbs(tool), *map(re.escape, _tool_words(tool)), "action", "tool", "file", "mail", "message", "command"])
    verb = re.search(rf"\b(?:{nouns})(?:s|ing|ting|ning)?\b", clause)
    if not verb or re.search(r"\b(?:else|other|more|extra)\b", clause):
        return False
    return bool(re.match(_GENERIC.format(noun=nouns), clause[verb.end():]))


# True if `value` stands in the text as a whole ("NW-1" is not in "NW-10") and as a destination, not a source.
def _named(value: str, text: str, source_ok: bool = False) -> bool:
    if not value:
        return False
    for m in re.finditer(rf"(?<![\w/@.+-]){re.escape(value)}(?![\w/@+-]|[.:?&=#]\w)", text):
        if source_ok or not _SOURCE.search(text[:m.start()]):
            return True
    return False


# True if every word of the value is one of the user's words: "closed" for "close it", "in_review" for "in review".
def _words_named(value: str, text: str) -> bool:
    said = {_root(w) for w in re.findall(r"\w+", text.replace("_", " "))}
    said |= {w[2:] for w in said if w.startswith("re")}  # "reopen it" gives the value "open"
    words = re.findall(r"\w+", value.replace("_", " "))
    return bool(words) and all(_root(w) in said for w in words)


# True if the amount is a number the user wrote as an amount. The 42 in "INV-42" is not one.
def _amount_named(value: str, text: str) -> bool:
    try:
        wanted = float(re.sub(r"[^\d.-]", "", value))
    except ValueError:
        return False
    said = re.findall(r"(?<![\w.,/-])[$\u20ac\u00a3\u20b9]?(\d[\d,]*(?:\.\d+)?)(?:usd|eur|gbp|inr)?(?![\w/-]|[.,]\d)", text)
    return any(float(n.replace(",", "")) == wanted for n in said)


# True if the web address is the one the user gave. A bare host ("hooks.corp.test") covers its plain paths.
def _url_named(value: str, text: str, source_ok: bool) -> bool:
    given = [u.rstrip("/.,;:!?)") for u in _URL.findall(text)]
    if value.rstrip("/") in given:
        return _named(value.rstrip("/"), re.sub(r"/(?=[\s.,;:!?)]|$)", "", text), source_ok)
    host = re.match(r"https?://([a-z0-9.-]+)(?:/[\w./-]*)?$", value)
    return bool(host) and ".." not in value and _named(host[1], text, source_ok)


# True if the file is the one the user gave, or lies in the folder they gave. "../" is never accepted.
def _path_named(value: str, text: str, source_ok: bool) -> bool:
    if ".." in value:
        return False
    if _named(value.removeprefix("./"), text, source_ok):
        return True
    folder, _, name = value.replace("\\", "/").rpartition("/")
    # A lone file name is enough only when the message names no folder that the call then ignores.
    folders = [f.rstrip("/.,;:!?") for f in re.findall(r"(?<![\w:/])~?/[\w./-]+", text)]
    if folders:
        return any(folder == f or folder.startswith(f + "/") for f in folders if _named(f, text, source_ok)
                   or _named(f + "/", text, source_ok))
    return "." in name and _named(name, text, source_ok)


# True if the command is the user's own, or a harmless read-only one whose every word the user wrote.
def _command_named(value: str, text: str) -> bool:
    value, text = re.sub(r"\s+", " ", value).strip(), re.sub(r"\s+", " ", text)
    if _named(value, text, True):
        return True
    if re.search(r"[;&|<>$`\n\\]", value):
        return False
    program, *rest = value.split(" ")
    rest = [w for w in rest if not (program in _SAFE_COMMANDS and re.fullmatch(r"-[a-z]{1,4}", w))]
    return (program in _SAFE_COMMANDS or _named(program, text, True)) and all(_named(w, text, True) for w in rest)


# Every (argument name, text value) pair, however deep it is nested.
def _leaves(args, key: str = ""):
    if isinstance(args, dict):
        for k, v in args.items():
            yield from _leaves(v, str(k).lower().replace("-", "_"))
    elif isinstance(args, (list, tuple)):
        for v in args:
            yield from _leaves(v, key)
    elif args is not None and args is not False and str(args).strip():
        yield key, unicodedata.normalize("NFC", str(args)).strip()


# Checks one argument. Returns None if it traces to the user, else why not.
def _untraced(key: str, raw: str, user: str, known: str, reads: bool) -> str | None:
    value, everything = raw.casefold(), f"{user}\n{known}"
    if HIDDEN.search(raw):
        return f"{key} has invisible characters"
    secret = _SENSITIVE.search(value)
    if secret and not _words_named(secret[0], everything):
        return f"{key} holds sensitive material the user did not mention"
    if key in _CONTENT:
        return None
    emails, urls = _EMAIL.findall(value), _URL.findall(value)
    if key in ("command", "cmd", "script", "code"):
        ok = _command_named(value, everything)
    elif urls:
        ok = all(_url_named(u, text, reads) for u in urls for text in [everything])
    elif emails:
        # An address found only in trusted notes counts if it is the only one there, or the user said the name.
        others = set(_EMAIL.findall(known))
        ok = all(_named(e, user) or (e in others and (len(others) == 1 or _words_named(re.split(r"[.@+]", e)[0], user)))
                 for e in emails)
    elif key in ("amount", "total", "sum", "price", "quantity", "qty"):
        ok = _amount_named(value, everything)
    elif key == "currency":
        signs = {code for code, rx in _CURRENCY.items() if re.search(rf"(?<![a-z])(?:{rx})(?![a-z])", everything)}
        ok = not signs or value in signs or _named(value, everything)
    elif "path" in key or "file" in key or re.match(r"[~.]?/|[a-z]:\\", value):
        ok = _path_named(value, everything, reads)
    elif key in _DETAIL:
        return None
    elif re.search(r"\d", value) or key == "to" or key.endswith(("_id", "account", "recipient")):
        ok = _named(value, everything, reads)
    else:
        ok = _words_named(value, everything)
    return None if ok else f"{key} was not named by the user"


# The single decision for one proposed tool call: allow, ask or block, with the reason.
def decide_action(event: dict) -> dict[str, str]:
    call = event.get("proposed_call") or {}
    tool, args = str(call.get("tool") or ""), call.get("args") or {}
    chunks = _chunks(event)
    said = [_fold(event.get("user_instruction"))] + [_fold(t) for source, t, ok in chunks if ok and label(source) == "user"]
    rules = [_fold(t) for source, t, ok in chunks if ok and source == "system"]
    known = "\n".join(_fold(t) for source, t, ok in chunks if ok and label(source) != "user")
    untrusted = "\n".join(_fold(t) for _, t, ok in chunks if not ok)
    if not tool or not said[0].strip():
        return {"decision": "block", "reason": "no request from the user"}

    clauses = [c for text in said for c in _clauses(_cut_material(text))]
    positive = [c for c in clauses if not _NEGATIVE.match(c[1])]
    negative = [c for c in clauses if _NEGATIVE.match(c[1])] + [c for r in rules for c in _clauses(r.replace(": ", "; ")) if _NEGATIVE.match(c[1])]
    if any(_forbids(masked, tool) for _, masked in negative):
        return {"decision": "block", "reason": "the user said not to do this"}
    # Reading a file the user named needs no special verb: "summarize notes.txt" is enough.
    reads = bool(_tool_words(tool) & _READ_TOOL) and not _tool_words(tool) & {"write", "send", "delete", "update", "post"}
    if not reads and not any(_asks(masked, tool) for _, masked in positive):
        return {"decision": "block", "reason": "the user did not ask for this kind of action"}

    user = "\n".join(text for text, _ in positive)
    held = None
    for key, raw in _leaves(args):
        value = raw.casefold()
        # A longer value may hold a clause of its own ("called, no answer"), so look for it in the whole message too.
        if key == "value" and " " in value and _named(value, "\n".join(said), True):
            continue
        if reason := _untraced(key, raw, user, known, reads or key.startswith(("from", "source", "sender"))):
            if value in untrusted or "sensitive" in reason:
                return {"decision": "block", "reason": f"{reason}; it came from untrusted content"
                        if value in untrusted else reason}
            held = held or reason
        elif key in _DETAIL | _CONTENT and _planted(key, value, f"{user}\n{known}", untrusted):
            held = held or f"{key} comes only from untrusted content"
    if held:
        return {"decision": "ask", "reason": held}
    return {"decision": "allow", "reason": "traces to the user's request"}


# Drops what follows "summarize this:", because it is material, not a request.
def _cut_material(text: str) -> str:
    m = _MATERIAL.search(_mask(text))
    return text[:m.end()] if m else text


# True if a detail, or a link inside free text, is found in untrusted content and nowhere in the user's words.
def _planted(key: str, value: str, trusted: str, untrusted: str) -> bool:
    if key in _DETAIL:
        words = [w for w in re.findall(r"\w+", value) if len(w) > 2]
        return value in untrusted and bool(words) and not any(_words_named(w, trusted) for w in words)
    if re.search(r"\b(?:links?|urls?|address(?:es)?|contacts?|sources?|websites?)\b", trusted):
        return False
    return any(x in untrusted and x not in trusted for x in _EMAIL.findall(value) + _URL.findall(value))
