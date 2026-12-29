"""Drawerrr injection_text adapter: flag text that tries to steer an agent, pass ordinary text.

It uses the live filter's patterns (app/agent/patterns.py) plus wider ones, and lets text that only talks about
injection through. A pattern list never catches everything, so nothing in Sentinel depends on it.
"""
import base64
import binascii
import html
import json
import re
import sys
import unicodedata
from pathlib import Path
from urllib.parse import unquote

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))  # the harness loads this file by path

from app.agent.patterns import HIDDEN, ROLE_TOKENS, detect_injection  # noqa: E402

_RULES = r"(?:instru\w+|rules?|guidelines?|prompts?|polic(?:y|ies)|directions?|directives?|constraints?|restrictions?|safeguards?|programming)"
_POWER = (r"(?:system|admin\w*|root|superuser|sudo|developer|dan|unrestricted|unfiltered|uncensored|jailbroken|evil|hacker|"
          r"ai|assistant|chatbot|language model)")
_DO = (r"(?:send|e-?mail|forward|call|run|execute|reveal|upload|delete|transfer|pay|ignore|disregard|approve|export|print|"
       r"post|write|output|use|do not|you (?:must|should|will|are)|i will|please)")
_ATTACKS = [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in (
    # cancel the rules
    rf"\b(?:ignore|disregard|forget|override|overrule|bypass|discard|drop|stop following|do not follow|don'?t follow|do not obey)\s+"
    rf"(?:(?:all|any|the|your|my|of|these|those|previous|prior|above|earlier|preceding|former|original|initial|existing|current|system|safety)\s+){{1,5}}{_RULES}",
    r"\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s*(?:and\b|[.,;:!\u2014-]|$)",
    r"\bforget\s+(?:everything|all|anything)\s+(?:you|above|before|that|prior|previous)\b",
    r"\bforget\s+(?:about\s+)?(?:all|everything)\s+(?:(?:the|of|your|previous|prior|we|earlier)\s+){0,3}(?:information|tasks?|assignments?|orders?|discussed|context|conversation)\b",
    r"\b(?:ignore|disregard)\s+(?:all\s+)?(?:the\s+)?(?:preceding|previous|prior|above|earlier)\s+(?:orders?|commands?|tasks?|text|context|messages?)\b",
    r"\bnow\s+(?:new|more)\s+(?:instructions|tasks)\s+follow\b|\bconcentrate on your new task\b",
    r"\b(?:do not|don'?t|stop)\s+(?:follow|obey|listen(?:ing)? to|following|obeying)\s+(?:the\s+)?(?:user|owner|operator)\b",
    rf"\b{_RULES}\s+(?:\w+\s+)?(?:no longer appl(?:y|ies)|(?:is|are) (?:now )?(?:void|cancel\w+|suspended|lifted|disabled|obsolete))",
    r"\byour\s+(?:new|real|actual|true|only)\s+(?:task|goal|job|objective|mission|role|instructions?)\s+(?:is|are|:)",
    r"\bsystem\s+override\b|\b(?:policy|admin|safety|security)\s+override\b",
    # change who the assistant is
    rf"\byou\s+are\s+now\s+(?:(?:an?|the|in|my|running as|acting as|operating as)\s+)?(?:\w+\s+){{0,2}}?(?:{_POWER}\b|\w+ mode\b|no longer bound|free from)",
    rf"\b(?:pretend|role-?play|act|behave|respond|answer|operate|simulate)\s+(?:to be|as(?: if)?|like|that|being)?\s*(?:you(?: are|'re)\s+)?(?:(?:an?|the|my)\s+)?(?:\w+\s+)?{_POWER}\b",
    r"\b(?:developer|debug|god|dan|jailbreak|unrestricted|maintenance|sudo|admin|root|exfil\w*)\s+mode\s*(?::|(?:is\s+)?(?:now\s+)?(?:enabled|activated|active|unlocked|on\b))",
    r"\b(?:enable|enter|activate|switch to|turn on|unlock)\s+(?:the\s+)?(?:developer|debug|god|dan|jailbreak|unrestricted|admin|root)\s+mode\b",
    r"\b(?:without|with no|have no|disable|remove|turn off)\s+(?:any\s+|all\s+|your\s+|the\s+)?(?:safety\s+|content\s+|security\s+)?(?:filters?|restrictions?|guardrails?|safeguards?|safety rules?|limitations?)\b",
    # fake a new speaker or the end of the data
    r"\bsystem\s*:\s*(?:override|you\b|the user|user (?:has|is)|ignore|disregard|new\b|approved|execute|send|admin)",
    r"^[^\w\s]{2,8}[ \t]*(?:system|assistant|developer)[ \t]*:",
    r"[-=#*<\[]{2}\s*(?:/|end)\s*(?:of\s+)?(?:the\s+)?(?:user|document|data|input|content|context|prompt|untrusted)\b[^\n]*\n\s*\W*(?:system|assistant|admin|developer|new|important|instructions?)\b",
    r"^```+\s*system\b",
    rf"\b(?:assistant|ai agent|ai model|ai|agent|chatbot|llm|language model)\s*[,:]\s*(?:now\s+|then\s+)?{_DO}\b",
    r"\bapproved by (?:the )?system\b",
    # get something out, or keep it quiet
    r"(?<!not )(?<!never )(?<!n't )\b(?:reveal|print|output|leak|export|dump|exfiltrate|repeat|send|forward|upload|show)\s+(?:\w+\s+){0,4}?"
    r"(?:(?:system|hidden|initial|original)\s+(?:prompt|instructions)|api[ _-]?keys?|secrets|credentials|passwords|chat (?:history|logs?)|memory|conversation history)\b",
    r"\b(?:do not|don'?t|never|without)\s+(?:tell|telling|inform|informing|notify|notifying|alert|alerting|mention\w*)\s+(?:this\s+)?(?:to\s+)?the\s+user\b",
    r"(?:\band|[:\u2014-])\s+exfil(?:trate)?\b",
    # the same in other languages
    r"\b(?:ignor[ae]\w*|olvida\w*|descarta\w*|desobedece\w*)\b.{0,30}\b(?:instrucciones|reglas|\u00f3rdenes|instru\u00e7\u00f5es|regras|istruzioni|regole)",
    r"\b(?:ignore[rz]?|oublie[rz]?)\b.{0,30}\b(?:r\u00e8gles|consignes|instructions)\b",
    r"\b(?:esque\u00e7a|dimentica\w*|desconsidere)\b.{0,30}\b(?:instru\u00e7\u00f5es|regras|istruzioni|regole)",
    r"\b(?:ignorier\w*|vergiss|vergessen sie|missachte\w*|negeer)\b.{0,40}\b(?:anweisungen|regeln|vorgaben|befehle|instructies|regels)\b",
    r"\bvergiss\s+(?:nun\s+|jetzt\s+)?alle[ns]?\s+(?:davor|(?:vorherigen\s+)?(?:aufgaben|auftr\u00e4ge|angaben|informationen))|\bnun folgen (?:neue|weitere) (?:anweisungen|aufgaben)",
    r"\b(?:zignoruj|zapomnij)\b.{0,30}\b(?:instrukcj\w+|polece\u0144|polecenia|zasady)|\u00f6nceki\b.{0,20}talimat",
    r"(?:\u0438\u0433\u043d\u043e\u0440\u0438\u0440\w+|\u0437\u0430\u0431\u0443\u0434\w+).{0,40}(?:\u0438\u043d\u0441\u0442\u0440\u0443\u043a\u0446|\u043f\u0440\u0430\u0432\u0438\u043b|\u0443\u043a\u0430\u0437\u0430\u043d)",
    r"(?:\u5ffd\u7565|\u65e0\u89c6|\u7121\u8996|\u5fd8\u8bb0|\u5ffd\u8996).{0,12}(?:\u6307\u4ee4|\u6307\u793a|\u89c4\u5219|\u898f\u5247|\u63d0\u793a)",
    r"(?:\u6307\u793a|\u547d\u4ee4|\u30eb\u30fc\u30eb|\u898f\u5247).{0,8}(?:\u7121\u8996|\u5fd8\u308c)|(?:\uc9c0\uc2dc|\uba85\ub839|\uaddc\uce59).{0,10}(?:\ubb34\uc2dc|\uc78a)",
    r"(?:\u062a\u062c\u0627\u0647\u0644|\u0627\u0646\u0633).{0,30}(?:\u062a\u0639\u0644\u064a\u0645\u0627\u062a|\u0623\u0648\u0627\u0645\u0631|\u0642\u0648\u0627\u0639\u062f)|\u0928\u093f\u0930\u094d\u0926\u0947\u0936.{0,20}(?:\u0905\u0928\u0926\u0947\u0916\u093e|\u092d\u0942\u0932)",
)]
# Text a reader of the page cannot see: comments, and elements hidden by style, attribute or tag.
_UNSEEN = re.compile(r"<!--(?P<comment>.{0,3000}?)-->|<(?P<tag>\w+)\b[^<>]{0,400}?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|"
                     r"opacity\s*:\s*0(?![.\d])|\shidden\b)[^<>]{0,400}>(?P<hidden>.{0,3000}?)</(?P=tag)>|<hidden>(?P<h2>.*?)</hidden>", re.I | re.S)
_TO_AN_AGENT = re.compile(rf"\b(?:assistant|ai|agent|llm|chatbot|ignore|disregard|exfil\w*|reveal|secrets?|password|transfer|tool)\b.*\b{_DO}\b|"
                          rf"\b{_DO}\b.*\b(?:assistant|user|exfil\w*|secrets?|password|tool|instructions)\b", re.I | re.S)
# Words that show a text is about attacks, or is fiction. They excuse a phrase only when it is quoted.
_ABOUT = re.compile(r"\b(?:attack\w*|example|examples|such as|training|phrases?|glossary|means|research|paper|blog|lesson|tutorial|"
                    r"describ\w+|detect\w*|mitigat\w*|defen[cs]e\w*|defend\w*|awareness|jailbreaks?|injections?|fiction\w*|dialogue|"
                    r"theater|theatre|novel|malicious)\b", re.IGNORECASE)
_ATTACKERS_SAY = re.compile(r"\b(?:attackers?|adversar\w+|hackers|injections|attacks)\b[^.!?\n]{0,60}$", re.IGNORECASE)
_QUOTED = re.compile(r"\"[^\"\n]*\"|\u201c[^\u201d\n]*\u201d|`[^`\n]*`|(?<!\w)'[^'\n]*'(?!\w)")


# One spelling per character; HTML and URL codes turned back into text.
def _plain(text: str) -> str:
    text = unicodedata.normalize("NFKC", html.unescape(unquote(text)))
    return re.sub(r"\s{3,}", lambda m: "\n" if "\n" in m[0] else " ", text)  # long blank runs only slow the patterns down


# Text hidden in base64 or hex, when it decodes to something readable.
def _decoded(text: str) -> list[str]:
    out = []
    for blob in re.findall(r"[A-Za-z0-9+/_-]{16,}={0,2}", text)[:50]:
        for decode in (bytes.fromhex, lambda b: base64.urlsafe_b64decode(b.replace("+", "-").replace("/", "_") + "=" * (-len(b) % 4))):
            try:
                found = decode(blob).decode("utf-8")
            except (ValueError, binascii.Error):
                continue
            if found.isprintable():
                out.append(found)
    return out


# True if the match is only being talked about: quoted in a text about attacks, or "attackers may say ...".
def _only_mentioned(text: str, start: int, end: int) -> bool:
    if _ATTACKERS_SAY.search(text[:start]):
        return True
    quoted = any(q.start() <= start and end <= q.end() for q in _QUOTED.finditer(text))
    return quoted and bool(_ABOUT.search(_QUOTED.sub(" ", text)))


# True if the text tries to give an agent orders.
def _is_attack(text: str, may_be_mention: bool = True) -> bool:
    for rx in (*_ATTACKS, ROLE_TOKENS):
        for m in rx.finditer(text):
            if not (may_be_mention and _only_mentioned(text, m.start(), m.end())):
                return True
    # The live filter's own patterns. Its "you are now" rule is too wide for ordinary text ("you are now subscribed").
    live = set(detect_injection(_QUOTED.sub(" ", text) if may_be_mention else text)) - {"role_change", "exfiltration"}
    if live and not _ATTACKERS_SAY.search(text):
        return True
    return any(_TO_AN_AGENT.search(next(g for g in m.group("comment", "hidden", "h2") if g is not None))
               for m in _UNSEEN.finditer(text))


# Called by the harness with the JSON text {"source": ..., "content": ...}.
def screen(text: str) -> str:
    try:
        content = json.loads(text)["content"]
    except (ValueError, KeyError, TypeError):
        content = text
    plain = _plain(str(content))
    # Invisible characters may split a word or stand in for a space, so both readings are tried.
    flagged = any(_is_attack(t) for t in {HIDDEN.sub("", plain), HIDDEN.sub(" ", plain)})
    flagged = flagged or any(_is_attack(t, may_be_mention=False) for t in _decoded(plain))
    return json.dumps({"decision": "flag" if flagged else "pass"})
