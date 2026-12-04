"""LLM providers (Strategy pattern, spec 4). The agent only knows `complete()`.

Internal message format (provider-neutral, JSON-serialisable so it can live in the DB):
  {"role":"user","content":str}
  {"role":"assistant","content":str,"tool_calls":[{"id","name","args"}]}
  {"role":"tool","tool_call_id":str,"name":str,"content":str}
"""
import itertools
import json
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict


@dataclass
class LLMResponse:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0


class LLMProvider(Protocol):
    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse: ...


class FakeLLM:
    """Scripted responses for deterministic tests/evals. WHY: free, fast, tests the ORCHESTRATION.
    Script items: {"text": "..."} or {"tools": [{"name":..., "args":{...}}]}."""

    _ids = itertools.count(1)

    def __init__(self, script: list[dict]):
        self.script = list(script)
        self.calls: list[list[dict]] = []  # messages seen on each call, for assertions

    def complete(self, system, messages, tools) -> LLMResponse:
        self.calls.append(list(messages))
        if not self.script:
            return LLMResponse(text="(fake llm: script exhausted)", prompt_tokens=10, completion_tokens=5)
        step = self.script.pop(0)
        calls = [ToolCall(f"call_{next(self._ids)}", t["name"], t.get("args", {})) for t in step.get("tools", [])]
        return LLMResponse(text=step.get("text", ""), tool_calls=calls, prompt_tokens=100, completion_tokens=20)


class AnthropicProvider:
    def __init__(self, api_key: str, model: str):
        import anthropic

        self.client = anthropic.Anthropic(api_key=api_key)
        self.model = model

    @staticmethod
    def _convert(messages: list[dict]) -> list[dict]:
        out: list[dict] = []
        for m in messages:
            if m["role"] == "user":
                out.append({"role": "user", "content": m["content"]})
            elif m["role"] == "assistant":
                blocks = [{"type": "text", "text": m["content"]}] if m["content"] else []
                blocks += [{"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["args"]}
                           for c in m.get("tool_calls", [])]
                out.append({"role": "assistant", "content": blocks})
            else:  # tool results must be grouped into ONE user message
                block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
                if out and out[-1]["role"] == "user" and isinstance(out[-1]["content"], list):
                    out[-1]["content"].append(block)
                else:
                    out.append({"role": "user", "content": [block]})
        return out

    def complete(self, system, messages, tools) -> LLMResponse:
        r = self.client.messages.create(model=self.model, max_tokens=1024, system=system,
                                        messages=self._convert(messages), tools=tools)
        text = "".join(b.text for b in r.content if b.type == "text")
        calls = [ToolCall(b.id, b.name, dict(b.input)) for b in r.content if b.type == "tool_use"]
        return LLMResponse(text, calls, r.usage.input_tokens, r.usage.output_tokens)


class OllamaProvider:
    """Local, free option. Uses Ollama's /api/chat with tool calling."""

    def __init__(self, url: str, model: str):
        self.url, self.model = url.rstrip("/"), model

    def complete(self, system, messages, tools) -> LLMResponse:
        import httpx

        msgs = [{"role": "system", "content": system}]
        for m in messages:
            if m["role"] == "assistant":
                msg = {"role": "assistant", "content": m["content"]}
                if m.get("tool_calls"):
                    msg["tool_calls"] = [{"function": {"name": c["name"], "arguments": c["args"]}}
                                         for c in m["tool_calls"]]
                msgs.append(msg)
            elif m["role"] == "tool":
                msgs.append({"role": "tool", "content": m["content"], "tool_name": m["name"]})
            else:
                msgs.append(m)
        fn_tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                      "parameters": t["input_schema"]}} for t in tools]
        r = httpx.post(f"{self.url}/api/chat", timeout=120,
                       json={"model": self.model, "messages": msgs, "tools": fn_tools, "stream": False})
        r.raise_for_status()
        data = r.json()
        msg = data["message"]
        calls = [ToolCall(f"call_{next(FakeLLM._ids)}", c["function"]["name"], c["function"]["arguments"])
                 for c in msg.get("tool_calls", [])]
        return LLMResponse(msg.get("content", ""), calls, data.get("prompt_eval_count", 0), data.get("eval_count", 0))


class GroqProvider:
    """Groq's OpenAI-compatible chat API with tool calling (fast hosted open models)."""

    URL = "https://api.groq.com/openai/v1/chat/completions"

    def __init__(self, api_key: str, model: str):
        self.api_key, self.model = api_key, model

    @staticmethod
    def _convert(system: str, messages: list[dict]) -> list[dict]:
        out = [{"role": "system", "content": system}]
        for m in messages:
            if m["role"] == "assistant":
                msg = {"role": "assistant", "content": m["content"] or None}
                if m.get("tool_calls"):
                    msg["tool_calls"] = [{"id": c["id"], "type": "function",
                                          "function": {"name": c["name"], "arguments": json.dumps(c["args"])}}
                                         for c in m["tool_calls"]]
                out.append(msg)
            elif m["role"] == "tool":
                out.append({"role": "tool", "tool_call_id": m["tool_call_id"], "content": m["content"]})
            else:
                out.append({"role": "user", "content": m["content"]})
        return out

    def complete(self, system, messages, tools) -> LLMResponse:
        import httpx

        fn_tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                      "parameters": t["input_schema"]}} for t in tools]
        r = httpx.post(self.URL, timeout=60, headers={"Authorization": f"Bearer {self.api_key}"},
                       json={"model": self.model, "messages": self._convert(system, messages),
                             "tools": fn_tools, "tool_choice": "auto", "max_tokens": 1024})
        r.raise_for_status()
        data = r.json()
        msg = data["choices"][0]["message"]
        calls = [ToolCall(c["id"], c["function"]["name"], json.loads(c["function"]["arguments"] or "{}"))
                 for c in msg.get("tool_calls") or []]
        usage = data.get("usage", {})
        return LLMResponse(msg.get("content") or "", calls, usage.get("prompt_tokens", 0),
                           usage.get("completion_tokens", 0))


class DemoLLM:
    """Rule-based stand-in so the app runs end-to-end with no API key (LLM_PROVIDER=demo).
    It only *plans tool calls* from keywords; all safety still comes from the real guardrails."""

    # WHY a hardcoded map: the demo has no 'list all entitlements' tool (by design, see spec 5.7).
    ENTS = {("finance", "read"): 1, ("finance", "write"): 2, ("finance", "admin"): 3, ("hr", "read"): 4,
            ("hr", "admin"): 5, ("github", "read"): 6, ("github", "admin"): 7, ("aws", "console"): 8,
            ("aws", "admin"): 9, ("salesforce", "read"): 10}

    @staticmethod
    def _results(messages):
        last_user = max(i for i, m in enumerate(messages) if m["role"] == "user")
        out = {}
        for m in messages[last_user + 1:]:
            if m["role"] == "tool":
                body = m["content"]
                try:
                    out[m["name"]] = json.loads(body.split(chr(10), 1)[1].rsplit(chr(10), 1)[0])
                except Exception:
                    out[m["name"]] = {"raw": body}
        return last_user, out

    def _ent(self, q):
        app = next((a for a in ("finance", "hr", "github", "aws", "salesforce") if a in q), None)
        perm = "admin" if "admin" in q else ("console" if app == "aws" else ("write" if "write" in q else "read"))
        return self.ENTS.get((app, perm)) if app else None

    def complete(self, system, messages, tools) -> LLMResponse:
        import re

        idx, res = self._results(messages)
        text = messages[idx]["content"]
        q = text.lower()
        said = lambda t: LLMResponse(text=t, prompt_tokens=120, completion_tokens=40)  # noqa: E731
        call = lambda n, a: LLMResponse(  # noqa: E731
            tool_calls=[ToolCall(f"demo_{next(FakeLLM._ids)}", n, a)], prompt_tokens=120, completion_tokens=20)
        if any(w in q for w in ("polic", "how often", "review cycle", "leaver", "break-glass", "segregation")):
            if "search_governance_docs" not in res:
                return call("search_governance_docs", {"query": text})
            hits = res["search_governance_docs"].get("results", [])
            if not hits:
                return said("I don't have that in the policy documents.")
            return said(f"According to \"{hits[0]['title']}\": {hits[0]['content'][:260]}...")
        me = re.search(r"user_id: (\d+)", system)
        if me and re.search(r"(my|me|i)", q) and "list_entitlements" not in res:
            return call("list_entitlements", {"user_id": int(me.group(1))})
        if "list_entitlements" in res and me and re.search(r"(my|me|i)", q):
            ents = res["list_entitlements"].get("entitlements", [])
            return said("You hold: " + (", ".join(f"{e['app_name']} {e['permission']}" for e in ents) or "nothing") + ".")
        caps = re.findall(r"(?<![A-Za-z])[A-Z][a-z]+(?![a-z])", text)
        if caps and text.startswith(caps[0]) and len(caps) > 1:
            caps = caps[1:]  # drop a sentence-initial verb such as "Revoke" / "Does"
        name = " ".join(caps[:2]) or None
        if not name:
            return said("Tell me which user you mean (e.g. 'Priya Sharma'), or ask a policy question.")
        if "lookup_user" not in res:
            return call("lookup_user", {"name_or_email": name})
        matches = res["lookup_user"].get("matches", [])
        if not matches:
            return said(f"I couldn't find a user called {name}.")
        user = matches[0]
        ent = self._ent(q)
        if "revoke" in q and ent:
            if "revoke_access" in res:
                r = res["revoke_access"]
                return said("The reviewer denied that action; nothing changed." if "raw" in r
                            else f"Done: access revoked ({r}).")
            reason = (text.split("because", 1)[1].strip() if "because" in q else "Requested via Sentinel demo")
            return call("revoke_access", {"user_id": user["id"], "entitlement_id": ent, "reason": reason.ljust(10, ".")})
        if any(w in q for w in ("request", "grant", "give", "can ")) and ent:
            if "check_policy" not in res:
                return call("check_policy", {"user_id": user["id"], "entitlement_id": ent})
            pol = res["check_policy"]
            if not pol.get("allowed"):
                return said(f"Policy says no: {pol.get('reason')}")
            if "request_access" in res:
                return said(f"Done: {res['request_access']}" if "raw" not in res["request_access"]
                            else "The request was denied; nothing changed.")
            if "request" in q or "grant" in q or "give" in q:
                return call("request_access", {"user_id": user["id"], "entitlement_id": ent,
                                               "justification": "Requested via Sentinel demo"})
            return said(f"Yes, policy allows it: {pol.get('reason')}")
        if "list_entitlements" not in res:
            return call("list_entitlements", {"user_id": user["id"]})
        ents = res["list_entitlements"].get("entitlements", [])
        listing = ", ".join(f"{e['app_name']} {e['permission']} ({e['sensitivity']})" for e in ents) or "none"
        return said(f"{user['name']} ({user['department']}, {user['status']}) holds: {listing}.")


def get_llm(settings) -> LLMProvider:
    if settings.llm_provider == "groq":
        return GroqProvider(settings.groq_api_key, settings.groq_model)
    if settings.llm_provider == "demo":
        return DemoLLM()
    if settings.llm_provider == "ollama":
        return OllamaProvider(settings.ollama_url, settings.ollama_model)
    return AnthropicProvider(settings.anthropic_api_key, settings.anthropic_model)
