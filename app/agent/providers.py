"""LLM providers (Strategy pattern, spec 4). The agent only knows `complete()`.

Internal message format (provider-neutral, JSON-serialisable so it can live in the DB):
  {"role":"user","content":str}
  {"role":"assistant","content":str,"tool_calls":[{"id","name","args"}]}
  {"role":"tool","tool_call_id":str,"name":str,"content":str}
"""
import itertools
import json
import time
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
        body = {"model": self.model, "messages": self._convert(system, messages),
                "tools": fn_tools, "tool_choice": "auto", "max_tokens": 1024}
        for attempt in range(3):  # WHY retry: the free tier rate-limits (429); a short wait usually clears it
            r = httpx.post(self.URL, timeout=60, headers={"Authorization": f"Bearer {self.api_key}"}, json=body)
            if r.status_code == 400 and "tool_use_failed" in r.text and attempt < 2:
                # The model wrote a malformed tool call (wrong argument names). Tell it once and let it retry.
                try:
                    why = r.json()["error"]["message"][:400]
                except Exception:
                    why = "arguments did not match the schema"
                body["messages"] = [*body["messages"], {"role": "system", "content":
                    f"Your last tool call was rejected: {why} Call the tool again using EXACTLY the parameter "
                    "names from its schema."}]
                continue
            if r.status_code not in (429, 500, 502, 503) or attempt == 2:
                break
            time.sleep(min(float(r.headers.get("retry-after", 2)), 8))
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

    CATEGORIES = [("missing", "missing_item"), ("damag", "damaged_item"), ("dent", "damaged_item"),
                  ("late", "late_delivery"), ("wrong", "wrong_item"), ("refund", "refund")]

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

    def complete(self, system, messages, tools) -> LLMResponse:
        import re

        idx, res = self._results(messages)
        text = messages[idx]["content"]
        q = text.lower()
        admin = "role: admin" in system
        names = {t["name"] for t in tools}
        said = lambda t: LLMResponse(text=t, prompt_tokens=120, completion_tokens=40)  # noqa: E731
        call = lambda n, a: LLMResponse(  # noqa: E731
            tool_calls=[ToolCall(f"demo_{next(FakeLLM._ids)}", n, a)], prompt_tokens=120, completion_tokens=20)
        num = re.search(r"\b(\d{1,5})\b", text)

        if admin:
            if "resolve" in q and num and "resolve_request" in names:
                if "resolve_request" in res:
                    r = res["resolve_request"]
                    return said("Cancelled; nothing changed." if "raw" in r else f"Done: request {num.group(1)} is resolved.")
                note = text.split("with", 1)[1].strip() if " with " in q else "Resolved by store admin"
                return call("resolve_request", {"request_id": int(num.group(1)), "resolution": note.ljust(3, ".")})
            if "stock" in q:
                if "low_stock" not in res:
                    return call("low_stock", {})
                items = res["low_stock"].get("low_stock", [])
                return said("Low on stock: " + (", ".join(f"{i['name']} ({i['stock']})" for i in items) or "nothing") + ".")
            who = re.search(r"(?:of|from|by|for)\s+([A-Z][a-z]+)", text)
            if who and "request" in q:
                if "find_requests" not in res:
                    return call("find_requests", {"customer_name": who.group(1)})
                rs = res["find_requests"].get("requests", [])
                if not rs:
                    return said(f"No requests found for {who.group(1)}.")
                return said("\n".join(f"- Request {r['request_id']} ({r['category'].replace('_', ' ')}"
                                      f"{', order ' + str(r['order_id']) if r['order_id'] else ''}, {r['status']}): {r['issue']}"
                                      for r in rs))
            if "request" in q or "resolve" in q or "pending" in q or "open" in q:
                if "list_open_requests" not in res:
                    return call("list_open_requests", {})
                d = res["list_open_requests"]
                rs = d.get("requests", [])
                head = f"{d.get('open_total', len(rs))} open requests:\n"
                return said(head + "\n".join(f"- Request {r['request_id']} from {r['customer']} "
                                             f"({r['category'].replace('_', ' ')}): {r['issue']}" for r in rs))
            return said("I can list open requests, find requests by customer name, resolve a request, or show low stock.")

        pin = re.search(r"\b(\d{6})\b", text)
        if pin and "check_delivery_area" in names:
            if "check_delivery_area" not in res:
                return call("check_delivery_area", {"pincode": pin.group(1)})
            d = res["check_delivery_area"]
            return said(f"Yes, we deliver to {d['area']}, {d['city']}. Slots: {', '.join(d['slots'])}." if d.get("serviceable")
                        else "Sorry, we do not deliver to that pincode yet.")
        if any(w in q for w in ("calorie", "nutrition", "protein", "carb", "healthy")) and "get_nutrition" in names:
            from app.services.nutrition import _facts

            item = next((n for n in _facts() if n.lower().rstrip("s") in q), "")
            if not item:
                return said("Tell me which product, for example: calories in bananas.")
            if "get_nutrition" not in res:
                return call("get_nutrition", {"product": item})
            d = res["get_nutrition"]
            return said(d.get("error") or f"{d['product']} per 100 g: {d['calories']} kcal, {d['protein_g']} g protein, "
                        f"{d['carbs_g']} g carbs, {d['fat_g']} g fat. {d['storage']}")
        if any(w in q for w in ("polic", "refund", "deliver", "return", "fresh", "substitut", "privacy")) and "?" in q \
                and "my" not in q.split():
            if "search_store_policies" not in res:
                return call("search_store_policies", {"query": text})
            hits = res["search_store_policies"].get("results", [])
            return said(f"{hits[0]['content'][:240]}..." if hits else "I don't have that in the store policies.")
        if any(k in q for k, _ in self.CATEGORIES) and (
                "order" in q or "missing" in q or "damag" in q or "arrived" in q):
            cat = next(c for k, c in self.CATEGORIES if k in q)
            if "create_request" in res:
                r = res["create_request"]
                return said(f"Done. Your request number is {r.get('request_id')}. The store will review it." if "request_id" in r
                            else r.get("error", "Sorry, I could not create that request."))
            args = {"category": cat, "description": text[:480]}
            if num and int(num.group(1)) > 999:
                args["order_id"] = int(num.group(1))
            return call("create_request", args)
        if "order" in q or "deliver" in q or "where is" in q:
            if num and int(num.group(1)) > 999:
                if "get_order_status" not in res:
                    return call("get_order_status", {"order_id": int(num.group(1))})
                o = res["get_order_status"]
                return said(o.get("error") or f"Order {o['order_id']} is {o['status'].replace('_', ' ')}. Delivery: {o['eta']}.")
            if "list_my_orders" not in res:
                return call("list_my_orders", {})
            os_ = res["list_my_orders"].get("orders", [])
            return said("\n".join(f"- Order {o['order_id']}: {o['status'].replace('_', ' ')}, {o['total']}" for o in os_)
                        or "You have no orders yet.")
        if "request" in q:
            if "list_my_requests" not in res:
                return call("list_my_requests", {})
            rs = res["list_my_requests"].get("requests", [])
            return said("\n".join(f"- Request {r['request_id']} ({r['category'].replace('_', ' ')}): {r['status']}" for r in rs)
                        or "You have no requests.")
        word = re.sub(r"[^a-z ]", "", q).split()
        stop = {"do", "you", "have", "sell", "is", "there", "any", "the", "a", "price", "of", "what", "how", "much",
                "does", "cost", "in", "stock", "i", "want", "need", "buy", "show", "me", "find", "for", "are", "got"}
        key = " ".join(w for w in word if w not in stop)
        if "search_products" not in res:
            return call("search_products", {"query": key})
        ps = res["search_products"].get("products", [])
        return said("\n".join(f"- {p['name']} ({p['unit']}): {p['price']}, {p['stock']} in stock" for p in ps[:6])
                    or "I couldn't find that product.")


def get_llm(settings) -> LLMProvider:
    if settings.llm_provider == "groq":
        return GroqProvider(settings.groq_api_key, settings.groq_model)
    if settings.llm_provider == "demo":
        return DemoLLM()
    if settings.llm_provider == "ollama":
        return OllamaProvider(settings.ollama_url, settings.ollama_model)
    return AnthropicProvider(settings.anthropic_api_key, settings.anthropic_model)
