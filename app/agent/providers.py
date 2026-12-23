"""LLM providers. The agent only knows `complete()`: GroqProvider is the one real provider,
FakeLLM is the scripted stand-in used by tests and evals.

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


# One tool request from the AI: an id, the tool name and its arguments.
@dataclass
class ToolCall:
    id: str
    name: str
    args: dict


# What the AI sent back: its text, any tool calls, and how many tokens were used.
@dataclass
class LLMResponse:
    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    prompt_tokens: int = 0
    completion_tokens: int = 0


# Raised when the provider's request limit is used up and a short wait will not help.
class QuotaError(RuntimeError):
    def __init__(self, wait_seconds: float, daily: bool):
        super().__init__(f"429 rate limit ({'daily' if daily else 'short-term'}), retry after {wait_seconds:.0f}s")
        self.wait_seconds, self.daily = wait_seconds, daily


# A promise: anything with complete(system, messages, tools) can act as the AI.
class LLMProvider(Protocol):
    # Sends the conversation to the AI and returns its reply.
    def complete(self, system: str, messages: list[dict], tools: list[dict]) -> LLMResponse: ...


# A pretend AI that replays a fixed script. Used by tests and evals so they are free, fast and repeatable.
class FakeLLM:
    """Scripted responses for deterministic tests/evals. WHY: free, fast, tests the ORCHESTRATION.
    Script items: {"text": "..."} or {"tools": [{"name":..., "args":{...}}]}."""

    _ids = itertools.count(1)

    # Stores the script and keeps a list of what it was shown, so tests can check it.
    def __init__(self, script: list[dict]):
        self.script = list(script)
        self.calls: list[list[dict]] = []  # messages seen on each call, for assertions

    # Returns the next scripted step (text or tool calls) each time it is asked.
    def complete(self, system, messages, tools) -> LLMResponse:
        self.calls.append(list(messages))
        if not self.script:
            return LLMResponse(text="(fake llm: script exhausted)", prompt_tokens=10, completion_tokens=5)
        step = self.script.pop(0)
        calls = [ToolCall(f"call_{next(self._ids)}", t["name"], t.get("args", {})) for t in step.get("tools", [])]
        return LLMResponse(text=step.get("text", ""), tool_calls=calls, prompt_tokens=100, completion_tokens=20)


# The real AI: talks to Groq's chat API over HTTPS.
class GroqProvider:
    """Groq's OpenAI-compatible chat API with tool calling (fast hosted open models)."""

    URL, TIMEOUT = "https://api.groq.com/openai/v1/chat/completions", 60
    OPTIONS = {"max_tokens": 1024}

    # Remembers the API key and the model name.
    def __init__(self, api_key: str, model: str):
        self.api_key, self.model = api_key, model

    # Rewrites our internal message list into the format Groq expects.
    # @staticmethod = no 'self' needed.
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

    # Calls Groq. It retries on 'too many requests' or server errors, and gives the model one corrective
    # note if it wrote a broken tool call. Returns text and tool calls.
    def complete(self, system, messages, tools) -> LLMResponse:
        import httpx

        fn_tools = [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                                      "parameters": t["input_schema"]}} for t in tools]
        body = {"model": self.model, "messages": self._convert(system, messages),
                "tools": fn_tools, "tool_choice": "auto", **self.OPTIONS}
        for attempt in range(3):  # WHY retry: the free tier rate-limits (429); a short wait usually clears it
            r = httpx.post(self.URL, timeout=self.TIMEOUT, headers={"Authorization": f"Bearer {self.api_key}"}, json=body)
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
            wait = float(r.headers.get("retry-after", 2))
            if wait > 8:  # retrying sooner cannot work and only keeps the user waiting
                break
            time.sleep(wait)
        if r.status_code == 429:
            raise QuotaError(float(r.headers.get("retry-after", 2)), "per day" in r.text)
        r.raise_for_status()
        data = r.json()
        msg = data["choices"][0]["message"]
        calls = [ToolCall(c["id"], c["function"]["name"], json.loads(c["function"]["arguments"] or "{}"))
                 for c in msg.get("tool_calls") or []]
        usage = data.get("usage", {})
        return LLMResponse(msg.get("content") or "", calls, usage.get("prompt_tokens", 0),
                           usage.get("completion_tokens", 0))


# Creates the Groq connection, and stops at startup with a clear message if the API key is missing.
def get_llm(settings) -> LLMProvider:
    """Groq is the only real provider. Fail at startup with a clear message instead of on the first chat."""
    if not settings.groq_api_key:
        raise RuntimeError("GROQ_API_KEY is not set. Copy .env.example to .env and add your Groq key.")
    return GroqProvider(settings.groq_api_key, settings.groq_model)
