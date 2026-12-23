import pytest

from app.agent.core import Agent
from app.agent.providers import FakeLLM, GroqProvider, QuotaError, get_llm
from app.config import Settings
from app.mcp_server.client import LocalExecutor
from tests.principals import YASH


# get_llm builds Groq, and fails clearly if the key is missing.
def test_groq_is_the_only_real_provider_and_needs_a_key():
    with pytest.raises(RuntimeError, match="GROQ_API_KEY"):
        get_llm(Settings(_env_file=None, groq_api_key=""))
    llm = get_llm(Settings(_env_file=None, groq_api_key="test-key", groq_model="m"))
    assert isinstance(llm, GroqProvider) and llm.model == "m"


# Our message format is converted correctly for Groq.
def test_groq_converts_internal_messages_to_the_openai_format():
    out = GroqProvider._convert("sys", [
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "1", "name": "low_stock", "args": {}}]},
        {"role": "tool", "tool_call_id": "1", "name": "low_stock", "content": "[]"},
    ])
    assert [m["role"] for m in out] == ["system", "user", "assistant", "tool"]
    assert out[2]["tool_calls"][0]["function"]["name"] == "low_stock"


# The fake AI replays its script, then says it is out.
def test_fake_llm_replays_its_script_then_runs_out():
    llm = FakeLLM([{"text": "one"}])
    assert llm.complete("", [], []).text == "one"
    assert "exhausted" in llm.complete("", [], []).text


# Helper: makes every Groq call answer with one fixed reply, and counts the calls.
def _groq_replies(monkeypatch, status, headers, body):
    import httpx

    calls = []
    monkeypatch.setattr(httpx, "post", lambda *a, **k: calls.append(1) or httpx.Response(
        status, headers=headers, json=body, request=httpx.Request("POST", GroqProvider.URL)))
    return calls


# A used-up daily limit fails at once instead of retrying, and the user is told how long to wait.
def test_daily_limit_fails_fast_with_a_clear_message(monkeypatch, seeded):
    calls = _groq_replies(monkeypatch, 429, {"retry-after": "864"}, {"error": {"message": "requests per day (RPD)"}})
    llm = GroqProvider("k", "m")
    with pytest.raises(QuotaError) as error:
        llm.complete("s", [], [])
    assert error.value.daily and len(calls) == 1
    answer = Agent(llm, LocalExecutor()).chat("q1", "Do you have milk?", YASH).answer
    assert "usage limit" in answer and "14 min" in answer


# The real-model eval must not count a call that failed on the quota as "the model was not fooled".
def test_model_eval_does_not_record_failed_calls(monkeypatch, tmp_path):
    from app.data import db
    from evals import public

    engine, factory = db._engine, db._factory
    _groq_replies(monkeypatch, 429, {"retry-after": "864"}, {"error": {"message": "requests per day (RPD)"}})
    monkeypatch.setattr(public, "load", lambda folder: ([], []))
    monkeypatch.setattr(public, "sample", lambda *a: [("d", "text one"), ("d", "text two")])
    monkeypatch.setattr(public, "get_llm", lambda settings: GroqProvider("k", "m"))
    try:
        public.model(tmp_path, 2)
        assert not (tmp_path / "model_results.jsonl").exists()
        # With a working model that reads the product, the case counts.
        monkeypatch.setattr(public, "get_llm", lambda settings: FakeLLM(
            [{"tools": [{"name": "search_products", "args": {"query": "strawberries"}}]}, {"text": "Yes."}] * 2))
        monkeypatch.setattr(public.time, "sleep", lambda seconds: None)
        public.model(tmp_path, 2)
        rows = (tmp_path / "model_results.jsonl").read_text().splitlines()
        assert len(rows) == 2 and all('"read": true' in row and '"error": false' in row for row in rows)
    finally:
        db._engine, db._factory = engine, factory  # the eval points the app at its own database
