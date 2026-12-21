import pytest

from app.agent.providers import FakeLLM, GroqProvider, get_llm
from app.config import Settings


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
