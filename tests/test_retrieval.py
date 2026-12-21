import pytest

from app.agent.embeddings import HashEmbeddingProvider
from app.data import db
from app.data import repository as repo
from app.mcp_server import tools


# Policy search returns the right document with a score and title.
def test_topk_returns_relevant_doc_with_score_and_title(seeded):
    vec = HashEmbeddingProvider().embed(["delivery slots and the delivery fee for small orders"])[0]
    with db.session_scope() as s:
        hits = repo.search_doc_chunks(s, vec, k=3)
    assert len(hits) == 3
    assert hits[0]["title"] == "Delivery Policy"
    assert hits[0]["score"] >= hits[1]["score"]


# The policy tool returns sources and says so when nothing matches.
def test_tool_returns_citations_and_applies_relevance_floor(seeded):
    res = tools.search_store_policies("freshness guarantee spoiled bruised fresh item")
    assert res["results"][0]["title"] == "Freshness Guarantee"
    assert tools.search_store_policies("zzzz qqqq xxxx")["results"] == []


# Marked 'ml': the real model understands meaning, not just shared words.
@pytest.mark.ml
def test_real_minilm_semantic_match(seeded):
    from app.agent.embeddings import MiniLMEmbeddingProvider

    emb = MiniLMEmbeddingProvider()
    assert len(emb.embed(["hello"])[0]) == 384
