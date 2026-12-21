"""Embedding providers (Strategy pattern, spec 5.8).

WHY a provider abstraction: tests stay offline/deterministic; the real model can be swapped in.
WHY same provider for docs and queries: mixing embedders silently ruins retrieval.
"""
import hashlib
import math
import re
from typing import Protocol

from app.data.models import EMBED_DIM


# A promise: anything with an embed() method counts as an embedder.
# Protocol = no inheritance needed, matching the method is enough.
class EmbeddingProvider(Protocol):
    # Turns each text into a list of numbers (a vector) so similar texts get similar numbers.
    def embed(self, texts: list[str]) -> list[list[float]]: ...


# A cheap, offline embedder for tests and demos. It only matches shared words, not meaning.
class HashEmbeddingProvider:
    """Deterministic bag-of-words hashing embedder. Texts sharing words get high cosine similarity.
    Used for tests/offline demos; NOT semantic (no synonyms)."""

    # For each word, hash it to a slot number and add 1 there (h % EMBED_DIM = 'which of the 384 slots').
    # Then divide by the vector's length so every text has length 1.
    def embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for t in texts:
            v = [0.0] * EMBED_DIM
            for w in re.findall(r"[a-z0-9]+", t.lower()):
                h = int(hashlib.md5(w.encode()).hexdigest(), 16)
                v[h % EMBED_DIM] += 1.0
            norm = math.sqrt(sum(x * x for x in v)) or 1.0
            out.append([x / norm for x in v])
        return out


# The real embedding model (understands meaning). Optional because it is a heavy install.
class MiniLMEmbeddingProvider:
    """Real local model. Imported lazily so the heavy dependency stays optional."""

    # Loads the model. The import sits inside so the app starts without it installed.
    def __init__(self) -> None:
        from sentence_transformers import SentenceTransformer

        self._model = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2")

    # Runs the model on the texts and returns normal Python lists.
    def embed(self, texts: list[str]) -> list[list[float]]:
        return self._model.encode(texts, normalize_embeddings=True).tolist()


# Picks the embedder by name from settings: 'minilm' for the real one, anything else for the hash one.
def get_embedder(name: str | None = None) -> EmbeddingProvider:
    from app.config import get_settings

    name = name or get_settings().embedding_provider
    return MiniLMEmbeddingProvider() if name == "minilm" else HashEmbeddingProvider()
