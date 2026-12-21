"""Engine/session handling + schema creation."""
from contextlib import contextmanager

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings
from app.data.models import Base

_engine: Engine | None = None
_factory: sessionmaker | None = None


# Points the app at a database (Postgres or SQLite) and creates the session factory. Tests call it with an
# in-memory SQLite URL.
# 'global' lets this function replace the module-level _engine and _factory.
def configure(url: str | None = None) -> Engine:
    """(Re)point the app at a database. Tests call this with an in-memory SQLite URL."""
    global _engine, _factory
    url = url or get_settings().database_url
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url or url == "sqlite://":
            kwargs["poolclass"] = StaticPool  # WHY: one shared connection so the in-memory DB persists
    _engine = create_engine(url, **kwargs)
    _factory = sessionmaker(_engine, expire_on_commit=False)
    return _engine


# Returns the current database engine, creating it on first use.
def get_engine() -> Engine:
    return _engine or configure()


# Gives a database session for a 'with' block. It commits if the block succeeds, rolls back if it raises
# an error, and always closes the session.
# @contextmanager + yield = the code before 'yield' runs on entering the 'with', the code after runs on
# leaving it.
@contextmanager
def session_scope():
    get_engine()
    session: Session = _factory()  # type: ignore[misc]
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


# Creates the pgvector extension, all tables and the search index. Shared by Alembic and tests.
def init_schema(engine: Engine | None = None) -> None:
    """Create extension, tables and the ANN index. Shared by Alembic and tests."""
    engine = engine or get_engine()
    if engine.dialect.name == "postgresql":
        with engine.begin() as c:
            c.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
    Base.metadata.create_all(engine)
    if engine.dialect.name == "postgresql":
        with engine.begin() as c:
            # WHY HNSW: approximate-nearest-neighbour index so search stays fast at 8,000 docs or 8M.
            c.execute(text(
                "CREATE INDEX IF NOT EXISTS ix_doc_chunks_embedding_hnsw "
                "ON doc_chunks USING hnsw (embedding vector_cosine_ops)"
            ))
