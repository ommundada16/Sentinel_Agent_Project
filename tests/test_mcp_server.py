"""Smoke test of the REAL MCP stdio path: spawns the server as a subprocess."""
import os

import pytest

from app.data import db
from app.data.seed import seed
from app.mcp_server.client import MCPExecutor


# Fixture: a temporary SQLite file shared with the MCP child process, restored afterwards.
@pytest.fixture()
def file_db(tmp_path, monkeypatch):
    url = f"sqlite:///{tmp_path / 'mcp.db'}"
    monkeypatch.setenv("DATABASE_URL", url)  # inherited by the server subprocess
    monkeypatch.setenv("EMBEDDING_PROVIDER", "hash")
    from app.config import get_settings

    get_settings.cache_clear()
    saved = (db._engine, db._factory)  # restore the shared test engine afterwards
    eng = db.configure(url)
    db.init_schema(eng)
    with db.session_scope() as s:
        seed(s)
    yield
    eng.dispose()
    db._engine, db._factory = saved


# Calls a tool through the real MCP server process and gets the right answer back.
@pytest.mark.skipif(os.environ.get("TEST_DATABASE_URL", "").startswith("postgres"), reason="sqlite file db only")
def test_mcp_roundtrip(file_db):
    ex = MCPExecutor()
    from app.agent.schemas import ALLOWED_TOOLS

    assert set(ex.list_tools()) == set(ALLOWED_TOOLS)
    r = ex.call("find_requests", {"customer_name": "Yash", "actor_id": 1, "actor_role": "admin"})
    assert [x["request_id"] for x in r["requests"]] == [1, 4]
    assert "error" in ex.call("list_open_requests", {"actor_id": 2, "actor_role": "customer"})
    ex.close()


# If the tool server process dies, one call fails and the next one starts a new server.
@pytest.mark.skipif(os.environ.get("TEST_DATABASE_URL", "").startswith("postgres"), reason="sqlite file db only")
def test_mcp_recovers_after_the_server_dies(file_db):
    ex = MCPExecutor()
    args = {"actor_id": 1, "actor_role": "admin"}
    ex.call("low_stock", args)
    ex.close()  # ends the server process; the client still holds the dead connection
    with pytest.raises(Exception):  # noqa: B017 - the kind of error depends on how the pipe broke
        ex.call("low_stock", args)
    assert ex.call("low_stock", args)
    ex.close()
