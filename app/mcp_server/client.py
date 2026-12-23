"""Tool executors. The agent depends only on `.call(name, args) -> dict`.

LocalExecutor: in-process (tests/evals, fast). MCPExecutor: real MCP client over stdio.
"""
import asyncio
import json
import os
import sys
import threading
from typing import Protocol

from app.mcp_server.tools import TOOL_FUNCS


# A promise: anything with call(name, args) can run tools for the agent.
class ToolExecutor(Protocol):
    # Runs the named tool with these arguments and returns its result dict.
    def call(self, name: str, args: dict) -> dict: ...


# Runs tools as plain Python function calls in the same process. Used by tests and evals.
class LocalExecutor:
    # Looks the tool up in TOOL_FUNCS and calls it. TOOL_FUNCS[name](**args) unpacks the dict into keyword
    # arguments.
    def call(self, name: str, args: dict) -> dict:
        return TOOL_FUNCS[name](**args)


# Runs tools through a real MCP server: a separate child process we talk to over stdin/stdout. It keeps
# ONE connection open, because starting a process per call would be slow.
class MCPExecutor:
    """Keeps ONE stdio session open on a background event loop (spawning a server per call is slow).
    The session lives inside a single long-lived task so it is opened and closed by the same task."""

    # Starts a background thread running an async event loop, where the MCP connection lives. The
    # connection itself is opened lazily on the first call.
    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        threading.Thread(target=self._loop.run_forever, daemon=True).start()
        self._lock = threading.Lock()
        self._session = None
        self._stop: asyncio.Event | None = None
        self._task = None

    # Starts the tool server process, opens the MCP session, tells the caller it is ready, then waits
    # until asked to stop. 'async with' opens and closes things safely.
    async def _serve(self, started: asyncio.Future, stop: asyncio.Event) -> None:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        # WHY pass env explicitly: the MCP SDK only forwards a minimal default env, but the server
        # needs DATABASE_URL etc. to reach the same database as the agent.
        params = StdioServerParameters(command=sys.executable, args=["-m", "app.mcp_server.server"],
                                       env=dict(os.environ))
        try:
            async with stdio_client(params) as (read, write), ClientSession(read, write) as session:
                await session.initialize()
                self._session = session
                started.set_result(None)
                await stop.wait()
        except Exception as e:
            if not started.done():
                started.set_exception(e)

    # Creates the 'stop' signal and launches _serve, waiting until the session is ready.
    async def _start(self) -> None:
        self._stop = asyncio.Event()
        started = asyncio.get_running_loop().create_future()
        self._task = asyncio.create_task(self._serve(started, self._stop))
        await started

    # Makes sure the session is open (opens it once, guarded by a lock so two threads don't both do it).
    # Returns the session and its stop signal together, so a caller never mixes an old one with a new one.
    def _ensure(self):
        with self._lock:
            if self._session is None:
                asyncio.run_coroutine_threadsafe(self._start(), self._loop).result(timeout=60)
            return self._session, self._stop

    # Sends one tool call over MCP and turns the reply back into a dict. Raises an error if the tool
    # failed.
    async def _call(self, session, name: str, args: dict) -> dict:
        res = await session.call_tool(name, args)
        if res.isError:
            raise RuntimeError(res.content[0].text if res.content else "tool error")
        if getattr(res, "structuredContent", None):
            sc = res.structuredContent
            return sc.get("result", sc) if isinstance(sc, dict) and set(sc) == {"result"} else sc
        return json.loads(res.content[0].text)

    # Sync entry point used by the agent. It hands the async call to the background loop and waits (up to
    # 60 seconds) for the result.
    # run_coroutine_threadsafe = run async code from a normal thread.
    def call(self, name: str, args: dict) -> dict:
        session, stop = self._ensure()
        try:
            return asyncio.run_coroutine_threadsafe(self._call(session, name, args), self._loop).result(timeout=60)
        except RuntimeError:  # the tool itself reported an error: the connection is fine
            raise
        except Exception:  # the server died or hung: the next call starts a new one. No retry, it may be a write.
            with self._lock:
                if self._session is session:  # another caller may already have opened a new one
                    self._session = None
                    self._loop.call_soon_threadsafe(stop.set)
            raise

    # Returns the names of the tools the MCP server offers (used by tests).
    def list_tools(self) -> list[str]:
        self._ensure()

        # Async helper that asks the server for its tool list.
        async def _list():
            return [t.name for t in (await self._session.list_tools()).tools]

        return asyncio.run_coroutine_threadsafe(_list(), self._loop).result(timeout=60)

    # Tells the background session to stop and waits for it to end.
    def close(self) -> None:
        if self._stop:
            self._loop.call_soon_threadsafe(self._stop.set)
            if self._task:
                asyncio.run_coroutine_threadsafe(asyncio.wait({self._task}, timeout=10), self._loop).result(15)
