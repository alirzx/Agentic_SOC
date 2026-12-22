"""Local dev entrypoint for the connectors service.

On Windows, uvicorn's ``--reload`` / ``--workers > 1`` mode forces
``WindowsSelectorEventLoopPolicy`` (the CLI cannot be asked for ``--loop none``).
Python 3.13 then hits ``AssertionError: Data should not be empty`` in
``_SelectorSocketTransport._write_send`` once an HTTP socket buffer drains.

Starting uvicorn programmatically with ``loop="none"`` skips uvicorn's loop
setup, so the process keeps the platform default Proactor loop while still
supporting reload. ``app.main`` also sets the Proactor policy for other
runners and tests.

Environment variables:
    HOST  bind address (default ``127.0.0.1``)
    PORT  bind port (default ``8003``)
"""

from __future__ import annotations

import asyncio
import os
import sys


def main() -> None:
    if sys.platform == "win32":  # pragma: no cover
        asyncio.set_event_loop_policy(asyncio.WindowsProactorEventLoopPolicy())

    import uvicorn

    uvicorn.run(
        "app.main:app",
        host=os.environ.get("HOST", "127.0.0.1"),
        port=int(os.environ.get("PORT", "8003")),
        reload=True,
        loop="none",
    )


if __name__ == "__main__":
    main()
