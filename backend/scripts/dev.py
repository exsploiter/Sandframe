"""Local dev server. On Windows psycopg's async mode needs the selector event loop."""

import asyncio
import selectors
import sys

import uvicorn

if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    config = uvicorn.Config("sandframe.app:app", host="127.0.0.1", port=port, log_level="warning", reload=False)
    server = uvicorn.Server(config)
    if sys.platform == "win32":
        asyncio.run(server.serve(), loop_factory=lambda: asyncio.SelectorEventLoop(selectors.SelectSelector()))
    else:
        asyncio.run(server.serve())
