"""Run the canary sink: ``python -m redirectible.canary``."""

from __future__ import annotations

from pathlib import Path

import uvicorn

from .sink import create_sink_app


def main(host: str = "127.0.0.1", port: int = 8099, log_path: str | None = None) -> None:
    app = create_sink_app(Path(log_path) if log_path else None)
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
