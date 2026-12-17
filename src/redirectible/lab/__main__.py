"""Run the ground-truth lab: ``python -m redirectible.lab``."""

from __future__ import annotations

import uvicorn

from .app import app


def main(host: str = "127.0.0.1", port: int = 8098) -> None:
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()
