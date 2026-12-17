"""Command-line entry point for redirectible.

Subcommands are added as the framework grows (scan, verify, bench,
canary serve). Step 1 ships only the app object so the console script
resolves and the build is warning-free.
"""

from __future__ import annotations

import typer

app = typer.Typer(
    name="redirectible",
    help="Parser-differential open redirect detection framework.",
    no_args_is_help=True,
)


@app.callback()
def main() -> None:
    """Parser-differential open redirect detection framework."""


@app.command()
def version() -> None:
    """Print the installed version."""
    from importlib.metadata import version as _version

    typer.echo(_version("redirectible"))


if __name__ == "__main__":
    app()
