"""Command-line interface entry point for Yieldpoint."""

from __future__ import annotations

import argparse
from typing import Sequence

from yieldpoint import __version__


def build_parser() -> argparse.ArgumentParser:
    """Create the top-level argument parser for the Yieldpoint CLI."""
    parser = argparse.ArgumentParser(
        prog="yieldpoint",
        description="Security boundary discovery and adversarial evaluation for AI agent harnesses.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the Yieldpoint CLI and return an exit status code."""
    parser = build_parser()
    args = list(argv) if argv is not None else None
    parser.parse_args(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
