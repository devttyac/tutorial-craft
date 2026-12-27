"""Entry point for `python -m tutorial_craft`."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    from tutorial_craft.cli import main as cli_main

    return cli_main(argv)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
