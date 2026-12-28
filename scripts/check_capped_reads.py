#!/usr/bin/env python3
"""Fail when Rust code reads a file without a size cap.

``std::fs::read`` and ``read_to_string`` read whatever a path names: a device
or a huge file then uses all memory. Code in ``src/`` reads through
``fileio::read_capped`` instead. Test modules (``#[cfg(test)]`` to the end of
the file) and test files are not checked.

Usage::

    python scripts/check_capped_reads.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import click

PROJECT_ROOT = Path(__file__).resolve().parent.parent
READ_RE = re.compile(r"\bfs::(?:read|read_to_string)\s*\(")
TESTS_RE = re.compile(r"^#\[cfg\(test\)\]\n(?:pub )?mod \w+ \{", re.MULTILINE)
TEST_FILES = frozenset({"tests.rs", "parity_tests.rs", "testutil.rs"})


def problems(text: str) -> list[int]:
    """Line numbers of the uncapped reads outside the test module."""
    tests = TESTS_RE.search(text)
    code = text[: tests.start()] if tests else text
    return [
        number
        for number, line in enumerate(code.splitlines(), start=1)
        if READ_RE.search(line.split("//")[0])
    ]


@click.command()
@click.argument(
    "source", default=PROJECT_ROOT / "src", type=click.Path(exists=True, path_type=Path)
)
def main(source: Path) -> None:
    """Check every Rust file under SOURCE for reads without a size cap."""
    failed = False
    for path in sorted(source.rglob("*.rs")):
        if path.name in TEST_FILES:
            continue
        for line in problems(path.read_text(encoding="utf-8")):
            click.echo(f"{path}:{line}: use fileio::read_capped, not std::fs", err=True)
            failed = True
    if failed:
        sys.exit(1)
    click.echo("every file read has a size cap")


if __name__ == "__main__":
    main()
