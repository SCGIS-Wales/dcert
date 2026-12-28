#!/usr/bin/env python3
"""Fail when Rust code prints certificate text without escaping it.

Subjects, issuers and subject alternative names come from the peer. A name
that holds a terminal escape sequence can retitle the terminal or hide output,
so every print statement in ``src/`` that formats one of the fields below must
call ``display_safe`` (or ``display_safe_list``) in the same statement.

The check reads one statement at a time. A value that was copied into a
variable with another name first is not seen.

Usage::

    python scripts/check_display_safe.py
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import click

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FIELDS = ("subject", "issuer", "sans", "san", "common_name", "cert_subject")
PRINT_RE = re.compile(r"\b(?:e?print(?:ln)?|(?:out|err|warn)(?:ln)?)!\s*\(")
FIELD_RE = re.compile(rf"\b(?:{'|'.join(FIELDS)})\b")
# A captured argument in a format string: `{san}` or `{san:<10}`, not `{{san}}`.
CAPTURE_RE = re.compile(rf"(?<!\{{)\{{(?:{'|'.join(FIELDS)})(?::[^{{}}]*)?\}}")
# Comments, string literals and character literals, in the order they start.
TOKEN_RE = re.compile(
    r"""//[^\n]*|/\*.*?\*/|r(?P<h>\#*)".*?"(?P=h)|"(?:\\.|[^"\\])*"|'(?:\\[^\n]{1,8}?|[^'\\\n])'""",
    re.DOTALL,
)


def _blank(match: re.Match[str]) -> str:
    """The token as spaces, keeping newlines so offsets and lines still match."""
    return re.sub(r"[^\n]", " ", match.group(0))


def _statement_end(code: str, start: int) -> int:
    """Offset after the bracket that closes the one opened just before ``start``."""
    depth = 1
    for offset in range(start, len(code)):
        if code[offset] in "([{":
            depth += 1
        elif code[offset] in ")]}":
            depth -= 1
            if depth == 0:
                return offset + 1
    return len(code)


def problems(text: str) -> list[int]:
    """Line numbers of the print statements that format a field unescaped."""
    code = TOKEN_RE.sub(_blank, text)
    found: list[int] = []
    for match in PRINT_RE.finditer(code):
        end = _statement_end(code, match.end())
        arguments = code[match.end() : end]
        captured = any(
            CAPTURE_RE.search(token.group(0))
            for token in TOKEN_RE.finditer(text[match.end() : end])
            if token.group(0).startswith(('"', "r"))
        )
        # A captured field is never escaped, whatever else the statement does.
        if not captured and ("display_safe" in arguments or not FIELD_RE.search(arguments)):
            continue
        found.append(code.count("\n", 0, match.start()) + 1)
    return found


@click.command()
@click.argument(
    "source", default=PROJECT_ROOT / "src", type=click.Path(exists=True, path_type=Path)
)
def main(source: Path) -> None:
    """Check every Rust file under SOURCE for unescaped certificate text."""
    failed = False
    for path in sorted(source.rglob("*.rs")):
        for line in problems(path.read_text(encoding="utf-8")):
            click.echo(f"{path}:{line}: certificate text printed without display_safe", err=True)
            failed = True
    if failed:
        sys.exit(1)
    click.echo("certificate text is escaped in every print statement")


if __name__ == "__main__":
    main()
