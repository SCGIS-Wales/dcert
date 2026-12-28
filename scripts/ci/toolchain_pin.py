#!/usr/bin/env python3
"""Fail when the pinned Rust toolchain is more than one stable release behind.

``rust-toolchain.toml`` pins what CI and releases build with, so nothing else
notices when it grows old. The current stable version comes from the channel
manifest that rustup reads.

Usage::

    python scripts/ci/toolchain_pin.py
"""

from __future__ import annotations

import re
import sys
import tomllib
import urllib.request
from pathlib import Path

import click

ROOT = Path(__file__).resolve().parent.parent.parent
MANIFEST = "https://static.rust-lang.org/dist/channel-rust-stable.toml"
ALLOWED_BEHIND = 1
VERSION = re.compile(r"^(\d+)\.(\d+)")


def pinned(text: str) -> str:
    """The channel in a ``rust-toolchain.toml``."""
    return str(tomllib.loads(text)["toolchain"]["channel"])


def stable(manifest: str) -> str:
    """The version of the ``rust`` package in a channel manifest."""
    return str(tomllib.loads(manifest)["pkg"]["rust"]["version"]).split()[0]


def releases_behind(pin: str, current: str) -> int:
    """How many stable releases ``pin`` is behind ``current``."""
    old, new = VERSION.match(pin), VERSION.match(current)
    if not old or not new or old[1] != new[1]:
        raise ValueError(f"cannot compare {pin!r} with {current!r}")
    return int(new[2]) - int(old[2])


@click.command()
def main() -> None:
    """Compare rust-toolchain.toml with the current stable release."""
    pin = pinned((ROOT / "rust-toolchain.toml").read_text(encoding="utf-8"))
    with urllib.request.urlopen(MANIFEST, timeout=60) as response:
        current = stable(response.read().decode("utf-8"))
    behind = releases_behind(pin, current)
    click.echo(f"pinned {pin}, stable {current}")
    if behind > ALLOWED_BEHIND:
        click.echo(f"::error::rust-toolchain.toml is {behind} stable releases behind", err=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
