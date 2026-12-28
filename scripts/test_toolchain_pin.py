"""Tests for scripts/ci/toolchain_pin.py (no network)."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_PATH = Path(__file__).with_name("ci") / "toolchain_pin.py"
_SPEC = importlib.util.spec_from_file_location("toolchain_pin", _PATH)
assert _SPEC is not None
assert _SPEC.loader is not None
tp = importlib.util.module_from_spec(_SPEC)
sys.modules["toolchain_pin"] = tp
_SPEC.loader.exec_module(tp)


def test_versions_are_read_from_both_files() -> None:
    assert tp.pinned('[toolchain]\nchannel = "1.99.1"\n') == "1.99.1"
    assert tp.stable('[pkg.rust]\nversion = "1.101.0 (4fe83d837 2026-12-22)"\n') == "1.101.0"
    assert tp.VERSION.match(tp.pinned((tp.ROOT / "rust-toolchain.toml").read_text()))


@pytest.mark.parametrize(
    ("pin", "behind"), [("1.101.0", 0), ("1.100.1", 1), ("1.99.1", 2), ("1.102.0", -1)]
)
def test_releases_behind(pin: str, behind: int) -> None:
    assert tp.releases_behind(pin, "1.101.0") == behind


def test_a_channel_name_is_an_error() -> None:
    with pytest.raises(ValueError, match="cannot compare"):
        tp.releases_behind("stable", "1.101.0")
