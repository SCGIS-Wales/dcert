"""Tests for scripts/check_capped_reads.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

_spec = importlib.util.spec_from_file_location(
    "check_capped_reads", Path(__file__).with_name("check_capped_reads.py")
)
assert _spec is not None
assert _spec.loader is not None
check_capped_reads = importlib.util.module_from_spec(_spec)
sys.modules["check_capped_reads"] = check_capped_reads
_spec.loader.exec_module(check_capped_reads)


@pytest.mark.parametrize("call", ["fs::read(path)", "std::fs::read_to_string(&p)"])
def test_uncapped_read_is_reported(call: str) -> None:
    assert check_capped_reads.problems(f"fn f() {{\n    {call};\n}}\n") == [2]


@pytest.mark.parametrize(
    "text",
    [
        "fs::read_dir(dir);\n",
        'read_capped(path, MAX, "file");\n',
        "// fs::read(path)\n",
        "#[cfg(test)]\nmod tests {\n    fs::read(p);\n}\n",
    ],
)
def test_other_code_passes(text: str) -> None:
    assert check_capped_reads.problems(text) == []


def test_command_names_the_file_and_skips_test_files(tmp_path: Path) -> None:
    (tmp_path / "tests.rs").write_text("fs::read(p);\n", encoding="utf-8")
    assert CliRunner().invoke(check_capped_reads.main, [str(tmp_path)]).exit_code == 0
    (tmp_path / "bad.rs").write_text("\nfs::read(p);\n", encoding="utf-8")
    result = CliRunner().invoke(check_capped_reads.main, [str(tmp_path)])
    assert result.exit_code == 1
    assert "bad.rs:2" in result.output
