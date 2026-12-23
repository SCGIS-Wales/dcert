"""Tests for scripts/check_display_safe.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

_spec = importlib.util.spec_from_file_location(
    "check_display_safe", Path(__file__).with_name("check_display_safe.py")
)
assert _spec is not None
assert _spec.loader is not None
check_display_safe = importlib.util.module_from_spec(_spec)
sys.modules["check_display_safe"] = check_display_safe
_spec.loader.exec_module(check_display_safe)


@pytest.mark.parametrize(
    "statement",
    [
        'println!("Subject: {}", info.subject);',
        'println!("  {san}");',
        'println!("  {san:<20}");',
        'eprintln!(\n    "{} ({})",\n    index,\n    info.common_name.as_deref(),\n);',
        'println!("SANs: {}", result.sans.join(", "));',
        'println!("{} {issuer}", display_safe(name));',
    ],
)
def test_unescaped_field_is_reported(statement: str) -> None:
    assert check_display_safe.problems(f"fn f() {{\n{statement}\n}}\n") == [2]


@pytest.mark.parametrize(
    "statement",
    [
        'println!("Subject: {}", display_safe(&info.subject));',
        'println!("SANs: {}", crate::debug::display_safe_list(&sans));',
        'println!("the subject and issuer differ");',
        'println!("{{san}}");',
        'println!("{}", info.not_after); // subject',
        '// println!("{}", info.subject);',
        'let c = \'"\'; println!("subject");',
        'println!("{}", subject_count);',
        'let s = format!("{}", info.subject);',
    ],
)
def test_escaped_or_unrelated_statement_passes(statement: str) -> None:
    assert check_display_safe.problems(f"fn f() {{\n{statement}\n}}\n") == []


def test_command_names_the_file_and_line(tmp_path: Path) -> None:
    (tmp_path / "bad.rs").write_text('\nprintln!("{}", c.issuer);\n', encoding="utf-8")
    result = CliRunner().invoke(check_display_safe.main, [str(tmp_path)])
    assert result.exit_code == 1
    assert "bad.rs:2" in result.output


def test_the_repository_passes() -> None:
    result = CliRunner().invoke(check_display_safe.main, [])
    assert result.exit_code == 0, result.output
