"""Unit tests for tools/validate_repo.py hygiene, PS 5.1/7+ syntax, plugin, and companion checks."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import validate_repo  # noqa: E402


def _base_meta(script_path: str, language: str = "powershell", platform: str = "windows") -> dict:
    return {
        "id": "sample-script",
        "name": "Sample Script",
        "description": "Checks validator handling for companion script extensions.",
        "version": "1.0.0",
        "platform": platform,
        "language": language,
        "category": "diagnostics",
        "script_path": script_path,
        "run_as": "system",
        "timeout_seconds": 60,
        "powershell_versions": ["5.1", "7+"],
        "mutates_system": False,
        "variables": [],
        "exit_codes": {"0": "Success", "1": "Failure"},
        "tags": ["diagnostics"],
    }


class TestValidateRepoChecks(unittest.TestCase):
    def test_bare_cr_and_crlf_detection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bare_cr = tmp / "bare.md"
            bare_cr.write_bytes(b"line1\rline2\n")
            crlf = tmp / "crlf.md"
            crlf.write_bytes(b"line1\r\nline2\n")
            errors: list[str] = []
            with mock.patch.object(validate_repo, "ROOT", tmp):
                validate_repo.validate_text_hygiene([bare_cr, crlf], errors)
            self.assertTrue(any("bare CR" in e and "bare.md" in e for e in errors), errors)
            self.assertTrue(any("CRLF" in e and "crlf.md" in e for e in errors), errors)
            self.assertFalse(any("bare CR" in e and "crlf.md" in e for e in errors), errors)

    def test_markdown_file_uri_rejection_respects_code_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bad = tmp / "bad.md"
            bad.write_text(
                "See [x](file:///tmp/secret.txt) and bare file:///etc/passwd\n",
                encoding="utf-8",
            )
            good = tmp / "good.md"
            good.write_text(
                "Mention `file:///example` inline.\n\n```text\n[x](file:///example)\n```\n",
                encoding="utf-8",
            )
            errors: list[str] = []
            with mock.patch.object(validate_repo, "ROOT", tmp):
                validate_repo.validate_markdown_links([bad, good], errors)
            self.assertTrue(any("forbidden file:// link" in e and "bad.md" in e for e in errors), errors)
            self.assertTrue(any("forbidden file:// URI" in e and "bad.md" in e for e in errors), errors)
            self.assertFalse(any("good.md" in e for e in errors), errors)

    def test_ps7_ternary_and_quoted_chain_traps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            bad = tmp / "Bad.ps1"
            bad.write_text(
                "\n".join(
                    [
                        "$x = $ok ? 'yes' : 'no'",
                        "Write-Output 'a' && Write-Output 'b'",
                        'Write-Output "a" || exit 1',
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            good = tmp / "Good.ps1"
            good.write_text(
                "\n".join(
                    [
                        "# $x = $ok ? 'a' : 'b' && exit 1",
                        "$re = '^(?:foo|bar)$'",
                        "$msg = 'a && b || c ? d : e'",
                        "$here = @'",
                        "line with && and || and $a ? 1 : 2",
                        "'@",
                        "Write-Output ($msg -eq 'ok')",
                        "",
                    ]
                ),
                encoding="utf-8",
            )
            errors: list[str] = []
            with mock.patch.object(validate_repo, "ROOT", tmp):
                validate_repo.validate_text_hygiene([bad, good], errors)
            self.assertTrue(any("Bad.ps1:1:" in e and "Ternary" in e for e in errors), errors)
            self.assertTrue(any("Bad.ps1:2:" in e and "&&" in e for e in errors), errors)
            self.assertTrue(any("Bad.ps1:3:" in e and "||" in e for e in errors), errors)
            self.assertFalse(any("Good.ps1" in e for e in errors), errors)

    def test_plugin_json_unknown_keys(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "skills").mkdir()
            (tmp / "plugin.json").write_text(
                json.dumps({"name": "demo", "unknownField": True}),
                encoding="utf-8",
            )
            errors: list[str] = []
            with mock.patch.object(validate_repo, "ROOT", tmp):
                validate_repo.validate_skills(errors)
            self.assertTrue(any("unexpected top-level keys: unknownField" in e for e in errors), errors)

            (tmp / "plugin.json").write_text("{not valid json", encoding="utf-8")
            errors = []
            with mock.patch.object(validate_repo, "ROOT", tmp):
                validate_repo.validate_skills(errors)
            self.assertTrue(any("invalid JSON" in e for e in errors), errors)

    def test_heli_t5_29_validator_edge_cases(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "skills").mkdir()
            (tmp / ".agents").mkdir()
            (tmp / ".agents" / "skills.json").write_text("{broken json", encoding="utf-8", newline="\n")
            errors: list[str] = []
            with mock.patch.object(validate_repo, "ROOT", tmp):
                validate_repo.validate_skills(errors)
            self.assertTrue(any(".agents/skills.json: invalid JSON" in e for e in errors), errors)

            # Nested quotes inside "$(...)" and banned PS API only in comment must not false-positive
            ps_ok = tmp / "Nested.ps1"
            ps_ok.write_text(
                "\n".join(
                    [
                        "# Avoid [Convert]::ToHexString() in PS 5.1",
                        '$msg = "value=$($obj.Name -replace "foo", "bar")"',
                        "Write-Output $msg",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            ps_bad = tmp / "RealBad.ps1"
            ps_bad.write_text(
                '$msg = "value=$($obj.Name -replace "foo", "bar")"\n$x = $ok ? 1 : 2\n',
                encoding="utf-8",
                newline="\n",
            )
            errors = []
            with mock.patch.object(validate_repo, "ROOT", tmp):
                validate_repo.validate_text_hygiene([ps_ok, ps_bad], errors)
            self.assertFalse(any("Nested.ps1" in e for e in errors), errors)
            self.assertTrue(any("RealBad.ps1:2:" in e and "Ternary" in e for e in errors), errors)

    def test_non_ps1_companion_extensions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            win_diag = tmp / "scripts" / "windows" / "diagnostics"
            win_diag.mkdir(parents=True)
            linux_diag = tmp / "scripts" / "linux" / "diagnostics"
            linux_diag.mkdir(parents=True)

            # Orphan .sh script without metadata
            (win_diag / "Orphan.sh").write_text("exit 0\n", encoding="utf-8")

            # Mismatched powershell metadata pointing to .sh
            (win_diag / "Mismatch.sh").write_text("exit 0\n", encoding="utf-8")
            (win_diag / "Mismatch.meta.json").write_text(
                json.dumps(_base_meta("scripts/windows/diagnostics/Mismatch.sh", language="powershell")),
                encoding="utf-8",
            )

            # Dual companion files sharing one stem
            (win_diag / "Dual.ps1").write_text("exit 0\n", encoding="utf-8")
            (win_diag / "Dual.sh").write_text("exit 0\n", encoding="utf-8")
            dual_meta = _base_meta("scripts/windows/diagnostics/Dual.ps1", language="powershell")
            dual_meta["id"] = "dual-script"
            (win_diag / "Dual.meta.json").write_text(json.dumps(dual_meta), encoding="utf-8")

            # Valid bash companion script
            (linux_diag / "Valid.sh").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            bash_meta = _base_meta(
                "scripts/linux/diagnostics/Valid.sh", language="bash", platform="linux"
            )
            bash_meta["id"] = "valid-bash"
            (linux_diag / "Valid.meta.json").write_text(json.dumps(bash_meta), encoding="utf-8")

            errors: list[str] = []
            with mock.patch.object(validate_repo, "ROOT", tmp):
                validate_repo.validate_scripts_tree(errors)

            self.assertTrue(any("Orphan.sh: missing companion .meta.json" in e for e in errors), errors)
            self.assertTrue(any("Mismatch.meta.json" in e and "must match companion script" in e for e in errors), errors)
            self.assertTrue(any("Dual.sh: orphan companion script" in e for e in errors), errors)
            self.assertFalse(any("Valid." in e for e in errors), errors)

    def test_ps_multiline_string_preserves_line_numbers(self) -> None:
        src = "$a = 'line1\nline2'\n$b = $ok ? 1 : 2\n"
        stripped = validate_repo._strip_ps_strings_and_comments(src)
        lines = stripped.splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn("?", lines[2])
        self.assertNotIn("line1", stripped)
        self.assertNotIn("line2", stripped)


if __name__ == "__main__":
    unittest.main()
