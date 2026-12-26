#!/usr/bin/env python3
"""Offline repository validator for titanhold-level (stdlib only)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {".git", "__pycache__", ".venv", "exports", "logs", "secrets"}
TEXT_EXTS = {".ps1", ".psm1", ".psd1", ".json", ".md", ".yml", ".yaml", ".py", ".sh"}

SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
EXIT_CODE_KEY_RE = re.compile(r"^\d+$")
MAX_TRACKED_TEXT_BYTES = 5 * 1024 * 1024

SCRIPT_META_REQUIRED = {
    "id",
    "name",
    "description",
    "version",
    "platform",
    "language",
    "category",
    "script_path",
    "run_as",
    "timeout_seconds",
    "powershell_versions",
    "mutates_system",
    "variables",
    "exit_codes",
    "tags",
}
SCRIPT_META_ALLOWED = SCRIPT_META_REQUIRED | {
    "requires_reboot_possible",
    "output_format",
    "references",
    "last_reviewed",
}

BLUEPRINT_REQUIRED = {
    "id",
    "kind",
    "name",
    "description",
    "version",
    "status",
    "spec",
    "ui_setup_steps",
}
BLUEPRINT_ALLOWED = BLUEPRINT_REQUIRED | {"platforms", "tags", "last_reviewed"}

FORBIDDEN_CONTENT_PATTERNS = [
    ("Private key block", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}\b")),
    (
        "Hardcoded LEVEL_API_KEY assignment",
        re.compile(
            r"""LEVEL_API_KEY\s*=\s*['"]?(?!replace_with_|your_|<|\$)[A-Za-z0-9_\-.]{16,}"""
        ),
    ),
    (
        "Hardcoded LEVEL_WEBHOOK_SECRET assignment",
        re.compile(
            r"""LEVEL_WEBHOOK_SECRET\s*=\s*['"]?(?!replace_with_|your_|<|\$|test-)[A-Za-z0-9_\-.]{16,}"""
        ),
    ),
    (
        "Live Level agent --key flag",
        re.compile(
            r"""level(?:\.exe)?['"]?\s+--key\s+(?!<|replace_with_|your_|\$)([A-Za-z0-9_\-.]{8,})""",
            re.IGNORECASE,
        ),
    ),
    (
        "JWT token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "Live Level webhook URL token",
        re.compile(
            r"https://api\.level\.io/v2/automations/webhooks/(?!abc123|\{token\}|\{webhook_token\}|<)[A-Za-z0-9_\-]{12,}"
        ),
    ),
    (
        "Live Level enrollment download URL",
        re.compile(r"https://downloads\.level\.io/install/[A-Za-z0-9_\-/]{8,}"),
    ),
]

BANNED_PS_PATTERNS = [
    ("Convert::ToHexString (.NET 5+ only)", re.compile(r"\[Convert\]::ToHexString\b")),
    (
        "RandomNumberGenerator::Fill (.NET Core+ only)",
        re.compile(r"RandomNumberGenerator\]::Fill\b"),
    ),
    (
        "CryptographicOperations::FixedTimeEquals (.NET Core+ only)",
        re.compile(r"FixedTimeEquals\b"),
    ),
    ("ConvertFrom-Json -AsHashtable (PS 6+ only)", re.compile(r"-AsHashtable\b")),
]

ALLOWED_PLUGIN_KEYS = {
    "name",
    "description",
    "logo",
    "suggestedPrompts",
    "displayName",
    "version",
    "author",
    "homepage",
    "repository",
    "disabled",
}

LANGUAGE_ALLOWED_EXTS: dict[str, tuple[str, ...]] = {
    "powershell": (".ps1",),
    "bash": (".sh", ".bash"),
    "zsh": (".zsh",),
    "python": (".py",),
    "osquery": (".sql",),
    "ansible": (".yml", ".yaml"),
    "go": (".go",),
}
SCRIPT_EXTS = {ext for exts in LANGUAGE_ALLOWED_EXTS.values() for ext in exts} | {".bat", ".cmd"}

PS7_SYNTAX_PATTERNS = [
    ("Pipeline chain && (PS 7+ only)", re.compile(r"\s&&\s")),
    ("Pipeline chain || (PS 7+ only)", re.compile(r"\s\|\|\s")),
    ("Ternary operator ? : (PS 7+ only)", re.compile(r"(?<=\S)\s+\?\s+[^;\n]+?\s+:\s+")),
    ("Null-coalescing ?? (PS 7+ only)", re.compile(r"\s\?\?\s")),
    ("Null-coalescing assignment ??= (PS 7+ only)", re.compile(r"\s\?\?=\s")),
    ("Null-conditional ?. (PS 7+ only)", re.compile(r"\?\.\w")),
    ("Test-Json cmdlet (PS 6+ only)", re.compile(r"\bTest-Json\b")),
    ("-AsArray parameter (PS 6+ only)", re.compile(r"-AsArray\b")),
    ("-FollowSymlink parameter (PS 6+ only)", re.compile(r"-FollowSymlink\b")),
]

REMOVED_PS7_CMDLETS = [
    ("Enable-ComputerRestore (removed in PS 6/7+)", re.compile(r"\bEnable-ComputerRestore\b")),
    ("Get-ComputerRestorePoint (removed in PS 6/7+)", re.compile(r"\bGet-ComputerRestorePoint\b")),
    ("Checkpoint-Computer (removed in PS 6/7+)", re.compile(r"\bCheckpoint-Computer\b")),
    ("Get-WmiObject (removed in PS 6/7+)", re.compile(r"\bGet-WmiObject\b")),
]


def _consume_ps_double_quoted(text: str, start: int) -> tuple[str, int]:
    """Consume a PowerShell double-quoted string starting at index start.

    Handles ``\"`` and ``\"\"`` escapes and arbitrarily nested ``$(...)``
    subexpressions containing single- or double-quoted strings and comments.
    """
    out: list[str] = ['"']
    i = start + 1
    n = len(text)
    subexpr_depth = 0
    while i < n:
        ch = text[i]
        if subexpr_depth > 0:
            if ch == "<" and i + 1 < n and text[i + 1] == "#":
                out.append("  ")
                i += 2
                while i < n:
                    if text[i] == "#" and i + 1 < n and text[i + 1] == ">":
                        out.append("  ")
                        i += 2
                        break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue
            if ch == "#":
                while i < n and text[i] != "\n":
                    i += 1
                continue
            if ch == "'":
                out.append("'")
                i += 1
                while i < n:
                    if text[i] == "'":
                        if i + 1 < n and text[i + 1] == "'":
                            i += 2
                            continue
                        i += 1
                        break
                    if text[i] == "\n":
                        out.append("\n")
                    i += 1
                out.append("'")
                continue
            if ch == '"':
                nested, i = _consume_ps_double_quoted(text, i)
                out.append(nested)
                continue
            if ch == "$" and i + 1 < n and text[i + 1] == "(":
                out.append("$(")
                subexpr_depth += 1
                i += 2
                continue
            if ch == "(":
                out.append("(")
                subexpr_depth += 1
                i += 1
                continue
            if ch == ")":
                out.append(")")
                subexpr_depth -= 1
                i += 1
                continue
            out.append(ch)
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            out.append("$(")
            subexpr_depth = 1
            i += 2
            continue
        if ch == "`" and i + 1 < n:
            if text[i + 1] == "\n":
                out.append("\n")
            i += 2
            continue
        if ch == '"':
            if i + 1 < n and text[i + 1] == '"':
                i += 2
                continue
            i += 1
            break
        if ch == "\n":
            out.append("\n")
        i += 1
    out.append('"')
    return "".join(out), i


def _strip_ps_strings_and_comments(text: str) -> str:
    """Replace PowerShell comments and string bodies while preserving newlines and quote tokens."""
    out: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        # Block comment <# ... #>
        if ch == "<" and i + 1 < n and text[i + 1] == "#":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "#" and i + 1 < n and text[i + 1] == ">":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        # Line comment # ...
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        # Here-strings @' ... '@ or @" ... "@
        if ch == "@" and i + 1 < n and text[i + 1] in ("'", '"'):
            quote = text[i + 1]
            j = i + 2
            while j < n and text[j] in (" ", "\t"):
                j += 1
            if j < n and text[j] == "\n":
                out.append(quote + quote + "\n")
                i = j + 1
                while i < n:
                    if text[i] == quote and i + 1 < n and text[i + 1] == "@":
                        # Only valid at start of line
                        if i > 0 and text[i - 1] == "\n":
                            out.append("  ")
                            i += 2
                            break
                    out.append("\n" if text[i] == "\n" else " ")
                    i += 1
                continue
        # Single-quoted string ('' escapes ')
        if ch == "'":
            out.append("'")
            i += 1
            while i < n:
                if text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        i += 2
                        continue
                    i += 1
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            out.append("'")
            continue
        # Double-quoted string (`" and "" escape ", nested $(...) subexpressions preserved)
        if ch == '"':
            consumed, i = _consume_ps_double_quoted(text, i)
            out.append(consumed)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _check_removed_ps7_cmdlets(path: Path, rel: str, errors: list[str]) -> None:
    stripped = _strip_ps_strings_and_comments(path.read_text(encoding="utf-8"))
    for line_no, line in enumerate(stripped.splitlines(), start=1):
        for label, pattern in REMOVED_PS7_CMDLETS:
            if pattern.search(line):
                errors.append(
                    f"{rel}:{line_no}: PS 7+ incompatible cmdlet ({label})"
                )


def iter_repo_files() -> tuple[list[Path], set[Path]]:
    files: set[Path] = set()
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(ROOT).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        files.add(path.resolve())

    tracked: set[Path] = set()
    try:
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ROOT,
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            for entry in proc.stdout.split(b"\x00"):
                if not entry:
                    continue
                rel_str = entry.decode("utf-8", errors="surrogateescape")
                candidate = (ROOT / rel_str).resolve()
                if candidate.is_file():
                    tracked.add(candidate)
                    files.add(candidate)
    except (FileNotFoundError, OSError):
        pass

    return sorted(files), tracked


def validate_text_hygiene(
    files: list[Path], errors: list[str], tracked: set[Path] | None = None
) -> None:
    tracked_set = tracked or set()
    for path in files:
        in_text_exts = path.suffix.lower() in TEXT_EXTS
        is_tracked = path in tracked_set
        if not in_text_exts and not is_tracked:
            continue
        rel = path.relative_to(ROOT).as_posix()
        if not in_text_exts:
            try:
                if path.stat().st_size >= MAX_TRACKED_TEXT_BYTES:
                    continue
            except OSError:
                continue
        raw = path.read_bytes()
        if not in_text_exts and b"\x00" in raw:
            continue
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: contains UTF-8 BOM (must be BOM-free UTF-8)")
        if b"\r\n" in raw:
            errors.append(f"{rel}: contains CRLF line endings (expected LF)")
        if b"\r" in raw.replace(b"\r\n", b""):
            errors.append(f"{rel}: contains bare CR line endings (expected LF)")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{rel}: invalid UTF-8 ({exc})")
            continue

        for label, pattern in FORBIDDEN_CONTENT_PATTERNS:
            if pattern.search(text):
                errors.append(f"{rel}: potential secret detected ({label})")

        if path.suffix.lower() in {".ps1", ".psm1", ".psd1"}:
            stripped_ps = _strip_ps_strings_and_comments(text)
            for label, pattern in BANNED_PS_PATTERNS:
                if pattern.search(stripped_ps):
                    errors.append(f"{rel}: PS 5.1 incompatible API ({label})")
            for line_no, line in enumerate(stripped_ps.splitlines(), start=1):
                for label, pattern in PS7_SYNTAX_PATTERNS:
                    if pattern.search(line):
                        errors.append(
                            f"{rel}:{line_no}: PS 5.1 incompatible syntax ({label})"
                        )


def validate_schemas(errors: list[str]) -> None:
    for path in sorted((ROOT / "schemas").glob("*.json")):
        rel = path.relative_to(ROOT).as_posix()
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON ({exc})")


def check_string(
    rel: str,
    data: dict[str, Any],
    key: str,
    min_len: int,
    errors: list[str],
    max_len: int | None = None,
) -> None:
    val = data.get(key)
    if not isinstance(val, str) or len(val.strip()) < min_len:
        errors.append(f"{rel}: '{key}' must be a string of length >= {min_len}")
    elif max_len is not None and len(val) > max_len:
        errors.append(f"{rel}: '{key}' must be a string of length <= {max_len}")


def validate_script_meta(rel: str, data: dict[str, Any], errors: list[str]) -> None:
    keys = set(data.keys())
    missing = sorted(SCRIPT_META_REQUIRED - keys)
    extra = sorted(keys - SCRIPT_META_ALLOWED)
    if missing:
        errors.append(f"{rel}: missing required keys: {', '.join(missing)}")
    if extra:
        errors.append(f"{rel}: unexpected keys: {', '.join(extra)}")

    if not isinstance(data.get("id"), str) or not SLUG_RE.match(data["id"]):
        errors.append(f"{rel}: 'id' must match kebab-case slug")
    check_string(rel, data, "name", 3, errors, max_len=100)
    check_string(rel, data, "description", 10, errors, max_len=500)

    if not isinstance(data.get("version"), str) or not SEMVER_RE.match(data["version"]):
        errors.append(f"{rel}: 'version' must match semver X.Y.Z")

    enums = {
        "platform": {"windows", "macos", "linux", "cross-platform"},
        "language": {"powershell", "bash", "zsh", "python", "osquery", "ansible", "go"},
        "category": {
            "diagnostics",
            "inventory",
            "maintenance",
            "remediation",
            "security",
            "software",
            "template",
        },
        "run_as": {"system", "current_user", "either"},
    }
    for key, allowed in enums.items():
        if data.get(key) not in allowed:
            errors.append(f"{rel}: '{key}' must be one of {sorted(allowed)}")

    if "output_format" in data and data["output_format"] not in {"text", "json", "mixed"}:
        errors.append(f"{rel}: 'output_format' must be text, json, or mixed")

    timeout = data.get("timeout_seconds")
    if not isinstance(timeout, int) or isinstance(timeout, bool) or not (10 <= timeout <= 3600):
        errors.append(f"{rel}: 'timeout_seconds' must be integer 10..3600")

    ps_versions = data.get("powershell_versions")
    if (
        not isinstance(ps_versions, list)
        or not ps_versions
        or any(v not in {"5.1", "7+"} for v in ps_versions)
    ):
        errors.append(f"{rel}: 'powershell_versions' must be non-empty subset of ['5.1', '7+']")

    if not isinstance(data.get("mutates_system"), bool):
        errors.append(f"{rel}: 'mutates_system' must be boolean")

    if "requires_reboot_possible" in data and not isinstance(
        data["requires_reboot_possible"], bool
    ):
        errors.append(f"{rel}: 'requires_reboot_possible' must be boolean")

    lang = data.get("language")
    allowed_exts = LANGUAGE_ALLOWED_EXTS.get(lang, (".ps1",))
    stem_rel = rel[: -len(".meta.json")]
    script_path = data.get("script_path")
    if not isinstance(script_path, str) or not (ROOT / script_path).is_file():
        errors.append(f"{rel}: 'script_path' does not exist on disk ({script_path!r})")
    else:
        expected_paths = [stem_rel + ext for ext in allowed_exts]
        if script_path not in expected_paths:
            errors.append(
                f"{rel}: 'script_path' ({script_path!r}) must match companion script {' or '.join(repr(p) for p in expected_paths)}"
            )

    variables = data.get("variables")
    if not isinstance(variables, list):
        errors.append(f"{rel}: 'variables' must be a list")
    else:
        for idx, var in enumerate(variables):
            if not isinstance(var, dict):
                errors.append(f"{rel}: variables[{idx}] must be an object")
                continue
            v_req = {"name", "type", "required", "description"}
            v_allowed = v_req | {"default"}
            if not v_req.issubset(var.keys()):
                errors.append(f"{rel}: variables[{idx}] missing keys {sorted(v_req - var.keys())}")
            if var.keys() - v_allowed:
                errors.append(f"{rel}: variables[{idx}] unexpected keys {sorted(var.keys() - v_allowed)}")
            if not isinstance(var.get("name"), str) or not VAR_NAME_RE.match(var["name"]):
                errors.append(f"{rel}: variables[{idx}].name invalid")
            v_type = var.get("type")
            if v_type not in {"string", "integer", "boolean", "secret"}:
                errors.append(f"{rel}: variables[{idx}].type invalid")
            if not isinstance(var.get("required"), bool):
                errors.append(f"{rel}: variables[{idx}].required must be boolean")
            v_desc = var.get("description")
            if not isinstance(v_desc, str) or len(v_desc.strip()) < 3:
                errors.append(f"{rel}: variables[{idx}].description must be a string of length >= 3")
            if "default" in var and var["default"] is not None:
                default_val = var["default"]
                if v_type in {"string", "secret"} and not isinstance(default_val, str):
                    errors.append(f"{rel}: variables[{idx}].default must be a string for type '{v_type}'")
                elif v_type == "integer" and (
                    not isinstance(default_val, int) or isinstance(default_val, bool)
                ):
                    errors.append(f"{rel}: variables[{idx}].default must be an integer for type 'integer'")
                elif v_type == "boolean" and not isinstance(default_val, bool):
                    errors.append(f"{rel}: variables[{idx}].default must be a boolean for type 'boolean'")

    exit_codes = data.get("exit_codes")
    if not isinstance(exit_codes, dict) or "0" not in exit_codes or "1" not in exit_codes:
        errors.append(f"{rel}: 'exit_codes' must be an object containing at least '0' and '1'")
    else:
        for code_key, code_desc in exit_codes.items():
            if not isinstance(code_key, str) or not EXIT_CODE_KEY_RE.match(code_key):
                errors.append(f"{rel}: 'exit_codes' key {code_key!r} must be digits only")
            if not isinstance(code_desc, str) or len(code_desc.strip()) < 3:
                errors.append(
                    f"{rel}: 'exit_codes[{code_key!r}]' description must be a string of length >= 3"
                )

    tags = data.get("tags")
    if not isinstance(tags, list) or not tags or any(not isinstance(t, str) or not SLUG_RE.match(t) for t in tags):
        errors.append(f"{rel}: 'tags' must be non-empty list of kebab-case strings")

    if "references" in data:
        refs = data["references"]
        if not isinstance(refs, list) or any(not isinstance(r, str) or not r.startswith("https://") for r in refs):
            errors.append(f"{rel}: 'references' must be a list of https:// URLs")

    if "last_reviewed" in data:
        if not isinstance(data["last_reviewed"], str) or not DATE_RE.match(data["last_reviewed"]):
            errors.append(f"{rel}: 'last_reviewed' must be YYYY-MM-DD")


def validate_scripts_tree(errors: list[str]) -> None:
    scripts_dir = ROOT / "scripts"
    script_files = sorted(
        p
        for p in scripts_dir.rglob("*")
        if p.is_file()
        and not p.name.endswith(".meta.json")
        and p.suffix.lower() in SCRIPT_EXTS
    )
    meta_files = sorted(scripts_dir.rglob("*.meta.json"))
    seen_ids: dict[str, str] = {}

    script_by_stem: dict[str, list[Path]] = {}
    for p in script_files:
        stem = p.with_suffix("").relative_to(ROOT).as_posix()
        script_by_stem.setdefault(stem, []).append(p)
    meta_stems = {
        (p.parent / p.name[: -len(".meta.json")]).relative_to(ROOT).as_posix()
        for p in meta_files
    }

    for stem in sorted(set(script_by_stem.keys()) - meta_stems):
        for p in script_by_stem[stem]:
            errors.append(f"{p.relative_to(ROOT).as_posix()}: missing companion .meta.json")
    for stem in sorted(meta_stems - set(script_by_stem.keys())):
        errors.append(f"{stem}.meta.json: missing companion script")

    for meta_path in meta_files:
        rel = meta_path.relative_to(ROOT).as_posix()
        stem = (meta_path.parent / meta_path.name[: -len(".meta.json")]).relative_to(ROOT).as_posix()
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON ({exc})")
            continue
        if not isinstance(data, dict):
            errors.append(f"{rel}: root JSON value must be an object")
            continue
        validate_script_meta(rel, data, errors)
        script_path = data.get("script_path")
        if stem in script_by_stem and len(script_by_stem[stem]) > 1:
            for p in script_by_stem[stem]:
                p_rel = p.relative_to(ROOT).as_posix()
                if isinstance(script_path, str) and p_rel != script_path:
                    errors.append(
                        f"{p_rel}: orphan companion script (metadata points to {script_path!r})"
                    )
        ps_versions = data.get("powershell_versions")
        if (
            isinstance(ps_versions, list)
            and "7+" in ps_versions
            and isinstance(script_path, str)
            and script_path.lower().endswith(".ps1")
            and (ROOT / script_path).is_file()
        ):
            _check_removed_ps7_cmdlets(ROOT / script_path, script_path, errors)
        sid = data.get("id")
        if isinstance(sid, str):
            if sid in seen_ids:
                errors.append(f"{rel}: duplicate script id '{sid}' (also in {seen_ids[sid]})")
            else:
                seen_ids[sid] = rel


def validate_blueprints(errors: list[str]) -> None:
    bp_dir = ROOT / "blueprints"
    bp_files = sorted(bp_dir.rglob("*.json"))
    known_ids: set[str] = set()
    parsed: list[tuple[str, dict[str, Any]]] = []

    for bp_path in bp_files:
        rel = bp_path.relative_to(ROOT).as_posix()
        try:
            data = json.loads(bp_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON ({exc})")
            continue
        if not isinstance(data, dict):
            errors.append(f"{rel}: root JSON value must be an object")
            continue
        parsed.append((rel, data))
        if isinstance(data.get("id"), str):
            if data["id"] in known_ids:
                errors.append(f"{rel}: duplicate blueprint id '{data['id']}'")
            known_ids.add(data["id"])

    for rel, data in parsed:
        keys = set(data.keys())
        missing = sorted(BLUEPRINT_REQUIRED - keys)
        extra = sorted(keys - BLUEPRINT_ALLOWED)
        if missing:
            errors.append(f"{rel}: missing required keys: {', '.join(missing)}")
        if extra:
            errors.append(f"{rel}: unexpected keys: {', '.join(extra)}")
        if not isinstance(data.get("id"), str) or not SLUG_RE.match(data["id"]):
            errors.append(f"{rel}: 'id' must match kebab-case slug")
        if data.get("kind") not in {"automation", "monitor_policy", "custom_fields"}:
            errors.append(f"{rel}: invalid 'kind'")
        if data.get("status") not in {"draft", "reference", "active"}:
            errors.append(f"{rel}: invalid 'status'")
        if not isinstance(data.get("version"), str) or not SEMVER_RE.match(data["version"]):
            errors.append(f"{rel}: 'version' must match semver X.Y.Z")
        check_string(rel, data, "name", 3, errors, max_len=120)
        check_string(rel, data, "description", 10, errors, max_len=600)
        if "platforms" in data:
            platforms = data["platforms"]
            if not isinstance(platforms, list) or any(
                p not in {"windows", "macos", "linux"} for p in platforms
            ):
                errors.append(
                    f"{rel}: 'platforms' must be a list of elements from ['windows', 'macos', 'linux']"
                )
        if "tags" in data:
            bp_tags = data["tags"]
            if not isinstance(bp_tags, list) or any(
                not isinstance(t, str) or not SLUG_RE.match(t) for t in bp_tags
            ):
                errors.append(f"{rel}: 'tags' must be a list of kebab-case strings")
        if not isinstance(data.get("spec"), dict):
            errors.append(f"{rel}: 'spec' must be an object")
        steps = data.get("ui_setup_steps")
        if not isinstance(steps, list) or not steps or any(not isinstance(s, str) or len(s) < 5 for s in steps):
            errors.append(f"{rel}: 'ui_setup_steps' must be non-empty list of strings")
        if "last_reviewed" in data:
            if not isinstance(data["last_reviewed"], str) or not DATE_RE.match(data["last_reviewed"]):
                errors.append(f"{rel}: 'last_reviewed' must be YYYY-MM-DD")

        # Validate internal script/policy references recursively
        def check_refs(node: Any) -> None:
            if isinstance(node, dict):
                for k, v in node.items():
                    if k in {"script_ref", "remediation_ref"} and isinstance(v, str):
                        if not (ROOT / v).is_file():
                            errors.append(f"{rel}: '{k}' target not found ({v})")
                    elif k == "monitor_policy_ref" and isinstance(v, str):
                        if v not in known_ids:
                            errors.append(f"{rel}: 'monitor_policy_ref' id not found ({v})")
                    else:
                        check_refs(v)
            elif isinstance(node, list):
                for item in node:
                    check_refs(item)

        check_refs(data.get("spec"))


def validate_skills(errors: list[str]) -> None:
    plugin_path = ROOT / "plugin.json"
    if plugin_path.is_file():
        try:
            plugin = json.loads(plugin_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"plugin.json: invalid JSON ({exc})")
        else:
            if not isinstance(plugin, dict):
                errors.append("plugin.json: root JSON value must be an object")
            else:
                extra_keys = sorted(set(plugin.keys()) - ALLOWED_PLUGIN_KEYS)
                if extra_keys:
                    errors.append(
                        f"plugin.json: unexpected top-level keys: {', '.join(extra_keys)}"
                    )
                logo = plugin.get("logo")
                if logo and not (ROOT / logo).is_file():
                    errors.append(f"plugin.json: missing logo asset '{logo}'")
    skills_cfg = ROOT / ".agents" / "skills.json"
    if skills_cfg.is_file():
        try:
            cfg = json.loads(skills_cfg.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f".agents/skills.json: invalid JSON ({exc})")
        else:
            if not isinstance(cfg, dict):
                errors.append(".agents/skills.json: root JSON value must be an object")
            else:
                for entry in cfg.get("entries", []):
                    if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                        errors.append(".agents/skills.json: invalid entry in 'entries'")
                    elif not (ROOT / entry["path"]).is_dir():
                        errors.append(f".agents/skills.json: missing path '{entry['path']}'")

    skills_dir = ROOT / "skills"
    if not skills_dir.is_dir():
        errors.append("skills: directory missing")
        return
    for skill_dir in sorted(p for p in skills_dir.iterdir() if p.is_dir()):
        skill_md = skill_dir / "SKILL.md"
        rel = skill_md.relative_to(ROOT).as_posix()
        if not skill_md.is_file():
            errors.append(f"{rel}: missing SKILL.md")
            continue
        text = skill_md.read_text(encoding="utf-8")
        if not text.startswith("---\n"):
            errors.append(f"{rel}: missing YAML frontmatter")
            continue
        parts = text.split("---\n", 2)
        if len(parts) < 3:
            errors.append(f"{rel}: unclosed YAML frontmatter")
            continue
        frontmatter = parts[1]
        name_match = re.search(r"^name:\s*([a-z0-9-]+)\s*$", frontmatter, re.MULTILINE)
        if not name_match:
            errors.append(f"{rel}: missing or invalid frontmatter 'name'")
        elif name_match.group(1) != skill_dir.name:
            errors.append(f"{rel}: frontmatter name '{name_match.group(1)}' != folder '{skill_dir.name}'")
        if not re.search(r"^description:\s*\S", frontmatter, re.MULTILINE):
            errors.append(f"{rel}: missing frontmatter 'description'")


def _extract_link_path(raw: str) -> str:
    s = raw.strip()
    if s.startswith("<"):
        end = s.find(">")
        if end != -1:
            return s[1:end].strip()
    parts = re.split(r"""\s+["']""", s, maxsplit=1)
    return parts[0].strip()


def validate_markdown_links(files: list[Path], errors: list[str]) -> None:
    link_re = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    ref_def_re = re.compile(r"^\[([^\]]+)\]:\s*(<[^>]+>|\S+)", re.MULTILINE)
    fence_re = re.compile(r"(```+|~~~+)[\s\S]*?\1")
    inline_re = re.compile(r"`[^`\n]+`")
    root_resolved = ROOT.resolve()
    for path in files:
        if path.suffix.lower() != ".md":
            continue
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        cleaned = inline_re.sub("", fence_re.sub("", text))

        raw_targets: list[str] = [m.group(1) for m in link_re.finditer(cleaned)]
        for ref_match in ref_def_re.finditer(cleaned):
            if not ref_match.group(1).startswith("^"):
                raw_targets.append(ref_match.group(2))

        for raw_target in raw_targets:
            extracted = _extract_link_path(raw_target)
            if not extracted:
                continue
            if extracted.lower().startswith("file://"):
                errors.append(f"{rel}: forbidden file:// link '{raw_target}'")
                continue
            if extracted.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_no_anchor = extracted.split("#", 1)[0]
            if not target_no_anchor:
                continue
            unquoted = unquote(target_no_anchor)
            resolved = (path.parent / unquoted).resolve()
            try:
                resolved.relative_to(root_resolved)
            except ValueError:
                errors.append(
                    f"{rel}: relative link '{raw_target}' escapes repository root"
                )
                continue
            if not resolved.exists():
                errors.append(f"{rel}: broken relative link '{raw_target}'")

        stripped_links = ref_def_re.sub("", link_re.sub("", cleaned))
        for bare_match in re.finditer(r"(?i)\bfile://\S*", stripped_links):
            errors.append(f"{rel}: forbidden file:// URI '{bare_match.group(0)}'")


def validate_catalog(errors: list[str]) -> None:
    tools_dir = str(Path(__file__).resolve().parent)
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    try:
        import build_catalog
    except Exception as exc:
        errors.append(f"docs/CATALOG.md: failed to import build_catalog ({exc})")
        return

    catalog_path = build_catalog.CATALOG_PATH
    if not catalog_path.is_file():
        errors.append("docs/CATALOG.md: missing (run tools/build_catalog.py)")
        return
    try:
        expected = build_catalog.build_markdown()
        actual = catalog_path.read_text(encoding="utf-8")
    except Exception as exc:
        errors.append(f"docs/CATALOG.md: failed to verify catalog freshness ({exc})")
        return
    if actual != expected:
        errors.append("docs/CATALOG.md: out of date (run tools/build_catalog.py)")


def main() -> int:
    errors: list[str] = []
    files, tracked = iter_repo_files()
    validate_text_hygiene(files, errors, tracked)
    validate_schemas(errors)
    validate_scripts_tree(errors)
    validate_blueprints(errors)
    validate_skills(errors)
    validate_markdown_links(files, errors)
    validate_catalog(errors)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"\nValidation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1

    print(f"OK: validated {len(files)} file(s) with 0 errors.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
