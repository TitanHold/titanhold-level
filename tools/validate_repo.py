#!/usr/bin/env python3
"""Offline repository validator for levelioscripts (stdlib only)."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {".git", "__pycache__", ".venv", "exports", "logs", "secrets"}
TEXT_EXTS = {".ps1", ".psm1", ".psd1", ".json", ".md", ".yml", ".yaml", ".py", ".sh"}

SLUG_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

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

SECRET_PATTERNS = [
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


def iter_repo_files() -> list[Path]:
    files: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(ROOT).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        files.append(path)
    return sorted(files)


def validate_text_hygiene(files: list[Path], errors: list[str]) -> None:
    for path in files:
        if path.suffix.lower() not in TEXT_EXTS:
            continue
        rel = path.relative_to(ROOT).as_posix()
        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"{rel}: contains UTF-8 BOM (must be BOM-free UTF-8)")
        if b"\r\n" in raw:
            errors.append(f"{rel}: contains CRLF line endings (expected LF)")
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            errors.append(f"{rel}: invalid UTF-8 ({exc})")
            continue

        if rel != ".env.example":
            for label, pattern in SECRET_PATTERNS:
                if pattern.search(text):
                    errors.append(f"{rel}: potential secret detected ({label})")

        if path.suffix.lower() in {".ps1", ".psm1", ".psd1"}:
            for label, pattern in BANNED_PS_PATTERNS:
                if pattern.search(text):
                    errors.append(f"{rel}: PS 5.1 incompatible API ({label})")


def validate_schemas(errors: list[str]) -> None:
    for path in sorted((ROOT / "schemas").glob("*.json")):
        rel = path.relative_to(ROOT).as_posix()
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON ({exc})")


def check_string(
    rel: str, data: dict[str, Any], key: str, min_len: int, errors: list[str]
) -> None:
    val = data.get(key)
    if not isinstance(val, str) or len(val.strip()) < min_len:
        errors.append(f"{rel}: '{key}' must be a string of length >= {min_len}")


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
    check_string(rel, data, "name", 3, errors)
    check_string(rel, data, "description", 10, errors)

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

    script_path = data.get("script_path")
    if not isinstance(script_path, str) or not (ROOT / script_path).is_file():
        errors.append(f"{rel}: 'script_path' does not exist on disk ({script_path!r})")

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
            if var.get("type") not in {"string", "integer", "boolean", "secret"}:
                errors.append(f"{rel}: variables[{idx}].type invalid")
            if not isinstance(var.get("required"), bool):
                errors.append(f"{rel}: variables[{idx}].required must be boolean")

    exit_codes = data.get("exit_codes")
    if not isinstance(exit_codes, dict) or "0" not in exit_codes or "1" not in exit_codes:
        errors.append(f"{rel}: 'exit_codes' must be an object containing at least '0' and '1'")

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
    ps1_files = sorted(scripts_dir.rglob("*.ps1"))
    meta_files = sorted(scripts_dir.rglob("*.meta.json"))
    seen_ids: dict[str, str] = {}

    ps1_stems = {p.with_suffix("").relative_to(ROOT).as_posix() for p in ps1_files}
    meta_stems = {
        (p.parent / p.name[: -len(".meta.json")]).relative_to(ROOT).as_posix()
        for p in meta_files
    }

    for stem in sorted(ps1_stems - meta_stems):
        errors.append(f"{stem}.ps1: missing companion .meta.json")
    for stem in sorted(meta_stems - ps1_stems):
        errors.append(f"{stem}.meta.json: missing companion .ps1")

    for meta_path in meta_files:
        rel = meta_path.relative_to(ROOT).as_posix()
        try:
            data = json.loads(meta_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            errors.append(f"{rel}: invalid JSON ({exc})")
            continue
        if not isinstance(data, dict):
            errors.append(f"{rel}: root JSON value must be an object")
            continue
        validate_script_meta(rel, data, errors)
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
        check_string(rel, data, "name", 3, errors)
        check_string(rel, data, "description", 10, errors)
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
    skills_dir = ROOT / ".agents" / "skills"
    if not skills_dir.is_dir():
        errors.append(".agents/skills: directory missing")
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


def validate_markdown_links(files: list[Path], errors: list[str]) -> None:
    link_re = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
    fence_re = re.compile(r"```[\s\S]*?```")
    inline_re = re.compile(r"`[^`\n]+`")
    for path in files:
        if path.suffix.lower() != ".md":
            continue
        rel = path.relative_to(ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        cleaned = inline_re.sub("", fence_re.sub("", text))
        for match in link_re.finditer(cleaned):
            raw_target = match.group(1).strip()
            if (
                not raw_target
                or raw_target.startswith(("http://", "https://", "mailto:", "#", "file://"))
            ):
                continue
            target_no_anchor = raw_target.split("#", 1)[0]
            if not target_no_anchor:
                continue
            resolved = (path.parent / target_no_anchor).resolve()
            if not resolved.exists():
                errors.append(f"{rel}: broken relative link '{raw_target}'")


def main() -> int:
    errors: list[str] = []
    files = iter_repo_files()
    validate_text_hygiene(files, errors)
    validate_schemas(errors)
    validate_scripts_tree(errors)
    validate_blueprints(errors)
    validate_skills(errors)
    validate_markdown_links(files, errors)

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"\nValidation failed with {len(errors)} error(s).", file=sys.stderr)
        return 1

    print(f"OK: validated {len(files)} file(s) with 0 errors.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
