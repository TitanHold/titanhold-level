#!/usr/bin/env python3
"""Read-only programmatic audit checks for levelioscripts (stdlib only)."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]


def check_git_history() -> None:
    print("=== 1. GIT HISTORY & HYGIENE AUDIT ===")
    log_meta = subprocess.check_output(
        ["git", "log", "--all", "--format=%H|%ai|%s"],
        cwd=REPO,
        text=True,
        encoding="utf-8",
    )
    commits = [line for line in log_meta.splitlines() if line.strip()]
    print(f"Total commits across --all: {len(commits)}")
    for entry in commits:
        sha, date, subj = entry.split("|", 2)
        print(f"  commit {sha[:16]}... (len={len(sha)}) | {date} | {subj}")

    full_patch = subprocess.check_output(
        ["git", "log", "--all", "-p"],
        cwd=REPO,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    patterns = [
        ("Private key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
        ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
        ("GitHub PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
        ("AWS key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
        ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
        ("downloads.level.io install", re.compile(r"downloads\.level\.io/install/[A-Za-z0-9_\-/]{4,}")),
        ("level.exe --key", re.compile(r"level(?:\.exe)?['\"]?\s+--key\s+(?!<redacted>)([^\s'\"`]+)", re.I)),
        (
            "LEVEL_API_KEY value",
            re.compile(
                r"LEVEL_API_KEY\s*=\s*['\"]?(?!replace_with_|your_|\$\{LEVEL_API_KEY\})([A-Za-z0-9_\-.]{12,})"
            ),
        ),
        (
            "LEVEL_WEBHOOK_SECRET value",
            re.compile(r"LEVEL_WEBHOOK_SECRET\s*=\s*['\"]?(?!replace_with_|your_)([A-Za-z0-9_\-.]{12,})"),
        ),
        (
            "Webhook URL token",
            re.compile(
                r"api\.level\.io/v2/automations/webhooks/(?!abc123|\{token\}|\{webhook_token\})([A-Za-z0-9_\-]{6,})"
            ),
        ),
        ("SHA-1 40-char regex", re.compile(r"\{40\}|==\s*40\b|\b40\s*==|\[0-9a-fA-F\]\{40\}")),
    ]
    for label, pat in patterns:
        matches = list(pat.finditer(full_patch))
        print(f"  History scan [{label}]: {len(matches)} match(es)")
        for match in matches[:5]:
            snippet = match.group(0)[:12] + "<REDACTED>"
            print(f"    -> {snippet!r}")


def check_encoding_and_tracked() -> None:
    print("\n=== 2. TRACKED FILES ENCODING & LINE ENDINGS ===")
    tracked = subprocess.check_output(
        ["git", "ls-files"], cwd=REPO, text=True, encoding="utf-8"
    ).splitlines()
    print(f"git ls-files count: {len(tracked)}")
    bom_files: list[str] = []
    crlf_files: list[str] = []
    no_trailing_nl: list[str] = []
    unscanned_by_validator: list[str] = []
    text_exts = {".ps1", ".psm1", ".psd1", ".json", ".md", ".yml", ".yaml", ".py", ".sh"}
    for rel in tracked:
        path = REPO / rel
        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            bom_files.append(rel)
        if b"\r\n" in raw:
            crlf_files.append(rel)
        if not raw.endswith(b"\n"):
            no_trailing_nl.append(rel)
        if path.suffix.lower() not in text_exts:
            unscanned_by_validator.append(rel)
    print(f"  UTF-8 BOM files: {bom_files}")
    print(f"  CRLF files: {crlf_files}")
    print(f"  Missing trailing newline: {no_trailing_nl}")
    print(f"  Tracked files skipped by validate_repo.py TEXT_EXTS: {unscanned_by_validator}")


def check_openapi_parity() -> None:
    print("\n=== 3. OPENAPI V2 SPEC PARITY ===")
    spec = json.loads((REPO / "api/schema/level-v2-rest-api.json").read_text(encoding="utf-8"))
    paths = spec["paths"]
    total_ops = 0
    for path, methods in sorted(paths.items()):
        for verb, op in sorted(methods.items()):
            total_ops += 1
            params = op.get("parameters", [])
            p_summary = [
                f"{p['in']}:{p['name']}{'*' if p.get('required') else ''}"
                + (f"(enum={p['schema']['enum']})" if "enum" in p.get("schema", {}) else "")
                for p in params
            ]
            rb_summary = []
            if "requestBody" in op:
                rb_schema = op["requestBody"]["content"]["application/json"]["schema"]
                req_set = set(rb_schema.get("required", []))
                for k, v in rb_schema.get("properties", {}).items():
                    rb_summary.append(f"{k}{'*' if k in req_set else ''}:{v.get('type')}")
                if "additionalProperties" in rb_schema:
                    rb_summary.append(
                        f"additionalProperties:{rb_schema['additionalProperties'].get('type')}"
                    )
            print(
                f"  {verb.upper():6s} {path:34s} | opId={op.get('operationId'):24s} "
                f"| params={p_summary} | body={rb_summary}"
            )
    print(f"Total paths={len(paths)}, total operations={total_ops}")
    webhooks = list(spec.get("webhooks", {}).keys())
    print(f"OpenAPI webhooks ({len(webhooks)}): {webhooks}")


def check_strict_schemas() -> None:
    print("\n=== 4. STRICT SCHEMA CHECK ON ALL META & BLUEPRINT FILES ===")
    meta_issues: list[str] = []
    for mp in sorted((REPO / "scripts").rglob("*.meta.json")):
        rel = mp.relative_to(REPO).as_posix()
        data = json.loads(mp.read_text(encoding="utf-8"))
        expected_script_path = rel[: -len(".meta.json")] + ".ps1"
        if data.get("script_path") != expected_script_path:
            meta_issues.append(f"{rel}: script_path {data.get('script_path')} != {expected_script_path}")
        if len(data.get("name", "")) > 100:
            meta_issues.append(f"{rel}: name > 100 chars")
        if len(data.get("description", "")) > 500:
            meta_issues.append(f"{rel}: description > 500 chars")
        if "requires_reboot_possible" in data and not isinstance(data["requires_reboot_possible"], bool):
            meta_issues.append(f"{rel}: requires_reboot_possible not bool")
        for var in data.get("variables", []):
            if not isinstance(var.get("description"), str) or len(var["description"]) < 3:
                meta_issues.append(f"{rel}: var {var.get('name')} description < 3")
            if "default" in var and var["default"] is not None:
                vtype = var["type"]
                dval = var["default"]
                ok = (
                    (vtype in ("string", "secret") and isinstance(dval, str))
                    or (vtype == "integer" and isinstance(dval, int) and not isinstance(dval, bool))
                    or (vtype == "boolean" and isinstance(dval, bool))
                )
                if not ok:
                    meta_issues.append(f"{rel}: var {var['name']} default {dval!r} mismatches type {vtype}")
        for code, desc in data.get("exit_codes", {}).items():
            if not re.match(r"^\d+$", str(code)):
                meta_issues.append(f"{rel}: non-numeric exit_code key {code!r}")
            if not isinstance(desc, str) or len(desc) < 3:
                meta_issues.append(f"{rel}: exit_code {code} desc < 3")
    print(f"  Script meta strict schema issues: {meta_issues}")

    bp_issues: list[str] = []
    for bp in sorted((REPO / "blueprints").rglob("*.json")):
        rel = bp.relative_to(REPO).as_posix()
        data = json.loads(bp.read_text(encoding="utf-8"))
        if len(data.get("name", "")) > 120:
            bp_issues.append(f"{rel}: name > 120 chars")
        if len(data.get("description", "")) > 600:
            bp_issues.append(f"{rel}: description > 600 chars")
        if "platforms" in data:
            if not isinstance(data["platforms"], list) or any(
                x not in ("windows", "macos", "linux") for x in data["platforms"]
            ):
                bp_issues.append(f"{rel}: invalid platforms {data['platforms']!r}")
        if "tags" in data:
            if not isinstance(data["tags"], list) or any(
                not re.match(r"^[a-z0-9]+(?:-[a-z0-9]+)*$", str(x)) for x in data["tags"]
            ):
                bp_issues.append(f"{rel}: invalid tags {data['tags']!r}")
    print(f"  Blueprint strict schema issues: {bp_issues}")


if __name__ == "__main__":
    check_git_history()
    check_encoding_and_tracked()
    check_openapi_parity()
    check_strict_schemas()
