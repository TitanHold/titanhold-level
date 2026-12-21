"""Repository structure, Antigravity plugin schema, and validator tests."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import validate_repo  # noqa: E402

ALLOWED_PLUGIN_FIELDS = {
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


class TestRepoStructure(unittest.TestCase):
    def test_plugin_manifest_schema(self) -> None:
        manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
        unknown = set(manifest.keys()) - ALLOWED_PLUGIN_FIELDS
        self.assertEqual(unknown, set(), msg=f"Disallowed top-level plugin.json fields: {unknown}")
        self.assertRegex(manifest["name"], r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
        self.assertLessEqual(len(manifest.get("suggestedPrompts", [])), 3)
        self.assertTrue((ROOT / manifest["logo"]).is_file(), msg=f"Missing logo asset: {manifest['logo']}")

    def test_agents_skills_json(self) -> None:
        cfg = json.loads((ROOT / ".agents" / "skills.json").read_text(encoding="utf-8"))
        for entry in cfg.get("entries", []):
            self.assertTrue((ROOT / entry["path"]).is_dir(), msg=f"Missing skills.json path: {entry['path']}")

    def test_skills_frontmatter(self) -> None:
        skills_dir = ROOT / "skills"
        found = sorted(p for p in skills_dir.iterdir() if p.is_dir())
        self.assertGreaterEqual(len(found), 1)
        for skill_dir in found:
            sm = skill_dir / "SKILL.md"
            text = sm.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\n"), msg=f"Missing frontmatter in {sm}")
            fm = text[4:].split("\n---\n", 1)[0]
            keys = set(re.findall(r"^([A-Za-z0-9_-]+):", fm, re.MULTILINE))
            self.assertEqual(keys, {"name", "description"}, msg=f"Unexpected frontmatter keys in {sm}: {keys}")

    def test_validate_repo_passes(self) -> None:
        rc = validate_repo.main()
        self.assertEqual(rc, 0)


if __name__ == "__main__":
    unittest.main()
