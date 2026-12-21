---
name: level-knowledge-curator
description: >-
  Use this skill when adding, updating, or auditing Level.io RMM documentation,
  gotchas, system variable lists, or API notes under `knowledge/`.
---

# Level.io Knowledge Curation

Follow this procedure to keep `knowledge/` accurate, concise, and free of speculation or secrets.

## Steps

1. **Verify against primary sources**:
   - Check official documentation at https://level.io/docs and https://developers.level.io before adding or changing factual claims.
   - Cross-check any PowerShell or Windows behaviors on a real host when possible.
2. **Label uncertainty clearly**:
   - Mark tenant-specific details, UI labels, or unconfirmed behaviors explicitly with **Verify in tenant**.
   - Never invent endpoint URLs, query parameters, inline script variable syntax, or rate-limit numbers.
3. **Keep entries scannable and updated**:
   - Update the `Last verified` date on modified docs.
   - Add concise pitfalls and mitigations to [gotchas.md](../../../knowledge/gotchas.md).
   - Keep [knowledge/README.md](../../../knowledge/README.md) indexed when adding a new Markdown file.
4. **Protect secrets and tenant data**:
   - Strip tenant IDs, live `downloads.level.io` enrollment strings, API keys, hostnames, and customer names before writing docs.
5. **Validate**:
   - Run `python tools/build_catalog.py` (if catalog-indexed metadata changed)
   - Run `python tools/validate_repo.py` to confirm UTF-8 (no BOM) encoding, link integrity, catalog freshness, and zero secret-pattern hits.
