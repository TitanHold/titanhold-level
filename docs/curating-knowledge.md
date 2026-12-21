# Curating Knowledge & Gotchas (Human Guide)

Human equivalent of `.agents/skills/level-knowledge-curator/SKILL.md`.

## Standards for `knowledge/`

1. **Primary sources first**: Verify facts against https://level.io/docs, https://levelapi.readme.io/reference/, or a real endpoint/tenant before documenting.
2. **Label uncertainty**: Mark tenant-specific, UI-only, or unconfirmed behavior explicitly as **Verify in tenant** instead of guessing.
3. **Date updates**: Update `Last verified:` when modifying factual claims.
4. **Index new docs**: Add every new Markdown file in `knowledge/` to [knowledge/README.md](../knowledge/README.md).
5. **Log sharp edges**: Add concise pitfall + mitigation rows to [gotchas.md](../knowledge/gotchas.md).
6. **Zero tenant data or secrets**: Strip API keys, webhook secrets, tenant IDs, live `downloads.level.io` enrollment strings, client hostnames, and `--key` arguments.

## Keeping the Catalog Fresh

Whenever you add, rename, or update a script, blueprint, or `LevelRmm` function:

```powershell
uv run --offline python tools\build_catalog.py
uv run --offline python tools\validate_repo.py
```

CI runs `tools/validate_repo.py` and `tools/build_catalog.py --check` (`validate_repo.py` also checks catalog freshness locally), failing if `docs/CATALOG.md` is out of date, any relative Markdown link is broken, or any script/blueprint `id` is duplicated.
