# Level.io OpenAPI v2 Schema Helper

Level.io's proprietary OpenAPI v2 specification (`level-v2-rest-api.json`) is **not** vendored or redistributed in this repository, and `api/schema/level-v2-rest-api.json` is listed in `.gitignore`.

## Fetch Locally

Download a local copy directly from Level.io (normalized to LF, BOM-free UTF-8):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\api\schema\Update-OpenApiSpec.ps1
```

Once fetched locally, you can check for upstream API drift without overwriting your local copy:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\api\schema\Update-OpenApiSpec.ps1 -CheckOnly
```

## Offline Tests

The repository's offline test suite (`tests/test_mock_level_api_schema.py`) runs cleanly without the vendor spec by validating against a minimal synthetic contract fixture, and automatically validates against `api/schema/level-v2-rest-api.json` when you have fetched it locally.
