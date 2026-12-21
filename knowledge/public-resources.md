# Public Level.io & RMM Resources Catalog

Survey date: **2026-12-21**. Review licenses before importing external code into this repository.

## Tier 1 — Official Level.io Sources

- **Public Resource Library**: `https://level.io/library` (indexed in `https://level.io/sitemap.xml`) — **122 items**: `60` scripts (`28` Windows, `14` macOS, `17` Linux, `1` osquery), `37` automations, `25` monitor policies.
- **Official OpenAPI v2 Spec**: `https://levelapi.readme.io/openapi/level-v2-rest-api.json` (`21` paths, `36` operations).
- **Official GitHub org (`github.com/levelrmm`)**:
  - `levelrmm/winops` (`Apache-2.0`) — Go/Python Windows helpers + PowerShell wrapper.
  - `levelrmm/n8n-nodes-level` (`MIT`) — official n8n integration + `X-Level-Signature` webhook trigger.
  - `levelrmm/examples` (`NONE`) — legacy GPO deploy/diagnostic examples (reference only).

## Tier 2 — Level.io Community Repositories

| Repo | License | Focus |
| :--- | :--- | :--- |
| `limehawk/rmm-scripts` | `GPL-3.0` | 222 `.ps1` (146 ops + 75 `rem-*` PUP removers + lint tool) and 42 `.sh` targeting Level.io/SuperOps/Datto/NinjaRMM. |
| `coolnetworks/COOLForge` | `AGPL-3.0` (+ commercial exception) | PowerShell framework for Level.io (Tag-Gate system, lockfile, 46 library `.ps1`, 42 workflows). Do not use unpinned runtime `iex` loaders. |
| `pbozzay/level-mcp` | `MIT` | Unofficial MCP server generating 35 tools from Level.io's OpenAPI v2 spec. |
| `chucklesb/level_wake-on-lan` | `MIT` | Wake-on-LAN solution via osquery MAC capture + custom field + webhook (`Invoke-WakeOnLan.ps1` adapted in this repo). |
| `ozskywalker/oddcode` | `GPL-2.0` | 20 RMM compliance/tweaks scripts under `RMM_Scripts/`. |
| `Nine-Minds/alga-psa` | `NOASSERTION` | Reference TypeScript Level.io API client & webhook emulator. |
| `grokability/snipe-it` | `AGPL-3.0` | Asset sync adapter (`LevelioAdapter.php`). |

## Tier 3 — Adaptable Cross-RMM Repositories

| Repo | License | Focus |
| :--- | :--- | :--- |
| `amidaware/community-scripts` | `MIT` | 131 curated Windows/Linux scripts (TacticalRMM). |
| `Nerdy-Technician/Nerdy-RMMScripts` | `MIT` | 13 Windows PowerShell + Linux/Batch scripts. |
| `evily2k/DattoRMM-Scripts` | `MIT` | ~80 Windows DattoRMM component scripts. |
| `FlareCO/NinjaRMM-Scripts` | `CC0-1.0` | Battery, storage, BitLocker checks. |
| `centizen/useful-rmm-powershell-scripts` | `GPL-3.0` | SyncroRMM PowerShell scripts. |
| `Action1Corp/EndpointScripts` | `NONE` | Reference only (no license). |
| `adam-saztek/RMM_Scripts_Public` | `NONE` | Reference only (no license). |

## License Policy for This Repo

- **`MIT` / `Apache-2.0` / `CC0-1.0`**: Preferred for direct adaptation; retain copyright/license notices in headers.
- **`GPL-3.0` / `GPL-2.0` / `AGPL-3.0`**: Do **not** copy copyleft code directly into this repository — use for conceptual reference only and implement clean-room rewrites from scratch.
- **`NONE` (all rights reserved)**: Inspiration/reference only — rewrite cleanly from scratch.
