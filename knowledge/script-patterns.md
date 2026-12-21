# Reusable Level.io Script Patterns

Clean-room patterns designed for standalone Level.io scripts (no unpinned runtime remote script loaders). Reference implementations live in [tools/LevelScriptHelpers.ps1](../tools/LevelScriptHelpers.ps1) and are unit-tested by [tools/Test-Repo.ps1](../tools/Test-Repo.ps1).

## 1. Tag-Gate Policy Pattern (`Resolve-LevelTagGate`)

Safely gates script execution across fleets using explicit allow/block tags and per-software overrides.

### Layer 1 — Global Device Control
| Tags Present | State | Behavior |
| :--- | :--- | :--- |
| `script-allow` only | `allow` | Normal execution |
| `script-block` only | `block` | Skip completely |
| Neither | `unverified` | Safe default: skip |
| `script-allow` + `script-block` | `freeze` | Read-only / audit only |

### Layer 2 — Per-Software Override Priority
When `GlobalState` is `allow`, evaluate overrides in strict priority order:

1. `<app>:pin` — Never modify (persistent)
2. `<app>:reinstall` — Uninstall and reinstall (transient; remove tag after success)
3. `<app>:remove` — Remove software (transient)
4. `<app>:install` — Install if missing (transient)
5. Fallback policy from custom field (`none` / `install` / `remove` / `pin`)

See [blueprints/custom-fields/tag-gate-schema.json](../blueprints/custom-fields/tag-gate-schema.json) for matching custom fields.

## 2. Concurrent Execution Lock (`Invoke-WithLevelScriptLock`)

Prevents two overlapping runs of the same Level.io automation from colliding on an endpoint (e.g., patching or WinGet upgrades):

- Creates an exclusive lockfile using `[IO.FileMode]::CreateNew` under `%ProgramData%\LevelRmm\locks\`.
- Stores the owning `pid` and UTC timestamp as JSON.
- Reclaims stale locks automatically when the lock age exceeds `StaleAfterMinute` (default `30`) or the owning PID no longer exists.
- Always deletes the lockfile in `finally`.

## 3. Why Standalone Scripts Instead of Unpinned Remote Loaders

Some community frameworks host a tiny launcher in Level.io that downloads and `Invoke-Expression`s live scripts from GitHub at runtime. While convenient, running unpinned remote code as `LOCAL SYSTEM` turns a GitHub compromise or accidental push into immediate fleet-wide code execution. Prefer pasting reviewed, versioned scripts directly into Level.io's Script Library — or verifying a pinned commit/SHA-256 hash before execution.
