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

- Creates/opens an exclusive lockfile using `[IO.FileMode]::OpenOrCreate`, `[IO.FileShare]::None`, and `[IO.FileOptions]::DeleteOnClose` under `%WINDIR%\System32\config\systemprofile\AppData\Local\LevelRmm\locks\` by default (built cross-platform via `[IO.Path]::Combine`; the OS kernel releases and unlinks the lock automatically if the owning process exits or crashes).
- Verifies neither the lock directory nor an existing lockfile path is a reparse point (including dangling symlinks/junctions via `Get-Item -Force`) or wrong file type.
- Stores the owning `pid`, `process_start`, `lock_name`, `stale_after_minute`, and UTC `started` timestamp as JSON.
- Catches constructor errors, unwraps `InnerException` (because `New-Object` wraps `[IO.IOException]` in `MethodInvocationException`), and inspects `IOException.HResult` so only lock/sharing contention (`ERROR_SHARING_VIOLATION` / `ERROR_LOCK_VIOLATION` on Windows; `EAGAIN` / `EWOULDBLOCK` on Unix) returns `Acquired = $false`; non-IO or unrelated IO errors (disk full, ACL failure, invalid path) are rethrown.
- Checks lock age against `StaleAfterMinute` (default `30`) and performs a best-effort PID/start-time check when readable, reporting `LockAgeMinutes`, `Stale`, and `Reason` (with `Write-Warning`) while refusing to steal a kernel-held `FileShare.None` lock.
- Always disposes the stream handle in `finally` (triggering atomic `DeleteOnClose` cleanup).

## 3. Why Standalone Scripts Instead of Unpinned Remote Loaders

Some community frameworks host a tiny launcher in Level.io that downloads and `Invoke-Expression`s live scripts from GitHub at runtime. While convenient, running unpinned remote code as `LOCAL SYSTEM` turns a GitHub compromise or accidental push into immediate fleet-wide code execution. Prefer pasting reviewed, versioned scripts directly into Level.io's Script Library — or verifying a pinned commit/SHA-256 hash before execution.
