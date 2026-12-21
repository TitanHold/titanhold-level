# Declarative Blueprints

Level.io policies, automations, and custom field definitions are maintained here as validated JSON specifications conforming to [blueprint.schema.json](../schemas/blueprint.schema.json).

> [!NOTE]
> These files are repository source-of-truth **blueprints**, not raw Level.io console import payloads. Follow each blueprint's `ui_setup_steps` to apply or audit it inside your Level.io workspace.

## Contents

- **Automations**:
  - `automations/service-auto-remediation.json` — Monitor-alert triggered Windows service auto-remediation using `Repair-WindowsService.ps1`.
  - `automations/stale-device-tag.json` — Scheduled hygiene automation pattern for flagging stale endpoints via tags/custom fields.
  - `automations/wake-on-lan.json` — Webhook-triggered Wake-on-LAN relay workflow (adapted from `chucklesb/level_wake-on-lan`, MIT).
  - `automations/windows-onboarding.json` — Multi-step onboarding pipeline (inventory, restore point, SMART, Win11 readiness, security posture, tagging).
- **Monitor Policies**:
  - `monitors/windows-baseline-health.json` — Baseline CPU, memory, disk, and service monitor policy template targeting tagged Windows endpoints.
  - `monitors/windows-admin-and-auth-security.json` — Local admin allowlist, failed/privileged logons, and Defender health.
  - `monitors/windows-domain-controller.json` — Active Directory Domain Controller services, time sync, and disk errors.
  - `monitors/windows-exchange-services.json` — Microsoft Exchange Server services and Application event errors.
  - `monitors/windows-mfa-and-security-center.json` — BitLocker recovery protector readiness, security posture, PowerShell logging, and credential filename hygiene.
  - `monitors/endpoint-standards.json` — SMART disk health, OS activation, BSOD stability, and battery wear.
  - `monitors/veeam-backup-health.json` — Veeam Backup & Replication services and storage event logs.
  - `monitors/remote-tools-detection.json` — Unauthorized remote access tool scanner.
  - `monitors/system-time-and-dns.json` — NTP/time sync and DNS server allowlist compliance.
  - `monitors/always-on-power-policy.json` — Drift monitor and auto-remediation policy for always-on Windows endpoints.
- **Custom Fields**:
  - `custom-fields/standard-schema.json` — Standard Organization → Group → Device custom field definitions (Boolean, Text, Secret / Admin Only).
  - `custom-fields/tag-gate-schema.json` — Clean-room Tag-Gate policy tags and fallback custom fields paired with `tools/LevelScriptHelpers.ps1`.
