# Automations, Monitors, Alerts & Custom Fields

Last verified: **2026-12-21**.

## Automations & Triggers

Automations execute sequential actions when triggered on matching devices.

Common trigger types:
- **Schedule**: Hourly, daily, weekly, or monthly intervals.
- **Remediation (Monitor Alert)**: Fires automatically when a linked monitor opens an alert.
- **Custom Field Changed**: Fires when a device's custom field value changes (e.g., boolean toggle flips or text state updates).
- **Tag / Group events**: Pulls devices in when tags or groups change or devices connect.
- **Webhook**: External HTTP `POST` to a generated unique URL (can require an `Authorization` header backed by a write-enabled API key).

Common actions:
- Run script / shell command
- Install software / manage updates
- Reboot device
- Set custom field
- Add / remove tags
- Send notification / alert
- Make HTTP request

## Conditions

- **Trigger conditions**: Filter which devices enter the automation (OS, group, tag, online status, etc.).
- **Action conditions**: Gate individual pipeline steps (e.g., checking a prior script's exit code or variable value before continuing).

## Monitors & Alerts

- **Monitor policies** bundle checks (CPU, memory, disk usage, Windows services, event logs, osquery metrics) and target endpoints using **tags**.
- Threshold breaches open **alerts** and can send notifications (e.g., email) or kick off linked **remediation automations**.
- Alerts can auto-resolve once the monitored condition clears.

## Custom Fields

Manage definitions under **Workspace → Custom Fields**.

### Three-Level Cascading Hierarchy
Values resolve from most specific to least specific:

1. **Device** (device-level override)
2. **Group** (group-level override)
3. **Organization** (global default)

### Field Types & Security
- **Boolean**: True/false flags (e.g., `managed`, `pending_reboot`, `maintenance_mode`).
- **Text**: Strings (e.g., asset tag, client tier, deployment ring, last remediation status).
- **Secret**: Sensitive values (API tokens, recovery keys, credentials). Avoid logging or echoing secrets to script `stdout`.
- **Admin Only flag**: Hides sensitive custom field values from standard technician accounts.

## Variable Scoping

- Automation variables are scoped to a single automation execution run.
- Read-only system context uses `level_*` variables (see [scripting-and-variables.md](./scripting-and-variables.md)).
- Custom fields and automation variables can be combined with triggers (e.g., script writes status → **Set Custom Field** → **Custom Field Changed** triggers downstream workflow). Guard against self-triggering loops.

## Primary Sources

- [Level.io Docs](https://level.io/docs)
