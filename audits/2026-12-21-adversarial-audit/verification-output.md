# Verification Output — 2026-12-21 Adversarial Audit

- **Evaluated `HEAD` Commit (`SHA-256`)**: `4528d76f89cad0b75572bc8d2c63811770c4903841650f3ff3995a52563cbf1b`
- **Primary Report**: [REPORT.md](./REPORT.md)
- **Sanitization Note**: Local audit machine hostname and filesystem checkout root are normalized to `<AUDIT_HOST>` and `<REPO_ROOT>`.

## 1. Baseline Catalog, Schema/Hygiene Validator & PowerShell Suite

Command:
```powershell
uv run --offline python tools/build_catalog.py --check
uv run --offline python tools/validate_repo.py
powershell.exe -NoProfile -ExecutionPolicy Bypass -File tools/Test-Repo.ps1
```

Output:
```text
OK: docs/CATALOG.md is up to date.
OK: validated 165 file(s) with 0 errors.
PowerShell version: 5.1.26100.10248
AST parsed 62 PowerShell file(s).
LevelRmm offline unit checks completed (35 functions exported).
LevelScriptHelpers offline unit checks completed.
NOTE: PSScriptAnalyzer not installed locally; skipping lint rules (enforced in CI).
OK: All PowerShell checks passed.
```

## 2. Programmatic Git History, Encoding, OpenAPI v2 & Strict Schema Audit (`run_full_audit.py`)

Command:
```powershell
uv run --offline python audits/2026-12-21-adversarial-audit/artifacts/run_full_audit.py
```

Output:
```text
=== 1. GIT HISTORY & HYGIENE AUDIT ===
Total commits across --all: 7
  commit 4528d76f89cad0b7... (len=64) | 2026-12-21 16:07:14 -0500 | Add human docs/tools parity, 5 knowledge guides, 7 scripts, 4 API CLIs, catalog check
  commit 045c0b377e5c7da0... (len=64) | 2026-12-21 15:58:41 -0500 | Add SupportsShouldProcess to Set-PowerSettingIndex
  commit a42c403a602d7ff1... (len=64) | 2026-12-21 15:57:37 -0500 | Add Set-AlwaysOnPowerPolicy script and drift monitor blueprint
  commit ecbbb5262b3f96b0... (len=64) | 2026-12-21 15:53:20 -0500 | Wave 2: 10 clean-room scripts, Tag-Gate/lock helpers, 5 blueprints, level-mcp guide, Actions v7
  commit 1269ebe594b5b8d2... (len=64) | 2026-12-21 15:48:29 -0500 | Fix PSScriptAnalyzer PSUseSingularNouns findings and print all CI errors
  commit 6ad3a81c65ecee08... (len=64) | 2026-12-21 15:47:21 -0500 | Wave 1: OpenAPI v2 coverage, Wake-on-LAN (MIT), 21 scripts, 6 blueprints, catalog
  commit 305eb22027d4316d... (len=64) | 2026-12-21 15:40:43 -0500 | Initial scaffold: Level.io RMM scripts, API module, blueprints, docs, and skills
  History scan [Private key]: 0 match(es)
  History scan [GitHub token]: 0 match(es)
  History scan [GitHub PAT]: 0 match(es)
  History scan [AWS key]: 0 match(es)
  History scan [JWT]: 0 match(es)
  History scan [downloads.level.io install]: 0 match(es)
  History scan [level.exe --key]: 0 match(es)
  History scan [LEVEL_API_KEY value]: 0 match(es)
  History scan [LEVEL_WEBHOOK_SECRET value]: 0 match(es)
  History scan [Webhook URL token]: 0 match(es)
  History scan [SHA-1 40-char regex]: 0 match(es)

=== 2. TRACKED FILES ENCODING & LINE ENDINGS ===
git ls-files count: 159
  UTF-8 BOM files: []
  CRLF files: []
  Missing trailing newline: []
  Tracked files skipped by validate_repo.py TEXT_EXTS: ['.editorconfig', '.env.example', '.gitattributes', '.gitignore']

=== 3. OPENAPI V2 SPEC PARITY ===
  GET    /v2/activities                     | opId=listActivities           | params=["query:category(enum=['automation', 'automation_configuration', 'automation_run', 'script', 'script_run', 'device', 'tag', 'group', 'monitor_policy', 'remote_access', 'team', 'access', 'permission', 'api_key', 'custom_field', 'organization', 'update_exclusion'])", "query:source_type(enum=['user', 'api_key', 'device', 'automation', 'automation_trigger'])", 'query:involving_id', 'query:date_from', 'query:date_to', 'query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  GET    /v2/alerts                         | opId=listAlerts               | params=['query:device_id', "query:status(enum=['active', 'resolved'])", 'query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  GET    /v2/alerts/{id}                    | opId=showAlert                | params=['path:id*'] | body=[]
  POST   /v2/alerts/{id}/resolve            | opId=resolveAlert             | params=['path:id*'] | body=[]
  GET    /v2/automation-runs/{id}           | opId=showAutomationRun        | params=['path:id*', 'query:include_steps'] | body=[]
  GET    /v2/automations                    | opId=listAutomations          | params=['query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  GET    /v2/automations/webhooks           | opId=listAutomationWebhooks   | params=['query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  POST   /v2/automations/webhooks/{token}   | opId=triggerWebhook           | params=['path:token*'] | body=['device_ids:array', 'additionalProperties:string']
  DELETE /v2/custom-field-values            | opId=deleteCustomFieldValue   | params=[] | body=['custom_field_id*:string', "assigned_to_id:['string', 'null']", 'force:boolean']
  GET    /v2/custom-field-values            | opId=listCustomFieldValues    | params=['query:assigned_to_id', 'query:custom_field_id', 'query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  PATCH  /v2/custom-field-values            | opId=updateCustomFieldValue   | params=[] | body=['custom_field_id*:string', "assigned_to_id:['string', 'null']", 'value*:string', 'force:boolean']
  GET    /v2/custom-fields                  | opId=listCustomFields         | params=['query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  POST   /v2/custom-fields                  | opId=createCustomField        | params=[] | body=['name*:string', 'admin_only:boolean']
  DELETE /v2/custom-fields/{id}             | opId=deleteCustomField        | params=['path:id*'] | body=[]
  GET    /v2/custom-fields/{id}             | opId=showCustomField          | params=['path:id*'] | body=[]
  PATCH  /v2/custom-fields/{id}             | opId=updateCustomField        | params=['path:id*'] | body=['name:string', 'admin_only:boolean']
  GET    /v2/devices                        | opId=listDevices              | params=['query:group_id', 'query:ancestor_group_id', 'query:tag_id', 'query:hostname', 'query:serial_number', 'query:include_operating_system', 'query:include_cpus', 'query:include_memory', 'query:include_disks', 'query:include_recovery_keys', 'query:include_network_interfaces', 'query:include_motherboard', 'query:include_security', 'query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  DELETE /v2/devices/{id}                   | opId=deleteDevice             | params=['path:id*'] | body=[]
  GET    /v2/devices/{id}                   | opId=showDevice               | params=['path:id*', 'query:include_operating_system', 'query:include_cpus', 'query:include_memory', 'query:include_disks', 'query:include_recovery_keys', 'query:include_network_interfaces', 'query:include_motherboard', 'query:include_security'] | body=[]
  PATCH  /v2/devices/{id}                   | opId=updateDevice             | params=['path:id*'] | body=['name:string', 'notes:string', "group_id:['string', 'null']"]
  GET    /v2/groups                         | opId=listGroups               | params=['query:parent_id', 'query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  POST   /v2/groups                         | opId=createGroup              | params=[] | body=['name*:string', "parent_id:['string', 'null']"]
  DELETE /v2/groups/{id}                    | opId=deleteGroup              | params=['path:id*'] | body=[]
  GET    /v2/groups/{id}                    | opId=showGroup                | params=['path:id*'] | body=[]
  PATCH  /v2/groups/{id}                    | opId=updateGroup              | params=['path:id*'] | body=['name:string', "parent_id:['string', 'null']"]
  DELETE /v2/groups/{id}/devices            | opId=removeGroupDevices       | params=['path:id*'] | body=['device_ids*:array']
  POST   /v2/groups/{id}/devices            | opId=assignGroupDevices       | params=['path:id*'] | body=['device_ids*:array']
  GET    /v2/tags                           | opId=listTags                 | params=['query:device_id', 'query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  POST   /v2/tags                           | opId=createTag                | params=[] | body=['name*:string']
  DELETE /v2/tags/{id}                      | opId=deleteTag                | params=['path:id*'] | body=[]
  GET    /v2/tags/{id}                      | opId=showTag                  | params=['path:id*'] | body=[]
  PATCH  /v2/tags/{id}                      | opId=updateTag                | params=['path:id*'] | body=['name:string']
  DELETE /v2/tags/{id}/devices              | opId=removeTagFromDevices     | params=['path:id*'] | body=['device_ids*:array']
  POST   /v2/tags/{id}/devices              | opId=tagDevices               | params=['path:id*'] | body=['device_ids*:array']
  GET    /v2/updates                        | opId=listUpdates              | params=['query:device_id', "query:status(enum=['available', 'installed'])", 'query:category', 'query:limit', 'query:starting_after', 'query:ending_before'] | body=[]
  GET    /v2/updates/{id}                   | opId=showUpdate               | params=['path:id*'] | body=[]
Total paths=21, total operations=36
OpenAPI webhooks (8): ['alert_active', 'alert_resolved', 'device_created', 'device_updated', 'device_deleted', 'group_created', 'group_updated', 'group_deleted']

=== 4. STRICT SCHEMA CHECK ON ALL META & BLUEPRINT FILES ===
  Script meta strict schema issues: []
  Blueprint strict schema issues: []
```

## 3. PowerShell AST Parity, Blueprint Parity & Edge-Case Repros (`Invoke-EdgeCaseAudit.ps1`)

Command:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File audits/2026-12-21-adversarial-audit/artifacts/Invoke-EdgeCaseAudit.ps1
```

Output:
```text
=== 1. AST PARITY: .PS1 PARAMS & EXIT CODES VS .META.JSON ===
  [VAR_MISSING_IN_META] scripts/_templates/template.ps1: param $DryRun missing in .meta.json variables
  [NONMUTATING_HAS_DRYRUN] scripts/_templates/template.ps1: mutates_system=false WITH -DryRun
  [TIMEOUT_GT_100] scripts/windows/inventory/Get-LargeFoldersReport.ps1: timeout_seconds=180 (> Level 100s default)
  [TIMEOUT_GT_100] scripts/windows/inventory/Get-PendingWindowsUpdates.ps1: timeout_seconds=120 (> Level 100s default)
  [TIMEOUT_GT_100] scripts/windows/maintenance/Clear-StaleUserProfile.ps1: timeout_seconds=300 (> Level 100s default)
  [TIMEOUT_GT_100] scripts/windows/maintenance/Invoke-TempCleanup.ps1: timeout_seconds=180 (> Level 100s default)
  [NONMUTATING_HAS_DRYRUN] scripts/windows/maintenance/Invoke-UserRebootPrompt.ps1: mutates_system=false WITH -DryRun
  [TIMEOUT_GT_100] scripts/windows/maintenance/New-SystemRestorePoint.ps1: timeout_seconds=120 (> Level 100s default)
  [NONMUTATING_HAS_DRYRUN] scripts/windows/remediation/Invoke-WakeOnLan.ps1: mutates_system=false WITH -DryRun
  [TIMEOUT_GT_100] scripts/windows/remediation/Repair-WindowsComponentStore.ps1: timeout_seconds=900 (> Level 100s default)
  [TIMEOUT_GT_100] scripts/windows/remediation/Reset-WindowsUpdate.ps1: timeout_seconds=180 (> Level 100s default)
  [TIMEOUT_GT_100] scripts/windows/security/Enable-MicrosoftDefender.ps1: timeout_seconds=180 (> Level 100s default)
  [TIMEOUT_GT_100] scripts/windows/software/Install-WingetPackage.ps1: timeout_seconds=300 (> Level 100s default)
  [TIMEOUT_GT_100] scripts/windows/software/Invoke-WingetUpgradeAll.ps1: timeout_seconds=600 (> Level 100s default)

=== 2. BLUEPRINT -> SCRIPT PARAMETER & TIMEOUT PARITY ===
  [BP_MISSING_MANDATORY_PARAM] blueprints/automations/service-auto-remediation.json -> scripts/windows/remediation/Repair-WindowsService.ps1: mandatory param '-ServiceName' not in blueprint parameters block
  [BP_MISSING_MANDATORY_PARAM] blueprints/automations/wake-on-lan.json -> scripts/windows/remediation/Invoke-WakeOnLan.ps1: mandatory param '-MacAddress' not in blueprint parameters block
  [BP_MISSING_MANDATORY_PARAM] blueprints/automations/wake-on-lan.json -> scripts/windows/remediation/Invoke-WakeOnLan.ps1: mandatory param '-TargetCidr' not in blueprint parameters block

=== 3. EDGE-CASE REPROS IN POWERSHELL 5.1.26100.10248 ===
  WoL [192.168.1.0/24] exit=0 out={"timestamp":"2026-12-21T21:42:18.7859774Z","hostname":"<AUDIT_HOST>","mac_address":"aa:bb:cc:dd:ee:ff","target_cidr":"192.168.1.0/24","broadcast_ip":"192.168.1.255","port":9,"packet_bytes":102,"bytes_sent":0,"dry_run":true,"status":"dry_run"}
  WoL [192.168.1.55/24] exit=0 out={"timestamp":"2026-12-21T21:42:19.1017249Z","hostname":"<AUDIT_HOST>","mac_address":"aa:bb:cc:dd:ee:ff","target_cidr":"192.168.1.55/24","broadcast_ip":"192.168.1.255","port":9,"packet_bytes":102,"bytes_sent":0,"dry_run":true,"status":"dry_run"}
  WoL [10.0.0.0/8] exit=0 out={"timestamp":"2026-12-21T21:42:19.4210863Z","hostname":"<AUDIT_HOST>","mac_address":"aa:bb:cc:dd:ee:ff","target_cidr":"10.0.0.0/8","broadcast_ip":"10.255.255.255","port":9,"packet_bytes":102,"bytes_sent":0,"dry_run":true,"status":"dry_run"}
  WoL [0.0.0.0/0] exit=0 out={"timestamp":"2026-12-21T21:42:19.7400837Z","hostname":"<AUDIT_HOST>","mac_address":"aa:bb:cc:dd:ee:ff","target_cidr":"0.0.0.0/0","broadcast_ip":"255.255.255.255","port":9,"packet_bytes":102,"bytes_sent":0,"dry_run":true,"status":"dry_run"}
  WoL [128.0.0.0/1] exit=0 out={"timestamp":"2026-12-21T21:42:20.0591132Z","hostname":"<AUDIT_HOST>","mac_address":"aa:bb:cc:dd:ee:ff","target_cidr":"128.0.0.0/1","broadcast_ip":"255.255.255.255","port":9,"packet_bytes":102,"bytes_sent":0,"dry_run":true,"status":"dry_run"}
  WoL [192.168.1.10/31] exit=0 out={"timestamp":"2026-12-21T21:42:20.3877676Z","hostname":"<AUDIT_HOST>","mac_address":"aa:bb:cc:dd:ee:ff","target_cidr":"192.168.1.10/31","broadcast_ip":"192.168.1.11","port":9,"packet_bytes":102,"bytes_sent":0,"dry_run":true,"status":"dry_run"}
  WoL [192.168.1.10/32] exit=0 out={"timestamp":"2026-12-21T21:42:20.7060625Z","hostname":"<AUDIT_HOST>","mac_address":"aa:bb:cc:dd:ee:ff","target_cidr":"192.168.1.10/32","broadcast_ip":"192.168.1.10","port":9,"packet_bytes":102,"bytes_sent":0,"dry_run":true,"status":"dry_run"}
  WoL [malformed separators ':::AA--BB..CC  DDEEFF---'] exit=0 out={"timestamp":"2026-12-21T21:42:21.0155562Z","hostname":"<AUDIT_HOST>","mac_address":"aa:bb:cc:dd:ee:ff","target_cidr":"192.168.1.0/24","broadcast_ip":"192.168.1.255","port":9,"packet_bytes":102,"bytes_sent":0,"dry_run":true,"status":"dry_run"}
  Test-LevelWebhookSignature empty byte[] THREW: Cannot bind argument to parameter 'RawBodyBytes' because it is an empty array.
  UriBuilder normal: https://api.level.io/v2/devices?limit=10&starting_after=abc
  UriBuilder '../' traversal: https://api.level.io/v1/internal
  UriBuilder query overwrite when Path had query: https://api.level.io/v2/devices?limit=10
  Empty @() | ConvertTo-Json is null? True (len=null)
  Single @(...) | ConvertTo-Json unwrapped? {"id":"1","hostname":"example-host"}
  New-LevelScript 'Get-RDPStatus' -DryRun: {"id":"get-rdpstatus","script_path":"<REPO_ROOT>\\scripts\\windows\\diagnostics\\Get-RDPStatus.ps1","meta_path":"<REPO_ROOT>\\scripts\\windows\\diagnostics\\Get-RDPStatus.meta.json","dry_run":true}
  Get-Process | Wait-Process -Name THREW: InputObjectNotBound,Microsoft.PowerShell.Commands.WaitProcessCommand -> The input object cannot be bound to any parameters for the command either because the command does not take pipeline input or the input and its properties do not match any of the parameters that take pipeline input.
```

## 4. PowerShell 5.1 Loopback `DELETE`-Body & StrictMode Scan (`Test-Ps51HttpAndStrictMode.ps1`)

Command:
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File audits/2026-12-21-adversarial-audit/artifacts/Test-Ps51HttpAndStrictMode.ps1
```

Output:
```text
=== 1. PS DELETE WITH BODY RAW HTTP REQUEST ===
DELETE /v2/tags/t1/devices HTTP/1.1 | User-Agent: Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.26100.10248 | Content-Type: application/json | Host: 127.0.0.1:<PORT> | Content-Length: 26 | Expect: 100-continue | Connection: Keep-Alive |  | 
Job error count: 0

=== 2. STRICT-MODE .PSObject.Properties.Count SCAN (62 files) ===
StrictMode scan complete (0 issue(s)).
```
