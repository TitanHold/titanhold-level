<#
.SYNOPSIS
    Scaffolds a new declarative Level.io blueprint JSON matching schemas/blueprint.schema.json.
.DESCRIPTION
    Human-accessible equivalent of the blueprint portion of level-api-and-blueprints.
.PARAMETER Id
    Kebab-case blueprint identifier.
.PARAMETER Kind
    Blueprint kind: automation, monitor_policy, or custom_fields.
.PARAMETER Name
    Human-readable blueprint title.
.PARAMETER Description
    Concise description (10-600 chars).
.PARAMETER DryRun
    Preview output path without writing files.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-z0-9]+(?:-[a-z0-9]+)*$')]
    [string]$Id,

    [Parameter(Mandatory = $true)]
    [ValidateSet('automation', 'monitor_policy', 'custom_fields')]
    [string]$Kind,

    [Parameter(Mandatory = $true)]
    [ValidateLength(3, 120)]
    [string]$Name,

    [Parameter(Mandatory = $true)]
    [ValidateLength(10, 600)]
    [string]$Description,

    [Parameter(Mandatory = $false)]
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try {
    $repoRoot = Split-Path -Path $PSScriptRoot -Parent
    $subDir = switch ($Kind) {
        'automation' { 'automations' }
        'monitor_policy' { 'monitors' }
        'custom_fields' { 'custom-fields' }
    }
    $targetDir = Join-Path -Path $repoRoot -ChildPath "blueprints\$subDir"
    $targetPath = Join-Path -Path $targetDir -ChildPath "$Id.json"
    $relPath = "blueprints/$subDir/$Id.json"
    $today = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')

    if (Test-Path -LiteralPath $targetPath) {
        Write-Error "Blueprint already exists: $relPath"
        exit 1
    }

    if ($DryRun) {
        [ordered]@{
            id      = $Id
            kind    = $Kind
            path    = $targetPath
            dry_run = $true
        } | ConvertTo-Json -Depth 3 -Compress
        exit 0
    }

    if (-not (Test-Path -LiteralPath $targetDir -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $targetDir -Force
    }

    $spec = switch ($Kind) {
        'automation' { [ordered]@{ trigger = [ordered]@{ type = 'schedule'; cadence = 'daily' }; actions = @() } }
        'monitor_policy' { [ordered]@{ target_tags = @('managed-windows'); checks = @() } }
        'custom_fields' { [ordered]@{ hierarchy = @('organization', 'group', 'device'); fields = @() } }
    }

    $bpObj = [ordered]@{
        id             = $Id
        kind           = $Kind
        name           = $Name.Trim()
        description    = $Description.Trim()
        version        = '1.0.0'
        status         = 'draft'
        platforms      = @('windows')
        tags           = @($subDir)
        spec           = $spec
        ui_setup_steps = @('Configure the policy in Level.io following the spec block above and validate on a test endpoint.')
        last_reviewed  = $today
    }

    $utf8NoBom = New-Object System.Text.UTF8Encoding ($false)
    $json = (($bpObj | ConvertTo-Json -Depth 6) -replace "`r`n", "`n") + "`n"
    [IO.File]::WriteAllText($targetPath, $json, $utf8NoBom)

    Write-Output "Created: $relPath"
    Write-Output 'Next steps: populate spec/ui_setup_steps, run tools/build_catalog.py, and run tools/validate_repo.py.'
    exit 0
}
catch {
    Write-Error "Blueprint scaffolding failed: $($_.Exception.Message)"
    exit 1
}
