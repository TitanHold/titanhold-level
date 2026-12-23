@{
    RootModule        = 'LevelRmm.psm1'
    ModuleVersion     = '0.3.1'
    GUID              = '9f4d8e21-3c6b-4a1e-8d5c-2b7a0e4f6c11'
    Author            = 'Andrew D. Paolucci / TitanHold.ca'
    Description       = 'PowerShell 5.1 and 7+ helper module covering Level.io Public REST API v2 (21 paths / 36 operations) and webhook HMAC verification.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @(
        'Connect-LevelApi',
        'Disconnect-LevelApi',
        'Invoke-LevelApiRequest',
        'Get-LevelPagedList',
        'Get-LevelActivity',
        'Get-LevelAlert',
        'Resolve-LevelAlert',
        'Get-LevelAutomation',
        'Get-LevelAutomationRun',
        'Get-LevelAutomationWebhook',
        'Invoke-LevelAutomationWebhook',
        'Get-LevelCustomField',
        'New-LevelCustomField',
        'Update-LevelCustomField',
        'Remove-LevelCustomField',
        'Get-LevelCustomFieldValue',
        'Set-LevelCustomFieldValue',
        'Remove-LevelCustomFieldValue',
        'Get-LevelDevice',
        'Update-LevelDevice',
        'Remove-LevelDevice',
        'Get-LevelGroup',
        'New-LevelGroup',
        'Update-LevelGroup',
        'Remove-LevelGroup',
        'Add-LevelGroupDevice',
        'Remove-LevelGroupDevice',
        'Get-LevelTag',
        'New-LevelTag',
        'Update-LevelTag',
        'Remove-LevelTag',
        'Add-LevelTagDevice',
        'Remove-LevelTagDevice',
        'Get-LevelUpdate',
        'Test-LevelWebhookSignature'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
