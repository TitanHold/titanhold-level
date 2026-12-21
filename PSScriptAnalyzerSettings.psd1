@{
    Severity = @('Error', 'Warning')
    ExcludeRules = @(
        # Level.io scripts often intentionally write structured output via Write-Output / Write-Host
        # or use approved diagnostic patterns suited for RMM console capture.
        'PSAvoidUsingWriteHost'
    )
    Rules = @{
        PSUseCompatibleSyntax = @{
            Enable = $true
            TargetVersions = @('5.1', '7.4')
        }
        PSAvoidUsingCmdletAliases = @{
            Enable = $true
        }
        PSAvoidUsingPlainTextForPassword = @{
            Enable = $true
        }
        PSAvoidUsingConvertToSecureStringWithPlainText = @{
            Enable = $true
        }
    }
}
