function Get-SqlCertConfig {
    <#
        .SYNOPSIS
        Loads SqlCertTools.Settings.psd1 ($env:SQLCERTTOOLS_CONFIG overrides the path).
        The settings file is the only source of values: every key is required, there are no defaults in code.
        Certificate.CertificationAuthority and Certificate.Template may be left empty for checks and SPN
        work; they are verified when a certificate is requested (Assert-SqlCertRequestConfig).
    #>
    [CmdletBinding()]
    param([string]$Path)

    if (-not $Path) {
        $Path = if ($env:SQLCERTTOOLS_CONFIG) { $env:SQLCERTTOOLS_CONFIG }
                else { Join-Path $script:ModuleRoot 'Config\SqlCertTools.Settings.psd1' }
    }
    if (-not (Test-Path -LiteralPath $Path)) { throw "Settings file not found: $Path" }
    $c = Import-PowerShellDataFile -LiteralPath $Path

    # Top-level keys, and the keys each section must contain.
    $required = [ordered]@{
        Port              = $null
        ReplicaPort       = $null
        SpnServiceClass   = $null
        DnsDomain         = $null
        Server            = @('San', 'Spn')
        Cluster           = @('San', 'Spn')
        AvailabilityGroup = @('San', 'Spn')
        ExtraSan          = @('San', 'Spn')
        Ssas              = @('SpnServiceClass', 'BrowserSpnServiceClass', 'Spn', 'AliasSpn')
        Certificate       = @('CertificationAuthority', 'Template', 'Organization', 'KeyLength', 'HashAlgorithm', 'ProviderName', 'ProviderType', 'FriendlyName', 'CertReqTimeoutSeconds')
        UseInSqlServer    = $null
        RestartService    = $null
        RemoveOldCertificate = $null
        RollingRestart    = @('FailoverTimeoutMinutes', 'ServiceTimeoutMinutes', 'SyncTimeoutMinutes', 'PollSeconds')
        ExpiryWarningDays = $null
    }

    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($k in $required.Keys) {
        if (-not $c.ContainsKey($k)) { $missing.Add($k); continue }
        foreach ($sub in @($required[$k])) {
            if (-not $sub) { continue }
            if ($c[$k] -isnot [hashtable]) { $missing.Add("$k (must be a section @{ ... })"); break }
            if (-not $c[$k].ContainsKey($sub)) { $missing.Add("$k.$sub") }
        }
    }
    if ($missing.Count) {
        # Keys renamed in 0.2.0, so an old file says what to change.
        $renamed = @{ UseInSqlServer = 'ForceEncryption' }
        $hints = @($renamed.Keys | Where-Object { $missing -contains $_ -and $c.ContainsKey($renamed[$_]) } | ForEach-Object { "rename $($renamed[$_]) to $_" })
        $hintText = if ($hints.Count) { " ($($hints -join '; '))" } else { '' }
        throw "Settings file $Path is missing: $($missing -join ', ')$hintText"
    }

    # Certificate values are plain strings or numbers (no nested sections).
    foreach ($k in @($c.Certificate.Keys)) {
        if ($c.Certificate[$k] -is [hashtable]) {
            throw "Settings file ${Path}: Certificate.$k must be a plain value, not a section @{ ... }."
        }
    }

    $c['Path'] = $Path
    $c
}
