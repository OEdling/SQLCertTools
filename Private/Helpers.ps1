function Write-SqlLog {
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('Info', 'Warning', 'Error', 'Success')][string]$Level = 'Info'
    )
    $prefix = switch ($Level) { 'Warning' { 'WARN  ' } 'Error' { 'ERROR ' } 'Success' { 'OK    ' } default { '      ' } }
    $script:SqlLastLog = $Message   # Restart-SqlEngine reports the last step if it ends unexpectedly
    $line = '{0} {1}{2}' -f (Get-Date -Format 'HH:mm:ss'), $prefix, $Message
    # The GUI hands its background runspace a synchronized list: lines go straight to it, independent of the
    # Information stream (records were lost after Restart-DbaService). Console use: Information stream.
    $sink = Get-Variable -Name SqlCertToolsLogSink -Scope Global -ValueOnly -ErrorAction SilentlyContinue
    if ($sink) { [void]$sink.Add($line) }
    else { Write-Information -MessageData $line -Tags 'SqlCert', $Level }
}

function Read-DerLength {
    # DER length at $Position (advanced past it). Throws on truncated or oversized lengths.
    param([byte[]]$Data, [ref]$Position)
    if ($Position.Value -ge $Data.Length) { throw 'DER: truncated length.' }
    $b = [int]$Data[$Position.Value]; $Position.Value = $Position.Value + 1
    if ($b -lt 0x80) { return $b }
    $count = $b -band 0x7F
    if ($count -lt 1 -or $count -gt 4 -or $Position.Value + $count -gt $Data.Length) { throw 'DER: invalid length.' }
    $len = 0
    for ($i = 0; $i -lt $count; $i++) {
        $len = ($len -shl 8) -bor [int]$Data[$Position.Value]
        $Position.Value = $Position.Value + 1
    }
    return $len
}

function ConvertFrom-SanExtension {
    # DNS names and IP addresses from a SubjectAltName extension, decoded from DER (locale independent,
    # unlike Format()). A malformed extension stops decoding; what was decoded so far is returned.
    param([byte[]]$RawData)
    $names = New-Object System.Collections.Generic.List[string]
    if (-not $RawData -or $RawData.Length -lt 2 -or $RawData[0] -ne 0x30) { return $names.ToArray() }
    try {
        $pos = 1
        $seqLen = Read-DerLength -Data $RawData -Position ([ref]$pos)
        $end = [Math]::Min($RawData.Length, $pos + $seqLen)
        while ($pos -lt $end) {
            $tag = [int]$RawData[$pos]; $pos++
            $len = Read-DerLength -Data $RawData -Position ([ref]$pos)
            if ($pos + $len -gt $RawData.Length) { break }
            if ($tag -eq 0x82) {
                $names.Add([System.Text.Encoding]::ASCII.GetString($RawData, $pos, $len))
            }
            elseif ($tag -eq 0x87 -and ($len -eq 4 -or $len -eq 16)) {
                $ip = New-Object byte[] $len
                [Array]::Copy($RawData, $pos, $ip, 0, $len)
                $names.Add((New-Object System.Net.IPAddress (, $ip)).ToString())
            }
            $pos += $len
        }
    }
    catch { }
    return $names.ToArray()
}

function Test-IpAddress {
    param([string]$Value)
    $ip = $null
    [System.Net.IPAddress]::TryParse([string]$Value, [ref]$ip)
}

function ConvertTo-LdapFilterValue {
    param([string]$Value)
    $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace("`0", '\00')
}

function Get-GcSearcher {
    $gc = [System.DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest().FindGlobalCatalog()
    $searcher = $gc.GetDirectorySearcher()
    $searcher.PageSize = 500
    $searcher
}

function Get-DomainController {
    # One domain controller per domain for this session, so an account's SPNs are read and written on the
    # same DC (the global catalog lags behind writes).
    param([Parameter(Mandatory)][string]$DomainDns)
    if (-not $script:DcCache.ContainsKey($DomainDns)) {
        $ctx = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext('Domain', $DomainDns)
        $script:DcCache[$DomainDns] = [System.DirectoryServices.ActiveDirectory.DomainController]::FindOne($ctx).Name
    }
    $script:DcCache[$DomainDns]
}

function Get-AccountEntry {
    # DirectoryEntry for an account, bound to the session's DC for its domain.
    param([Parameter(Mandatory)][string]$DomainDns, [Parameter(Mandatory)][string]$DistinguishedName)
    $dc = Get-DomainController -DomainDns $DomainDns
    New-Object System.DirectoryServices.DirectoryEntry("LDAP://$dc/$($DistinguishedName.Replace('/', '\/'))")
}

function Test-Elevated {
    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function New-RandomPassword {
    $bytes = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    ConvertTo-SecureString -String ([Convert]::ToBase64String($bytes)) -AsPlainText -Force
}

function Invoke-CertReq {
    # certreq.exe with a timeout. Polls so a stopped pipeline gets out quickly; the process is killed if it
    # runs over or the pipeline stops. Returns ExitCode and Output (stdout + stderr).
    param(
        [Parameter(Mandatory)][string[]]$ArgumentList,
        [Parameter(Mandatory)][int]$TimeoutSeconds
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName  = Join-Path $env:SystemRoot 'System32\certreq.exe'
    $psi.Arguments = ($ArgumentList | ForEach-Object { if ($_ -match '[\s"]') { '"' + $_.Replace('"', '\"') + '"' } else { $_ } }) -join ' '
    $psi.UseShellExecute        = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.CreateNoWindow         = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        while (-not $p.WaitForExit(250)) {
            if ((Get-Date) -gt $deadline) { throw "certreq $($ArgumentList[0]) did not finish within $TimeoutSeconds s." }
        }
        $p.WaitForExit()
        [pscustomobject]@{ ExitCode = $p.ExitCode; Output = (($stdout.Result + ' ' + $stderr.Result) -replace '\s+', ' ').Trim() }
    }
    finally {
        if (-not $p.HasExited) { try { $p.Kill() } catch { } }
        $p.Dispose()
    }
}

function Expand-SqlName {
    # Expands token templates. Entries with {ListenerName}/{ListenerFqdn} expand once per listener, and
    # {Port} in those entries is the listener's port. Entries that end up empty or with unresolved tokens
    # are dropped.
    param(
        [string[]]$Template,
        [hashtable]$Values,
        [object[]]$Listeners = @()
    )
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($t in @($Template)) {
        if (-not $t) { continue }
        $sets = @(@{})
        if ($t -match '\{Listener(Name|Fqdn)\}') {
            $sets = @($Listeners | ForEach-Object {
                $set = @{ ListenerName = $_.Name; ListenerFqdn = $_.Fqdn }
                if ($_.Port) { $set['Port'] = $_.Port }
                $set
            })
        }
        foreach ($set in $sets) {
            $v = $t
            foreach ($k in $set.Keys)    { $v = $v.Replace("{$k}", [string]$set[$k]) }
            foreach ($k in $Values.Keys) { $v = $v.Replace("{$k}", [string]$Values[$k]) }
            $v = $v.Trim().ToLowerInvariant()
            if (-not $v -or $v -match '\{\w+\}' -or $v.StartsWith('.') -or $v.StartsWith(':') -or $v.EndsWith(':')) { continue }
            $out.Add($v)
        }
    }
    return $out.ToArray()
}

function Split-SqlExtraSan {
    param([string]$Text)
    $valid   = New-Object System.Collections.Generic.List[string]
    $invalid = New-Object System.Collections.Generic.List[string]
    $seen    = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $under   = New-Object System.Collections.Generic.List[string]
    foreach ($part in ([string]$Text -split ',')) {
        $v = $part.Trim().ToLowerInvariant()
        if (-not $v -or -not $seen.Add($v)) { continue }
        if ($v -match $script:DnsNamePattern) {
            $valid.Add($v)
            if ($v.Contains('_')) { $under.Add($v) }
        }
        else { $invalid.Add($v) }
    }
    # Underscore: valid, but not a standard host name - the caller shows an informational note.
    [pscustomobject]@{ Valid = $valid.ToArray(); Invalid = $invalid.ToArray(); Underscore = $under.ToArray() }
}

function New-Row {
    param([hashtable]$Property)
    [pscustomobject]$Property
}

function New-SpnRow {
    # SPN grid row. Rows for SPNs that exist on a readable account can be marked for removal.
    param([hashtable]$Property, $Account)
    $r = New-Object SqlCertTools.SpnRow
    foreach ($k in $Property.Keys) { $r.$k = [string]$Property[$k] }
    if ($Account -and -not $Account.Error) {
        $r.Sid               = $Account.Sid
        $r.NtAccount         = $Account.NtAccount
        $r.DistinguishedName = $Account.DistinguishedName
        $r.DomainDns         = $Account.DomainDns
        $r.CanWriteSpn       = $Account.CanWriteSpn
        $r.CanRemove         = ($r.Status -eq 'Present' -or $r.Status -eq 'Not expected')
    }
    $r
}

function ConvertTo-SubjectDn {
    # Subject DN for a request: CN=<name>[, O=<organization>]. Values with DN special characters are quoted.
    param([Parameter(Mandatory)][string]$CommonName, [string]$Organization)
    $q = { param($v) if ($v -match '[,+=<>#;"\\]|^\s|\s$') { '"' + $v.Replace('"', '""') + '"' } else { $v } }
    $dn = "CN=$(& $q $CommonName)"
    if ($Organization) { $dn += ", O=$(& $q $Organization)" }
    $dn
}

function Get-DnAttribute {
    # Value of one attribute (CN, O, ...) from an X.500 subject string as .NET formats it; unquoted.
    param([string]$Subject, [Parameter(Mandatory)][string]$Name)
    if (-not $Subject) { return $null }
    if ($Subject -match "(?:^|,\s*)$Name=(`"(?:[^`"]|`"`")*`"|[^,]+)") {
        $v = $Matches[1].Trim()
        if ($v.StartsWith('"') -and $v.EndsWith('"') -and $v.Length -ge 2) { $v = $v.Substring(1, $v.Length - 2).Replace('""', '"') }
        return $v
    }
    $null
}

function Assert-SqlCertRequestConfig {
    # Certificate requests need a CA and a template from the settings file. Checks and SPN work don't, so
    # this is verified only when a certificate is about to be requested.
    param([Parameter(Mandatory)][hashtable]$Config, [switch]$PassThru)
    $missing = @(foreach ($k in 'CertificationAuthority', 'Template') {
        if ([string]::IsNullOrWhiteSpace([string]$Config.Certificate[$k])) { "Certificate.$k" }
    })
    $msg = if ($missing.Count) {
        "Set $($missing -join ' and ') in the settings file ($($Config.Path)) before requesting a certificate. See 'Settings you must fill in' in the README."
    }
    if ($PassThru) { return $msg }
    if ($msg) { throw $msg }
}
