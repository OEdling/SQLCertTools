function Get-SqlNodeState {
    <#
        .SYNOPSIS
        Reads one SQL Server over WinRM: Engine service (account, state, start mode), account SID,
        configured TLS certificate (subject, SANs, expiry), ForceEncryption and the instance's TCP port.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [string]$InstanceName = 'MSSQLSERVER',
        [string]$DnsDomain
    )

    $raw = $null
    $remoteError = $null
    try {
        $raw = Invoke-Command -ComputerName $ComputerName -ScriptBlock $script:NodeStateScript -ArgumentList $InstanceName -ErrorAction Stop
    }
    catch { $remoteError = "WinRM: $($_.Exception.Message)" }

    $hostname = $ComputerName.ToLowerInvariant()
    $domain = $null
    if ($raw) {
        $hostname = ([string]$raw.Hostname).ToLowerInvariant()
        $domain   = [string]$raw.Domain
    }
    if ($DnsDomain) { $domain = $DnsDomain }
    $fqdn = if ($domain) { "$hostname.$($domain.ToLowerInvariant())" } else { $null }
    $target = if ($fqdn) { $fqdn } else { $ComputerName }
    $sqlInstance = if ($InstanceName -eq 'MSSQLSERVER') { $target } else { "$target\$InstanceName" }

    $get = { param($n) if ($raw -and $raw.PSObject.Properties[$n]) { $raw.$n } else { $null } }

    $san = @()
    if ($raw -and $raw.CertSanRaw) {
        try { $san = @(ConvertFrom-SanExtension -RawData ([Convert]::FromBase64String($raw.CertSanRaw))) } catch { $san = @() }
    }

    # Static TCP port of the instance (IPAll). Dynamic or missing -> $null; the report then uses Port from settings.
    $tcpPort = $null
    $portNote = $null
    $static = [string](& $get 'TcpPort')
    if ($static -match '^\s*(\d+)') {
        $tcpPort = [int]$Matches[1]
        if ($static -match ',') { $portNote = "several static TCP ports ($static) - using $tcpPort" }
    }
    elseif ([string](& $get 'TcpDynamicPorts')) { $portNote = 'dynamic TCP port' }

    # SSAS instances and SQL Server Browser (JSON from the remote script).
    $ssas = @()
    $browser = $null
    try {
        $sj = [string](& $get 'SsasJson')
        if ($sj) { $parsed = ConvertFrom-Json -InputObject $sj; $ssas = @(foreach ($x in $parsed) { $x }) }
        $bj = [string](& $get 'BrowserJson')
        if ($bj) { $browser = ConvertFrom-Json -InputObject $bj }
    }
    catch { $ssas = @(); $browser = $null }

    # Certificates in LocalMachine\My (JSON from the remote script); dates back to DateTime.
    $store = @()
    $storeError = & $get 'StoreError'
    try {
        $stj = [string](& $get 'StoreJson')
        if ($stj) {
            $parsed = ConvertFrom-Json -InputObject $stj
            $store = @(foreach ($x in $parsed) {
                [pscustomobject]@{
                    Thumbprint    = [string]$x.Thumbprint
                    Subject       = [string]$x.Subject
                    Issuer        = [string]$x.Issuer
                    NotBefore     = [datetime]::Parse([string]$x.NotBefore, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
                    NotAfter      = [datetime]::Parse([string]$x.NotAfter, [cultureinfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
                    HasPrivateKey = [bool]$x.HasPrivateKey
                    FriendlyName  = [string]$x.FriendlyName
                    DnsNames      = [string]$x.DnsNames
                    ServerAuth    = [bool]$x.ServerAuth
                    Template      = $(if ($x.PSObject.Properties['Template']) { [string]$x.Template } else { '' })
                    SqlInstances  = @(foreach ($i in @($x.SqlInstances)) { if ($i -is [string] -and $i.Trim()) { $i } })
                }
            })
        }
    }
    catch { $store = @(); $storeError = "Certificate list not readable: $($_.Exception.Message)" }

    [pscustomobject]@{
        ComputerName      = $ComputerName
        Hostname          = $hostname
        Domain            = if ($domain) { $domain.ToLowerInvariant() } else { $null }
        Fqdn              = $fqdn
        InstanceName      = $InstanceName
        SqlInstance       = $sqlInstance
        ServiceName       = & $get 'ServiceName'
        ServiceAccount    = & $get 'ServiceAccount'
        ServiceState      = & $get 'ServiceState'
        StartMode         = & $get 'StartMode'
        TcpPort           = $tcpPort
        PortNote          = $portNote
        AccountSid        = & $get 'AccountSid'
        AccountError      = & $get 'AccountError'
        Thumbprint        = & $get 'Thumbprint'
        CertFound         = [bool](& $get 'CertFound')
        CertSubject       = & $get 'CertSubject'
        CertIssuer        = & $get 'CertIssuer'
        CertNotAfter      = & $get 'CertNotAfter'
        CertHasPrivateKey = [bool](& $get 'CertHasPrivateKey')
        CertSan           = $san
        ForceEncryption   = & $get 'ForceEncryption'
        LoadedCert        = $null   # set by Get-SqlCertState: certificate loaded at startup (error log)
        CertUnknown       = $false  # $true only from the DCOM fallback (certificate not readable)
        Ssas              = $ssas     # SSAS instances: InstanceName, ServiceName, ServiceAccount, ServiceState, StartMode, AccountSid, AccountError
        SsasBrowser       = $browser  # SQL Server Browser (same properties), only read when a named SSAS instance exists
        SsasError         = & $get 'SsasError'
        Store             = $store       # LocalMachine\My: Thumbprint, Subject, Issuer, NotBefore, NotAfter, HasPrivateKey, FriendlyName, DnsNames, ServerAuth, SqlInstances
        StoreError        = $storeError
        Error             = if ($remoteError) { $remoteError } else { & $get 'Error' }
    }
}
