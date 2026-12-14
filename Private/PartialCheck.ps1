# Minimal check when SQL Server can't be queried (login failed, not answering): the server is checked as a
# standalone server from Windows and AD only - Engine service account, TCP port and SPNs for its own names.
# Typical case: "Login failed ... untrusted domain" because Kerberos fails on a missing SPN and NTLM isn't
# accepted - exactly the SPNs this check can find.

function New-SqlPartialTopology {
    # Topology for a name SQL Server didn't answer on. $null if the name doesn't resolve in DNS.
    param(
        [Parameter(Mandatory)][string]$Name,
        [string]$Reason
    )
    $parts = $Name.Split('\')
    $hostPart = $parts[0].Split(',')[0]
    $instance = if ($parts.Count -gt 1 -and $parts[1]) { $parts[1] } else { 'MSSQLSERVER' }

    try { $entry = [System.Net.Dns]::GetHostEntry($hostPart) }
    catch {
        Write-SqlLog "'$hostPart' does not resolve in DNS either - nothing to check." 'Warning'
        return $null
    }

    Write-SqlLog "'$hostPart' resolves in DNS ($($entry.HostName)). Doing a minimal check as a standalone server from Windows and AD: Engine service account, TCP port and SPNs for its own name. Cluster and AG membership can't be read without SQL Server." 'Warning'
    if ($Reason -match 'untrusted domain|Cannot generate SSPI context|Login failed') {
        Write-SqlLog "A Windows login failing like this usually means Kerberos failed (often a missing or duplicate SPN, sometimes clock skew) and NTLM was not accepted - the SPNs below are the first thing to fix." 'Warning'
    }

    [pscustomobject]@{
        InputName          = $Name
        ConnectedTo        = $hostPart
        InstanceName       = $instance
        Type               = 'Standalone'
        ClusterName        = $null
        Nodes              = @($hostPart)
        NodeInstance       = @{}
        AvailabilityGroups = @()
        Replicas           = @()
        Listeners          = @()
        PrimaryNodes       = @()
        ReplicaNodes       = @()
        Partial            = $true
        PartialReason      = $Reason
    }
}

function Resolve-SqlServiceSid {
    # SID of the AD identity a Windows service registers SPNs under, resolved from this machine.
    # Virtual and built-in accounts: the server's computer account (found in the global catalog).
    # -AllowLocalService: LOCAL SERVICE also maps to the computer account (Microsoft's SSAS/Browser guidance);
    # for the Engine it has no network identity.
    param(
        [Parameter(Mandatory)][string]$Account,
        [Parameter(Mandatory)][string]$Hostname,
        [string]$Fqdn,
        [switch]$AllowLocalService
    )
    if (-not $AllowLocalService -and $Account -match '^NT AUTHORITY\\LOCAL ?SERVICE$') { throw 'LOCAL SERVICE has no network identity.' }
    if ($Account -match '^\.\\') { throw "Local account '$Account' has no AD identity." }
    if ($Account -eq 'LocalSystem' -or $Account -match '^NT (AUTHORITY|SERVICE)\\') {
        $key = "computer|$Hostname|$Fqdn"
        if ($script:ComputerSidCache.ContainsKey($key)) { return $script:ComputerSidCache[$key] }
        $searcher = Get-GcSearcher
        $short = ConvertTo-LdapFilterValue ($Hostname + '$')
        $searcher.Filter = if ($Fqdn) {
            "(&(objectCategory=computer)(|(dNSHostName=$(ConvertTo-LdapFilterValue $Fqdn))(sAMAccountName=$short)))"
        } else { "(&(objectCategory=computer)(sAMAccountName=$short))" }
        $null = $searcher.PropertiesToLoad.Add('objectSid')
        $null = $searcher.PropertiesToLoad.Add('dNSHostName')
        $hits = @($searcher.FindAll())
        $hit = @($hits | Where-Object { $Fqdn -and [string]::Equals([string]$_.Properties['dnshostname'][0], $Fqdn, [System.StringComparison]::OrdinalIgnoreCase) })[0]
        if (-not $hit -and $hits.Count -eq 1) { $hit = $hits[0] }
        if (-not $hit) { throw "Computer account for $Hostname not found (or not unique) in the global catalog." }
        $sid = (New-Object System.Security.Principal.SecurityIdentifier([byte[]]$hit.Properties['objectsid'][0], 0)).Value
        $script:ComputerSidCache[$key] = $sid
        return $sid
    }
    (New-Object System.Security.Principal.NTAccount($Account)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}

function Get-SqlNodeStateDcom {
    # Fallback for Get-SqlNodeState when WinRM fails: Engine service, port, configured thumbprint and
    # ForceEncryption over WMI/DCOM. The certificate itself (subject, SANs, expiry) can't be read this way:
    # CertUnknown = $true. Same properties as Get-SqlNodeState.
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [string]$InstanceName = 'MSSQLSERVER',
        [string]$DnsDomain,
        [string]$PreviousError
    )

    $r = [ordered]@{
        ComputerName = $ComputerName; Hostname = $ComputerName.Split('.')[0].ToLowerInvariant(); Domain = $null; Fqdn = $null
        InstanceName = $InstanceName; SqlInstance = $null
        ServiceName = $null; ServiceAccount = $null; ServiceState = $null; StartMode = $null
        TcpPort = $null; PortNote = $null; AccountSid = $null; AccountError = $null
        Thumbprint = $null; CertFound = $false; CertSubject = $null; CertIssuer = $null; CertNotAfter = $null
        CertHasPrivateKey = $false; CertSan = @(); ForceEncryption = $null; LoadedCert = $null
        CertUnknown = $true; Error = $null
        Ssas = @(); SsasBrowser = $null; SsasError = $null
        Store = @(); StoreError = 'Certificate store not read - WinRM to the server failed.'
    }
    $ssasRaw = @()
    $browserRaw = $null
    $ssasCluster = @()

    $session = $null
    try {
        $session = New-CimSession -ComputerName $ComputerName -SessionOption (New-CimSessionOption -Protocol Dcom) -ErrorAction Stop
        $cs = Get-CimInstance -CimSession $session -ClassName Win32_ComputerSystem -ErrorAction Stop
        $hostName = if ($cs.DNSHostName) { [string]$cs.DNSHostName } else { [string]$cs.Name }
        $r.Hostname = $hostName.ToLowerInvariant()
        $r.Domain   = ([string]$cs.Domain).ToLowerInvariant()

        $svcName = if ($InstanceName -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { 'MSSQL$' + $InstanceName }
        $r.ServiceName = $svcName
        $svc = Get-CimInstance -CimSession $session -ClassName Win32_Service -Filter "Name='$svcName'" -ErrorAction Stop
        if (-not $svc) { throw "Service $svcName not found." }
        $r.ServiceAccount = [string]$svc.StartName
        $r.ServiceState   = [string]$svc.State
        $r.StartMode      = [string]$svc.StartMode

        # Registry through StdRegProv (HKLM = 2147483650).
        $reg = {
            param($method, $key, $value)
            $x = Invoke-CimMethod -CimSession $session -Namespace 'root/default' -ClassName StdRegProv -MethodName $method -ErrorAction Stop `
                     -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $key; sValueName = $value }
            if ($x.ReturnValue -ne 0) { return $null }
            if ($method -eq 'GetDWORDValue') { $x.uValue } else { $x.sValue }
        }
        $instKey = & $reg 'GetStringValue' 'SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' $InstanceName
        if ($instKey) {
            $net = "SOFTWARE\Microsoft\Microsoft SQL Server\$instKey\MSSQLServer\SuperSocketNetLib"
            $static  = [string](& $reg 'GetStringValue' "$net\Tcp\IPAll" 'TcpPort')
            $dynamic = [string](& $reg 'GetStringValue' "$net\Tcp\IPAll" 'TcpDynamicPorts')
            if ($static -match '^\s*(\d+)') {
                $r.TcpPort = [int]$Matches[1]
                if ($static -match ',') { $r.PortNote = "several static TCP ports ($static) - using $($r.TcpPort)" }
            }
            elseif ($dynamic) { $r.PortNote = 'dynamic TCP port' }
            $thumb = [string](& $reg 'GetStringValue' $net 'Certificate')
            if ($thumb) { $r.Thumbprint = $thumb.ToUpperInvariant() }
            $fe = & $reg 'GetDWORDValue' $net 'ForceEncryption'
            if ($null -ne $fe) { $r.ForceEncryption = ([int]$fe -eq 1) }
        }
        else { $r.PortNote = "instance $InstanceName not found in the registry - port unknown" }

        # SSAS: quick check on service names; Browser only when a named SSAS instance exists.
        try {
            $ssasRaw = @(Get-CimInstance -CimSession $session -ClassName Win32_Service -Filter "Name='MSSQLServerOLAPService' OR Name LIKE 'MSOLAP`$%'" -ErrorAction Stop)
            if (@($ssasRaw | Where-Object { $_.Name -ne 'MSSQLServerOLAPService' }).Count) {
                $browserRaw = Get-CimInstance -CimSession $session -ClassName Win32_Service -Filter "Name='SQLBrowser'" -ErrorAction Stop
            }
        }
        catch { $r.SsasError = $_.Exception.Message }

        # Clustered SSAS: Generic Service cluster resource for the SSAS service, network name from its group.
        if ($ssasRaw.Count) {
            try {
                $res = @(Get-CimInstance -CimSession $session -Namespace 'root/MSCluster' -ClassName MSCluster_Resource -ErrorAction Stop)
                $prop = { param($o, $n) if ($o -and $o.PSObject.Properties[$n]) { $o.$n } }
                $ssasCluster = @(foreach ($x in $ssasRaw) {
                    $gs = @($res | Where-Object { $_.Type -eq 'Generic Service' -and [string](& $prop $_.PrivateProperties 'ServiceName') -eq $x.Name })[0]
                    if (-not $gs) { continue }
                    $group = [string](& $prop $gs 'OwnerGroup')
                    if (-not $group) { $group = [string](@(Get-CimAssociatedInstance -InputObject $gs -ResultClassName MSCluster_ResourceGroup -ErrorAction SilentlyContinue)[0] | ForEach-Object { $_.Name }) }
                    $nn = @($res | Where-Object { $_.Type -eq 'Network Name' -and [string](& $prop $_ 'OwnerGroup') -eq $group })[0]
                    $vn = $null
                    if ($nn) { $vn = [string](& $prop $nn.PrivateProperties 'DnsName'); if (-not $vn) { $vn = [string](& $prop $nn.PrivateProperties 'Name') } }
                    [pscustomobject]@{ ServiceName = [string]$x.Name; VirtualName = $vn; OwnerNode = [string](& $prop $gs 'OwnerNode'); Resource = [string]$gs.Name }
                })
            }
            catch { }
        }
    }
    catch { $r.Error = "$PreviousError; DCOM: $($_.Exception.Message)" }
    finally { if ($session) { Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue } }

    if ($DnsDomain) { $r.Domain = $DnsDomain.ToLowerInvariant() }
    if ($r.Domain) { $r.Fqdn = "$($r.Hostname).$($r.Domain)" }
    $target = if ($r.Fqdn) { $r.Fqdn } else { $ComputerName }
    $r.SqlInstance = if ($InstanceName -eq 'MSSQLSERVER') { $target } else { "$target\$InstanceName" }

    # AD identities holding the SPNs, resolved from here. Virtual/system accounts: the computer account.
    if (-not $r.Error -and $r.ServiceAccount) {
        try { $r.AccountSid = Resolve-SqlServiceSid -Account $r.ServiceAccount -Hostname $r.Hostname -Fqdn $r.Fqdn }
        catch { $r.AccountError = $_.Exception.Message }
    }
    $svcInfo = {
        param($svc, $instance)
        $o = [pscustomobject]@{
            InstanceName = $instance; ServiceName = [string]$svc.Name; ServiceAccount = [string]$svc.StartName
            ServiceState = [string]$svc.State; StartMode = [string]$svc.StartMode; AccountSid = $null; AccountError = $null
            Clustered = $false; VirtualName = $null; OwnerNode = $null; ClusterResource = $null
        }
        try { $o.AccountSid = Resolve-SqlServiceSid -Account $o.ServiceAccount -Hostname $r.Hostname -Fqdn $r.Fqdn -AllowLocalService }
        catch { $o.AccountError = $_.Exception.Message }
        $o
    }
    $r.Ssas = @(foreach ($x in $ssasRaw) {
        & $svcInfo $x $(if ($x.Name -eq 'MSSQLServerOLAPService') { 'MSSQLSERVER' } else { ([string]$x.Name).Substring(7) })
    })
    if ($browserRaw) { $r.SsasBrowser = & $svcInfo $browserRaw $null }
    foreach ($o in $r.Ssas) {
        $c = @($ssasCluster | Where-Object { $_.ServiceName -eq $o.ServiceName })[0]
        if ($c) { $o.Clustered = $true; $o.VirtualName = $c.VirtualName; $o.OwnerNode = $c.OwnerNode; $o.ClusterResource = $c.Resource }
    }

    [pscustomobject]$r
}
