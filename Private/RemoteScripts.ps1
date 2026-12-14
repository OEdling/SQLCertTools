# Runs on each SQL Server: service account, account SID, configured TLS certificate, ForceEncryption.
$script:NodeStateScript = {
    param([string]$InstanceName)

    $r = [ordered]@{
        Hostname          = $env:COMPUTERNAME
        Domain            = $null
        ServiceName       = $null
        ServiceAccount    = $null
        ServiceState      = $null
        StartMode         = $null
        TcpPort           = $null
        TcpDynamicPorts   = $null
        AccountSid        = $null
        AccountError      = $null
        Thumbprint        = $null
        CertFound         = $false
        CertSubject       = $null
        CertIssuer        = $null
        CertNotAfter      = $null
        CertHasPrivateKey = $false
        CertSanRaw        = $null
        ForceEncryption   = $null
        Error             = $null
        SsasJson          = $null   # SSAS instances (JSON: nested objects don't survive remoting serialization)
        BrowserJson       = $null   # SQL Server Browser, only when a named SSAS instance exists
        SsasError         = $null
        StoreJson         = $null   # LocalMachine\My certificates (JSON), with the SQL instances configured to use each
        StoreError        = $null
    }
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        if ($cs.DNSHostName) { $r.Hostname = $cs.DNSHostName }
        $r.Domain = $cs.Domain

        $svcName = if ($InstanceName -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { 'MSSQL$' + $InstanceName }
        $r.ServiceName = $svcName
        $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$svcName'" -ErrorAction Stop
        if (-not $svc) { throw "Service $svcName not found." }
        $r.ServiceAccount = $svc.StartName
        $r.ServiceState   = $svc.State
        $r.StartMode      = $svc.StartMode

        # Resolve the AD identity that holds the SPNs. Virtual/system accounts use the computer account.
        try {
            $acct = [string]$svc.StartName
            if ($acct -match '^NT AUTHORITY\\LOCAL ?SERVICE$') { throw 'LOCAL SERVICE has no network identity.' }
            if ($acct -match '^\.\\')                          { throw "Local account '$acct' has no AD identity." }
            $lookup = if ($acct -eq 'LocalSystem' -or $acct -match '^NT (AUTHORITY|SERVICE)\\') { "$env:COMPUTERNAME`$" } else { $acct }
            $r.AccountSid = (New-Object System.Security.Principal.NTAccount($lookup)).Translate([System.Security.Principal.SecurityIdentifier]).Value
        }
        catch { $r.AccountError = $_.Exception.Message }

        $instKey = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction Stop).$InstanceName
        if (-not $instKey) { throw "Instance $InstanceName not found in registry." }
        $net = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$instKey\MSSQLServer\SuperSocketNetLib" -ErrorAction Stop
        $r.ForceEncryption = ([int]$net.ForceEncryption -eq 1)
        $tcp = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$instKey\MSSQLServer\SuperSocketNetLib\Tcp\IPAll" -ErrorAction SilentlyContinue
        if ($tcp) {
            $r.TcpPort         = [string]$tcp.TcpPort
            $r.TcpDynamicPorts = [string]$tcp.TcpDynamicPorts
        }

        $thumb = [string]$net.Certificate
        if ($thumb) {
            $thumb = ($thumb -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
            $r.Thumbprint = $thumb
            $cert = Get-Item -Path "Cert:\LocalMachine\My\$thumb" -ErrorAction SilentlyContinue
            if ($cert) {
                $r.CertFound         = $true
                $r.CertSubject       = $cert.Subject
                $r.CertIssuer        = $cert.Issuer
                $r.CertNotAfter      = $cert.NotAfter
                $r.CertHasPrivateKey = $cert.HasPrivateKey
                $ext = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
                if ($ext) { $r.CertSanRaw = [Convert]::ToBase64String($ext.RawData) }
            }
        }
    }
    catch { $r.Error = $_.Exception.Message }

    # ---- LocalMachine\My: every certificate, and which SQL Server instances on this server use it ----
    try {
        $sqlUse = @{}   # thumbprint -> instance names whose SuperSocketNetLib\Certificate points at it
        $names = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
        if ($names) {
            foreach ($p in $names.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
                $nl = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($p.Value)\MSSQLServer\SuperSocketNetLib" -ErrorAction SilentlyContinue
                $t = if ($nl) { ([string]$nl.Certificate).Trim().ToUpperInvariant() } else { '' }
                if ($t) { if (-not $sqlUse.ContainsKey($t)) { $sqlUse[$t] = @() }; $sqlUse[$t] += $p.Name }
            }
        }
        $store = @(Get-ChildItem -Path 'Cert:\LocalMachine\My' -ErrorAction Stop | ForEach-Object {
            $eku = @($_.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId })
            $tp = $_.Thumbprint.ToUpperInvariant()
            # A real (possibly empty) string array: an if/else subexpression that outputs nothing is
            # serialized by ConvertTo-Json as {} - which then showed up as a nameless SQL instance.
            [string[]]$inst = @()
            if ($sqlUse.ContainsKey($tp)) { [string[]]$inst = @($sqlUse[$tp]) }
            # Certificate template: V2 extension (template name(OID), label is localized - take what follows
            # the first '='), else V1 extension (template name only).
            $tmpl = ''
            $e2 = @($_.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.21.7' })[0]
            if ($e2) {
                $f = ([string]$e2.Format($false)).Split(',')[0]
                $v = if ($f.Contains('=')) { $f.Substring($f.IndexOf('=') + 1).Trim() } else { $f.Trim() }
                if ($v -match '^(.+?)\((\d+(\.\d+)+)\)$') { $v = $Matches[1].Trim() }
                $tmpl = $v
            }
            else {
                $e1 = @($_.Extensions | Where-Object { $_.Oid.Value -eq '1.3.6.1.4.1.311.20.2' })[0]
                if ($e1) { $tmpl = ([string]$e1.Format($false)).Trim() }
            }
            [ordered]@{
                Thumbprint    = $tp
                Subject       = $_.Subject
                Issuer        = $_.Issuer
                NotBefore     = $_.NotBefore.ToString('o')
                NotAfter      = $_.NotAfter.ToString('o')
                HasPrivateKey = [bool]$_.HasPrivateKey
                FriendlyName  = $_.FriendlyName
                DnsNames      = (@($_.DnsNameList | ForEach-Object { $_.Unicode }) -join ', ')
                ServerAuth    = ($eku.Count -eq 0 -or $eku -contains '1.3.6.1.5.5.7.3.1')
                Template      = $tmpl
                SqlInstances  = $inst
            }
        })
        $r.StoreJson = ConvertTo-Json -InputObject $store -Compress -Depth 3
    }
    catch { $r.StoreError = $_.Exception.Message }

    # ---- SSAS: quick check on service names first; accounts are only resolved when SSAS is there ----
    # Independent of the Engine part above, so SSAS is reported even if the Engine instance isn't found.
    try {
        $olap = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='MSSQLServerOLAPService' OR Name LIKE 'MSOLAP`$%'" -ErrorAction Stop)
        if ($olap.Count) {
            # Virtual and built-in accounts (incl. LOCAL SERVICE) register SPNs on the computer account.
            $svcInfo = {
                param($svc, $instance)
                $o = [ordered]@{
                    InstanceName = $instance; ServiceName = [string]$svc.Name; ServiceAccount = [string]$svc.StartName
                    ServiceState = [string]$svc.State; StartMode = [string]$svc.StartMode; AccountSid = $null; AccountError = $null
                    Clustered = $false; VirtualName = $null; OwnerNode = $null; ClusterResource = $null
                }
                try {
                    $acct = $o.ServiceAccount
                    if ($acct -match '^\.\\') { throw "Local account '$acct' has no AD identity." }
                    $lookup = if ($acct -eq 'LocalSystem' -or $acct -match '^NT (AUTHORITY|SERVICE)\\') { "$env:COMPUTERNAME`$" } else { $acct }
                    $o.AccountSid = (New-Object System.Security.Principal.NTAccount($lookup)).Translate([System.Security.Principal.SecurityIdentifier]).Value
                }
                catch { $o.AccountError = $_.Exception.Message }
                $o
            }
            $ssas = @(foreach ($s in $olap) {
                $inst = if ($s.Name -eq 'MSSQLServerOLAPService') { 'MSSQLSERVER' } else { ([string]$s.Name).Substring(7) }
                & $svcInfo $s $inst
            })
            # Clustered SSAS (FCI): a Generic Service cluster resource for the SSAS service; the network name
            # is the Network Name resource in the same cluster group. Not a cluster node: namespace missing.
            try {
                $res = @(Get-CimInstance -Namespace 'root/MSCluster' -ClassName MSCluster_Resource -ErrorAction Stop)
                foreach ($o in $ssas) {
                    $gs = @($res | Where-Object { $_.Type -eq 'Generic Service' -and [string]$_.PrivateProperties.ServiceName -eq $o.ServiceName })[0]
                    if (-not $gs) { continue }
                    $o.Clustered = $true
                    $o.ClusterResource = [string]$gs.Name
                    $o.OwnerNode = [string]$gs.OwnerNode
                    $group = [string]$gs.OwnerGroup
                    if (-not $group) { $group = [string](Get-CimAssociatedInstance -InputObject $gs -ResultClassName MSCluster_ResourceGroup -ErrorAction SilentlyContinue | Select-Object -First 1).Name }
                    $nn = @($res | Where-Object { $_.Type -eq 'Network Name' -and [string]$_.OwnerGroup -eq $group })[0]
                    if ($nn) {
                        $vn = [string]$nn.PrivateProperties.DnsName
                        if (-not $vn) { $vn = [string]$nn.PrivateProperties.Name }
                        $o.VirtualName = $vn
                    }
                }
            }
            catch { }
            $r.SsasJson = ConvertTo-Json -InputObject $ssas -Compress
            if (@($ssas | Where-Object { $_.InstanceName -ne 'MSSQLSERVER' }).Count) {
                $b = Get-CimInstance -ClassName Win32_Service -Filter "Name='SQLBrowser'" -ErrorAction Stop
                if ($b) { $r.BrowserJson = ConvertTo-Json -InputObject (& $svcInfo $b $null) -Compress }
            }
        }
    }
    catch { $r.SsasError = $_.Exception.Message }

    [pscustomobject]$r
}

# Runs on each SQL Server: imports the PFX into LocalMachine\My and always removes the temp file.
$script:RemoteImportScript = {
    param([byte[]]$Pfx, [securestring]$Password)

    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ('SqlCert_{0}.pfx' -f [guid]::NewGuid().ToString('N'))
    $thumb = $null
    try {
        [System.IO.File]::WriteAllBytes($tmp, $Pfx)
        $imported = Import-PfxCertificate -FilePath $tmp -CertStoreLocation 'Cert:\LocalMachine\My' -Password $Password -ErrorAction Stop
        $thumb = @($imported)[0].Thumbprint
    }
    finally {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
    }
    [pscustomobject]@{
        Thumbprint  = $thumb
        TempPath    = $tmp
        TempRemoved = -not (Test-Path -LiteralPath $tmp)
    }
}

# Runs on each SQL Server: grants the Engine service's virtual account (per-service SID, NT SERVICE\MSSQLSERVER
# or NT SERVICE\MSSQL$<instance>) Read on the certificate's private key file, without configuring the
# certificate in SQL Server. The service SID is in the Engine's token whatever account it runs as, so the
# permission survives a change of service account. Handles CAPI (RSA\MachineKeys) and CNG (Crypto\Keys) keys.
$script:KeyPermissionScript = {
    param([string]$Thumbprint, [string]$InstanceName)

    $svcName = if ($InstanceName -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { 'MSSQL$' + $InstanceName }
    $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$svcName'" -ErrorAction Stop
    if (-not $svc) { throw "Service $svcName not found." }
    $account = "NT SERVICE\$svcName"

    $cert = Get-Item -LiteralPath "Cert:\LocalMachine\My\$Thumbprint" -ErrorAction Stop
    if (-not $cert.HasPrivateKey) { throw "Certificate $Thumbprint has no private key." }

    # .NET returns RSACng even for a CAPI key (e.g. from the SChannel CSP); its UniqueName is then the CAPI
    # container file in RSA\MachineKeys. So look in the CAPI and CNG machine key folders.
    $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    try {
        if ($rsa -is [System.Security.Cryptography.RSACng])                      { $keyName = $rsa.Key.UniqueName }
        elseif ($rsa -is [System.Security.Cryptography.RSACryptoServiceProvider]) { $keyName = $rsa.CspKeyContainerInfo.UniqueKeyContainerName }
        else { throw "Unsupported private key type $($rsa.GetType().FullName)." }
    }
    finally { if ($rsa) { $rsa.Dispose() } }

    $candidates = @(
        (Join-Path $env:ProgramData "Microsoft\Crypto\RSA\MachineKeys\$keyName")
        (Join-Path $env:ProgramData "Microsoft\Crypto\Keys\$keyName")
        (Join-Path $env:ProgramData "Microsoft\Crypto\SystemKeys\$keyName")
    )
    $keyPath = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $keyPath) { throw "Private key file $keyName not found on $env:COMPUTERNAME (looked in $($candidates -join ', '))." }
    $acl = Get-Acl -LiteralPath $keyPath
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($account, 'Read', 'Allow')
    $acl.AddAccessRule($rule)
    Set-Acl -LiteralPath $keyPath -AclObject $acl -ErrorAction Stop

    [pscustomobject]@{ Account = $account; KeyPath = $keyPath }
}

# Runs on the SQL Server: restarts the Engine service and the dependent services that were running
# (SQL Server Agent etc.). Stop-Service -Force stops the dependents; they're started again afterwards.
# Returns what was done with timings; throws if the Engine doesn't stop/start within the timeout.
$script:ServiceRestartScript = {
    param([string]$InstanceName, [int]$TimeoutSeconds)
    $name = if (-not $InstanceName -or $InstanceName -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { "MSSQL`$$InstanceName" }
    $timeout = [TimeSpan]::FromSeconds($TimeoutSeconds)
    $svc = Get-Service -Name $name -ErrorAction Stop
    $deps = @($svc.DependentServices | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { $_.Name })
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $name -Force -ErrorAction Stop -WarningAction SilentlyContinue
        $svc.WaitForStatus('Stopped', $timeout)
    }
    $stopSec = [int]$sw.Elapsed.TotalSeconds
    $sw.Restart()
    Start-Service -Name $name -ErrorAction Stop -WarningAction SilentlyContinue
    $svc.WaitForStatus('Running', $timeout)
    $startSec = [int]$sw.Elapsed.TotalSeconds
    $depResult = @(foreach ($d in $deps) {
        try {
            Start-Service -Name $d -ErrorAction Stop -WarningAction SilentlyContinue
            (Get-Service -Name $d).WaitForStatus('Running', $timeout)
            [pscustomobject]@{ Name = $d; Status = 'Running'; Error = $null }
        }
        catch { [pscustomobject]@{ Name = $d; Status = [string](Get-Service -Name $d).Status; Error = $_.Exception.Message } }
    })
    [pscustomobject]@{ Service = $name; StopSeconds = $stopSec; StartSeconds = $startSec; Dependents = $depResult }
}

# Runs on the SQL Server: removes one certificate (and its private key) from LocalMachine\My - unless a SQL
# Server instance on the server is configured to use it. Returns Status Removed / NotFound / InUse / Error.
$script:RemoveCertScript = {
    param([string]$Thumbprint)
    $tp = $Thumbprint.Trim().ToUpperInvariant()
    $o = [ordered]@{ ComputerName = $env:COMPUTERNAME; Thumbprint = $tp; Subject = $null; Status = $null; Detail = $null }
    try {
        $users = @()
        $names = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL' -ErrorAction SilentlyContinue
        if ($names) {
            foreach ($p in $names.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' }) {
                $nl = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$($p.Value)\MSSQLServer\SuperSocketNetLib" -ErrorAction SilentlyContinue
                if ($nl -and ([string]$nl.Certificate).Trim().ToUpperInvariant() -eq $tp) { $users += $p.Name }
            }
        }
        $path = "Cert:\LocalMachine\My\$tp"
        $cert = Get-Item -Path $path -ErrorAction SilentlyContinue
        if (-not $cert) { $o.Status = 'NotFound'; $o.Detail = 'Not in LocalMachine\My.' }
        elseif ($users.Count) {
            $o.Subject = $cert.Subject
            $o.Status = 'InUse'; $o.Detail = "Configured for SQL Server instance(s): $($users -join ', ') - not removed."
        }
        else {
            $o.Subject = $cert.Subject
            Remove-Item -Path $path -DeleteKey -ErrorAction Stop
            $o.Status = 'Removed'; $o.Detail = 'Certificate and private key removed.'
        }
    }
    catch { $o.Status = 'Error'; $o.Detail = $_.Exception.Message }
    [pscustomobject]$o
}
