function Get-SqlCertState {
    <#
        .SYNOPSIS
        Collects topology, per-server Engine account / TLS certificate and account SPNs for a server,
        cluster name or AG listener. Feed the result to Get-SqlCertSpnReport.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [hashtable]$Config = (Get-SqlCertConfig)
    )

    Write-SqlLog "Checking '$Name'..."
    $topo = Get-SqlTopology -Name $Name
    $partial = [bool]$topo.Partial
    switch ($topo.Type) {
        'Standalone' {
            if ($partial) { Write-SqlLog "Minimal check of $($topo.ConnectedTo) (instance $($topo.InstanceName)) as a standalone server - SQL Server not queried." 'Warning' }
            else { Write-SqlLog "Standalone server $($topo.ConnectedTo) (instance $($topo.InstanceName))." }
        }
        'AvailabilityGroup' { Write-SqlLog "AG cluster $($topo.ClusterName): nodes $($topo.Nodes -join ', '); AGs: $(if ($topo.AvailabilityGroups) { $topo.AvailabilityGroups -join ', ' } else { '(none)' })." }
        'FCI'        { Write-SqlLog "Failover cluster instance $($topo.ClusterName): nodes $($topo.Nodes -join ', ')." 'Warning' }
    }

    $nodes = foreach ($n in $topo.Nodes) {
        $inst = $topo.InstanceName
        if ($topo.NodeInstance.ContainsKey($n.ToUpperInvariant())) { $inst = $topo.NodeInstance[$n.ToUpperInvariant()] }
        Write-SqlLog "${n}: reading Engine service and TLS certificate on $n (WinRM)..."
        $s = Get-SqlNodeState -ComputerName $n -InstanceName $inst -DnsDomain $Config.DnsDomain
        if ($partial -and $s.Error -and $s.Error -like 'WinRM:*') {
            Write-SqlLog "${n}: $($s.Error)" 'Warning'
            Write-SqlLog "${n}: reading the Engine service, TCP port and configured thumbprint over WMI/DCOM instead (the certificate itself can't be read that way)..."
            $s = Get-SqlNodeStateDcom -ComputerName $n -InstanceName $inst -DnsDomain $Config.DnsDomain -PreviousError $s.Error
        }
        if ($s.Error) { Write-SqlLog "${n}: $($s.Error)" 'Error' }
        elseif ($partial) {
            Write-SqlLog "${n}: Engine service $($s.ServiceName) runs as $($s.ServiceAccount) ($($s.ServiceState)); TCP port $(if ($s.TcpPort) { $s.TcpPort } else { "unknown - settings port $($Config.Port) used" })."
            $short = ($topo.ConnectedTo -split '\.')[0]
            if (-not [string]::Equals($short, $s.Hostname, [System.StringComparison]::OrdinalIgnoreCase)) {
                Write-SqlLog "${n}: '$($topo.ConnectedTo)' is another name for $($s.Hostname) (alias, listener or cluster name?) - only $($s.Hostname)'s own names are checked." 'Warning'
            }
        }
        if ($s.SsasError) { Write-SqlLog "${n}: SSAS check failed: $($s.SsasError)" 'Warning' }
        foreach ($a in @($s.Ssas)) {
            $clu = ''
            if ($a.PSObject.Properties['Clustered'] -and $a.Clustered) { $clu = ", clustered: network name $($a.VirtualName), owner node $($a.OwnerNode)" }
            Write-SqlLog "${n}: SSAS instance $($a.InstanceName) ($($a.ServiceName)) runs as $($a.ServiceAccount) ($($a.ServiceState)$clu)$(if ($a.AccountError) { " - account not resolved: $($a.AccountError)" })."
        }
        if ($s.SsasBrowser) {
            Write-SqlLog "${n}: SQL Server Browser runs as $($s.SsasBrowser.ServiceAccount) ($($s.SsasBrowser.ServiceState), start mode $($s.SsasBrowser.StartMode))."
        }
        $s
    }
    $nodes = @($nodes)

    # Certificate SQL Server actually loaded at startup, from the current error log. One query per instance:
    # every node for standalone/AG; for an FCI only the active node, through the virtual network name.
    foreach ($s in $nodes) {
        if ($s.Error) { continue }
        if ($partial) { Write-SqlLog "$($s.Hostname): certificate loaded at startup not read - SQL Server can't be queried."; continue }
        $target = $s.SqlInstance
        if ($topo.Type -eq 'FCI') {
            if (-not [string]::Equals($s.ComputerName, [string]$topo.ConnectedTo, [System.StringComparison]::OrdinalIgnoreCase)) { continue }
            $target = if ($topo.InstanceName -eq 'MSSQLSERVER') { $topo.ClusterName } else { "$($topo.ClusterName)\$($topo.InstanceName)" }
        }
        Write-SqlLog "$($s.Hostname): reading the certificate loaded at startup from the current error log on $target..."
        $s.LoadedCert = Get-SqlLoadedCertificate -SqlInstance $target
    }

    $domain = $Config.DnsDomain
    if (-not $domain) { $domain = @($nodes | Where-Object { $_.Domain } | Select-Object -ExpandProperty Domain -First 1) | Select-Object -First 1 }

    $accounts = @{}
    # Engine accounts, plus SSAS and SQL Server Browser accounts where SSAS was found.
    $sids = @(@($nodes | ForEach-Object { $_.AccountSid; @($_.Ssas) | ForEach-Object { $_.AccountSid }; if ($_.SsasBrowser) { $_.SsasBrowser.AccountSid } }) |
              Where-Object { $_ } | Select-Object -Unique)
    foreach ($sid in $sids) {
        try {
            $a = Get-SqlAccountSpn -Sid $sid
            Write-SqlLog "Account $($a.NtAccount): $(@($a.Spn).Count) SPN(s)$(if ($a.CanWriteSpn -eq $false) { ' - you have no write permission on servicePrincipalName' })." $(if ($a.CanWriteSpn -eq $false) { 'Warning' } else { 'Info' })
            $accounts[$sid] = $a
        }
        catch {
            Write-SqlLog "SPN lookup for $sid failed: $($_.Exception.Message)" 'Error'
            $accounts[$sid] = [pscustomobject]@{ Sid = $sid; SamAccountName = $sid; NtAccount = $sid; DistinguishedName = $null; DomainDns = $null; Spn = @(); CanWriteSpn = $null; Error = $_.Exception.Message }
        }
    }

    [pscustomobject]@{
        Name      = $Name
        Topology  = $topo
        Nodes     = $nodes
        Accounts  = $accounts
        DnsDomain = if ($domain) { ([string]$domain).ToLowerInvariant() } else { $null }
        Collected = Get-Date
    }
}
