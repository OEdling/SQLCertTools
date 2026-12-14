function Get-SqlTopology {
    <#
        .SYNOPSIS
        Connects to a server, cluster name or AG listener and returns standalone/cluster topology.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Name)

    $server = $null
    try {
        # Connect-DbaInstance has no -EnableException; it throws on failure.
        # MultiSubnetFailover: a listener on several subnets has one IP per subnet in DNS; the client then
        # tries them in parallel instead of one by one. No effect on single-IP names.
        $server = Connect-DbaInstance -SqlInstance $Name -TrustServerCertificate -MultiSubnetFailover -ErrorAction Stop -WarningAction SilentlyContinue
    }
    catch {
        $firstError = $_.Exception.Message
        Write-SqlLog "No SQL Server answered on '$Name' ($firstError). Trying '$Name' as a cluster name." 'Warning'

        # A WSFC cluster name: SQL Server doesn't listen on the cluster name's IP. An FCI listens only on its
        # virtual network name, an AG replica on its node. So try the cluster's SQL Server resources (FCIs)
        # first, then its nodes. Short connect timeout: these are guesses.
        $candidates = New-Object System.Collections.Generic.List[string]
        try {
            $sqlResources = @(Get-CimInstance -Namespace 'root/MSCluster' -ClassName MSCluster_Resource -ComputerName $Name -Filter "Type='SQL Server'" -ErrorAction Stop)
            $fcis = @($sqlResources | ForEach-Object {
                $vsn  = [string]$_.PrivateProperties.VirtualServerName
                $inst = [string]$_.PrivateProperties.InstanceName
                if ($vsn) { if (-not $inst -or $inst -eq 'MSSQLSERVER') { $vsn } else { "$vsn\$inst" } }
            } | Sort-Object -Unique)
            if ($fcis.Count -gt 1) {
                throw "Cluster '$Name' has several SQL Server failover cluster instances: $($fcis -join ', '). Check one of them by its name."
            }
            foreach ($f in $fcis) { $candidates.Add($f) }
            $nodes = @(Get-CimInstance -Namespace 'root/MSCluster' -ClassName MSCluster_Node -ComputerName $Name -ErrorAction Stop | Select-Object -ExpandProperty Name)
            foreach ($n in $nodes) { $candidates.Add($n) }
        }
        catch {
            if ($_.Exception.Message -like '*several SQL Server failover cluster instances*') { throw }
            Write-SqlLog "'$Name' is not reachable as a failover cluster either ($($_.Exception.Message))." 'Warning'
        }
        foreach ($c in $candidates) {
            try {
                $server = Connect-DbaInstance -SqlInstance $c -TrustServerCertificate -MultiSubnetFailover -ConnectTimeout 5 -ErrorAction Stop -WarningAction SilentlyContinue
                Write-SqlLog "Connected through '$c'."
                break
            }
            catch { Write-SqlLog "No SQL Server answered on '$c'." }
        }
        if (-not $server) {
            # Nothing answered. If the name exists, fall back to a minimal Windows/AD check (SPNs for its own
            # name) - a missing SPN is a common reason a Windows login fails in the first place.
            $partial = New-SqlPartialTopology -Name $Name -Reason $firstError
            if ($partial) { return $partial }
            throw "Could not connect to '$Name' as SQL Server, nor to a SQL Server instance or node of a cluster with that name: $firstError"
        }
    }

    try {
        $p = Invoke-DbaQuery -SqlInstance $server -As PSObject -EnableException -Query @'
SELECT CAST(SERVERPROPERTY('MachineName') AS nvarchar(128))                 AS MachineName,
       CAST(SERVERPROPERTY('ComputerNamePhysicalNetBIOS') AS nvarchar(128)) AS PhysicalNode,
       CAST(SERVERPROPERTY('InstanceName') AS nvarchar(128))                AS InstanceName,
       CAST(ISNULL(SERVERPROPERTY('IsClustered'), 0) AS int)                AS IsClustered,
       CAST(ISNULL(SERVERPROPERTY('IsHadrEnabled'), 0) AS int)              AS IsHadrEnabled
'@
        $instance = if ($p.InstanceName -is [string] -and $p.InstanceName) { $p.InstanceName } else { 'MSSQLSERVER' }

        $topo = [ordered]@{
            InputName          = $Name
            ConnectedTo        = $p.PhysicalNode
            InstanceName       = $instance
            Type               = 'Standalone'
            ClusterName        = $null
            Nodes              = @($p.PhysicalNode)
            NodeInstance       = @{}
            AvailabilityGroups = @()
            Replicas           = @()
            Listeners          = @()
            PrimaryNodes       = @()
            ReplicaNodes       = @()
            Partial            = $false   # $true: SQL Server not queried, see New-SqlPartialTopology
            PartialReason      = $null
        }

        $clusterName = $null
        if ($p.IsHadrEnabled -eq 1) {
            $clusterName = @(Invoke-DbaQuery -SqlInstance $server -As PSObject -EnableException -Query 'SELECT cluster_name FROM sys.dm_hadr_cluster') |
                           Select-Object -First 1 -ExpandProperty cluster_name
        }

        if ($clusterName -is [string] -and $clusterName) {
            $topo.Type        = 'AvailabilityGroup'
            $topo.ClusterName = $clusterName
            $topo.Nodes = @(Invoke-DbaQuery -SqlInstance $server -As PSObject -EnableException -Query `
                            'SELECT member_name FROM sys.dm_hadr_cluster_members WHERE member_type = 0 ORDER BY member_name' |
                            ForEach-Object { $_.member_name })

            $topo.Replicas = @(Invoke-DbaQuery -SqlInstance $server -As PSObject -EnableException -Query @'
SELECT ag.name AS AgName, ar.replica_server_name AS ReplicaServer,
       CASE WHEN ar.replica_server_name = gs.primary_replica THEN N'PRIMARY' ELSE N'SECONDARY' END AS Role
FROM sys.availability_groups ag
JOIN sys.availability_replicas ar ON ar.group_id = ag.group_id
LEFT JOIN sys.dm_hadr_availability_group_states gs ON gs.group_id = ag.group_id
WHERE ag.is_distributed = 0
ORDER BY ag.name, ar.replica_server_name
'@)
            $topo.Listeners = @(Invoke-DbaQuery -SqlInstance $server -As PSObject -EnableException -Query @'
SELECT ag.name AS AgName, l.dns_name AS ListenerName, l.port AS Port
FROM sys.availability_group_listeners l
JOIN sys.availability_groups ag ON ag.group_id = l.group_id
ORDER BY l.dns_name
'@)
            $topo.AvailabilityGroups = @($topo.Replicas | Select-Object -ExpandProperty AgName -Unique)

            foreach ($r in $topo.Replicas) {
                $parts = ([string]$r.ReplicaServer).Split('\')
                $inst  = if ($parts.Count -gt 1) { $parts[1] } else { 'MSSQLSERVER' }
                $topo.NodeInstance[$parts[0].ToUpperInvariant()] = $inst
                $topo.ReplicaNodes += $parts[0]
                if ($r.Role -eq 'PRIMARY') { $topo.PrimaryNodes += $parts[0] }
            }
            $topo.PrimaryNodes = @($topo.PrimaryNodes | Sort-Object -Unique)
            $topo.ReplicaNodes = @($topo.ReplicaNodes | Sort-Object -Unique)
        }
        elseif ($p.IsClustered -eq 1) {
            # Failover cluster instance: the virtual network name takes the place of {ClusterName}.
            $topo.Type        = 'FCI'
            $topo.ClusterName = $p.MachineName
            $topo.Nodes = @(Invoke-DbaQuery -SqlInstance $server -As PSObject -EnableException -Query `
                            'SELECT NodeName FROM sys.dm_os_cluster_nodes ORDER BY NodeName' |
                            ForEach-Object { $_.NodeName })
        }

        [pscustomobject]$topo
    }
    finally {
        try { $server.ConnectionContext.Disconnect() } catch { }
    }
}
