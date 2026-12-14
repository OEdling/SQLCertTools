# Helpers for Restart-SqlEngine (rolling restart of AG replicas, restart checks) and other short SQL queries.
# Every query opens a fresh non-pooled connection: pooled connections are dead after a restart.
# Waits log progress with a -Label prefix (the server name): on every change of state, and at least once a minute.

function Invoke-SqlDbaGuarded {
    # Runs a dbatools call inside a one-pass loop. dbatools' Stop-Function -Continue issues 'continue', and
    # PowerShell unwinds break/continue to the nearest loop on the call stack - which can be one of OUR loops
    # (the rolling restart loop), silently skipping the rest of our code. The inner loop absorbs it and it
    # becomes an error that names the call and dbatools' last error.
    param(
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [Parameter(Mandatory)][string]$Activity
    )
    $finished = $false
    $out = @(do { & $ScriptBlock; $finished = $true } while ($false))
    if (-not $finished) {
        $last = if ($global:Error.Count) { " Last error: $($global:Error[0])" } else { '' }
        throw "$Activity stopped early inside dbatools (break/continue instead of an error).$last"
    }
    $out
}

function Invoke-SqlQuery {
    param(
        [Parameter(Mandatory)][string]$SqlInstance,
        [Parameter(Mandatory)][string]$Query,
        [hashtable]$SqlParameter
    )
    $server = @(Invoke-SqlDbaGuarded -Activity "Connect to $SqlInstance" -ScriptBlock {
        Connect-DbaInstance -SqlInstance $SqlInstance -TrustServerCertificate -NonPooledConnection -MultiSubnetFailover -ErrorAction Stop -WarningAction SilentlyContinue
    })[0]
    if (-not $server) { throw "Could not connect to $SqlInstance." }
    try {
        $splat = @{ SqlInstance = $server; Query = $Query; As = 'PSObject'; EnableException = $true }
        if ($SqlParameter) { $splat['SqlParameter'] = $SqlParameter }
        Invoke-SqlDbaGuarded -Activity "Query on $SqlInstance" -ScriptBlock { Invoke-DbaQuery @splat }
    }
    finally { try { $server.ConnectionContext.Disconnect() } catch { } }
}

function Restart-SqlEngineService {
    # Restarts the Engine service over WinRM (same remoting as the node checks) instead of Restart-DbaService:
    # after Restart-DbaService the rest of the rolling restart went silent in the GUI's background runspace.
    # Dependent services that were running (SQL Server Agent) are started again. Logs every step; throws on failure.
    param(
        [Parameter(Mandatory)][object]$Server,
        [Parameter(Mandatory)][string]$Label,
        [Parameter(Mandatory)][int]$TimeoutMinutes
    )
    $local = [System.StringComparer]::OrdinalIgnoreCase.Equals([string]$Server.ComputerName, $env:COMPUTERNAME) -or
             [System.StringComparer]::OrdinalIgnoreCase.Equals(([string]$Server.Hostname -split '\.')[0], $env:COMPUTERNAME)
    $args2 = @([string]$Server.InstanceName, ($TimeoutMinutes * 60))
    if ($local) {
        if (-not (Test-Elevated)) { throw "$($Server.Hostname) is this machine - run elevated to restart its SQL Server service." }
        $r = & $script:ServiceRestartScript @args2
    }
    else { $r = Invoke-Command -ComputerName $Server.ComputerName -ScriptBlock $script:ServiceRestartScript -ArgumentList $args2 -ErrorAction Stop }
    $r = @($r)[0]
    $depText = if (@($r.Dependents).Count) { " Dependent services stopped with it: $(@($r.Dependents | ForEach-Object { $_.Name }) -join ', ')." } else { '' }
    Write-SqlLog "${Label}: service $($r.Service) stopped ($($r.StopSeconds) s) and started ($($r.StartSeconds) s).$depText"
    foreach ($d in @($r.Dependents)) {
        if ($d.Error) { Write-SqlLog "${Label}: dependent service $($d.Name) not started again ($($d.Status)): $($d.Error)" 'Warning' }
        else { Write-SqlLog "${Label}: dependent service $($d.Name) running again." }
    }
}

function Get-SqlLocalAgRole {
    # Role of the local replica in every (non-distributed) AG on the instance.
    param([Parameter(Mandatory)][string]$SqlInstance)
    Invoke-SqlQuery -SqlInstance $SqlInstance -Query @'
SELECT ag.name AS AgName, ISNULL(ars.role_desc, N'RESOLVING') AS Role
FROM sys.availability_groups ag
JOIN sys.dm_hadr_availability_replica_states ars ON ars.group_id = ag.group_id AND ars.is_local = 1
WHERE ag.is_distributed = 0
ORDER BY ag.name
'@
}

function Get-SqlLocalAgDatabase {
    # Local AG databases on the instance with their replica's commit mode and synchronization state.
    param([Parameter(Mandatory)][string]$SqlInstance)
    Invoke-SqlQuery -SqlInstance $SqlInstance -Query @'
SELECT ag.name AS AgName, DB_NAME(drs.database_id) AS Db, ar.availability_mode_desc AS Mode,
       drs.synchronization_state_desc AS State, drs.is_suspended AS IsSuspended
FROM sys.dm_hadr_database_replica_states drs
JOIN sys.availability_replicas ar ON ar.replica_id = drs.replica_id
JOIN sys.availability_groups ag ON ag.group_id = drs.group_id
WHERE drs.is_local = 1 AND ag.is_distributed = 0
'@
}

function Format-SqlAgHealth {
    # One line for the log: "5 AG databases: 4 SYNCHRONIZED, 1 SYNCHRONIZING (db1)".
    param([object[]]$Rows)
    $rows = @($Rows)
    if (-not $rows.Count) { return 'no AG databases' }
    $parts = foreach ($g in ($rows | Group-Object State | Sort-Object Name)) {
        $names = if ($g.Name -ne 'SYNCHRONIZED') { " ($(@($g.Group | Select-Object -First 5 | ForEach-Object { "$($_.AgName)/$($_.Db)" }) -join ', ')$(if ($g.Count -gt 5) { ', ...' }))" } else { '' }
        "$($g.Count) $($g.Name)$names"
    }
    $suspended = @($rows | Where-Object { $_.IsSuspended }).Count
    "$($rows.Count) AG databases: $($parts -join ', ')$(if ($suspended) { ", $suspended suspended" })"
}

function Get-SqlFailoverTarget {
    # Run against the current primary. Finds a synchronous-commit, connected replica that has every database
    # the primary has, all SYNCHRONIZED - a target for a planned failover without data loss. Replicas whose
    # host is in -Prefer (already restarted) are chosen first. Returns Replica, Detail (why it qualifies) and
    # Skipped (why others don't). Throws if none qualifies.
    param(
        [Parameter(Mandatory)][string]$SqlInstance,
        [Parameter(Mandatory)][string]$AvailabilityGroup,
        [string[]]$Prefer = @()
    )
    $primaryDbs = [int](@(Invoke-SqlQuery -SqlInstance $SqlInstance -SqlParameter @{ ag = $AvailabilityGroup } -Query @'
SELECT COUNT(*) AS Dbs
FROM sys.dm_hadr_database_replica_states drs
JOIN sys.availability_groups ag ON ag.group_id = drs.group_id
WHERE ag.name = @ag AND drs.is_local = 1
'@)[0].Dbs)

    $rows = @(Invoke-SqlQuery -SqlInstance $SqlInstance -SqlParameter @{ ag = $AvailabilityGroup } -Query @'
SELECT ar.replica_server_name                      AS Replica,
       ar.availability_mode_desc                   AS Mode,
       ISNULL(ars.connected_state_desc, N'UNKNOWN') AS Connected,
       COUNT(drs.database_id)                      AS Dbs,
       SUM(CASE WHEN drs.synchronization_state_desc = N'SYNCHRONIZED' THEN 1 ELSE 0 END) AS SyncedDbs
FROM sys.availability_groups ag
JOIN sys.availability_replicas ar ON ar.group_id = ag.group_id
LEFT JOIN sys.dm_hadr_availability_replica_states ars ON ars.replica_id = ar.replica_id
LEFT JOIN sys.dm_hadr_database_replica_states drs ON drs.replica_id = ar.replica_id
WHERE ag.name = @ag AND ISNULL(ars.is_local, 0) = 0
GROUP BY ar.replica_server_name, ar.availability_mode_desc, ars.connected_state_desc
ORDER BY ar.replica_server_name
'@)
    $reasons  = New-Object System.Collections.Generic.List[string]
    $eligible = New-Object System.Collections.Generic.List[string]
    foreach ($r in $rows) {
        $dbs    = [int]$r.Dbs
        $synced = if ($null -eq $r.SyncedDbs -or $r.SyncedDbs -is [System.DBNull]) { 0 } else { [int]$r.SyncedDbs }
        if ($r.Mode -ne 'SYNCHRONOUS_COMMIT') { $reasons.Add("$($r.Replica): $($r.Mode)"); continue }
        if ($r.Connected -ne 'CONNECTED')     { $reasons.Add("$($r.Replica): $($r.Connected)"); continue }
        if ($dbs -lt $primaryDbs)             { $reasons.Add("$($r.Replica): has $dbs of the primary's $primaryDbs databases"); continue }
        if ($synced -lt $dbs)                 { $reasons.Add("$($r.Replica): $synced of $dbs databases SYNCHRONIZED"); continue }
        $eligible.Add([string]$r.Replica)
    }
    if ($eligible.Count) {
        $preferred = @($eligible | Where-Object { $Prefer -contains ($_ -split '\\')[0] })
        $pick = if ($preferred.Count) { $preferred[0] } else { $eligible[0] }
        $why = "synchronous commit, connected, all $primaryDbs databases SYNCHRONIZED$(if ($preferred.Count) { ', already restarted' })"
        return [pscustomobject]@{ Replica = $pick; Detail = $why; Skipped = $reasons.ToArray() }
    }
    if (-not $rows.Count) { $reasons.Add('no other replicas') }
    throw "AG $AvailabilityGroup has no synchronized synchronous-commit secondary to fail over to ($($reasons -join '; '))."
}

function Wait-SqlAgPrimary {
    param(
        [Parameter(Mandatory)][string]$SqlInstance,
        [Parameter(Mandatory)][string]$AvailabilityGroup,
        [Parameter(Mandatory)][int]$TimeoutMinutes,
        [Parameter(Mandatory)][int]$PollSeconds,
        [string]$Label = $SqlInstance
    )
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $lastState = $null; $lastLog = Get-Date
    while ($true) {
        $state = 'not reachable'
        try {
            $role = @(Get-SqlLocalAgRole -SqlInstance $SqlInstance | Where-Object { $_.AgName -eq $AvailabilityGroup }) | Select-Object -First 1
            if ($role -and $role.Role -eq 'PRIMARY') { return }
            $state = if ($role) { $role.Role } else { 'not listed' }
        }
        catch { }
        if ($state -ne $lastState -or ((Get-Date) - $lastLog).TotalSeconds -ge 60) {
            Write-SqlLog "${Label}: waiting for AG $AvailabilityGroup to come online as PRIMARY on $SqlInstance (now: $state)..."
            $lastState = $state; $lastLog = Get-Date
        }
        if ((Get-Date) -gt $deadline) { throw "AG $AvailabilityGroup did not come online as PRIMARY on $SqlInstance within $TimeoutMinutes min (last: $state)." }
        Start-Sleep -Seconds $PollSeconds
    }
}

function Wait-SqlOnline {
    # After a restart: waits until the instance answers a query. Returns when SQL Server started.
    param(
        [Parameter(Mandatory)][string]$SqlInstance,
        [Parameter(Mandatory)][int]$TimeoutMinutes,
        [Parameter(Mandatory)][int]$PollSeconds,
        [string]$Label = $SqlInstance
    )
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $lastLog = Get-Date
    $last = 'no answer yet'
    while ($true) {
        try {
            $r = @(Invoke-SqlQuery -SqlInstance $SqlInstance -Query 'SELECT sqlserver_start_time AS StartTime FROM sys.dm_os_sys_info')[0]
            return $r.StartTime
        }
        catch { $last = $_.Exception.Message }
        if (((Get-Date) - $lastLog).TotalSeconds -ge 60) {
            Write-SqlLog "${Label}: still waiting for SQL Server on $SqlInstance to answer..."
            $lastLog = Get-Date
        }
        if ((Get-Date) -gt $deadline) { throw "$SqlInstance did not answer within $TimeoutMinutes min ($last)." }
        Start-Sleep -Seconds $PollSeconds
    }
}

function Wait-SqlNodeSynchronized {
    # After a restart: waits until the instance answers, all -ExpectedCount local AG databases (counted before
    # the restart) are back, and each is SYNCHRONIZED (synchronous commit) or SYNCHRONIZING/SYNCHRONIZED
    # (asynchronous commit). Right after startup the instance accepts connections before its AG databases
    # are up, so an empty or short list is "not yet", never "done". Returns the final health line.
    param(
        [Parameter(Mandatory)][string]$SqlInstance,
        [Parameter(Mandatory)][int]$ExpectedCount,
        [Parameter(Mandatory)][int]$TimeoutMinutes,
        [Parameter(Mandatory)][int]$PollSeconds,
        [string]$Label = $SqlInstance
    )
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $last = 'not reachable yet'
    $lastLogged = $null; $lastLog = Get-Date
    while ($true) {
        $suspendedMsg = $null
        try {
            $rows = @(Get-SqlLocalAgDatabase -SqlInstance $SqlInstance)
            $suspended = @($rows | Where-Object { $_.IsSuspended })
            if ($suspended.Count) {
                $suspendedMsg = "Data movement suspended on $SqlInstance for: $(($suspended | ForEach-Object { "$($_.AgName)/$($_.Db)" }) -join ', ')"
            }
            $pending = @($rows | Where-Object {
                if ($_.Mode -eq 'SYNCHRONOUS_COMMIT') { $_.State -ne 'SYNCHRONIZED' }
                else { $_.State -notin 'SYNCHRONIZING', 'SYNCHRONIZED' }
            })
            if (-not $suspendedMsg -and $rows.Count -ge $ExpectedCount -and -not $pending.Count) { return (Format-SqlAgHealth -Rows $rows) }
            $last = if ($rows.Count -lt $ExpectedCount) { "$($rows.Count) of $ExpectedCount AG databases back - $(Format-SqlAgHealth -Rows $rows)" }
                    else { Format-SqlAgHealth -Rows $rows }
        }
        catch { $last = "SQL Server not answering yet ($($_.Exception.Message))" }
        # Suspended data movement doesn't resume by itself - abort instead of waiting for the timeout.
        if ($suspendedMsg) { throw $suspendedMsg }

        if ($last -ne $lastLogged -or ((Get-Date) - $lastLog).TotalSeconds -ge 60) {
            Write-SqlLog "${Label}: waiting for AG databases - $last"
            $lastLogged = $last; $lastLog = Get-Date
        }
        if ((Get-Date) -gt $deadline) { throw "$SqlInstance not synchronized within $TimeoutMinutes min ($last)." }
        Start-Sleep -Seconds $PollSeconds
    }
}
