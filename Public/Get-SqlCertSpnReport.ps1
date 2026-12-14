function Get-SqlCertSpnReport {
    <#
        .SYNOPSIS
        Compares collected state with the defaults in the settings file plus extra SANs.
        Pure function - no remote calls. Returns grid rows, warnings, info, SPN plan and certificate plan.
        .DESCRIPTION
        Ports: per-server SPNs use the instance's static TCP port (IPAll), listener SPNs the listener's port,
        shared cluster/extra SPNs the port all nodes have in common. Port in the settings file is the
        fallback (dynamic or unknown port, or nodes on different ports).
        Certificate plan: one entry per server; for an FCI one entry for all nodes (Targets), since every
        node must have the same certificate.
        FCI: the instance only listens on its virtual network name, never on a node's own name, so the
        Server SANs and SPNs (node names) are not expected; node names on a current certificate are offered
        unchecked and get no SPNs.
        SSAS: where Analysis Services instances were found, their SPNs (Ssas.SpnServiceClass) are expected on
        the SSAS service account - per server name, with ':<instance>' for named instances - and, when a
        named instance exists, SQL Server Browser SPNs (Ssas.BrowserSpnServiceClass) on the Browser's
        account. -SsasAlias adds the same for DNS aliases used to reach SSAS. No certificate is involved.
        Clustered SSAS (FCI, a Generic Service cluster resource): SPNs for the role's network name instead of
        the node names, on the account all nodes run SSAS under; Browser SPNs (named instance) likewise need
        one Browser account on all nodes.
        Accepts the state from the pipeline: Get-SqlCertState -Name x | Get-SqlCertSpnReport
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]$State,
        [string[]]$ExtraSan = @(),
        [string[]]$SsasAlias = @(),
        [hashtable]$Config = (Get-SqlCertConfig)
    )

    process {
        $cmp      = [System.StringComparer]::OrdinalIgnoreCase
        $port     = [string]$Config.Port
        $replicaPort = [string]$Config.ReplicaPort
        $class    = [string]$Config.SpnServiceClass
        $topo     = $State.Topology
        $isCluster = $topo.Type -ne 'Standalone'
        $isFci    = $topo.Type -eq 'FCI'
        $domain   = $State.DnsDomain

        $clusterName = if ($topo.ClusterName) { ([string]$topo.ClusterName).ToLowerInvariant() } else { $null }
        $clusterFqdn = if ($clusterName -and $domain) { "$clusterName.$domain" } else { $null }
        $listeners = @($topo.Listeners | ForEach-Object {
            $ln = ([string]$_.ListenerName).ToLowerInvariant()
            [pscustomobject]@{ Name = $ln; Fqdn = $(if ($domain) { "$ln.$domain" } else { $null }); Port = $_.Port; AgName = $_.AgName }
        } | Sort-Object Name -Unique)

        $warnings = New-Object System.Collections.Generic.List[string]
        $info     = New-Object System.Collections.Generic.List[string]
        $nodeRows = New-Object System.Collections.Generic.List[object]
        $sanRows  = New-Object System.Collections.Generic.List[object]
        $spnRows  = New-Object System.Collections.Generic.List[object]
        $certPlan = New-Object System.Collections.Generic.List[object]
        $spnPlan  = New-Object System.Collections.Generic.List[object]

        $partial = [bool]($topo.PSObject.Properties['Partial'] -and $topo.Partial)
        if ($partial) {
            $warnings.Add("Minimal check: SQL Server on $($topo.ConnectedTo) could not be queried ($($topo.PartialReason)). Checked as a standalone server from Windows and AD only - if it is an AG replica or FCI node, cluster and listener SPNs are not listed. Certificate request is disabled; check again once SQL Server answers.")
        }
        if ($isFci) { $warnings.Add("Failover cluster instance: {ClusterName} is the virtual network name '$clusterName'; all nodes get the same certificate.") }
        if ($isCluster -and -not $clusterFqdn) { $warnings.Add('Could not determine DNS domain for cluster names.') }

        # ---- Engine service accounts ----
        $okNodes = @($State.Nodes | Where-Object { -not $_.Error })
        $identities = @($okNodes | ForEach-Object { if ($_.AccountSid) { $_.AccountSid } else { "name:$($_.ServiceAccount)" } } | Select-Object -Unique)
        $sharedSid = $null
        # Only treat the account as shared when every server was read.
        if ($okNodes.Count -eq @($State.Nodes).Count -and $identities.Count -eq 1 -and $identities[0] -notlike 'name:*') { $sharedSid = $identities[0] }
        if ($isCluster -and $identities.Count -gt 1) {
            $detail = ($okNodes | ForEach-Object { "$($_.Hostname) = $($_.ServiceAccount)" }) -join '; '
            $warnings.Add("Engine service account differs between cluster nodes ($detail). Listener/cluster SPNs need one shared domain account.")
        }
        foreach ($n in $State.Nodes) {
            if ($n.AccountError) { $warnings.Add("$($n.Hostname): Engine account '$($n.ServiceAccount)' not resolved in AD: $($n.AccountError)") }
        }

        # ---- TCP ports ----
        $nodePort = @{}
        foreach ($n in $okNodes) {
            $nodePort[$n.Hostname] = if ($n.TcpPort) { [string]$n.TcpPort } else { $port }
            if ($n.PortNote) {
                $warnings.Add("$($n.Hostname): $($n.PortNote) - its SPNs use port $($nodePort[$n.Hostname])$(if (-not $n.TcpPort) { ' from settings' }).")
            }
        }
        $distinctPorts = @($nodePort.Values | Select-Object -Unique)
        $commonPort = $port
        if ($distinctPorts.Count -eq 1) { $commonPort = $distinctPorts[0] }
        elseif ($distinctPorts.Count -gt 1) {
            $warnings.Add("TCP ports differ between nodes ($(($okNodes | ForEach-Object { "$($_.Hostname) = $($nodePort[$_.Hostname])" }) -join '; ')) - shared SPNs use port $port from settings.")
        }

        # Non-default SANs on current certificates: carried over to new certificates and expected as SPNs.
        $certExtraSan = New-Object System.Collections.Generic.List[string]
        $allDefaultSan = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)

        # Hostnames/FQDNs of all cluster members. On another member's certificate they are not extra SANs.
        $memberNames = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)
        if ($isCluster) {
            foreach ($m in $State.Nodes) {
                foreach ($x in @($m.ComputerName, $m.Hostname, $m.Fqdn)) { if ($x) { $null = $memberNames.Add($x) } }
                if ($m.ComputerName -and $domain) { $null = $memberNames.Add("$($m.ComputerName).$domain") }
            }
        }

        # AG replica hosts. AvailabilityGroup.San goes on their certificates. AvailabilityGroup.Spn entries with a
        # server token ({Hostname}/{Fqdn}) go on each replica host's own Engine account; the others (listeners)
        # on the shared Engine account, like Cluster.Spn.
        $replicaNodes = @($topo.ReplicaNodes)
        $agSpnPerNode = @($Config.AvailabilityGroup.Spn | Where-Object { $_ -match '\{(Hostname|Fqdn)\}' })
        $agSpnShared  = @($Config.AvailabilityGroup.Spn | Where-Object { $_ -notmatch '\{(Hostname|Fqdn)\}' })

        # ---- Servers grid + certificate rows ----
        # Status severity: the worst one wins. Expiring = yellow, Warning = orange, Expired/Missing/Error = red.
        $rank = @{ OK = 0; Expiring = 1; Warning = 2; Expired = 3; Missing = 3; Error = 4 }
        $expiryDays = [int]$Config.ExpiryWarningDays
        $now = Get-Date
        $nodePlans = New-Object System.Collections.Generic.List[object]

        foreach ($n in $State.Nodes) {
            $st = @{ V = 'OK' }
            $details = New-Object System.Collections.Generic.List[string]
            $raise = { param($s, $d) if ($rank[$s] -gt $rank[$st.V]) { $st.V = $s }; if ($d) { $details.Add($d) } }

            $certUnknown = [bool]($n.PSObject.Properties['CertUnknown'] -and $n.CertUnknown)
            if ($n.Error) { & $raise 'Error' $n.Error }
            elseif ($certUnknown) { & $raise 'Warning' "Certificate not read (no WinRM)$(if ($n.Thumbprint) { "; configured thumbprint $($n.Thumbprint)" } else { '; no certificate configured' })" }
            elseif (-not $n.Thumbprint) { & $raise 'Missing' 'No TLS certificate configured' }
            elseif (-not $n.CertFound)  { & $raise 'Missing' 'Configured thumbprint not found in LocalMachine\My' }
            else {
                if (-not $n.CertHasPrivateKey) { & $raise 'Warning' 'Certificate has no private key' }
                if ($n.CertNotAfter) {
                    $notAfter = [datetime]$n.CertNotAfter
                    if ($notAfter -lt $now) { & $raise 'Expired' "Expired $($notAfter.ToString('yyyy-MM-dd'))" }
                    elseif ($notAfter -lt $now.AddDays($expiryDays)) { & $raise 'Expiring' "Expires $($notAfter.ToString('yyyy-MM-dd')) (within $expiryDays days)" }
                }
            }
            if (-not $n.Error -and $n.ForceEncryption -eq $false) { & $raise 'Warning' 'ForceEncryption off' }
            # Only a service that should run is a problem when it doesn't. FCI: only on the node that owns the SQL
            # Server resource (the node the instance runs on); passive nodes are stopped whatever their start mode.
            # Otherwise: only when the start mode is Auto.
            if ($n.ServiceState -and $n.ServiceState -ne 'Running') {
                if ($isFci) {
                    if ([string]::Equals($n.ComputerName, [string]$topo.ConnectedTo, [System.StringComparison]::OrdinalIgnoreCase)) {
                        & $raise 'Warning' "Service $($n.ServiceState) on the node that owns the FCI"
                    }
                }
                elseif ($n.StartMode -eq 'Auto') { & $raise 'Warning' "Service $($n.ServiceState) (start mode Auto)" }
            }
            if ($n.PortNote) { & $raise 'Warning' $n.PortNote }

            $nodeRows.Add((New-Row @{
                Server          = $n.Hostname
                Fqdn            = $n.Fqdn
                ServiceAccount  = $n.ServiceAccount
                ServiceState    = $n.ServiceState
                Subject         = $n.CertSubject
                Thumbprint      = $n.Thumbprint
                Expires         = if ($n.CertNotAfter) { ([datetime]$n.CertNotAfter).ToString('yyyy-MM-dd') } else { $null }
                ForceEncryption = if ($null -eq $n.ForceEncryption) { $null } elseif ($n.ForceEncryption) { 'Yes' } else { 'No' }
                Status          = $st.V
                Detail          = $details -join '; '
            }))

            if ($n.Error) {
                $sanRows.Add((New-Row @{ Server = $n.Hostname; Kind = '-'; Name = '-'; Source = '-'; Status = 'Error'; Detail = $n.Error }))
                continue
            }

            if ($n.PSObject.Properties['CertUnknown'] -and $n.CertUnknown) {
                $sanRows.Add((New-Row @{ Server = $n.Hostname; Kind = '-'; Name = '-'; Source = '-'; Status = 'Warning'; Detail = 'Certificate not read - WinRM to the server failed. Subject and SANs unknown.' }))
                continue
            }

            $vals = @{ Hostname = $n.Hostname; Fqdn = $n.Fqdn; ClusterName = $clusterName; ClusterFqdn = $clusterFqdn; Port = $nodePort[$n.Hostname] }
            $expected = New-Object System.Collections.Generic.List[object]
            $seen = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)
            $add = {
                param($names, $source)
                foreach ($x in @($names)) { if ($x -and $seen.Add($x)) { $expected.Add([pscustomobject]@{ Name = $x; Source = $source }) } }
            }
            if (-not $isFci) { & $add (Expand-SqlName -Template $Config.Server.San -Values $vals) 'Server' }
            if ($isCluster) { & $add (Expand-SqlName -Template $Config.Cluster.San -Values $vals -Listeners $listeners) 'Cluster' }
            if ($replicaNodes -contains $n.ComputerName -or $replicaNodes -contains $n.Hostname) {
                & $add (Expand-SqlName -Template $Config.AvailabilityGroup.San -Values $vals -Listeners $listeners) 'AG'
            }
            foreach ($e in $ExtraSan) {
                $ev = $vals.Clone(); $ev['San'] = $e
                & $add (Expand-SqlName -Template $Config.ExtraSan.San -Values $ev) 'Extra'
            }

            # FCI: the virtual network name. Standalone and AG replicas: the server's own FQDN.
            $subject   = if ($isFci) { $clusterFqdn } else { $n.Fqdn }
            $org       = [string]$Config.Certificate.Organization
            $subjectDn = if ($subject) { ConvertTo-SubjectDn -CommonName $subject -Organization $org } else { '(unknown - no DNS domain)' }
            $actualCn  = Get-DnAttribute -Subject $n.CertSubject -Name 'CN'
            $actualO   = Get-DnAttribute -Subject $n.CertSubject -Name 'O'
            # A different CN is tolerable (Differs, yellow) if one of its labels is the hostname or the cluster name
            # (whole labels: sql1 doesn't match sql10); otherwise Mismatch.
            $subjStatus = 'Present'; $subjDetail = ''
            if (-not $n.CertFound) { $subjStatus = 'Missing'; $subjDetail = 'No certificate' }
            elseif (-not $cmp.Equals($actualCn, $subject)) {
                $cnLabels = if ($actualCn) { @($actualCn.Split('.')) } else { @() }
                $known = @(($n.Hostname -split '\.')[0], $(if ($clusterName) { ($clusterName -split '\.')[0] })) | Where-Object { $_ }
                $contains = @($known | Where-Object { $cnLabels -contains $_ }).Count -gt 0
                $subjStatus = if ($contains) { 'Differs' } else { 'Mismatch' }
                $subjDetail = "Actual: $($n.CertSubject). A new certificate will use $subjectDn."
            }
            elseif ($org -and -not $cmp.Equals($actualO, $org)) {
                # CN right, organization missing or different: tolerable.
                $subjStatus = 'Differs'
                $subjDetail = "Actual: $($n.CertSubject). A new certificate will use $subjectDn."
            }
            $sanRows.Add((New-Row @{ Server = $n.Hostname; Kind = 'Subject'; Name = $subjectDn; Source = $(if ($isFci) { 'Cluster' } else { 'Server' }); Status = $subjStatus; Detail = $subjDetail }))

            foreach ($e in $expected) { $null = $allDefaultSan.Add($e.Name) }
            $actual = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)
            foreach ($s in @($n.CertSan)) { $null = $actual.Add($s) }
            foreach ($e in $expected) {
                $sts = if ($actual.Contains($e.Name)) { 'Present' } else { 'Missing' }
                $sanRows.Add((New-Row @{ Server = $n.Hostname; Kind = 'SAN'; Name = $e.Name; Source = $e.Source; Status = $sts; Detail = '' }))
            }
            foreach ($s in @($n.CertSan)) {
                if ($seen.Contains($s)) { continue }
                if ($memberNames.Contains($s)) {
                    $memberDetail = if ($isFci) { 'Cluster node name - an FCI is never reached by node names; not carried over by default, no SPNs' }
                                    else { 'Another cluster member - not an extra SAN, not carried over by default, no SPNs' }
                    $sanRows.Add((New-Row @{ Server = $n.Hostname; Kind = 'SAN'; Name = $s; Source = 'Certificate'; Status = 'Not in defaults'; Detail = $memberDetail }))
                    continue
                }
                if (Test-IpAddress $s) {
                    $sanRows.Add((New-Row @{ Server = $n.Hostname; Kind = 'SAN'; Name = $s; Source = 'Certificate'; Status = 'Not in defaults'; Detail = 'IP address SAN on current certificate - carried over, no SPNs' }))
                    continue
                }
                $ev = $vals.Clone(); $ev['Port'] = $commonPort; $ev['San'] = $s.ToLowerInvariant()
                $spnList = @(Expand-SqlName -Template $Config.ExtraSan.Spn -Values $ev | ForEach-Object { "$class/$_" }) -join ', '
                $sanRows.Add((New-Row @{ Server = $n.Hostname; Kind = 'SAN'; Name = $s; Source = 'Certificate'; Status = 'Not in defaults'; Detail = "Extra SAN on current certificate - carried over. SPNs expected: $spnList" }))
                if (-not @($certExtraSan | Where-Object { $cmp.Equals($_, $s) })) { $certExtraSan.Add($s.ToLowerInvariant()) }
            }

            # New certificate never loses an extra SAN from the current one: non-default SANs (incl. IP addresses)
            # are carried over. Names of other cluster members are offered in the dialog but not selected.
            $sanSource = New-Object System.Collections.Generic.List[object]
            foreach ($e in $expected) { $sanSource.Add([pscustomobject]@{ Name = $e.Name; Source = $e.Source; Selected = $true }) }
            foreach ($s in @($n.CertSan)) {
                if (-not $s -or -not $seen.Add($s)) { continue }
                if ($memberNames.Contains($s)) { $sanSource.Add([pscustomobject]@{ Name = $s.ToLowerInvariant(); Source = $(if ($isFci) { 'Node name' } else { 'Other member' }); Selected = $false }) }
                else                           { $sanSource.Add([pscustomobject]@{ Name = $s.ToLowerInvariant(); Source = 'Existing'; Selected = $true }) }
            }

            $nodePlans.Add([pscustomobject]@{
                ComputerName = $n.ComputerName
                Hostname     = $n.Hostname
                Fqdn         = $n.Fqdn
                InstanceName = $n.InstanceName
                SqlInstance  = $n.SqlInstance
                OldThumbprint = $n.Thumbprint   # certificate SQL Server is configured with now (for -RemoveOldCertificate)
                Subject      = $subject
                SanSource    = $sanSource
            })
        }

        # ---- Certificate plan ----
        $toTarget = { param($p) [pscustomobject]@{ ComputerName = $p.ComputerName; Hostname = $p.Hostname; Fqdn = $p.Fqdn; InstanceName = $p.InstanceName; SqlInstance = $p.SqlInstance; OldThumbprint = $p.OldThumbprint } }
        if ($isFci -and $nodePlans.Count) {
            # One certificate for every node: union of the nodes' SANs; a name selected on any node is selected.
            $union = [ordered]@{}
            foreach ($np in $nodePlans) {
                foreach ($s in $np.SanSource) {
                    $key = $s.Name.ToLowerInvariant()
                    if (-not $union.Contains($key)) { $union[$key] = [pscustomobject]@{ Name = $s.Name; Source = $s.Source; Selected = $s.Selected } }
                    elseif ($s.Selected -and -not $union[$key].Selected) { $union[$key].Selected = $true; $union[$key].Source = $s.Source }
                }
            }
            $sources = @($union.Values)
            $fciInstance = if ($topo.InstanceName -eq 'MSSQLSERVER') { $clusterFqdn } else { "$clusterFqdn\$($topo.InstanceName)" }
            $certPlan.Add([pscustomobject]@{
                ComputerName = $topo.ConnectedTo
                Hostname     = $clusterName
                Fqdn         = $clusterFqdn
                InstanceName = $topo.InstanceName
                SqlInstance  = $fciInstance
                Subject      = $clusterFqdn
                San          = @($sources | Where-Object { $_.Selected } | ForEach-Object { $_.Name })
                SanSource    = $sources   # Name, Source, Selected
                Targets      = @($nodePlans | ForEach-Object { & $toTarget $_ })
            })
        }
        else {
            foreach ($np in $nodePlans) {
                $certPlan.Add([pscustomobject]@{
                    ComputerName = $np.ComputerName
                    Hostname     = $np.Hostname
                    Fqdn         = $np.Fqdn
                    InstanceName = $np.InstanceName
                    SqlInstance  = $np.SqlInstance
                    Subject      = $np.Subject
                    San          = @($np.SanSource | Where-Object { $_.Selected } | ForEach-Object { $_.Name })
                    SanSource    = $np.SanSource.ToArray()   # Name, Source (Server/Cluster/AG/Extra/Existing/Other member), Selected
                    Targets      = @(& $toTarget $np)
                })
            }
        }

        # ---- SPN rows ----
        $expectedSpn = [ordered]@{}   # sid -> List of [Spn, Source]
        $addSpn = {
            param($sid, $names, $source, $svcClass)
            if (-not $svcClass) { $svcClass = $class }
            if (-not $expectedSpn.Contains($sid)) { $expectedSpn[$sid] = New-Object System.Collections.Generic.List[object] }
            foreach ($x in @($names)) {
                if (-not $x) { continue }
                $full = "$svcClass/$x"
                if (-not @($expectedSpn[$sid] | Where-Object { $cmp.Equals($_.Spn, $full) })) {
                    $expectedSpn[$sid].Add([pscustomobject]@{ Spn = $full; Source = $source })
                }
            }
        }

        # Per-server SPNs on each server's own Engine account: Server.Spn, plus per-server AvailabilityGroup.Spn on
        # replica hosts. Not for an FCI: nobody connects to it by node name.
        foreach ($n in $(if ($isFci) { @() } else { $okNodes })) {
            $vals = @{ Hostname = $n.Hostname; Fqdn = $n.Fqdn; ClusterName = $clusterName; ClusterFqdn = $clusterFqdn; Port = $nodePort[$n.Hostname]; ReplicaPort = $replicaPort }
            $perNode = [ordered]@{ Server = @(Expand-SqlName -Template $Config.Server.Spn -Values $vals) }
            if ($replicaNodes -contains $n.ComputerName -or $replicaNodes -contains $n.Hostname) {
                $perNode['AG'] = @(Expand-SqlName -Template $agSpnPerNode -Values $vals)
            }
            foreach ($source in $perNode.Keys) {
                $names = $perNode[$source]
                if ($n.AccountSid) { & $addSpn $n.AccountSid $names $source }
                else {
                    foreach ($x in $names) {
                        $spnRows.Add((New-SpnRow @{ Account = $n.ServiceAccount; Spn = "$class/$x"; Source = $source; Status = 'Error'; Detail = "Account not resolved: $($n.AccountError)" }))
                    }
                }
            }
        }

        $sharedNames = New-Object System.Collections.Generic.List[object]
        $baseVals = @{ ClusterName = $clusterName; ClusterFqdn = $clusterFqdn; Port = $commonPort; ReplicaPort = $replicaPort }
        if ($isCluster) {
            foreach ($x in (Expand-SqlName -Template $Config.Cluster.Spn -Values $baseVals -Listeners $listeners)) { $sharedNames.Add([pscustomobject]@{ Name = $x; Source = 'Cluster' }) }
        }
        if ($replicaNodes.Count) {
            foreach ($x in (Expand-SqlName -Template $agSpnShared -Values $baseVals -Listeners $listeners)) { $sharedNames.Add([pscustomobject]@{ Name = $x; Source = 'AG' }) }
        }
        foreach ($e in $ExtraSan) {
            $ev = $baseVals.Clone(); $ev['San'] = $e
            foreach ($x in (Expand-SqlName -Template $Config.ExtraSan.Spn -Values $ev)) { $sharedNames.Add([pscustomobject]@{ Name = $x; Source = 'Extra' }) }
        }
        # Extra SANs already on a current certificate (not a default SAN of any server, not typed in the box).
        foreach ($e in $certExtraSan) {
            if ($allDefaultSan.Contains($e) -or @($ExtraSan | Where-Object { $cmp.Equals($_, $e) })) { continue }
            $ev = $baseVals.Clone(); $ev['San'] = $e
            foreach ($x in (Expand-SqlName -Template $Config.ExtraSan.Spn -Values $ev)) { $sharedNames.Add([pscustomobject]@{ Name = $x; Source = 'Cert SAN' }) }
        }
        $sourceDetail = @{ 'Cert SAN' = 'Not default - from extra SAN on current certificate' }
        if ($sharedNames.Count) {
            if ($sharedSid) {
                foreach ($g in ($sharedNames | Group-Object Source)) { & $addSpn $sharedSid @($g.Group | ForEach-Object { $_.Name }) $g.Name }
            }
            else {
                foreach ($x in $sharedNames) {
                    $spnRows.Add((New-SpnRow @{ Account = '(no shared account)'; Spn = "$class/$($x.Name)"; Source = $x.Source; Status = 'Blocked'; Detail = 'Engine service accounts differ or are not resolved' }))
                }
            }
        }

        # ---- SSAS (no certificate involved) ----
        $ssasClass  = [string]$Config.Ssas.SpnServiceClass
        $discoClass = [string]$Config.Ssas.BrowserSpnServiceClass
        $ssasSidSet = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)
        $ssasInstanceSid = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)   # SIDs of all SSAS instances
        $browserSid      = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)   # SIDs of Browsers serving named SSAS
        $ssasInstances   = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)   # instance names seen
        # "<network name>|<instance>" -> nodes with that clustered SSAS instance. A typed dictionary: indexing an
        # [ordered] dictionary here failed with "Argument types do not match" (PowerShell 5.1 indexer binding).
        $ssasClusters    = New-Object 'System.Collections.Generic.Dictionary[string,object]' ($cmp)
        $ssasErrorRow = {
            param($account, $names, $source, $svcClass, $detail)
            foreach ($x in @($names)) { $spnRows.Add((New-SpnRow @{ Account = $account; Spn = "$svcClass/$x"; Source = $source; Status = 'Error'; Detail = $detail })) }
        }
        foreach ($n in $okNodes) {
            if ($n.PSObject.Properties['SsasError'] -and $n.SsasError) { $warnings.Add("$($n.Hostname): SSAS check failed - $($n.SsasError)") }
            $inst = @($(if ($n.PSObject.Properties['Ssas']) { $n.Ssas }) | Where-Object { $_ })
            if (-not $inst.Count) { continue }

            $acctSids = @($inst | Where-Object { $_.AccountSid } | ForEach-Object { $_.AccountSid } | Select-Object -Unique)
            if ($acctSids.Count -gt 1) {
                $warnings.Add("$($n.Hostname): SSAS instances run under different accounts ($(@($inst | ForEach-Object { "$($_.InstanceName) = $($_.ServiceAccount)" }) -join '; ')) - they should share one account.")
            }
            $hostNames = @(Expand-SqlName -Template $Config.Ssas.Spn -Values @{ Hostname = $n.Hostname; Fqdn = $n.Fqdn })
            $standalone = New-Object System.Collections.Generic.List[object]
            foreach ($a in $inst) {
                # Clustered instances are collected over all nodes and handled below, by network name.
                if ($a.PSObject.Properties['Clustered'] -and $a.Clustered) {
                    [string]$clusterKey = "$($a.VirtualName)|$($a.InstanceName)"
                    if (-not $ssasClusters.ContainsKey($clusterKey)) { $ssasClusters.Add($clusterKey, (New-Object System.Collections.Generic.List[object])) }
                    $ssasClusters.Item($clusterKey).Add([pscustomobject]@{ Node = $n; Instance = $a })
                    continue
                }
                $standalone.Add($a)
                $null = $ssasInstances.Add([string]$a.InstanceName)
                $names = @($hostNames | ForEach-Object { if ($a.InstanceName -eq 'MSSQLSERVER') { $_ } else { "${_}:$($a.InstanceName.ToLowerInvariant())" } })
                if ($a.AccountSid) {
                    & $addSpn $a.AccountSid $names 'SSAS' $ssasClass
                    $null = $ssasSidSet.Add($a.AccountSid); $null = $ssasInstanceSid.Add($a.AccountSid)
                }
                else { & $ssasErrorRow $a.ServiceAccount $names 'SSAS' $ssasClass "Account not resolved: $($a.AccountError)" }
            }

            # Named SSAS instances are found through SQL Server Browser, which needs its own SPNs (no instance part).
            if (@($standalone | Where-Object { $_.InstanceName -ne 'MSSQLSERVER' }).Count) {
                $b = $n.SsasBrowser
                if (-not $b) {
                    $warnings.Add("$($n.Hostname): named SSAS instance(s) but no SQL Server Browser service found - clients can't find a named SSAS instance without it.")
                }
                else {
                    if ($b.StartMode -ne 'Auto' -or $b.ServiceState -ne 'Running') {
                        $warnings.Add("$($n.Hostname): SQL Server Browser is $($b.ServiceState) (start mode $($b.StartMode)) - named SSAS instances need it running.")
                    }
                    if ($b.AccountSid) {
                        & $addSpn $b.AccountSid $hostNames 'SSAS Browser' $discoClass
                        $null = $ssasSidSet.Add($b.AccountSid); $null = $browserSid.Add($b.AccountSid)
                    }
                    else { & $ssasErrorRow $b.ServiceAccount $hostNames 'SSAS Browser' $discoClass "Account not resolved: $($b.AccountError)" }
                }
            }
        }

        # Clustered SSAS: SPNs for the network name, on the account every node runs the instance under (an SPN can
        # only be on one account, and the instance moves between nodes). Node names get no SSAS SPNs for it.
        $blocked = { param($names, $source, $svcClass, $why) foreach ($x in $names) { $spnRows.Add((New-SpnRow @{ Account = '(no shared account)'; Spn = "$svcClass/$x"; Source = $source; Status = 'Blocked'; Detail = $why })) } }
        foreach ($group in $ssasClusters.Values) {
            $g = @($group)
            $a0 = $g[0].Instance
            $instName = [string]$a0.InstanceName
            $nodeList = @($g | ForEach-Object { $_.Node.Hostname }) -join ', '
            if (-not $a0.VirtualName) {
                $warnings.Add("SSAS instance $instName is clustered ($($a0.ClusterResource)) on $nodeList, but its network name wasn't found - no SSAS SPNs for it.")
                continue
            }
            $null = $ssasInstances.Add($instName)
            $vShort = ([string]$a0.VirtualName).Split('.')[0].ToLowerInvariant()
            $nodeFqdn = [string]$g[0].Node.Fqdn
            $vFqdn = $null
            if ([string]$a0.VirtualName -like '*.*') { $vFqdn = ([string]$a0.VirtualName).ToLowerInvariant() }
            elseif ($nodeFqdn -like '*.*') { $vFqdn = $vShort + '.' + $nodeFqdn.Substring($nodeFqdn.IndexOf('.') + 1) }
            $vNames = @(Expand-SqlName -Template $Config.Ssas.Spn -Values @{ Hostname = $vShort; Fqdn = $vFqdn })
            $names = @($vNames | ForEach-Object { if ($instName -eq 'MSSQLSERVER') { $_ } else { "${_}:$($instName.ToLowerInvariant())" } })
            $info.Add("SSAS instance $instName is clustered: network name $vShort, nodes $nodeList, owner node $($a0.OwnerNode). SPNs are for the network name, not the node names.")

            $sids = @($g | ForEach-Object { $_.Instance.AccountSid } | Where-Object { $_ } | Select-Object -Unique)
            $unresolved = @($g | Where-Object { -not $_.Instance.AccountSid })
            if ($sids.Count -eq 1 -and -not $unresolved.Count) {
                & $addSpn $sids[0] $names 'SSAS cluster' $ssasClass
                $null = $ssasSidSet.Add($sids[0]); $null = $ssasInstanceSid.Add($sids[0])
            }
            else {
                $accts = @($g | ForEach-Object { "$($_.Node.Hostname) = $($_.Instance.ServiceAccount)" }) -join '; '
                $warnings.Add("Clustered SSAS instance $instName runs under different or unresolved accounts on its nodes ($accts). A clustered SSAS instance needs one domain account on all nodes - virtual and built-in accounts are each node's own computer account.")
                & $blocked $names 'SSAS cluster' $ssasClass 'Nodes run the clustered SSAS instance under different (or unresolved) accounts - an SPN can only be on one account'
            }

            if ($instName -ne 'MSSQLSERVER') {
                $noBrowser = @($g | Where-Object { -not $_.Node.SsasBrowser })
                if ($noBrowser.Count) { $warnings.Add("Clustered named SSAS instance ${instName}: no SQL Server Browser service on $(@($noBrowser | ForEach-Object { $_.Node.Hostname }) -join ', ').") }
                $bSids = @($g | ForEach-Object { if ($_.Node.SsasBrowser) { $_.Node.SsasBrowser.AccountSid } } | Where-Object { $_ } | Select-Object -Unique)
                if ($bSids.Count -eq 1 -and -not $noBrowser.Count -and -not @($g | Where-Object { -not $_.Node.SsasBrowser.AccountSid }).Count) {
                    & $addSpn $bSids[0] $vNames 'SSAS cluster Browser' $discoClass
                    $null = $ssasSidSet.Add($bSids[0]); $null = $browserSid.Add($bSids[0])
                }
                else {
                    $warnings.Add("Clustered named SSAS instance ${instName}: SQL Server Browser runs under different accounts on the nodes ($(@($g | ForEach-Object { "$($_.Node.Hostname) = $(if ($_.Node.SsasBrowser) { $_.Node.SsasBrowser.ServiceAccount } else { '-' })" }) -join '; ')). The Browser SPNs for the network name need one account on all nodes - run SQL Server Browser under one domain account (e.g. the SSAS account) on every node.")
                    & $blocked $vNames 'SSAS cluster Browser' $discoClass 'SQL Server Browser runs under different accounts on the nodes (by default each node''s computer account) - an SPN can only be on one account'
                }
            }
        }

        # DNS aliases for SSAS: same SPNs as for the server names. An SPN can only be on one account, so all SSAS
        # instances (and all Browsers, for named instances) must share one account.
        if ($SsasAlias.Count) {
            if (-not $ssasInstances.Count) {
                $warnings.Add("SSAS aliases given ($($SsasAlias -join ', ')), but no SSAS instance was found - no SSAS SPNs.")
            }
            else {
                $aliasNames = @(@(foreach ($al in $SsasAlias) {
                    $short = $al.Split('.')[0]
                    $fqdn  = if ($al -like '*.*') { $al } elseif ($domain) { "$al.$domain" } else { $null }
                    Expand-SqlName -Template $Config.Ssas.AliasSpn -Values @{ SSASAlias = $short; SSASAliasFqdn = $fqdn }
                }) | Select-Object -Unique)
                $aliasSsas = @(foreach ($i in $ssasInstances) {
                    foreach ($x in $aliasNames) { if ($i -eq 'MSSQLSERVER') { $x } else { "${x}:$($i.ToLowerInvariant())" } }
                })
                if ($ssasInstanceSid.Count -eq 1) { & $addSpn @($ssasInstanceSid)[0] $aliasSsas 'SSAS alias' $ssasClass }
                else { & $blocked $aliasSsas 'SSAS alias' $ssasClass 'SSAS instances run under different (or unresolved) accounts - an SPN can only be on one account' }
                if (@($ssasInstances | Where-Object { $_ -ne 'MSSQLSERVER' }).Count) {
                    if ($browserSid.Count -eq 1) { & $addSpn @($browserSid)[0] $aliasNames 'SSAS alias' $discoClass }
                    else { & $blocked $aliasNames 'SSAS alias' $discoClass 'SQL Server Browser runs under different (or unresolved) accounts on these servers - an SPN can only be on one account' }
                }
            }
        }

        foreach ($sid in $expectedSpn.Keys) {
            $acct = $State.Accounts[$sid]
            $acctName = if ($acct -and $acct.NtAccount) { $acct.NtAccount } elseif ($acct -and $acct.SamAccountName) { $acct.SamAccountName } else { $sid }
            if (-not $acct -or $acct.Error) {
                foreach ($e in $expectedSpn[$sid]) {
                    $spnRows.Add((New-SpnRow @{ Account = $acctName; Spn = $e.Spn; Source = $e.Source; Status = 'Error'; Detail = $(if ($acct) { $acct.Error } else { 'Account not read' }) }))
                }
                continue
            }
            $existing = New-Object 'System.Collections.Generic.HashSet[string]' ($cmp)
            foreach ($s in @($acct.Spn)) { $null = $existing.Add($s) }
            foreach ($e in $expectedSpn[$sid]) {
                $srcDetail = if ($sourceDetail.ContainsKey($e.Source)) { $sourceDetail[$e.Source] } else { '' }
                if ($existing.Contains($e.Spn)) {
                    $spnRows.Add((New-SpnRow @{ Account = $acctName; Spn = $e.Spn; Source = $e.Source; Status = 'Present'; Detail = $srcDetail } -Account $acct))
                }
                else {
                    $detail = @($srcDetail, $(if ($acct.CanWriteSpn -eq $false) { 'No write permission - use Copy SPN commands' })) | Where-Object { $_ }
                    $spnRows.Add((New-SpnRow @{ Account = $acctName; Spn = $e.Spn; Source = $e.Source; Status = 'Missing'; Detail = ($detail -join '; ') } -Account $acct))
                    $spnPlan.Add([pscustomobject]@{
                        Sid = $sid; Account = $acctName; NtAccount = $acct.NtAccount; DistinguishedName = $acct.DistinguishedName; DomainDns = $acct.DomainDns
                        CanWriteSpn = $acct.CanWriteSpn; Spn = $e.Spn; Source = $e.Source
                    })
                }
            }
            # SPNs of our service classes on this account that nothing expects. SSAS classes only on accounts
            # that run SSAS or a Browser serving SSAS here (a computer account holds other services' SPNs too).
            $classes = @($class) + $(if ($ssasSidSet.Contains($sid)) { @($ssasClass, $discoClass) } else { @() })
            foreach ($s in @($acct.Spn)) {
                $ours = @($classes | Where-Object { $s -like "$_/*" }).Count -gt 0
                if ($ours -and -not @($expectedSpn[$sid] | Where-Object { $cmp.Equals($_.Spn, $s) })) {
                    $spnRows.Add((New-SpnRow @{ Account = $acctName; Spn = $s; Source = 'AD'; Status = 'Not expected'; Detail = '' } -Account $acct))
                }
            }
        }

        $noWrite = @($spnPlan | Where-Object { $_.CanWriteSpn -eq $false } | Select-Object -ExpandProperty Account -Unique)
        if ($noWrite.Count) { $warnings.Add("No permission to write SPNs on $($noWrite -join ', ') - use Copy SPN commands and have them run by someone who has.") }

        # ---- Configured vs. loaded certificate (error log of the last startup) ----
        foreach ($n in $State.Nodes) {
            $lc = $n.LoadedCert
            if (-not $lc) { continue }
            $h = $n.Hostname
            $configured = if ($n.Thumbprint) { $n.Thumbprint } else { 'none' }
            $since = if ($lc.LogDate) { " (startup $(([datetime]$lc.LogDate).ToString('yyyy-MM-dd HH:mm')))" } else { '' }
            if ($lc.Error) {
                $info.Add("${h}: could not read the current error log on $($lc.SqlInstance) - loaded certificate not compared ($($lc.Error)).")
            }
            elseif (-not $lc.Found) {
                $info.Add("${h}: no certificate line in the current error log on $($lc.SqlInstance) (log cycled since startup?) - loaded certificate not compared.")
            }
            elseif ($lc.SelfGenerated) {
                if ($n.Thumbprint) { $warnings.Add("${h}: SQL Server is using a self-generated certificate$since, but $configured is configured - restart the Engine service on $h to load it.") }
                else               { $info.Add("${h}: SQL Server is using a self-generated certificate$since (no certificate configured).") }
            }
            elseif (-not $cmp.Equals($lc.Thumbprint, [string]$n.Thumbprint)) {
                $warnings.Add("${h}: SQL Server loaded certificate $($lc.Thumbprint) at startup$since, but $configured is configured - restart the Engine service on $h to use the configured one.")
            }
        }

        $nodeErrors = @($State.Nodes | Where-Object { $_.Error }).Count
        $allSubjects = @($certPlan | Where-Object { $_.Subject }).Count -eq $certPlan.Count
        # ---- Computer store (LocalMachine\My) of every server ----
        # Removable unless a SQL Server instance on that server is configured with it, or SQL Server loaded
        # it at startup (it keeps using it until the next restart).
        $storeRows = New-Object System.Collections.Generic.List[object]
        foreach ($n in @($State.Nodes)) {
            if (-not $n) { continue }
            $sErr = if ($n.PSObject.Properties['StoreError']) { $n.StoreError } else { $null }
            if ($sErr) {
                $storeRows.Add((New-Object SqlCertTools.StoreRow -Property @{ Server = $n.Hostname; ComputerName = $n.ComputerName; Status = 'Warning'; Detail = [string]$sErr }))
                continue
            }
            $loaded = if ($n.LoadedCert -and $n.LoadedCert.Thumbprint) { ([string]$n.LoadedCert.Thumbprint).ToUpperInvariant() } else { $null }
            foreach ($c in @($(if ($n.PSObject.Properties['Store']) { $n.Store }) | Where-Object { $_ } | Sort-Object NotAfter -Descending)) {
                $used = New-Object System.Collections.Generic.List[string]
                foreach ($i in @($c.SqlInstances)) { $used.Add("SQL Server $i (configured)") }
                if ($loaded -and $loaded -eq $c.Thumbprint) { $used.Add('loaded by SQL Server at startup') }
                $days = ($c.NotAfter - (Get-Date)).TotalDays
                $status = if ($days -lt 0) { 'Expired' } elseif ($days -le $expiryDays) { 'Expiring' } elseif ($used.Count) { 'OK' } else { '' }
                $detail = New-Object System.Collections.Generic.List[string]
                if ($used.Count) { $detail.Add('In use - can''t be removed here.') }
                if (-not $c.ServerAuth) { $detail.Add('No Server Authentication EKU.') }
                if (-not $c.HasPrivateKey) { $detail.Add('No private key.') }
                if ($c.FriendlyName) { $detail.Add("Friendly name: $($c.FriendlyName)") }
                $issuer = if ($c.Issuer -match 'CN=([^,]+)') { $Matches[1] } else { $c.Issuer }
                $storeRows.Add((New-Object SqlCertTools.StoreRow -Property @{
                    Remove = $false; CanRemove = (-not $used.Count)
                    Server = $n.Hostname; ComputerName = $n.ComputerName
                    Subject = $c.Subject; DnsNames = $c.DnsNames; Issuer = $issuer; Template = $(if ($c.PSObject.Properties['Template']) { $c.Template } else { '' })
                    Expires = $c.NotAfter.ToString('yyyy-MM-dd'); Key = $(if ($c.HasPrivateKey) { 'Yes' } else { 'No' })
                    UsedBy = ($used -join '; '); Thumbprint = $c.Thumbprint; FriendlyName = $c.FriendlyName
                    Status = $status; Detail = ($detail -join ' ')
                }))
            }
        }
        $hasConfigured = @($okNodes | Where-Object { $_.Thumbprint }).Count -gt 0

        [pscustomobject]@{
            State     = $State
            ExtraSan  = @($ExtraSan)
            Warnings  = $warnings.ToArray()
            Info      = $info.ToArray()
            NodeRows  = $nodeRows.ToArray()
            SanRows   = $sanRows.ToArray()
            SpnRows   = $spnRows.ToArray()
            SpnPlan   = $spnPlan.ToArray()
            CertPlan  = $certPlan.ToArray()
            StoreRows = $storeRows.ToArray()
            HasConfiguredCertificate = $hasConfigured   # any server has a certificate configured (for -RemoveOldCertificate)
            CertReady = (-not $partial -and $nodeErrors -eq 0 -and $certPlan.Count -gt 0 -and $allSubjects -and (-not $isCluster -or $clusterFqdn))
        }
    }
}
