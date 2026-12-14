# GUI helpers for Start-SqlCertGui. State lives in $script:SqlUi.

function Add-SqlUiLog {
    # One paragraph per entry with a hanging indent: wrapped lines start where the message starts,
    # after "HH:mm:ss LEVEL " (15 characters of the monospaced log font).
    param([string]$Text)
    $ui = $script:SqlUi
    if (-not $ui.LogIndent) {
        $probe = New-Object System.Windows.Controls.TextBlock
        $probe.FontFamily = $ui.tbLog.FontFamily
        $probe.FontSize   = $ui.tbLog.FontSize
        $probe.Text       = '0' * 15
        $probe.Measure((New-Object System.Windows.Size ([double]::PositiveInfinity, [double]::PositiveInfinity)))
        $ui.LogIndent = $probe.DesiredSize.Width
    }
    $para = New-Object System.Windows.Documents.Paragraph (New-Object System.Windows.Documents.Run ($Text))
    $para.Margin     = New-Object System.Windows.Thickness ($ui.LogIndent, 0, 0, 0)
    $para.TextIndent = -$ui.LogIndent
    $ui.tbLog.Document.Blocks.Add($para)
    $ui.tbLog.ScrollToEnd()
}

function Read-SqlJobStream {
    $ui = $script:SqlUi; $job = $ui.Job
    $s = $job.PS.Streams
    # Write-SqlLog lines (see Write-SqlLog) - drained under the list's lock.
    $sink = $ui.LogSink
    if ($sink.Count) {
        $lines = $null
        [System.Threading.Monitor]::Enter($sink.SyncRoot)
        try { $lines = $sink.ToArray(); $sink.Clear() }
        finally { [System.Threading.Monitor]::Exit($sink.SyncRoot) }
        foreach ($l in $lines) { Add-SqlUiLog ([string]$l) }
    }
    while ($job.Info -lt $s.Information.Count) { Add-SqlUiLog ([string]$s.Information[$job.Info].MessageData); $job.Info = $job.Info + 1 }
    while ($job.Warn -lt $s.Warning.Count)     { Add-SqlUiLog ('{0} WARN  {1}' -f (Get-Date -Format 'HH:mm:ss'), $s.Warning[$job.Warn].Message); $job.Warn = $job.Warn + 1 }
    while ($job.Err  -lt $s.Error.Count)       { Add-SqlUiLog ('{0} ERROR {1}' -f (Get-Date -Format 'HH:mm:ss'), (Format-SqlUiError -ErrorRecord $s.Error[$job.Err])); $job.Err = $job.Err + 1 }
}

function Start-SqlUiJob {
    param(
        [string]$Title, [scriptblock]$ScriptBlock, [hashtable]$Parameters = @{}, [scriptblock]$OnComplete,
        [switch]$NoCancel,          # Cancel button stays disabled (dbatools load)
        [string]$CancelWarning,     # asked before cancelling (certificate work)
        [switch]$NoAbandon          # never give up on a stopping job automatically - its cleanup must run
    )
    $ui = $script:SqlUi
    $ps = [powershell]::Create()
    $ps.Runspace = $ui.Runspace
    # Text, not the scriptblock: keeps it from being bound to this runspace's session state.
    $null = $ps.AddScript($ScriptBlock.ToString())
    if ($Parameters.Count) { $null = $ps.AddParameters($Parameters) }
    $ui.Job = @{
        PS = $ps; Handle = $null; OnComplete = $OnComplete; Title = $Title; Info = 0; Warn = 0; Err = 0
        NoCancel = [bool]$NoCancel; CancelWarning = $CancelWarning; CancelRequested = $null
        NoAbandon = [bool]$NoAbandon; AbandonOffered = $false
    }
    $ui.Job.Handle = $ps.BeginInvoke()
    $ui.tbStatus.Text = "$Title..."
    Update-SqlUiState
    $ui.Timer.Start()
}

function Format-SqlUiError {
    # Error text for the log, with where it happened (function and line) so unexpected errors can be traced.
    param($ErrorRecord, [System.Exception]$Exception)
    if (-not $ErrorRecord -and $Exception -and $Exception.PSObject.Properties['ErrorRecord']) { $ErrorRecord = $Exception.ErrorRecord }
    $msg = if ($Exception) { $Exception.Message } elseif ($ErrorRecord) { $ErrorRecord.Exception.Message } else { 'Unknown error' }
    $where = $null
    if ($ErrorRecord) {
        $stack = @(([string]$ErrorRecord.ScriptStackTrace) -split "`r?`n" | Where-Object { $_ -and $_ -notmatch '<ScriptBlock>' } | Select-Object -First 3)
        if ($stack.Count) { $where = $stack -join ' <- ' }
        elseif ($ErrorRecord.InvocationInfo -and $ErrorRecord.InvocationInfo.ScriptLineNumber) {
            $where = "$([System.IO.Path]::GetFileName([string]$ErrorRecord.InvocationInfo.ScriptName)): line $($ErrorRecord.InvocationInfo.ScriptLineNumber)"
        }
    }
    if ($where) { "$msg  [at $where]" } else { $msg }
}

function Update-SqlUiJob {
    $ui = $script:SqlUi
    $job = $ui.Job
    if (-not $job) { $ui.Timer.Stop(); return }
    Read-SqlJobStream
    if (-not $job.Handle.IsCompleted) {
        # Closing the window waits up to 30 s for the job to stop, then gives up and closes.
        if ($ui.CloseRequested -and ((Get-Date) - $ui.CloseRequested).TotalSeconds -gt 30) {
            Invoke-SqlUiAbandon -Closing
            $ui.Window.Close()
            return
        }
        # Cancel requested but still running after 5 s (e.g. stuck in a connect timeout).
        if ($job.CancelRequested -and ((Get-Date) - $job.CancelRequested).TotalSeconds -gt 5) {
            if (-not $job.NoAbandon) {
                Invoke-SqlUiAbandon
            }
            elseif (-not $job.AbandonOffered) {
                # Certificate work: keep waiting so its cleanup runs; only the user can give up.
                $job.AbandonOffered = $true
                $ui.btnCancel.Content = 'Abandon'
                $ui.tbStatus.Text = "Waiting for $($job.Title) to stop..."
                Add-SqlUiLog ('{0} WARN  {1} is still stopping - waiting for the current step to finish so cleanup runs. Abandon gives up now, but cleanup may then not run.' -f (Get-Date -Format 'HH:mm:ss'), $job.Title)
                Update-SqlUiState
            }
        }
        return
    }

    $ui.Timer.Stop()
    $ui.btnCancel.Content = 'Cancel'
    if ($job.CancelRequested) {
        Read-SqlJobStream
        try { $null = $job.PS.EndInvoke($job.Handle) } catch { }
        Read-SqlJobStream
        $job.PS.Dispose()
        $ui.Job = $null
        $ui.tbStatus.Text = 'Cancelled.'
        Add-SqlUiLog ('{0} WARN  {1} cancelled.' -f (Get-Date -Format 'HH:mm:ss'), $job.Title)
        if ($ui.CloseRequested) { $ui.Window.Close(); return }
        Update-SqlUiState
        return
    }
    $output = $null; $failure = $null
    try { $output = @($job.PS.EndInvoke($job.Handle)) }
    catch {
        $failure = $_.Exception
        while ($failure.InnerException -and $failure -is [System.Management.Automation.MethodInvocationException]) { $failure = $failure.InnerException }
    }
    Read-SqlJobStream
    $job.PS.Dispose()
    $ui.Job = $null
    $ui.tbStatus.Text = if ($failure) { "$($job.Title) failed." } else { 'Ready.' }
    if ($failure) { Add-SqlUiLog ('{0} ERROR {1}' -f (Get-Date -Format 'HH:mm:ss'), (Format-SqlUiError -Exception $failure)) }
    if ($ui.CloseRequested) { $ui.Window.Close(); return }
    try { if ($job.OnComplete) { & $job.OnComplete $output $failure } }
    catch { Add-SqlUiLog ('{0} ERROR {1}' -f (Get-Date -Format 'HH:mm:ss'), (Format-SqlUiError -ErrorRecord $_)) }
    Update-SqlUiState
}

function Invoke-SqlUiAbandon {
    # Gives up on a job that doesn't stop: closes its background session (the current step ends on its
    # own timeout) and, unless the window is closing, starts a new session and reloads dbatools.
    param([switch]$Closing)
    $ui = $script:SqlUi
    $job = $ui.Job
    if (-not $job) { return }
    $ui.Timer.Stop()
    $ui.Job = $null
    $ui.btnCancel.Content = 'Cancel'
    try { $ui.Runspace.CloseAsync() } catch { }
    $cleanup = if ($job.NoAbandon) { ' Cleanup may not have run - check CurrentUser\My and %TEMP%\SqlCert_* on this machine.' } else { '' }
    Add-SqlUiLog ('{0} WARN  {1} abandoned.{2}' -f (Get-Date -Format 'HH:mm:ss'), $job.Title, $cleanup)
    if ($Closing) { return }
    Add-SqlUiLog ('{0}       Starting a new background session.' -f (Get-Date -Format 'HH:mm:ss'))
    Open-SqlUiRunspace
    Update-SqlUiState
}

function Set-ClipboardText {
    # The clipboard can be locked by another program (CLIPBRD_E_CANT_OPEN): retry briefly, then say so.
    param([string]$Text, $Owner)
    for ($i = 0; $i -lt 5; $i++) {
        try { [System.Windows.Clipboard]::SetDataObject($Text, $true); return $true }
        catch { Start-Sleep -Milliseconds 100 }
    }
    $null = [System.Windows.MessageBox]::Show($Owner, 'The clipboard is in use by another program. Try again.', 'Copy', 'OK', 'Warning')
    $false
}

function Update-SqlUiState {
    $ui = $script:SqlUi
    $idle = $ui.Ready -and -not $ui.Job
    $extraApplied = ($ui.tbExtraSan.Text -eq $ui.AppliedExtra) -and ($ui.tbSsasAlias.Text -eq $ui.AppliedSsas)
    $current = $ui.Report -and $ui.CheckedName -and ($ui.tbName.Text.Trim() -eq $ui.CheckedName) -and $extraApplied
    $ui.btnCheck.IsEnabled      = $idle -and [bool]$ui.tbName.Text.Trim()
    $ui.btnCancel.IsEnabled     = [bool]$ui.Job -and -not $ui.Job.NoCancel -and -not $ui.CloseRequested -and (-not $ui.Job.CancelRequested -or $ui.Job.AbandonOffered)
    $ui.btnApplyExtra.IsEnabled = $idle -and -not $extraApplied
    $ui.tbExtraPending.Visibility = if ($extraApplied) { 'Collapsed' } else { 'Visible' }
    $ui.btnCreateSpn.IsEnabled = $idle -and $current -and @($ui.Report.SpnPlan).Count -gt 0
    $removeCount = if ($current) { @(Get-SqlUiSpnRemoval).Count } else { 0 }
    $ui.btnRemoveSpn.IsEnabled = $idle -and $current -and $removeCount -gt 0
    $ui.btnCopySpn.IsEnabled   = $idle -and $current -and (@($ui.Report.SpnPlan).Count + $removeCount) -gt 0
    $ui.btnCert.IsEnabled      = $idle -and $current -and $ui.Report.CertReady
    $ui.btnRemoveCert.IsEnabled = $idle -and $current -and @(Get-SqlUiCertRemoval).Count -gt 0
    $ui.Window.Cursor = if ($ui.Job) { [System.Windows.Input.Cursors]::AppStarting } else { $null }
}

function Update-SqlUiSsasBox {
    # The SSAS alias box is shown once a check has found SSAS on a server, and stays visible while it holds
    # text (so applied aliases are never hidden).
    $ui = $script:SqlUi
    $found = $false
    if ($ui.State) {
        foreach ($n in @($ui.State.Nodes)) {
            if ($n -and $n.PSObject.Properties['Ssas'] -and @($n.Ssas | Where-Object { $_ }).Count) { $found = $true; break }
        }
    }
    $show = $found -or [bool]$ui.tbSsasAlias.Text.Trim() -or [bool]([string]$ui.AppliedSsas).Trim()
    $v = if ($show) { 'Visible' } else { 'Collapsed' }
    foreach ($c in 'tbSsasAliasLabel', 'tbSsasAlias', 'tbSsasHelp') { $ui[$c].Visibility = $v }
}

function Clear-SqlUiReport {
    $ui = $script:SqlUi
    $ui.State = $null; $ui.Report = $null; $ui.CheckedName = $null
    foreach ($g in 'dgNodes', 'dgSan', 'dgSpn', 'dgStore') { $ui[$g].ItemsSource = $null }
    $ui.tbTopology.Text = ''
    $ui.tbWarnings.Text = ''
    $ui.tabNodes.Header = 'Servers'; $ui.tabSan.Header = 'Subject & SANs'; $ui.tabSpn.Header = 'SPNs'; $ui.tabStore.Header = 'Computer store'
    Update-SqlUiSsasBox
    Update-SqlUiRestartBox
}

function Update-SqlUiReport {
    $ui = $script:SqlUi
    if (-not $ui.State) { return }
    $extra = Split-SqlExtraSan -Text $ui.AppliedExtra
    $ssasAlias = Split-SqlExtraSan -Text $ui.AppliedSsas
    $report = Get-SqlCertSpnReport -State $ui.State -ExtraSan $extra.Valid -SsasAlias $ssasAlias.Valid -Config $ui.Config
    $ui.Report = $report
    Update-SqlUiSsasBox

    $ui.dgNodes.ItemsSource = [object[]]$report.NodeRows
    $ui.dgSan.ItemsSource   = [object[]]$report.SanRows
    $ui.dgSpn.ItemsSource   = [object[]]$report.SpnRows
    $ui.dgStore.ItemsSource = [object[]]$report.StoreRows
    $nExp = @($report.StoreRows | Where-Object { $_.Status -eq 'Expired' }).Count
    $ui.tabStore.Header = if ($nExp) { "Computer store ($nExp expired)" } else { 'Computer store' }
    Update-SqlUiRestartBox

    $bad = @('Missing', 'Mismatch', 'Error', 'Blocked')
    $nNodes = @($report.NodeRows | Where-Object { $_.Status -ne 'OK' }).Count
    $nSan   = @($report.SanRows  | Where-Object { $bad -contains $_.Status }).Count
    $nSpn   = @($report.SpnRows  | Where-Object { $bad -contains $_.Status }).Count
    $ui.tabNodes.Header = if ($nNodes) { "Servers ($nNodes with issues)" } else { 'Servers' }
    $ui.tabSan.Header   = if ($nSan)   { "Subject & SANs ($nSan missing)" } else { 'Subject & SANs' }
    $ui.tabSpn.Header   = if ($nSpn)   { "SPNs ($nSpn missing)" }         else { 'SPNs' }

    $t = $ui.State.Topology
    $dom = $ui.State.DnsDomain
    $lines = New-Object System.Collections.Generic.List[string]
    switch ($t.Type) {
        'Standalone' { $lines.Add("Type:      Standalone") }
        'AvailabilityGroup' { $lines.Add("Type:      AG cluster (AvailabilityGroup)") }
        'FCI'        { $lines.Add("Type:      Failover cluster instance") }
    }
    if ($t.ClusterName) { $lines.Add("Cluster:   $($t.ClusterName)$(if ($dom) { "  ($($t.ClusterName.ToLowerInvariant()).$dom)" })") }
    $lines.Add("Servers:   $(($t.Nodes) -join ', ')")
    $lines.Add("Instance:  $($t.InstanceName)    connected via $($t.ConnectedTo)")
    foreach ($ag in $t.AvailabilityGroups) {
        $reps = @($t.Replicas | Where-Object { $_.AgName -eq $ag } | ForEach-Object { "$($_.ReplicaServer) ($($_.Role.ToLowerInvariant()))" }) -join ', '
        $lsn  = @($t.Listeners | Where-Object { $_.AgName -eq $ag } | ForEach-Object { "$($_.ListenerName):$($_.Port)" }) -join ', '
        $lines.Add("AG $ag   replicas: $reps   listener: $(if ($lsn) { $lsn } else { '(none)' })")
    }
    $ui.tbTopology.Text = $lines -join [Environment]::NewLine

    # Warnings (red, "!") first, then info lines (grey, "i").
    $w = @($report.Warnings)
    if ($extra.Invalid.Count) { $w += "Ignored invalid extra SAN(s): $($extra.Invalid -join ', ')" }
    if ($ssasAlias.Invalid.Count) { $w += "Ignored invalid SSAS alias(es): $($ssasAlias.Invalid -join ', ')" }
    $i = @($report.Info)
    $under = @($extra.Underscore) + @($ssasAlias.Underscore)
    if ($under.Count) {
        $i += "Underscore in $($under -join ', '): accepted, but not a standard host name (RFC 952/1123; Microsoft KB 909264 lists _ as disallowed in DNS host names). Works with Windows DNS and an enterprise CA; some DNS servers, public CAs and client libraries reject it."
    }
    $tb = $ui.tbWarnings
    $tb.Inlines.Clear()
    $grey = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromRgb(0x50, 0x50, 0x50))
    $lines = @($w | ForEach-Object { @{ Text = "! $_"; Brush = [System.Windows.Media.Brushes]::Firebrick } }) +
             @($i | ForEach-Object { @{ Text = "i $_"; Brush = $grey } })
    if (-not $lines.Count) {
        $run = New-Object System.Windows.Documents.Run ('No warnings.')
        $run.Foreground = [System.Windows.Media.Brushes]::DarkGreen
        $tb.Inlines.Add($run)
    }
    for ($k = 0; $k -lt $lines.Count; $k++) {
        if ($k) { $tb.Inlines.Add((New-Object System.Windows.Documents.LineBreak)) }
        $run = New-Object System.Windows.Documents.Run ($lines[$k].Text)
        $run.Foreground = $lines[$k].Brush
        $tb.Inlines.Add($run)
    }
    Update-SqlUiState
}

function Invoke-SqlUiCheck {
    $ui = $script:SqlUi
    $name = $ui.tbName.Text.Trim()
    if (-not $name) { return }
    Clear-SqlUiReport
    $ui.AppliedExtra = $ui.tbExtraSan.Text
    $ui.AppliedSsas  = $ui.tbSsasAlias.Text
    Start-SqlUiJob -Title "Checking $name" -Parameters @{ Name = $name; Config = $ui.Config } -ScriptBlock {
        param($Name, $Config)
        Get-SqlCertState -Name $Name -Config $Config
    } -OnComplete {
        param($Output, $Failure)
        $ui = $script:SqlUi
        $state = @($Output) | Where-Object { $_ -and $_.PSObject.Properties['Topology'] } | Select-Object -Last 1
        if ($state) {
            $ui.State = $state
            $ui.CheckedName = $state.Name
            Update-SqlUiReport
            Add-SqlUiLog ('{0} OK    Check complete.' -f (Get-Date -Format 'HH:mm:ss'))
        }
    }
}

function Invoke-SqlUiCreateSpn {
    $ui = $script:SqlUi
    $plan = @($ui.Report.SpnPlan)
    if (-not $plan.Count) { return }
    $text = "Add these SPNs?`n`n" + (($plan | ForEach-Object { "$($_.Account):  $($_.Spn)" }) -join "`n") +
            "`n`nSPNs already registered on another account are skipped."
    $answer = [System.Windows.MessageBox]::Show($ui.Window, $text, 'Create SPNs', 'YesNo', 'Question')
    if ($answer -ne 'Yes') { return }

    Start-SqlUiJob -Title 'Creating SPNs' -Parameters @{ Plan = $plan } -ScriptBlock {
        param($Plan)
        Add-SqlSpn -Plan $Plan -Confirm:$false
    } -OnComplete {
        param($Output, $Failure)
        Invoke-SqlUiCheck
    }
}

function Get-SqlUiSpnRemoval {
    $ui = $script:SqlUi
    if (-not $ui.Report) { return @() }
    @($ui.Report.SpnRows | Where-Object { $_.Remove -and $_.CanRemove })
}

function Invoke-SqlUiCopySpn {
    # setspn commands for every missing SPN (-S) and every SPN checked for removal (-D),
    # for someone with rights on the account.
    $ui = $script:SqlUi
    $add = @($ui.Report.SpnPlan)
    $del = @(Get-SqlUiSpnRemoval)
    if (-not ($add.Count + $del.Count)) { return }
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("# SPN changes for $($ui.CheckedName) - $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
    if ($add.Count) {
        $lines.Add('# Add missing SPNs (setspn -S checks for duplicates first)')
        foreach ($p in $add) { $lines.Add("setspn -S $($p.Spn) `"$($p.NtAccount)`"") }
    }
    if ($del.Count) {
        $lines.Add('# Remove SPNs')
        foreach ($p in $del) { $lines.Add("setspn -D $($p.Spn) `"$($p.NtAccount)`"") }
    }
    if (Set-ClipboardText -Text (($lines -join "`r`n") + "`r`n") -Owner $ui.Window) {
        Add-SqlUiLog ('{0} OK    Copied {1} add and {2} remove setspn command(s) to the clipboard.' -f (Get-Date -Format 'HH:mm:ss'), $add.Count, $del.Count)
    }
}

function Invoke-SqlUiRemoveSpn {
    $ui = $script:SqlUi
    $del = @(Get-SqlUiSpnRemoval)
    if (-not $del.Count) { return }
    $text = "Remove these SPNs?`n`n" + (($del | ForEach-Object { "$($_.NtAccount):  $($_.Spn)" }) -join "`n")
    if (@($del | Where-Object { $_.Status -eq 'Present' }).Count) {
        $text += "`n`nSome of these are expected SPNs - they will show as Missing after the next check."
    }
    $answer = [System.Windows.MessageBox]::Show($ui.Window, $text, 'Remove SPNs', 'YesNo', 'Warning')
    if ($answer -ne 'Yes') { return }

    Start-SqlUiJob -Title 'Removing SPNs' -Parameters @{ Item = $del } -ScriptBlock {
        param($Item)
        Remove-SqlSpn -Item $Item -Confirm:$false
    } -OnComplete {
        param($Output, $Failure)
        Invoke-SqlUiCheck
    }
}

function Get-SqlUiCertRemoval {
    $ui = $script:SqlUi
    if (-not $ui.Report -or -not $ui.Report.PSObject.Properties['StoreRows']) { return @() }
    @($ui.Report.StoreRows | Where-Object { $_.Remove -and $_.CanRemove })
}

function Invoke-SqlUiRemoveCert {
    # Removes the certificates checked on the Computer store tab (with their keys), then checks again.
    $ui = $script:SqlUi
    $del = @(Get-SqlUiCertRemoval)
    if (-not $del.Count) { return }
    $text = "Remove these certificates and their private keys from LocalMachine\My?`n`n" +
            (($del | ForEach-Object { "$($_.Server):  $($_.Subject)  (expires $($_.Expires))`n    $($_.Thumbprint)" }) -join "`n") +
            "`n`nThis can't be undone. Anything else on the server that uses these certificates (IIS, RDP, other services) stops working with them."
    $answer = [System.Windows.MessageBox]::Show($ui.Window, $text, 'Remove certificates', 'YesNo', 'Warning')
    if ($answer -ne 'Yes') { return }

    $items = @($del | ForEach-Object { [pscustomobject]@{ ComputerName = $_.ComputerName; Thumbprint = $_.Thumbprint } })
    Start-SqlUiJob -Title 'Removing certificates' -Parameters @{ Item = $items } -ScriptBlock {
        param($Item)
        $Item | Remove-SqlCertificate -Confirm:$false
    } -OnComplete {
        param($Output, $Failure)
        Invoke-SqlUiCheck
    }
}

function Invoke-SqlUiCertificate {
    $ui = $script:SqlUi
    if (-not @($ui.Report.CertPlan).Count) { return }
    $configError = Assert-SqlCertRequestConfig -Config $ui.Config -PassThru
    if ($configError) {
        $null = [System.Windows.MessageBox]::Show($ui.Window, $configError, 'Settings missing', 'OK', 'Warning')
        return
    }
    $useInSql = [bool]$ui.cbUseInSqlServer.IsChecked
    $restart = [bool]$ui.cbRestart.IsChecked
    $removeOld = [bool]$ui.cbRemoveOld.IsChecked

    $plan = Show-SqlCertDialog -Owner $ui.Window -Plan @($ui.Report.CertPlan) -Config $ui.Config -UseInSqlServer $useInSql -RestartService $restart `
                                 -RemoveOldCertificate $removeOld -TopologyType $ui.State.Topology.Type
    if (-not $plan) { return }
    foreach ($p in $plan) {
        if (@($p.Dropped).Count) {
            Add-SqlUiLog ('{0} WARN  {1}: leaving off the new certificate: {2}' -f (Get-Date -Format 'HH:mm:ss'), $p.Hostname, ($p.Dropped -join ', '))
        }
    }

    Start-SqlUiJob -Title 'Requesting certificates' -NoAbandon -CancelWarning ("Cancel the certificate request?`n`n" +
        "The current step is stopped and local/remote cleanup runs before the job ends. A failover or service restart " +
        "already started on a server finishes there. Servers not yet done keep their current certificate.") -ScriptBlock {
        param($Plan, $Config, $UseInSqlServer, $RestartService, $RemoveOldCertificate, $TopologyType)
        New-SqlCertificate -Plan $Plan -Config $Config -UseInSqlServer:$UseInSqlServer -RestartService:$RestartService `
                             -RemoveOldCertificate:$RemoveOldCertificate -TopologyType $TopologyType -Confirm:$false
    } -Parameters @{
        Plan = @($plan); Config = $ui.Config; UseInSqlServer = $useInSql; RestartService = $restart; RemoveOldCertificate = $removeOld
        TopologyType = $ui.State.Topology.Type
    } -OnComplete {
        param($Output, $Failure)
        $ui = $script:SqlUi
        foreach ($r in @($Output | Where-Object { $_ -and $_.PSObject.Properties['Configured'] })) {
            $line = if ($r.Success) { "OK    $($r.Server): $($r.Thumbprint)" } else { "ERROR $($r.Server): $($r.Error)" }
            Add-SqlUiLog ('{0} {1}' -f (Get-Date -Format 'HH:mm:ss'), $line)
        }
        Invoke-SqlUiCheck
    }
}

function Invoke-SqlUiApplyExtra {
    # Re-evaluates the report with the extra SANs in the textbox. Local only - no server calls.
    $ui = $script:SqlUi
    $ui.AppliedExtra = $ui.tbExtraSan.Text
    $ui.AppliedSsas  = $ui.tbSsasAlias.Text
    if ($ui.State) { Update-SqlUiReport } else { Update-SqlUiState }
}

function Stop-SqlUiJob {
    # Used when the window closes. Always asynchronous; -NoWait kept for the logoff hook callers.
    param([switch]$NoWait)
    $ui = $script:SqlUi
    $job = $ui.Job
    if (-not $job) { return }
    $ui.Timer.Stop()
    $ui.Job = $null
    # Never block the UI thread on a stop: a call stuck in a network timeout can't be interrupted.
    try { $null = $job.PS.BeginStop($null, $null) } catch { }
}

function Start-SqlUiLoad {
    # StartTimer tick: once the background runspace is open, load dbatools and this module in it.
    $ui = $script:SqlUi
    $state = $ui.Runspace.RunspaceStateInfo.State
    if ($state -eq 'BeforeOpen' -or $state -eq 'Opening') { return }
    $ui.StartTimer.Stop()
    if ($state -ne 'Opened') {
        Add-SqlUiLog ('{0} ERROR Background runspace failed to open: {1}' -f (Get-Date -Format 'HH:mm:ss'), $ui.Runspace.RunspaceStateInfo.Reason)
        $ui.tbStatus.Text = 'Failed to start.'
        return
    }
    Start-SqlUiJob -Title 'Loading dbatools' -NoCancel -Parameters @{ Manifest = (Join-Path $script:ModuleRoot 'SqlCertTools.psd1'); Sink = $ui.LogSink } -ScriptBlock {
        param($Manifest, $Sink)
        $global:SqlCertToolsLogSink = $Sink   # Write-SqlLog writes here instead of the Information stream
        # Lower priority while importing so the UI thread wins the CPU; restored afterwards.
        $thread = [System.Threading.Thread]::CurrentThread
        $priority = $thread.Priority
        $thread.Priority = [System.Threading.ThreadPriority]::BelowNormal
        try {
            Import-Module dbatools -ErrorAction Stop
            Import-Module $Manifest -Force -ErrorAction Stop
        }
        finally { $thread.Priority = $priority }
        Write-Information ('{0}       dbatools {1} loaded.' -f (Get-Date -Format 'HH:mm:ss'), (Get-Module dbatools).Version)
    } -OnComplete {
        param($Output, $Failure)
        if (-not $Failure) { $script:SqlUi.Ready = $true }
    }
}

function Invoke-SqlUiCancel {
    $ui = $script:SqlUi
    $job = $ui.Job
    if (-not $job -or $job.NoCancel) { return }
    if ($job.CancelRequested) {
        # Second click, offered after 5 s for jobs that must not be abandoned automatically.
        if (-not $job.AbandonOffered) { return }
        $a = [System.Windows.MessageBox]::Show($ui.Window, "Abandon '$($job.Title)'?`n`nIt is still stopping. If you abandon it now, its cleanup may not run (issued certificate and key in CurrentUser\My, work folder in %TEMP%).", 'Abandon', 'YesNo', 'Warning')
        if ($a -eq 'Yes' -and $ui.Job -eq $job) { Invoke-SqlUiAbandon }
        return
    }
    if ($job.CancelWarning) {
        $a = [System.Windows.MessageBox]::Show($ui.Window, $job.CancelWarning, 'Cancel', 'YesNo', 'Warning')
        if ($a -ne 'Yes' -or $ui.Job -ne $job) { return }
    }
    $job.CancelRequested = Get-Date
    try { $null = $job.PS.BeginStop($null, $null) } catch { }
    $ui.tbStatus.Text = "Cancelling $($job.Title)..."
    Add-SqlUiLog ('{0}       Cancelling {1}...' -f (Get-Date -Format 'HH:mm:ss'), $job.Title)
    Update-SqlUiState
}

function Open-SqlUiRunspace {
    # New background runspace, opened asynchronously; StartTimer loads dbatools once it's open.
    $ui = $script:SqlUi
    $ui.Ready = $false
    $ui.Runspace = [runspacefactory]::CreateRunspace([System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault2())
    $ui.tbStatus.Text = 'Loading dbatools...'
    $ui.Runspace.OpenAsync()
    $ui.StartTimer.Start()
}

function Update-SqlUiRestartBox {
    # "Restart Engine service" and "Remove old certificate" are only available with "Use in SQL Server +
    # force encryption": without it SQL Server keeps its current certificate. "Remove old certificate" also
    # needs a checked server with a certificate configured (its thumbprint is what gets removed). A locked box
    # is cleared; its earlier choice comes back when it is unlocked.
    $ui = $script:SqlUi
    $use = [bool]$ui.cbUseInSqlServer.IsChecked
    if ($use) {
        $ui.cbRestart.IsEnabled = $true
        $ui.cbRestart.IsChecked = $ui.RestartWanted
        $ui.cbRestart.ToolTip   = 'Standalone: restart. AG cluster: rolling restart with planned failovers, one server at a time. FCI: not restarted.'
    }
    else {
        if ($ui.cbRestart.IsEnabled) { $ui.RestartWanted = [bool]$ui.cbRestart.IsChecked }
        $ui.cbRestart.IsChecked = $false
        $ui.cbRestart.IsEnabled = $false
        $ui.cbRestart.ToolTip   = 'Not needed: without "Use in SQL Server" SQL Server keeps its current certificate.'
    }

    $hasCert = [bool]($ui.Report -and $ui.Report.PSObject.Properties['HasConfiguredCertificate'] -and $ui.Report.HasConfiguredCertificate)
    if ($use -and $hasCert) {
        $ui.cbRemoveOld.IsEnabled = $true
        $ui.cbRemoveOld.IsChecked = $ui.RemoveOldWanted
        $ui.cbRemoveOld.ToolTip   = 'After the new certificate is configured, remove the certificate SQL Server used before (with its key) from LocalMachine\My. With Restart: once SQL Server has loaded the new certificate. Without restart, or FCI: right away - SQL Server switches at its next start, with no old certificate to fall back to.'
    }
    else {
        if ($ui.cbRemoveOld.IsEnabled) { $ui.RemoveOldWanted = [bool]$ui.cbRemoveOld.IsChecked }
        $ui.cbRemoveOld.IsChecked = $false
        $ui.cbRemoveOld.IsEnabled = $false
        $ui.cbRemoveOld.ToolTip   = if (-not $use) { 'Not available: without "Use in SQL Server" SQL Server keeps its current certificate.' }
                                    else { 'Not available: no server has a certificate configured for SQL Server.' }
    }
}
