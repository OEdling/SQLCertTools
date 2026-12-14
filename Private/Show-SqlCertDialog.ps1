function Show-SqlCertDialog {
    # Modal confirmation for "Request and import certificate": summary plus one checkbox per SAN (all checked).
    # "Copy PowerShell" copies the equivalent script for the current selection and keeps the dialog open.
    # Returns the plan with San reduced to the checked names, or $null if cancelled.
    param(
        [Parameter(Mandatory)][System.Windows.Window]$Owner,
        [Parameter(Mandatory)][object[]]$Plan,
        [Parameter(Mandatory)][hashtable]$Config,
        [bool]$UseInSqlServer,
        [bool]$RestartService,
        [bool]$RemoveOldCertificate,
        [string]$TopologyType = 'Standalone'
    )

    $xamlText = [System.IO.File]::ReadAllText((Join-Path $script:ModuleRoot 'GUI\CertConfirmWindow.xaml'), [System.Text.Encoding]::UTF8)
    [xml]$xaml = $xamlText
    $dlg = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))
    $dlg.Owner = $Owner

    # Shared with the event handlers, which run in module scope like the main window's.
    $d = @{
        Dialog = $dlg; Plan = $Plan; Config = $Config; Boxes = [ordered]@{}
        UseInSqlServer = $UseInSqlServer; RestartService = $RestartService; TopologyType = $TopologyType
        RemoveOldCertificate = $RemoveOldCertificate
    }
    foreach ($node in $xaml.SelectNodes('//*[@Name]')) { $d[$node.Name] = $dlg.FindName($node.Name) }
    $script:SqlDialog = $d

    $cc = $Config.Certificate
    $d.tbSummary.Text = @(
        "CA:               $($cc.CertificationAuthority)"
        "Template:         $($cc.Template)    Key: $($cc.KeyLength) bit"
        "Servers:          $(@($Plan | ForEach-Object { $_.Hostname }) -join ', ')"
        "SQL Server:       $(if ($UseInSqlServer) { 'use the new certificate + enable force encryption' } else { 'import only, Engine account gets read on the key - configured certificate not changed' })"
        "Engine service:   $(if (-not $RestartService) { 'no restart (required before the certificate is used)' } elseif ($TopologyType -in 'AvailabilityGroup', 'AG') { 'rolling restart: planned failover of primary AGs, restart, wait for sync - one server at a time' } elseif ($TopologyType -eq 'FCI') { 'not restarted automatically (FCI - restart the role in the cluster)' } else { 'restart' })"
        "Old certificate:  $(if (-not ($RemoveOldCertificate -and $UseInSqlServer)) { 'kept' } elseif (-not $RestartService -or $TopologyType -eq 'FCI') { 'removed from LocalMachine\My right away (SQL Server switches at its next start - no fallback)' } else { 'removed from LocalMachine\My once SQL Server has loaded the new certificate' })"
        'Cleanup:          local certificate + key, request objects and all temp files are removed'
    ) -join [Environment]::NewLine

    $carryBrush = New-Object System.Windows.Media.SolidColorBrush ([System.Windows.Media.Color]::FromRgb(0x1F, 0x5F, 0xBF))

    foreach ($p in $Plan) {
        $gb = New-Object System.Windows.Controls.GroupBox
        $targets = if ($p.PSObject.Properties['Targets'] -and @($p.Targets).Count -gt 1) { "    - same certificate on all nodes: $(@($p.Targets | ForEach-Object { $_.Hostname }) -join ', ')" } else { '' }
        $gb.Header = "$($p.Hostname)    $(ConvertTo-SubjectDn -CommonName $p.Subject -Organization ([string]$cc.Organization))    ($($p.SqlInstance))$targets"
        $gb.Margin = New-Object System.Windows.Thickness(0, 0, 0, 8)
        $panel = New-Object System.Windows.Controls.StackPanel
        $panel.Margin = New-Object System.Windows.Thickness(6, 4, 6, 4)

        $boxes = New-Object System.Collections.Generic.List[object]
        $sources = if ($p.PSObject.Properties['SanSource']) { @($p.SanSource) } else { @($p.San | ForEach-Object { [pscustomobject]@{ Name = $_; Source = ''; Selected = $true } }) }
        foreach ($s in $sources) {
            $cb = New-Object System.Windows.Controls.CheckBox
            $cb.IsChecked = if ($s.PSObject.Properties['Selected']) { [bool]$s.Selected } else { $true }
            $cb.Tag = $s.Name
            $cb.Margin = New-Object System.Windows.Thickness(0, 2, 0, 2)
            $cb.Content = if ($s.Source) { "$($s.Name)    [$($s.Source)]" } else { $s.Name }
            if ($s.Source -eq 'Existing')     { $cb.Foreground = $carryBrush }
            if ($s.Source -in 'Other member', 'Node name') { $cb.Foreground = [System.Windows.Media.Brushes]::Gray }
            $cb.Add_Checked({ Update-SqlDialogCount })
            $cb.Add_Unchecked({ Update-SqlDialogCount })
            $null = $panel.Children.Add($cb)
            $boxes.Add($cb)
        }
        $d.Boxes[$p.Hostname] = $boxes
        $gb.Content = $panel
        $null = $d.spNodes.Children.Add($gb)
    }
    Update-SqlDialogCount

    $d.btnOk.Add_Click({
        $d = $script:SqlDialog
        if (Test-SqlDialogSelection) { $d.Dialog.DialogResult = $true }
    })
    $d.btnCopyPs.Add_Click({
        $d = $script:SqlDialog
        if (-not (Test-SqlDialogSelection)) { return }
        $text = ConvertTo-SqlCertCommand -Plan (Get-SqlDialogPlan) -Config $d.Config `
                    -UseInSqlServer:$d.UseInSqlServer -RestartService:$d.RestartService -RemoveOldCertificate:$d.RemoveOldCertificate -TopologyType $d.TopologyType
        if (Set-ClipboardText -Text $text -Owner $d.Dialog) { $d.tbCount.Text = "$($d.tbCount.Text)  -  PowerShell copied to clipboard" }
    })

    $ok = $dlg.ShowDialog()
    $result = if ($ok) { Get-SqlDialogPlan } else { $null }
    $script:SqlDialog = $null
    if ($null -eq $result) { return $null }
    return , @($result)
}

function Update-SqlDialogCount {
    $d = $script:SqlDialog
    $all = @($d.Boxes.Values | ForEach-Object { $_ })
    $on  = @($all | Where-Object { $_.IsChecked }).Count
    $d.tbCount.Text = "$on of $($all.Count) SANs selected"
}

function Test-SqlDialogSelection {
    $d = $script:SqlDialog
    $empty = @($d.Boxes.Keys | Where-Object { -not @($d.Boxes[$_] | Where-Object { $_.IsChecked }).Count })
    if ($empty.Count) {
        $null = [System.Windows.MessageBox]::Show($d.Dialog, "No SANs selected for: $($empty -join ', ')", 'Request and import certificate', 'OK', 'Warning')
        return $false
    }
    $true
}

function Get-SqlDialogPlan {
    # Plan with San reduced to the checked boxes; Dropped lists the unchecked ones.
    $d = $script:SqlDialog
    foreach ($p in $d.Plan) {
        $boxes = $d.Boxes[$p.Hostname]
        [pscustomobject]@{
            ComputerName = $p.ComputerName
            Hostname     = $p.Hostname
            Fqdn         = $p.Fqdn
            InstanceName = $p.InstanceName
            SqlInstance  = $p.SqlInstance
            Subject      = $p.Subject
            Targets      = if ($p.PSObject.Properties['Targets']) { @($p.Targets) } else { @() }
            San          = @($boxes | Where-Object { $_.IsChecked } | ForEach-Object { [string]$_.Tag })
            Dropped      = @($boxes | Where-Object { -not $_.IsChecked } | ForEach-Object { [string]$_.Tag })
        }
    }
}
