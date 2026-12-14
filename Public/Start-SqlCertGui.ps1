function Start-SqlCertGui {
    <#
        .SYNOPSIS
        WPF front end: check SQL Server TLS certificate and SPNs, create missing SPNs, request certificates.
        .DESCRIPTION
        By default the GUI starts in a separate PowerShell process (-STA, no console window) and the
        console is returned immediately.
        .PARAMETER Wait
        Run the GUI in the current session and block until it is closed. Requires an STA thread.
        Errors are shown in the console - use this if the window doesn't appear.
        .PARAMETER PassThru
        Return the GUI process (detached start only).
    #>
    [CmdletBinding()]
    param(
        [switch]$Wait,
        [switch]$PassThru
    )

    # --- Detached start ---------------------------------------------------------------------------
    if (-not $Wait) {
        $exe = if ($PSVersionTable.PSEdition -eq 'Core') { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
        $manifest = (Join-Path $script:ModuleRoot 'SqlCertTools.psd1').Replace("'", "''")
        $command  = "Import-Module '$manifest' -Force -ErrorAction Stop; Start-SqlCertGui -Wait"
        $encoded  = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($command))

        # CreateNoWindow instead of Start-Process -WindowStyle Hidden: the hidden show-state would be
        # inherited by the first window the process shows, i.e. the WPF window itself.
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName        = $exe
        $psi.Arguments       = "-NoProfile -STA -EncodedCommand $encoded"
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow  = $true
        $process = [System.Diagnostics.Process]::Start($psi)

        if ($process.WaitForExit(2000)) {
            Write-Warning "SqlCertTools GUI exited at start (exit code $($process.ExitCode)). Try Start-SqlCertGui -Wait to see what it is doing."
        }
        else {
            Write-Verbose "SqlCertTools GUI started in process $($process.Id)"
        }
        if ($PassThru) { return $process }
        return
    }

    # --- In-process start -------------------------------------------------------------------------
    if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
        throw 'Start-SqlCertGui -Wait requires an STA thread. Use pwsh -STA, or run without -Wait.'
    }
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase

    # Software rendering: avoids black/frozen WPF windows after RDP disconnect/reconnect.
    # Process-wide and must be set before the first window is created.
    [System.Windows.Media.RenderOptions]::ProcessRenderMode = [System.Windows.Interop.RenderMode]::SoftwareOnly

    $config = Get-SqlCertConfig
    $xamlText = [System.IO.File]::ReadAllText((Join-Path $script:ModuleRoot 'GUI\SqlCertWindow.xaml'), [System.Text.Encoding]::UTF8)
    [xml]$xaml = $xamlText
    $window = [Windows.Markup.XamlReader]::Load((New-Object System.Xml.XmlNodeReader $xaml))

    $ui = @{
        Window        = $window
        Config        = $config
        State         = $null
        Report        = $null
        CheckedName   = $null
        AppliedExtra  = ''       # extra SAN text the current report was built with
        AppliedSsas   = ''       # SSAS alias text the current report was built with
        Job           = $null
        Ready         = $false
        Runspace      = $null
        Timer         = $null
        SessionEnding = $false   # set when Windows is logging off / shutting down
        SessionHook   = $null    # keeps the window message hook delegate alive
        StartTimer    = $null    # waits for the background runspace to open
        LogIndent     = $null    # hanging indent of log entries (width of "HH:mm:ss LEVEL ")
        CloseRequested = $null   # time the user closed the window while a job was running
        RestartWanted  = $false  # Restart checkbox state to restore when "Use in SQL Server" is ticked again
        RemoveOldWanted = $false # same for "Remove old certificate"
        LogSink        = [System.Collections.ArrayList]::Synchronized((New-Object System.Collections.ArrayList))   # Write-SqlLog lines from the background runspace
    }
    foreach ($node in $xaml.SelectNodes('//*[@Name]')) { $ui[$node.Name] = $window.FindName($node.Name) }
    $script:SqlUi = $ui

    $ui.cbUseInSqlServer.IsChecked = [bool]$config.UseInSqlServer
    $ui.cbRestart.IsChecked        = [bool]$config.RestartService
    # Restart only makes sense when SQL Server gets the new certificate: greyed out, cleared and locked otherwise.
    $ui.RestartWanted = [bool]$config.RestartService
    $ui.RemoveOldWanted = [bool]$config.RemoveOldCertificate
    Update-SqlUiRestartBox
    $ui.cbUseInSqlServer.Add_Checked({ Update-SqlUiRestartBox })
    $ui.cbUseInSqlServer.Add_Unchecked({ Update-SqlUiRestartBox })
    $ui.tbPort.Text = "Each extra SAN adds SPNs $($config.SpnServiceClass)/<san> and $($config.SpnServiceClass)/<san>:<instance port>."
    $sc = $config.Ssas.SpnServiceClass; $bc = $config.Ssas.BrowserSpnServiceClass
    $ui.tbSsasHelp.Text = "Each alias adds SPNs $sc/<alias> and $sc/<alias FQDN> on the SSAS account (named instance: $sc/<alias>:<instance> and $sc/<alias FQDN>:<instance>), plus $bc/<alias> and $bc/<alias FQDN> on the SQL Server Browser account when there is a named instance. Not added to the certificate."

    # Unexpected errors in event handlers are logged instead of closing the window.
    $window.Dispatcher.Add_UnhandledException({
        param($s, $e)
        $e.Handled = $true
        try { Add-SqlUiLog ('{0} ERROR Unexpected: {1}' -f (Get-Date -Format 'HH:mm:ss'), $e.Exception.Message) } catch { }
    })

    $ui.Timer = New-Object System.Windows.Threading.DispatcherTimer
    $ui.Timer.Interval = [TimeSpan]::FromMilliseconds(200)
    $ui.Timer.Add_Tick({ Update-SqlUiJob })

    $ui.btnCheck.Add_Click({ Invoke-SqlUiCheck })
    $ui.btnCancel.Add_Click({ Invoke-SqlUiCancel })
    $ui.btnCreateSpn.Add_Click({ Invoke-SqlUiCreateSpn })
    $ui.btnCopySpn.Add_Click({ Invoke-SqlUiCopySpn })
    $ui.btnRemoveSpn.Add_Click({ Invoke-SqlUiRemoveSpn })
    # Remove checkboxes in the SPN grid: refresh button state on every click.
    $ui.dgSpn.AddHandler([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent, [System.Windows.RoutedEventHandler] { Update-SqlUiState })
    $ui.dgStore.AddHandler([System.Windows.Controls.Primitives.ButtonBase]::ClickEvent, [System.Windows.RoutedEventHandler] { Update-SqlUiState })
    $ui.btnRemoveCert.Add_Click({ Invoke-SqlUiRemoveCert })
    $ui.btnCert.Add_Click({ Invoke-SqlUiCertificate })
    $ui.tbName.Add_TextChanged({ Update-SqlUiState })
    $ui.tbName.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return' -and $script:SqlUi.btnCheck.IsEnabled) { Invoke-SqlUiCheck } })
    # Extra SANs are applied on demand (Apply button / Enter), not per keystroke.
    $ui.tbExtraSan.Add_TextChanged({ Update-SqlUiState })
    $ui.tbExtraSan.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return' -and $script:SqlUi.btnApplyExtra.IsEnabled) { Invoke-SqlUiApplyExtra } })
    $ui.btnApplyExtra.Add_Click({ Invoke-SqlUiApplyExtra })
    $ui.tbSsasAlias.Add_TextChanged({ Update-SqlUiState })
    $ui.tbSsasAlias.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return' -and $script:SqlUi.btnApplyExtra.IsEnabled) { Invoke-SqlUiApplyExtra } })

    # A process started in the background may not get foreground rights - bring the window up front.
    $window.Add_ContentRendered({
        $ui = $script:SqlUi
        $null = $ui.Window.Activate()
        $ui.Window.Topmost = $true
        $ui.Window.Topmost = $false
        # Cursor in the name box, ready to type.
        $null = $ui.tbName.Focus()
        $null = [System.Windows.Input.Keyboard]::Focus($ui.tbName)
    })

    # Logoff / shutdown: allow it without asking, stop running work, close.
    $window.Add_SourceInitialized({
        $ui = $script:SqlUi
        try {
            $ui.SessionHook = [System.Windows.Interop.HwndSourceHook] {
                param([IntPtr]$hWnd, [int]$msg, [IntPtr]$wParam, [IntPtr]$lParam, [ref]$handled)
                try {
                    $ui = $script:SqlUi
                    if ($msg -eq 0x0011) {
                        # WM_QUERYENDSESSION: not handled -> default answer is "OK to end".
                        $ui.SessionEnding = $true
                    }
                    elseif ($msg -eq 0x0016) {
                        # WM_ENDSESSION: wParam 0 = logoff cancelled.
                        if ($wParam -eq [IntPtr]::Zero) { $ui.SessionEnding = $false }
                        else {
                            Stop-SqlUiJob -NoWait
                            $ui.Window.Close()
                        }
                    }
                }
                catch { }
                return [IntPtr]::Zero
            }
            $hwnd = (New-Object System.Windows.Interop.WindowInteropHelper($ui.Window)).Handle
            [System.Windows.Interop.HwndSource]::FromHwnd($hwnd).AddHook($ui.SessionHook)
        }
        catch {
            Add-SqlUiLog ('{0} WARN  Logoff hook not installed: {1}' -f (Get-Date -Format 'HH:mm:ss'), $_.Exception.Message)
        }
    })

    $window.Add_Closing({
        param($s, $e)
        $ui = $script:SqlUi
        if (-not $ui.Job) { return }
        if ($ui.SessionEnding) { Stop-SqlUiJob -NoWait; return }
        # Already stopping because of an earlier close: keep waiting (the job timer closes the window).
        if ($ui.CloseRequested) { $e.Cancel = $true; return }
        $a = [System.Windows.MessageBox]::Show($ui.Window, "'$($ui.Job.Title)' is still running. Stop it and close?`n`nThe window closes when it has stopped (cleanup included), at most 30 s.", 'SqlCertTools', 'YesNo', 'Warning')
        $e.Cancel = $true
        if ($a -ne 'Yes') { return }
        $ui.CloseRequested = Get-Date
        if (-not $ui.Job.CancelRequested) {
            $ui.Job.CancelRequested = Get-Date
            try { $null = $ui.Job.PS.BeginStop($null, $null) } catch { }
        }
        $ui.tbStatus.Text = "Stopping $($ui.Job.Title) before closing..."
        Add-SqlUiLog ('{0}       Stopping {1} before closing (max 30 s)...' -f (Get-Date -Format 'HH:mm:ss'), $ui.Job.Title)
        Update-SqlUiState
    })
    $window.Add_Closed({
        $ui = $script:SqlUi
        $ui.Timer.Stop()
        $ui.StartTimer.Stop()
        if (-not $ui.SessionEnding) { try { $ui.Runspace.Dispose() } catch { } }
    })

    Add-SqlUiLog ('{0}       Settings: {1}' -f (Get-Date -Format 'HH:mm:ss'), $config.Path)

    # One background runspace for all work; dbatools loads once. Nothing heavy happens before the window
    # is on screen: the runspace opens asynchronously after the first render, and the import runs at
    # below-normal thread priority so typing in the window stays responsive while dbatools loads.
    $ui.StartTimer = New-Object System.Windows.Threading.DispatcherTimer
    $ui.StartTimer.Interval = [TimeSpan]::FromMilliseconds(100)
    $ui.StartTimer.Add_Tick({ Start-SqlUiLoad })
    $window.Add_ContentRendered({
        $ui = $script:SqlUi
        if ($ui.Runspace) { return }
        Open-SqlUiRunspace
    })

    $null = $window.ShowDialog()
}
