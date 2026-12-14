# SqlCertTools

Checks and fixes TLS certificates and Kerberos SPNs for SQL Server. It works on standalone servers,
Availability Group (AG) clusters and failover cluster instances (FCI).

Type a server name, cluster name or AG listener name. The tool finds every server involved and shows:

- the certificate each server has, and the one SQL Server actually loaded at startup;
- the SANs and SPNs that should be there and which are missing, including SPNs for Analysis Services
  (SSAS) where it is installed;
- warnings about anything that will break Kerberos or encrypted connections.

From there you can:

- **create or remove SPNs**, or copy `setspn` commands for someone who has the rights;
- **request a new certificate** from your enterprise CA, import it on the servers and configure it in
  SQL Server. On an AG this can be followed by a rolling restart with planned failovers.

Everything the GUI does can also be done from PowerShell. That includes bulk SPN checks over many
servers, and generating `setspn` commands or a ready-to-run certificate script to hand to a colleague.

It is written for SQL Server DBAs, and for system administrators who look after SQL Server machines
without being DBAs. You don't need to know how SQL Server stores its TLS settings.

## Background in two minutes

- **TLS certificate.** SQL Server can encrypt client connections with a certificate installed on the
  server. Clients only trust it if it is issued by a CA they trust and contains the name they connect
  with.
- **SAN (Subject Alternative Name).** The list of names inside a certificate. If a client connects to
  `sqlag01-lsn.contoso.com` but that name isn't a SAN, the connection fails or shows a certificate
  warning. With Availability Groups and clusters a server is reached under several names (its own name,
  the cluster name, listener names), and every one of them must be a SAN.
- **SPN (Service Principal Name).** An entry in Active Directory such as
  `MSSQLSvc/sql01.contoso.com:1433`, registered on the account SQL Server runs as. Without the right SPNs,
  Windows logins fall back from Kerberos to NTLM, or fail completely (typical error: *cannot generate
  SSPI context*, or *login from an untrusted domain*).
- **Enterprise CA and template.** The tool requests certificates from your organization's Active Directory
  Certificate Services (AD CS). A *template* on that CA decides what kind of certificate you get and who may
  request it. This is why the tool needs to know your CA and template name, see
  [Settings you must fill in](#settings-you-must-fill-in).

The tool works out every name a server needs, compares that with what is actually there, and fixes
the difference.

## Contents

- [SqlCertTools](#sqlcerttools)
  - [Background in two minutes](#background-in-two-minutes)
  - [Contents](#contents)
  - [Requirements](#requirements)
  - [Installation](#installation)
  - [Settings you must fill in](#settings-you-must-fill-in)
  - [Getting started](#getting-started)
  - [Using the GUI](#using-the-gui)
    - [Checking](#checking)
      - [Typical warnings](#typical-warnings)
    - [Extra SANs](#extra-sans)
    - [SSAS DNS aliases](#ssas-dns-aliases)
    - [SPN buttons](#spn-buttons)
    - [Requesting a certificate](#requesting-a-certificate)
    - [Computer store](#computer-store)
    - [Cancel and close](#cancel-and-close)
  - [What the tool expects](#what-the-tool-expects)
    - [Certificate SANs and SPNs](#certificate-sans-and-spns)
    - [Certificate subject](#certificate-subject)
    - [Analysis Services SPNs](#analysis-services-spns)
  - [Without the GUI](#without-the-gui)
    - [1. Generate SPN commands for someone else](#1-generate-spn-commands-for-someone-else)
    - [2. Generate the certificate script](#2-generate-the-certificate-script)
    - [3. Run it step by step](#3-run-it-step-by-step)
  - [Bulk SPN check and creation](#bulk-spn-check-and-creation)
    - [What `Get-SqlMissingSpn` reports](#what-get-sqlmissingspn-reports)
    - [What `Add-SqlSpn` returns](#what-add-sqlspn-returns)
  - [What happens during a certificate request](#what-happens-during-a-certificate-request)
  - [Restart](#restart)
    - [Rolling restart, per AG server](#rolling-restart-per-ag-server)
  - [Settings file](#settings-file)
    - [Tokens](#tokens)
  - [Troubleshooting](#troubleshooting)
  - [Function reference](#function-reference)
  - [Layout](#layout)

## Requirements

| Area | Requirement |
| --- | --- |
| PowerShell | Windows PowerShell 5.1, or PowerShell 7 on Windows |
| Modules | [dbatools](https://dbatools.io) (`Install-Module dbatools`) |
| SQL Server | sysadmin, or at least the rights to read server properties, AG views and the error log |
| Windows | Local admin on the SQL Servers through WinRM (PowerShell remoting) |
| Active Directory | Read access to the global catalog. Write access to `servicePrincipalName` on the Engine service accounts, but only to change SPNs yourself. Without it you can copy the commands instead. |
| PKI | An enterprise CA (AD CS) and a certificate template you have Enroll permission on. Only needed to request certificates. |

You don't need an elevated console unless the machine you run the tool on is itself one of the SQL
Servers being changed.

## Installation

1. Install dbatools if you don't have it: `Install-Module dbatools -Scope CurrentUser`.
2. Download or clone this repository and copy the `SqlCertTools` folder to one of the folders in
   `$env:PSModulePath`, for example `C:\Program Files\WindowsPowerShell\Modules\SqlCertTools` (all users)
   or `Documents\WindowsPowerShell\Modules\SqlCertTools` (only you).
3. Files downloaded from the internet may be blocked by Windows. Unblock them once:
   `Get-ChildItem -Path <module folder> -Recurse | Unblock-File`.
4. Check that it loads: `Import-Module SqlCertTools; Get-Command -Module SqlCertTools`.

## Settings you must fill in

The module reads its settings from `Config\SqlCertTools.Settings.psd1`. Almost everything there has a
sensible default, but three values describe **your** environment and ship empty:

| Setting | Required? | What to put there | Example |
| --- | --- | --- | --- |
| `Certificate.CertificationAuthority` | Yes, to request certificates | Your enterprise CA as `<CA host>\<CA name>` (the value `certreq -config` takes) | `'ca01.contoso.com\Contoso Issuing CA'` |
| `Certificate.Template` | Yes, to request certificates | The template's **short name** (not its display name). It must allow *subject supplied in the request* and an *exportable private key*, and you need Enroll on it. | `'SQLServerTLS'` |
| `Certificate.Organization` | No | Goes into the certificate subject as `O=`. Leave `''` to leave it out. | `'Contoso AB'` |

Checking servers and creating SPNs works without them. Requesting a certificate stops with a message
naming the missing setting until `CertificationAuthority` and `Template` are set.

**Finding the values** (run on any domain-joined machine):

```powershell
certutil -dump                                       # lists the CAs: use the "Config:" line as CertificationAuthority
certutil -CATemplates -config 'ca01.contoso.com\Contoso Issuing CA'   # templates that CA offers, short names first
```

Ask your PKI administrator if you are unsure which template to use for SQL Server.

**Where to put them.** Either edit `Config\SqlCertTools.Settings.psd1` in the module folder, or (recommended,
so a module update doesn't overwrite your values) copy that file somewhere else, edit the copy, and point
the module to it:

```powershell
# For the current session
$env:SQLCERTTOOLS_CONFIG = 'C:\Config\SqlCertTools.Settings.psd1'

# Permanently, for your user
[Environment]::SetEnvironmentVariable('SQLCERTTOOLS_CONFIG', 'C:\Config\SqlCertTools.Settings.psd1', 'User')
```

The relevant part of the file:

```powershell
Certificate = @{
    CertificationAuthority = 'ca01.contoso.com\Contoso Issuing CA'
    Template               = 'SQLServerTLS'
    Organization           = 'Contoso AB'
    ...
}
```

`Get-SqlCertConfig` loads and validates the file, so you can check your edits with it.

## Getting started

```powershell
Import-Module SqlCertTools
Start-SqlCertGui
```

When dbatools has loaded, type a server, cluster or listener name and press **Enter**. Red on any of the
tabs means something is missing or wrong; if everything is green you are done.

> If the window never appears, run `Start-SqlCertGui -Wait`. The GUI then runs in the current console
> and any startup error is shown there.

## Using the GUI

### Checking

Type a name and press **Check** or Enter. What you can type:

| You type | The tool finds |
| --- | --- |
| A standalone server | that server |
| An AG listener, a replica, or the Windows cluster name | every server in the cluster, all AGs and all listeners |
| An FCI's network name, or the Windows cluster name | the FCI and all its nodes |

If SQL Server doesn't answer, or refuses your Windows login, the tool falls back to a **minimal check**: the
name is checked as a standalone server from Windows and AD only - Engine service account, TCP port and the
SPNs for the server's own name. A Windows login that fails with *untrusted domain* usually means Kerberos
failed on a missing SPN, which is exactly what this finds. If WinRM fails too, the service and port are read
over WMI/DCOM, without certificate details. Cluster and listener SPNs, the certificate request and the
loaded-certificate check need a full check.

The result is shown on four tabs:

- **Servers.** One row per server, showing:
  - the Engine service account, the configured certificate and its expiry date;
  - whether force encryption is on;
  - a status with a short explanation.
- **Subject & SANs.** Per server, the subject and every SAN, both expected and present.
- **SPNs.** Every expected SPN and every SPN already registered on the service accounts, with the
  account each one belongs to.
- **Computer store.** Every certificate in `LocalMachine\My` on every server, with which SQL Server
  instance uses it. See [Computer store](#computer-store).

Colours:

| Colour | Meaning |
| --- | --- |
| Red | Missing, mismatch, expired, error |
| Orange | Warning |
| Yellow | Works, but worth knowing about. The certificate expires within `ExpiryWarningDays`, or its subject differs from what a new certificate would get. |
| Green | Present / OK |
| Grey | Not in the defaults (for example an SPN nobody asked for). Not necessarily wrong. |

#### Typical warnings

- **Different service accounts:** the cluster nodes run the Engine service under different accounts. In
  that case the cluster and listener SPNs can't be created until the account is shared.
- **Different certificate loaded:** the certificate SQL Server loaded at startup is not the one that is
  configured, so a restart is pending.
- **Stopped service:** the Engine service is stopped although its start mode is Automatic.

### Extra SANs

Some applications connect through a DNS alias, for example `app-sql.contoso.com`. Type those names in
**Extra SANs**, comma-separated, and press **Apply** (or Enter). Each name is added:

- to the certificate SANs, exactly as typed;
- to the expected SPNs, both with and without the port: `MSSQLSvc/app-sql.contoso.com` and
  `MSSQLSvc/app-sql.contoso.com:1433`.

Extra names already on a server's current certificate are kept automatically, and their SPNs are expected
too.

Names may contain letters, digits, hyphens (not first or last in a label) and underscores. An underscore is
accepted with an informational note: it isn't a standard host name character (RFC 952/1123), so some DNS
servers, public CAs and client libraries reject it. The same rules apply to SSAS DNS aliases.

### SSAS DNS aliases

If clients reach Analysis Services through a DNS alias, type the aliases in **SSAS DNS aliases**,
comma-separated, and press **Apply** (or Enter). Each alias gets the same SSAS SPNs as the server name, see
[Analysis Services SPNs](#analysis-services-spns). Aliases here are not added to the certificate.

### SPN buttons

- **Create SPNs** adds every missing SPN. Before adding one, it checks the whole forest. An SPN that is
  already registered on another account is skipped and logged, never moved. Accounts you don't have write
  access to are skipped too.
- **Remove SPNs** removes the SPNs ticked in the **Remove** column on the SPNs tab.
- **Copy SPN commands** puts `setspn -S` lines (add missing) and `setspn -D` lines (remove ticked) on the
  clipboard. Send them to someone with rights on the account (often an AD administrator).

### Requesting a certificate

**Request and import certificate** opens a confirmation window. It lists every certificate that will be
requested, and every SAN as a checkbox, all ticked. SANs from the current certificate that aren't in the
defaults are shown in blue: untick them to leave them out of the new certificate.

- **OK** requests, imports and configures the certificate.
- **Copy PowerShell** copies the equivalent PowerShell script for the ticked SANs and leaves the window
  open, so you can cancel and run the script somewhere else. See
  [Without the GUI](#without-the-gui).

Three checkboxes in the main window decide what happens after the import:

- **Use in SQL Server + force encryption**
  - Ticked: SQL Server is configured to use the new certificate, and force encryption is turned on.
  - Unticked: the certificate is only imported, and the SQL Server service gets read access to its key.
    Use this to stage a certificate now and switch to it later.
- **Restart Engine service**: SQL Server only starts using a new certificate after a restart. Ticked, the
  tool restarts for you, rolling with planned failovers on an AG (see [Restart](#restart)). It is greyed
  out when *Use in SQL Server* is unticked, because there is nothing to restart for.
- **Remove old certificate** (unticked by default): removes the certificate SQL Server was configured with
  before, and its private key, from `LocalMachine\My`. The thumbprint comes from the check.
  - With *Restart Engine service*: removed after the restart, once the error log shows SQL Server loaded
    the new certificate. If it didn't, the old one is kept as the way back.
  - Without a restart, or on an FCI: removed right away. The running instance keeps the certificate it
    loaded at startup and uses the new one from its next start, with no old certificate to switch back to
    if the new one fails to load.

  It is greyed out when *Use in SQL Server* is unticked or no server has a certificate configured.

### Computer store

The **Computer store** tab lists every certificate in `LocalMachine\My` on every server checked: subject,
DNS names, issuer, certificate template, expiry, private key, and **Used by**, which shows the SQL Server
instances on that server configured with it and whether SQL Server loaded it at startup. Expired
certificates are red, expiring ones yellow, and the ones SQL Server uses green.

Tick certificates in the **Remove** column and press **Remove selected certificates** to remove them, with
their private keys, after a confirmation. A certificate a SQL Server instance is configured with, or loaded
at startup, can't be ticked; the server checks the instances' configuration again at removal time. Other
programs on the server (IIS, RDP and so on) can't be checked, so make sure nothing else uses a certificate
before removing it.

### Cancel and close

- **Cancel** stops a check or SPN action at once. A call that hangs is abandoned after 5 seconds.
- **Certificate work** asks before stopping and always finishes its cleanup. After 5 seconds the button
  turns into **Abandon**, in case you really need to give up.
- **Closing the window** while work is running stops the work first.

## What the tool expects

All of this comes from the settings file and can be changed there.

### Certificate SANs and SPNs

The rows add up: a server gets every row that applies to it. An AG replica, for example, gets the rows for
every server, for the AG cluster and for AG replicas, plus any extra SANs.

| Applies to | Certificate SANs | SPNs (on the Engine service account) |
| --- | --- | --- |
| Every server, except FCI nodes | `{Hostname}`, `{Fqdn}` | `{Fqdn}`, `{Fqdn}:{Port}` |
| AG cluster or FCI | `{ClusterName}`, `{ClusterFqdn}` | `{ClusterFqdn}`, `{ClusterFqdn}:{Port}` |
| AG replica | each `{ListenerName}`, `{ListenerFqdn}` | `{Fqdn}:{ReplicaPort}`, each `{ListenerFqdn}`, `{ListenerFqdn}:{Port}` |
| Each extra SAN | as typed | `<san>`, `<san>:{Port}` |

- **Prefix:** SPNs are written as `MSSQLSvc/<name>`.
- **Accounts:** all SPNs go on the Engine service account. In a cluster the nodes share one account, so every
  SPN goes there, the nodes' own names included. If the nodes run under different accounts, the tool warns
  and the cluster, listener and extra SPNs are *Blocked* until they share one.
- **`{Port}`:** the instance's static TCP port; for listener SPNs, the listener's port. The `Port` setting
  (1433) is only a fallback when the port is dynamic, unknown, or differs between nodes. The tool warns
  when it falls back.
- **`{ReplicaPort}`:** the AG endpoint port (5022).

### Certificate subject

- **Standalone servers and AG replicas:** `CN=<server FQDN>, O=<organization>`. Each AG replica gets its
  own certificate (Microsoft's recommended approach for AGs).
- **FCI:** `CN=<FCI network name FQDN>, O=<organization>`, and **one certificate shared by all nodes**. It
  is imported on every node before any node is configured, because the certificate setting follows the
  instance when it fails over.
- **FCI node names:** an FCI only listens on its network name, so node names are not expected as SANs or
  SPNs.

A new certificate never silently drops a name. Every SAN on the current certificate is offered again,
including IP addresses, and you decide in the confirmation window.

### Analysis Services SPNs

Every checked server is also looked at for SSAS services (`MSSQLServerOLAPService`, `MSOLAP$<instance>`).
This is a quick service lookup; the deeper checks only run where SSAS is found. SSAS needs no certificate,
only SPNs.

| What | SPNs | On account |
| --- | --- | --- |
| Default instance | `MSOLAPSvc.3/{Hostname}`, `MSOLAPSvc.3/{Fqdn}` | SSAS service account |
| Named instance | `MSOLAPSvc.3/{Hostname}:<instance>`, `MSOLAPSvc.3/{Fqdn}:<instance>` | SSAS service account |
| Any named instance on the server | `MSOLAPDisco.3/{Hostname}`, `MSOLAPDisco.3/{Fqdn}` | SQL Server Browser account |
| Each SSAS DNS alias | as above, with the alias (short and FQDN) in place of the host name | as above |

- **Instance name, not port:** SSAS puts the instance name where other services put a port. A named
  instance is always found through SQL Server Browser, which is why the Browser needs its own SPNs. The
  tool warns if the Browser isn't running with start mode Automatic.
- **Virtual and built-in accounts:** `NT Service\MSOLAP...`, Local System, Network Service and Local
  Service all register SPNs on the server's computer account. SQL Server Browser normally runs as Local
  Service, so its SPNs go on the computer account.
- **One account:** several SSAS instances on one server should share one service account; the tool warns if
  they don't. An alias SPN can only be on one account, so alias SPNs are *Blocked* when the instances (or
  the Browsers, for named instances) run under different accounts.
- **Clustered SSAS (FCI):** found through its cluster resource (a *Generic Service* for the SSAS service).
  Its SPNs are expected for the role's network name instead of the node names, on the account every node
  runs the instance under. For a named instance, the Browser SPNs are for the network name too, so SQL
  Server Browser must run under one account on all nodes; with the default Local Service (each node's own
  computer account) they are *Blocked*, with a warning to run the Browser under one domain account.

## Without the GUI

There are three ways to work without the GUI.

### 1. Generate SPN commands for someone else

From the GUI: **Copy SPN commands**. From PowerShell:

```powershell
Import-Module SqlCertTools
$state  = Get-SqlCertState -Name sqlag01-lsn
$report = Get-SqlCertSpnReport -State $state

# Missing SPNs as setspn -S commands - nothing is changed, AD is not queried
$report.SpnPlan | Add-SqlSpn -AsCommand | Set-Clipboard

# SPNs registered but not expected, as setspn -D commands
$report.SpnRows | Where-Object Status -eq 'Not expected' |
    ForEach-Object { "setspn -D $($_.Spn) `"$($_.NtAccount)`"" }
```

Result (one line per SPN, ready to paste into a cmd or PowerShell window):

```text
setspn -S MSSQLSvc/sqlag01-lsn.contoso.com "CONTOSO\svc-sqlag01"
setspn -S MSSQLSvc/sqlag01-lsn.contoso.com:1433 "CONTOSO\svc-sqlag01"
```

`setspn -S` checks the whole forest for duplicates before adding, so the commands are safe to run as they
are.

### 2. Generate the certificate script

From the GUI: **Copy PowerShell** in the confirmation window. From PowerShell:

```powershell
Get-SqlCertState -Name sql01 | Get-SqlCertSpnReport -ExtraSan 'app-sql.contoso.com' |
    ConvertTo-SqlCertCommand -UseInSqlServer -RestartService | Set-Content .\Request-Sql01Cert.ps1
```

The report carries both the certificate plan and the topology (which decides how the restart is done), so it
can be piped straight in. `-Plan` and `-TopologyType` can still be given instead, for example with an edited
plan.

The script is self-contained. It holds every server, SAN and target as plain values, and then calls
`New-SqlCertificate`:

```powershell
Import-Module dbatools -ErrorAction Stop
Import-Module 'C:\Program Files\WindowsPowerShell\Modules\SqlCertTools\SqlCertTools.psd1' -ErrorAction Stop

$config = Get-SqlCertConfig -Path '...\Config\SqlCertTools.Settings.psd1'

$plan = @(
    [pscustomobject]@{
        ComputerName = 'SQL01'
        Hostname     = 'sql01'
        Subject      = 'CN=sql01.contoso.com, O=Contoso AB'
        San          = @('sql01', 'sql01.contoso.com', 'app-sql.contoso.com')
        ...
    }
)

New-SqlCertificate -Plan $plan -Config $config -UseInSqlServer -RestartService -TopologyType Standalone -InformationAction Continue
```

Edit the SAN list if you need to, review it, and run it, or hand it to a colleague. It must run on a
machine that has the module, under an account that can enroll the template and reach the servers over
WinRM.

- **Other machines:** the two paths at the top point to where the module was when the script was made.
  Adjust them if the script runs somewhere else.
- **Dry run:** add `-WhatIf` to the last line.

### 3. Run it step by step

```powershell
Import-Module SqlCertTools
$InformationPreference = 'Continue'          # show the log in the console

$state  = Get-SqlCertState -Name sqlag01-lsn
$report = Get-SqlCertSpnReport -State $state -ExtraSan 'app-sql', 'app-sql.contoso.com'

$report.Warnings                              # same warnings as the GUI log
$report.NodeRows | Format-Table Server, ServiceAccount, Subject, Expires, ForceEncryption, Status
$report.SanRows  | Format-Table Server, Name, Source, Status
$report.SpnRows  | Format-Table Account, Spn, Source, Status

$report.SpnPlan | Add-SqlSpn -WhatIf        # then without -WhatIf
$report | New-SqlCertificate -UseInSqlServer -RestartService -WhatIf   # then without -WhatIf
                                                                      # (-RemoveOldCertificate to drop the old one)

$report.StoreRows | Format-Table Server, Status, Subject, Expires, UsedBy, Thumbprint
$report.StoreRows | Where-Object { $_.Status -eq 'Expired' -and $_.CanRemove } | Remove-SqlCertificate -WhatIf
```

`Restart-SqlEngine` can also be run on its own, for example to pick up a certificate that was staged
earlier:

```powershell
Restart-SqlEngine -Server $report.CertPlan -TopologyType $state.Topology.Type -WhatIf
```

## Bulk SPN check and creation

Use `Get-SqlMissingSpn` and `Add-SqlSpn` for many servers at once, for example after a
service account change or during an audit.

`Get-SqlMissingSpn` takes names as strings, or as objects with a `ServerName` property, from the
pipeline or `-ServerName`. Any mix of standalone servers, cluster nodes, cluster names and listeners
works. A cluster is checked once, however many of its members are in the list. A progress bar shows how
far it has got.

```powershell
Import-Module SqlCertTools

# Input: a list, a CSV, or your Central Management Server
$servers = 'sql01', 'sql02', 'sqlag01-lsn'
$servers = Import-Csv .\servers.csv                        # needs a ServerName column
$servers = Get-DbaRegServer -SqlInstance cms01             # dbatools, has ServerName

# 1. Report: one row per missing SPN, no duplicates
$missing = $servers | Get-SqlMissingSpn
$missing | Format-Table ServerName, Topology, Account, Spn, Source, CanWriteSpn
$missing | Export-Csv .\missing-spn.csv -NoTypeInformation -Encoding UTF8

# 2a. Create them yourself
$missing | Add-SqlSpn -WhatIf                             # what would be done
$result  = $missing | Add-SqlSpn -InformationAction Continue
$result | Group-Object Result | Format-Table Name, Count
$result | Where-Object Result -ne 'Added' | Format-Table Account, Spn, Result, Detail

# 2b. Or hand over the commands
$missing | Add-SqlSpn -AsCommand | Set-Content .\create-spn.cmd
```

### What `Get-SqlMissingSpn` reports

- **Output:** each missing SPN with the server it was found through, the topology, the account, where the
  expectation comes from (`Source`), and whether you can write to the account (`CanWriteSpn`).
- **Warnings:** servers that could not be checked, plus anything the GUI would also warn about.
- **`-ExtraSan`:** works as in the GUI and adds those names' SPNs to every server checked, so it is mostly
  useful with a single cluster.
- **SSAS:** SPNs for SSAS are included for every server where SSAS is found. `-SsasAlias` adds aliases, as
  in the GUI.

### What `Add-SqlSpn` returns

| Result | Meaning |
| --- | --- |
| `Added` | Created |
| `AlreadyPresent` | Already on the account, for example added by someone else since the check |
| `Duplicate` | Registered on another account in the forest. Skipped and never moved: find out which account is right before you fix it. |
| `NoPermission` | You can't write to the account. `Detail` holds the `setspn -S` command for someone who can. |
| `Failed` / `Skipped` | Error, or account not resolved. See `Detail`. |

`Add-SqlSpn` writes to a domain controller in the account's own domain, the same one the check reads
from, so a new check straight afterwards sees the change.

## What happens during a certificate request

For each certificate (per server, or once per FCI):

1. **Request on your machine, as you.** A key and request are made in your *CurrentUser* store, submitted
   to the CA with the configured template, and the issued certificate is accepted. Each `certreq` call has
   a timeout (`CertReqTimeoutSeconds`). A request that ends up pending (manager approval) is reported with
   its request ID and treated as failed.
2. **Transfer.** The certificate is exported with its key as an AES-256 encrypted PFX with a random
   password. The bytes go over WinRM and are imported into *LocalMachine\My* on the server, with a
   non-exportable key. No file share is used.
3. **Configure.** With *Use in SQL Server*, dbatools sets the certificate for the instance and turns on
   force encryption. Without it, only `NT SERVICE\MSSQLSERVER` (or `NT SERVICE\MSSQL$<instance>`) gets
   read access to the key.
4. **Clean up, always**, even after an error or Cancel:
   - certificate and key removed from your *CurrentUser* store;
   - request objects removed;
   - local temp folder deleted;
   - remote temp file removal verified.

Old certificates on the servers are left in place, so you can switch back from SQL Server Configuration
Manager if needed, unless *Remove old certificate* / `-RemoveOldCertificate` is used.

## Restart

SQL Server reads its certificate at startup. The restart (GUI checkbox, `-RestartService`, or
`Restart-SqlEngine`) restarts the Engine service over WinRM, and starts SQL Server Agent again if it was
running. Every step is logged with the server it concerns and how long it took. After each restart the
error log is read, to confirm which certificate SQL Server loaded.

| Topology | What happens |
| --- | --- |
| **Standalone** | Restart, then wait until SQL Server answers. |
| **Availability Group** | A rolling restart, one server at a time, starting with the servers that are primary for the fewest AGs (see below). |
| **FCI** | **Not restarted by the tool.** Restarting the service directly would look like a failure to the cluster. The log says which node runs the instance. Take the SQL Server role offline and online, or move it, in Failover Cluster Manager. |

### Rolling restart, per AG server

1. **Failover target:** for every AG the server is primary for, the tool picks a synchronous-commit
   secondary that is connected and has every database SYNCHRONIZED. If there isn't one, nothing happens.
2. **Planned failover**, never forced.
3. **Restart.**
4. **Wait** until all its AG databases are back and synchronized, before moving to the next server.

Any failure stops the sequence and lists the servers not restarted. AGs are not failed back; the log ends
with where each AG's primary is now.

## Settings file

`Config\SqlCertTools.Settings.psd1`. Set `$env:SQLCERTTOOLS_CONFIG` to use a file somewhere else.
**Every key is required.** A missing key stops the tool with a message naming it. The file itself has a
comment for every setting.

| Setting | Default | What it is |
| --- | --- | --- |
| `Port` | `1433` | Fallback SPN port when the real port can't be used |
| `ReplicaPort` | `5022` | AG endpoint port, for `{ReplicaPort}` |
| `SpnServiceClass` | `MSSQLSvc` | SPN prefix |
| `DnsDomain` | `''` | DNS suffix for FQDNs. Empty = each server's own domain. |
| `Server`, `Cluster`, `AvailabilityGroup`, `ExtraSan` | see [above](#certificate-sans-and-spns) | `San` and `Spn` lists with the tokens below |
| `Ssas.SpnServiceClass`, `Ssas.BrowserSpnServiceClass` | `MSOLAPSvc.3`, `MSOLAPDisco.3` | SSAS and SQL Server Browser SPN prefixes |
| `Ssas.Spn`, `Ssas.AliasSpn` | `{Hostname}`, `{Fqdn}` / `{SSASAlias}`, `{SSASAliasFqdn}` | Host names for SSAS SPNs; instance and Browser variants are derived |
| `Certificate.CertificationAuthority` | `''` - **fill in** | `CAHost\CAName`, see [Settings you must fill in](#settings-you-must-fill-in) |
| `Certificate.Template` | `''` - **fill in** | Template short name |
| `Certificate.Organization` | `''` | `O=` in the subject. `''` leaves it out. |
| `Certificate.KeyLength`, `HashAlgorithm`, `ProviderName`, `ProviderType` | `3072`, `SHA256`, SChannel provider | Key settings |
| `Certificate.FriendlyName` | `SQL Server TLS {Subject} {Date}` | Friendly name |
| `Certificate.CertReqTimeoutSeconds` | `300` | Timeout per `certreq` call |
| `UseInSqlServer`, `RestartService`, `RemoveOldCertificate` | `$true`, `$false`, `$false` | Default state of the GUI checkboxes |
| `RollingRestart` | `5`, `10`, `30` minutes, `10` s | Failover, service stop/start and sync timeouts; poll interval |
| `ExpiryWarningDays` | `30` | When a certificate turns yellow |

### Tokens

| Token | Meaning |
| --- | --- |
| `{Hostname}`, `{Fqdn}` | The server's own name |
| `{ClusterName}`, `{ClusterFqdn}` | The Windows cluster name (for an FCI: its network name) |
| `{ListenerName}`, `{ListenerFqdn}` | Expands once per AG listener |
| `{San}` | Each extra SAN |
| `{SSASAlias}`, `{SSASAliasFqdn}` | Each SSAS DNS alias, short and FQDN |
| `{Port}`, `{ReplicaPort}` | The ports described above |

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| The GUI doesn't appear | Run `Start-SqlCertGui -Wait` to see the error in the console. |
| `Settings file ... is missing: <key>` | Add the key; the sample settings file shows every key. |
| `Set Certificate.CertificationAuthority ... before requesting a certificate` | Fill in the CA and template, see [Settings you must fill in](#settings-you-must-fill-in). |
| Check can't connect to a cluster name | Normal for a Windows cluster name. The tool then tries the FCI network name and the nodes, and the log says which name worked. |
| "Minimal check" warning | SQL Server didn't answer or refused your login. Only the server's own SPNs are checked, from Windows and AD; certificate request is disabled. Create the missing SPNs and check again. |
| SPNs show `NoPermission` | You can't write to that service account. Use **Copy SPN commands** or `-AsCommand`. |
| An SPN is skipped as `Duplicate` | It is registered on another account. Find it with `setspn -Q <spn>` and decide which account is right. Kerberos fails while a duplicate exists. |
| "Request is pending" | The template needs CA manager approval. Approve it, or use a template that doesn't. Then request again: the pending request's key has already been removed. |
| Certificate request fails with a template error | Check that you have Enroll on the template and that it is published on the CA. |
| "Different certificate loaded" after a request | SQL Server hasn't been restarted yet (or, for an FCI, the role hasn't been restarted or moved). |
| Import fails on an old server | The PFX uses AES-256, which very old Windows versions can't read. |

## Function reference

| Function | Use |
| --- | --- |
| `Start-SqlCertGui` | The GUI. `-Wait` runs it in the current console. |
| `Get-SqlCertState` | Collect topology, certificates, service accounts and SPNs for one name |
| `Get-SqlCertSpnReport` | Compare that with the settings. Returns rows, warnings, the SPN plan and the certificate plan. |
| `Get-SqlMissingSpn` | Bulk: missing SPNs for many servers |
| `Add-SqlSpn` | Create SPNs, or output `setspn -S` commands with `-AsCommand` |
| `Remove-SqlSpn` | Remove SPNs (`-WhatIf` / `-Confirm` supported) |
| `Remove-SqlCertificate` | Remove certificates from `LocalMachine\My` on a server, never one a SQL Server instance is configured with |
| `New-SqlCertificate` | Request, import, configure and optionally restart |
| `ConvertTo-SqlCertCommand` | Turn a certificate plan into a standalone script |
| `Restart-SqlEngine` | Restart: plain, rolling for AG, or explained for FCI |
| `Get-SqlCertConfig` | Load and validate the settings file |
| `Get-SqlTopology`, `Get-SqlNodeState`, `Get-SqlAccountSpn` | Building blocks used by `Get-SqlCertState` |

Every function has comment-based help: `Get-Help Add-SqlSpn -Full`.

## Layout

```text
SqlCertTools/
├─ SqlCertTools.psd1 / .psm1
├─ Config/SqlCertTools.Settings.psd1
├─ Public/      one file per exported function
├─ Private/     helpers, scripts run on the servers, GUI helpers
└─ GUI/         SqlCertWindow.xaml, CertConfirmWindow.xaml
```
