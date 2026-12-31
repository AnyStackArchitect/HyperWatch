<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Operate HyperWatch

This page covers the work after the installation: regular checks, services, backup, restore, a rebuild on a new server, logs and planned work on the management VM. For the dashboard, history and alerts, see [monitoring](MONITORING.md). For settings in the browser, see [administration](ADMINISTRATION.md).

- [Regular checks](#regular-checks)
- [Services](#services)
- [Back up](#back-up)
- [Restore](#restore)
- [Rebuild on a new server](#rebuild-on-a-new-server)
- [Work on the management VM](#work-on-the-management-vm)
- [Logs](#logs)
- [How much space HyperWatch needs](#how-much-space-hyperwatch-needs)

## Regular checks

**Every day,** look at the dashboard:

- Is each environment current? An environment that could not be read says so. Its last values stay visible, but they are old.
- Are there active critical or warning alerts?
- Does anything show as **Unknown**? Then a value could not be read. Unknown is never the same as healthy.

**Every week,** open **System** as an Admin:

- **Last backup** is recent, and a copy is on another machine.
- Email delivery has no problem.
- The database and the services show no error.

**Every few months,** restore a backup on a test server. A backup that was never restored is only a hope.

HyperWatch cannot tell you that it is down itself. Let something else check the web address of HyperWatch and the three services.

## Services

| Service | Name for commands | Task |
| --- | --- | --- |
| HyperWatch Core | `HyperWatchCore` | Web application, database, alerts, email |
| HyperWatch Collector | `HyperWatchCollector` | Reads hosts and clusters |
| HyperWatch Host Helper | `HyperWatchHostHelper` | A few fixed tasks that need the system account, and the local managed gateway |

```powershell
Get-Service HyperWatchCore, HyperWatchCollector, HyperWatchHostHelper
```

All three start with Windows. Windows restarts Core and Collector after a crash. It does not restart Host Helper. Start it yourself, or run **Repair**.

- Stop **Core** before you edit `config\hyperwatch.env.ps1`, because it keeps the file open.
- When Core stops, all remote desktops through the local managed gateway close within about 10 seconds.
- After a start, Core checks the whole database before the web page answers. That takes about a second per GiB on a fast disk, and minutes for a large database on a slow one.

To check an installation from the command line, run this as an administrator:

```powershell
& 'C:\Program Files\HyperWatch\scripts\Test-HyperWatchInstallation.ps1' -InstallPath 'C:\Program Files\HyperWatch' -ServiceRuntime
```

## Back up

Create a backup in the browser with **Create validated backup** in **System**, or on the server:

```powershell
& 'C:\Program Files\HyperWatch\scripts\Backup-HyperWatch.ps1' `
  -InstallPath 'C:\Program Files\HyperWatch' `
  -Reason 'before-maintenance'
```

HyperWatch does not create backups by itself. Run this command as a scheduled task with administrator rights if you want them regularly.

- The backup is a new folder under `C:\ProgramData\HyperWatch-Backups`. The command returns its path as `backupDir`.
- HyperWatch checks it before it reports success. A folder without a `manifest.json` comes from a backup that was stopped. It cannot be restored, and you can delete it.
- The browser does not download the backup. It waits up to 110 seconds. A large backup goes on without the page. Reload the page later and look at **Last backup** before you start another one. HyperWatch stops a backup after one hour.
- HyperWatch does not delete old backups. Do that yourself.

**Copy backups to another machine and protect them.** A backup contains the encryption key and, with it, the stored credentials and the email password.

### What a backup contains

| In the backup | Not in the backup |
| --- | --- |
| The database: environments, history, alerts, settings, audit log, approvals for browser RDP | The Windows server itself |
| Stored credentials of hosts, encrypted | The account of the Collector and its password, or the right to use a gMSA |
| The encryption key | The HTTPS certificate and the IIS site |
| The settings file `hyperwatch.env.ps1` | The members of the three HyperWatch groups |
| | The Linux system of the local managed gateway. A restore builds it again from the package. |
| | An external gateway and its key |

The result of a backup shows `sameHostRollbackReady`: everything is there to go back on the same server. `completeForRestore` is `false` as long as something from the right column would be needed on a new server. That is normal and does not mean that the backup is damaged. `requiredExternalMaterial` lists what you have to provide.

## Restore

Restore works on a server where the same version of HyperWatch is installed. Before you start, take a checkpoint or backup of the management VM if you use the local managed gateway.

```powershell
& 'C:\Program Files\HyperWatch\scripts\Restore-HyperWatchBackup.ps1' `
  -InstallPath 'C:\Program Files\HyperWatch' `
  -BackupPath 'C:\ProgramData\HyperWatch-Backups\hyperwatch-...' `
  -ExternalBootstrapReady
```

With `-ExternalBootstrapReady` you confirm that this server has what the backup does not contain: the web site with its certificate and the accounts.

The command checks the backup before it stops HyperWatch. It saves the current data first, in `C:\ProgramData\HyperWatch\backups`, so that it can go back if something fails. Then it restores, starts the services and runs a self-test. Everything that HyperWatch recorded after the backup is lost.

The settings file of this server stays as it is. Values in the backup do not replace it, except the encryption key that belongs to the data.

A restore leaves out samples that are damaged, dated in the future or not in a form that HyperWatch writes. The result counts them as `removedSnapshots`. The limit of 2 GiB of history for each environment applies to restored history too.

### Check after a restore

- The dashboard opens, and each environment gets a new collection time.
- Old history and alerts are there.
- Each standalone host with a stored credential passes **Test permissions**. The result of the restore lists these hosts under `liveCollectionReadiness`.
- A test email arrives.
- The right people have access. See **Access**.
- **Remote Access** has the settings from the backup. Browser RDP can be on again, with the session features and the approved VMs of that time. Turn off what you do not want.
- With browser RDP: one desktop opens.

### If the restored application fails its checks

HyperWatch then stops its three services and disables them, so that nothing runs with doubtful data. Correct the cause that the error names, and do one of these:

- Run **Repair** in Setup. It enables and starts the services again. If they still do not start, it disables them again and shows the cause.
- Restore another backup, for example the one in `C:\ProgramData\HyperWatch\backups` that the failed restore made of the earlier data. If the restore says that the gateway needs it, run **Repair** first.
- Run **Uninstall**.

Two errors need another restore, because Repair does not help there:

- **Host reconciliation failed.** The settings of this server were not written. Run the same restore again.
- **Restore failed without proven rollback.** HyperWatch could not confirm that the earlier data was put back. Restore a backup.

If the restore is refused because the current database is damaged, see [restore fails](TROUBLESHOOTING.md#restore-fails).

## Rebuild on a new server

1. Prepare a new Windows Server 2025 VM as for a [first installation](DEPLOYMENT-WINDOWS.md#prerequisites).
2. Install the **same version** of HyperWatch with the same monitoring profile, host name and gateway choice. Check that its web address opens.
3. Set the account of the Collector in **Connections**. For a gMSA, allow the new computer account to use it first.
4. Add the members of the HyperWatch groups in **Access**, and your own settings to the new `config\hyperwatch.env.ps1`, for example `HYPERWATCH_SMTP_ALLOWLIST` or the key of an external gateway.
5. Import the self-signed certificates of your hosts, if you use any. See [WinRM over HTTPS](DEPLOYMENT-WINDOWS.md#winrm-over-https-for-hosts-with-a-stored-credential). Adjust the firewall rules on the hosts if the address of the server changed.
6. Copy the backup to the new server and [restore](#restore) it.
7. Go through the [checks after a restore](#check-after-a-restore).

Keep the old server switched off, but do not delete it until the new one works. Do not run both at the same time. Both would read the hosts and send alerts.

## Update to a newer version

Setup of 1.3.9 does not update an installed version in place, and it does not repair another version. To come from 1.3.7, follow [update from an earlier version](DEPLOYMENT-WINDOWS.md#update-from-an-earlier-version). Before you install another version, read the guide of that version.

## Work on the management VM

IIS and .NET Framework, which HyperWatch uses, get their security fixes only through Windows updates. Install these soon after they come out. With the local managed gateway, [do not update WSL](GATEWAY-SETUP.md#updates-of-wsl).

Before you install Windows updates or restart the VM:

1. Tell people with open remote desktops. They close when Core stops.
2. Create a backup before larger changes.
3. Restart. Then check that all three services run and that each environment is current.

HyperWatch does not collect or send alerts while the VM is off. That time stays empty in the history.

For work on your **hosts**, use a [maintenance window](MONITORING.md#maintenance). HyperWatch then goes on reading and recording, but sends no email about the hosts that you chose.

**Renew the HTTPS certificate:** import the new certificate into `Cert:\LocalMachine\My`, start Setup from the package of the installed version, choose **Modify** and select it on the **Web Access** page. The host name must stay the same. For an [unattended](DEPLOYMENT-WINDOWS.md#unattended-production-setup) Modify, give the `CertificateThumbprint` and the installed `MonitoringProfile`.

**Change the password of a service account:** change it in Active Directory, then enter the account again under **Primary collection identity** in **Connections**. A gMSA needs no such work.

## Logs

| What | Where |
| --- | --- |
| The application | `C:\ProgramData\HyperWatch\logs\hyperwatch.log`. HyperWatch starts a new file when it gets large. |
| Setup | `C:\ProgramData\HyperWatch-Setup\logs\setup-*.log`, or **Open setup log** on the last page |
| A removal | `C:\HyperWatch-Uninstall-Evidence` |
| Service starts and the gateway | The Windows **Application** event log |
| Who did what | **Recent security activity** in **Access**. Entries are kept for 90 days. |

Logs and backups contain names of hosts, VMs and people. Before you share anything, follow [prepare support evidence](TROUBLESHOOTING.md#prepare-support-evidence).

## How much space HyperWatch needs

HyperWatch keeps 30 days of snapshot history, but **at most 2 GiB for each environment**. Alerts, events, sessions and the audit log are kept for 90 days, with an upper number of entries.

When an environment reaches 2 GiB, HyperWatch first removes samples that are closer together than needed. It keeps every sample from the last 24 hours, one every 5 minutes for 7 days and one an hour after that. If that is still too much, it removes the oldest ones. The history then shows **History reduced**. Removed history comes back only from a backup.

To keep less, add this line to `config\hyperwatch.env.ps1` while Core is stopped. The value is in MiB, from 64 to 2048. A higher value counts as 2048:

```powershell
$env:HYPERWATCH_SNAPSHOT_BUDGET_MIB = '1024'
```

The database file does not get smaller when history is removed. HyperWatch uses the free space in it again.

With the local managed gateway, each Repair, Modify and Restore also keeps the earlier gateway, about 2.8 GB. See [space used by removed gateways](GATEWAY-SETUP.md#space-used-by-removed-gateways).

An environment that is disabled or cannot be reached is reduced to the limit in the same way after Core starts. Its samples do not expire after 30 days while no new ones arrive.
