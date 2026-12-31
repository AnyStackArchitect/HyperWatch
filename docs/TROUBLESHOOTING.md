<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Troubleshooting

Find your problem in the list. Correct the cause, not the check: do not turn off Defender, certificate checks or Windows Authentication, and do not make an account a Domain Admin to get past an error.

**Setup**
[Setup is blocked or removed by Defender](#microsoft-defender-stops-setup-or-removes-a-hyperwatch-file) ·
[Server role refused](#setup-refuses-the-server-because-of-a-server-role) ·
[Restart required](#setup-stops-because-windows-needs-a-restart) ·
[URL Rewrite or ARR missing](#url-rewrite-or-arr-is-missing) ·
[Certificate rejected](#the-https-certificate-is-rejected) ·
[Cluster tools do not load](#setup-says-that-the-cluster-tools-are-not-available) ·
[Host Helper library](#windows-cannot-load-the-host-helper-library) ·
[Script is not digitally signed](#powershell-says-that-a-script-is-not-digitally-signed) ·
[Failed first install](#clean-up-a-failed-first-install) ·
[Install after Uninstall](#install-again-after-an-uninstall-that-kept-its-data) ·
[Uninstall stopped](#finish-an-uninstall-that-stopped)

**Web page and access**
[Page does not open](#the-web-page-does-not-open) ·
[401, 403 or the wrong role](#401-403-or-the-wrong-role)

**Monitoring**
[Cluster](#cluster-collection-fails) ·
[Stored credential and HTTPS](#workgroup-standalone-https-connection-is-refused) ·
[Unknown values](#values-or-the-health-score-are-unknown) ·
[Collector account](#the-account-of-the-collector-cannot-be-changed) ·
[Change of the environment type](#an-environment-cannot-change-its-type) ·
[Email](#email-does-not-arrive)

**Browser RDP**
[Connect is not available](#connect-is-not-available) ·
[Session pauses, closes or does not open](#a-session-pauses-closes-or-does-not-open) ·
[Copy, paste, files and printing](#browser-rdp-session-features) ·
[Local gateway does not start](#the-local-managed-gateway-does-not-start) ·
[Gateway codes](#gateway-codes)

**Backup and restore**
[Restore fails](#restore-fails)

## Where to look first

| Problem in | Look at |
| --- | --- |
| Setup | **Open setup log** on the last page, or `C:\ProgramData\HyperWatch-Setup\logs`. After a removal of all data, or a new installation that Setup has taken back: `C:\HyperWatch-Uninstall-Evidence`. |
| The running application | `C:\ProgramData\HyperWatch\logs\hyperwatch.log` |
| Services and the local gateway | The Windows **Application** event log |
| One host or cluster | **Test permissions** in **Connections** |
| The installation as a whole | `Test-HyperWatchInstallation.ps1`, see [services](OPERATIONS.md#services) |

The Setup log of a successful installation has lines such as `TerminatingError(Get-Item): Cannot find path`. Setup looks whether something exists, and Windows writes a line when it does not. Only the last page, or the result of an unattended Setup, says whether it worked.

## Setup

### Microsoft Defender stops Setup or removes a HyperWatch file

HyperWatch is not signed. Defender does not know a new release yet and can take one of its files for malware. Keep Defender on and add no exclusion.

1. [Verify the download](RELEASE-VERIFICATION.md). If it does not match the published SHA-256, delete it and do not run it.
2. If it matches, update the security intelligence of Defender and try again with a fresh copy of the ZIP.
3. If Defender still reports the file, [submit it to Microsoft](https://www.microsoft.com/en-us/wdsi/filesubmission) as incorrectly detected, and send the name of the detection and of the file to contact@anystackarchitect.com.

If Defender removed a file of an installed HyperWatch, run **Repair** from the same package once Defender accepts it. Then start the services that the last page names. **Uninstall** also puts a missing file back, because it needs it.

### Setup refuses the server because of a server role

HyperWatch needs a management VM of its own. Setup refuses a server with the Hyper-V, Failover Clustering or Active Directory Domain Services role. Use another VM. The remote management tools for these roles are fine.

### Setup stops because Windows needs a restart

There are two cases:

- **Windows wanted a restart before Setup changed anything.** Setup notices it when it creates the certificate or on **System Check**. Nothing was changed. Restart the VM and start Setup again. It begins at the first page, so enter your choices again. An unattended Setup reports `PendingRestart`.
- **Setup added a Windows component that needs a restart.** Setup says **Restart required to finish**. Restart the VM, sign in with the same account and select **Resume**. Leave `C:\ProgramData\HyperWatch-Setup` as it is meanwhile. An unattended Setup reports `REBOOT_REQUIRED`.

After an unattended Setup, restart and run the same plan again in both cases.

If Setup says so again right after a restart, an update has finished in the background. Microsoft Edge does this too: its updater leaves a file to be replaced at the next restart, and Windows does not show that anywhere. Wait until the updates are done and restart once more. This shows what is pending:

```powershell
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager').PendingFileRenameOperations
```

Setup goes on when the first two answers are `False` and the third is empty. Do not delete these entries by hand.

### URL Rewrite or ARR is missing

These two IIS components come from Microsoft and are not in the HyperWatch package. See [Microsoft components](DEPLOYMENT-WINDOWS.md#microsoft-components-that-are-not-in-the-download). Setup accepts only the exact files that it names. Repair and unattended Setup need them installed before.

If System Check says that the product is installed but its IIS part is missing, [remove or repair it](DEPLOYMENT-WINDOWS.md#registered-microsoft-product-with-missing-iis-registration). Unattended Setup then stops with `MICROSOFT_PREREQUISITE_AUTHORIZATION_REQUIRED` in its log.

### The HTTPS certificate is rejected

The certificate must be in `Cert:\LocalMachine\My`, have its private key, be valid now, contain the host name and allow Server Authentication. A certificate in your personal store does not work.

### Setup says that the cluster tools are not available

This can happen on a server that had the Failover Clustering role before. Windows then leaves the PowerShell module without its library. Install the tools again, restart if Windows asks for it, and run Setup again:

```powershell
Uninstall-WindowsFeature RSAT-Clustering -IncludeManagementTools
Install-WindowsFeature RSAT-Clustering,RSAT-Clustering-PowerShell
```

### Windows cannot load the Host Helper library

Windows can block a file that came from the internet, also if its checksum is right. An error with `0x80131515` points to that. [Verify the ZIP](RELEASE-VERIFICATION.md), follow your organization's process for unsigned software, extract it into a new local folder and start Setup from there. If it still fails, look at the event log of your application control.

### PowerShell says that a script is not digitally signed

Windows marks files that came from the internet, and Windows Server does not run marked scripts without a signature. The HyperWatch scripts are not signed. [Verify the ZIP](RELEASE-VERIFICATION.md) first. Then allow scripts in this one PowerShell window and run the command again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
```

This does not change the setting of the server. If a group policy sets the execution policy, it has priority. Setup itself and the scripts in `C:\Program Files\HyperWatch` do not need this.

### Modify refuses to remove a monitoring profile

Modify only adds. A server that monitors both kinds cannot go back to one, because the environments of the other kind could no longer be read. Disable or remove those environments in **Connections** instead.

### Clean up a failed first install

When a first installation fails, Setup removes what it created. If something is left, **Welcome** offers **Clean up failed install** the next time. It removes only what Setup's own record proves that it created, and keeps Windows features. A data folder is not deleted but moved to `C:\HyperWatch-Uninstall-Evidence`. Then start Setup again and choose **Install**. The unattended plan for this is `{"Action":"Uninstall","CleanupFailedInstall":true}`.

If Setup says **rollback unproven** or finds something that it does not know, it changes nothing. Save the logs and restore a checkpoint or backup from before the installation. Do not delete files so that the folder looks empty.

### Install again after an Uninstall that kept its data

A new installation never uses or overwrites old data by itself. It stops until the old folders are out of the way:

1. Check that HyperWatch is uninstalled: `C:\Program Files\HyperWatch` and the three services are gone.
2. Create a folder on the same drive that only SYSTEM and Administrators can open, for example `C:\HyperWatch-earlier`. Move `C:\ProgramData\HyperWatch` and every `C:\ProgramData\HyperWatch-*` folder into it. `C:\ProgramData\HyperWatchAdministratorPrerequisites` can stay. They hold the earlier data, credentials and backups. Do not delete them until you are sure.

   ```powershell
   New-Item -ItemType Directory 'C:\HyperWatch-earlier'
   icacls 'C:\HyperWatch-earlier' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
   Get-ChildItem 'C:\ProgramData' -Directory -Force | Where-Object { $_.Name -eq 'HyperWatch' -or $_.Name -like 'HyperWatch-*' } | Move-Item -Destination 'C:\HyperWatch-earlier'
   ```

3. Restart if Windows asked for it after the Uninstall. Then install.
4. To get the earlier settings and history back, [restore](OPERATIONS.md#restore) a backup from `C:\HyperWatch-earlier\HyperWatch-Backups`.

If you do not need the old data, do steps 1 and 2 and then delete the folder. This also deletes the backups in it, and it cannot be undone:

```powershell
Remove-Item -LiteralPath 'C:\HyperWatch-earlier' -Recurse -Force
```

### Finish an Uninstall that stopped

Uninstall can stop after it has already removed a part. Setup shows the reason and offers only **Uninstall** the next time. Correct the cause, choose **Uninstall** again and select again what else to remove. It accepts what is already gone and finishes the rest. The data stays unless you chose to delete it.

| Message | Cause and what to do |
| --- | --- |
| "The application folder … could not be removed." | A window or program uses that folder, for example a PowerShell window. Close it. |
| "Still registered: HyperWatch…" | Windows keeps a deleted service while the Services window, Task Manager or Event Viewer is open. Close them. |
| "Move or delete what is left in …" | The web folder holds files that are not from HyperWatch or were changed. Uninstall does not delete those. Move them. |
| `exit=1618`, or a feature that needs a restart | Another installation is running, or Windows has to restart first. |

## Web page and access

### The web page does not open

1. Check that the three services run: `Get-Service HyperWatch*`.
2. After a start with a large database, Core needs some minutes before it answers. `hyperwatch.log` shows whether it is still starting.
3. Run the [installation test](OPERATIONS.md#services).
4. In IIS Manager, check that the site and its application pool run and that the HTTPS binding has a valid certificate.
5. Check that the computer resolves the host name to the management VM and reaches TCP 443.

IIS error 500.19 means that a section of the configuration is locked or damaged. Run **Repair**. Do not turn on Anonymous Authentication for `/app/`.

### 401, 403 or the wrong role

- **401:** Windows did not accept the sign-in. Check the account, and whether the browser may send Windows credentials to this address.
- **403:** The user is signed in but in none of the three HyperWatch groups.
- **A new member still has no access:** sign out of Windows and sign back in. Windows adds groups at sign-in.
- **An Admin or Operator with a domain account is suddenly Reader:** the server got no answer from the user's domain. Check that it reaches a domain controller on TCP 389. Use a local Admin account until then. See [when a change of access takes effect](ADMINISTRATION.md#when-a-change-of-access-takes-effect).
- **No Admin is left:** use [emergency Admin recovery](DEPLOYMENT-WINDOWS.md#emergency-admin-recovery).
- **`authentication.failed`, 401, Unknown in Access:** a request on the server itself came without a sign-in and was refused. The self-test does this, also when Setup or a restore runs it. It is not an attack from outside: IIS refuses those before they reach HyperWatch.

## Monitoring

### Cluster collection fails

Select **Test permissions** in **Connections**. It tests each kind of data for itself. Give only the right that is missing, see [permissions for collection](LEAST-PRIVILEGE-COLLECTION.md).

Before HyperWatch signs in to a node, the node must match one enabled computer account in Active Directory that owns its `HOST/` name. If **Cluster node AD identities** fails, check the computer account and its service principal names.

### Workgroup standalone HTTPS connection is refused

A host with a stored credential is read only over WinRM HTTPS with a trusted certificate. HyperWatch does not fall back to HTTP. On the management VM, run:

```powershell
Test-WSMan -ComputerName '<name exactly as in Connections>' -UseSSL
```

| Result | Check |
| --- | --- |
| Cannot connect | The HTTPS listener on the host, and the firewall for TCP 5986 |
| Certificate is not trusted | The certificate, or its authority, is in **Trusted Root Certification Authorities** of the **computer**, not only of your user |
| Name does not match | The certificate contains the name or address that HyperWatch uses |
| Revocation cannot be checked | The management VM reaches the revocation list of the authority |

Follow [WinRM over HTTPS](DEPLOYMENT-WINDOWS.md#winrm-over-https-for-hosts-with-a-stored-credential). Do not use TrustedHosts and do not skip certificate checks.

### Values or the health score are unknown

A required value could not be read. HyperWatch says so instead of showing zero or a healthy score. The alerts of the environment name what is missing.

- For a cluster, every node, volume and running VM that is up must deliver its data: processor, memory, pending restart, build, volume performance, checkpoints, disks and guest network. Also the quorum and, if the role exists, the state of Cluster-Aware Updating.
- For a standalone host, check processor, memory, checkpoints and virtual disks. A VM with a missing disk file is a common cause.

Then select **Test permissions** and correct what fails.

### The account of the Collector cannot be changed

- For a gMSA, the management VM must be allowed to retrieve the password. After you add the computer to a group, restart it.
- For a service account, it needs **Log on as a service**, also after your group policies.
- If a change was interrupted, select **Restart Collector**.

A failed change puts the earlier account back.

### An environment cannot change its type

A standalone host that joined a cluster can keep its history: change its type in **Connections**. HyperWatch does this only if the host is proven to be a node of that cluster by its hardware ID. The host must have been read successfully before, and must not use a stored credential. Set its authentication to the primary collection identity first. Do not delete the environment to get around the check, because that deletes its history.

### Email does not arrive

1. Select **Test connection** in **Email**. This checks the relay but sends nothing.
2. Select **Send styled test**. This sends an email. It lists addresses that the relay refused.
3. An internal relay or an unusual port must be approved on the server first. See [email relays](DEPLOYMENT-WINDOWS.md#alerting-and-smtp).
4. A relay with a password needs STARTTLS or implicit TLS.
5. Check the recipients, the lowest severity that is sent, and whether a [maintenance window](MONITORING.md#maintenance) is active.

If the relay refuses only some recipients, the others get the email. HyperWatch writes the refused addresses to `hyperwatch.log`.

## Browser RDP

### Connect is not available

The VM shows the reason:

| Shown | What to do |
| --- | --- |
| **VM not running** | Start the VM. |
| **Disabled by administrator** | An Admin turns on browser RDP in **Remote Access**. |
| **Gateway not configured or not ready** | Local gateway: check that it runs, see [below](#the-local-managed-gateway-does-not-start). External gateway: select **Check saved gateway**. The check counts for five minutes. |
| **Admin target approval required** or **Address selection required** | An Admin approves the address in **Configure RDP target**. |
| **RDP certificate not approved** | An Admin compares and approves the certificate in **Configure RDP target**. This comes back when Windows renews the certificate in the VM. |
| **Collection evidence is stale** or **unavailable** | HyperWatch has no current data of this environment. Solve that first. |

If there is no **Connect** at all, your role may not connect. Readers never can.

### A session pauses, closes or does not open

The window says why and offers **Reconnect**. The text after **For support** and the lines with `GW_TRANSPORT_FAILURE` in `hyperwatch.log` name the technical reason.

| What you see | Cause |
| --- | --- |
| **Paused** over the picture | HyperWatch has not heard from the window for about 9 seconds, or the server is overloaded. The session goes on by itself. It closes after 30 seconds. See [a window that does not answer](ADMINISTRATION.md#a-window-that-does-not-answer). |
| The first session of a new Windows user ends after about 9 seconds with `gateway status 0x0203` | When a user signs in to a computer for the first time, Windows can need longer to prepare the desktop than the gateway waits. Select **Reconnect**. If the session ends again, wait a minute and try once more. |
| The window closed by itself | 8 hours are over, the user signed off, or lost access. |
| `this window was paused` | The computer slept or the browser paused the window for more than 30 seconds. In Microsoft Edge, add the HyperWatch address to the sites that never sleep. |
| `connection lost` | The network was gone or the computer slept for about 15 seconds or more. |
| `gateway status 0x0308` | The gateway received nothing from the window for 15 seconds. Check the network and the load of the server. |
| "Popup blocked. Allow popups for HyperWatch and try again." | The browser did not open the new window. Allow popups for the HyperWatch address. |
| "The server is too busy to open another remote desktop." | HyperWatch protects the open sessions. Try again after some seconds. If it happens often, give the management VM more processors. |
| Black picture, then the end | The certificate in the VM changed. Approve the new one. |

If pauses happen often, check the load of the computer with the browser, of the management VM and of its Hyper-V host.

### Browser RDP session features

An Admin turns these features on in **Remote Access**, under **Advanced gateway, launch and redirection settings**. A change applies to new sessions, so disconnect and connect again.

- **Pasted text does not arrive.** Copy the text on your computer, click into the remote desktop and press Ctrl+V. A right-click and **Paste** there inserts what was copied there. To paste a text of your computer with the mouse, select **Send copied text** first.
- **An older text appears after a paste with the mouse.** The menu inserts what the remote desktop has. Press Ctrl+V, or select **Send copied text**.
- **The window says that nothing was pasted.** The message gives the reason and says what Ctrl+V does next. Copy long texts in parts of up to 131,072 characters. If Windows there does not take the text, sign out of it and sign in again.
- **A new text appears after some seconds.** That is normal when you paste several texts quickly. See [when a paste waits](ADMINISTRATION.md#copy-and-paste).
- **Text from the remote desktop does not reach your computer.** Keep the window in front until the text is copied. Texts over 256 KB, pictures and files stay there.
- **Ctrl+V does nothing.** With a keyboard layout that is not Latin, press Shift+Insert or change the layout first.
- **There is no Upload file button.** Only Admins have file transfer, and only if **File transfer drive (upload and download)** is on. One file can have up to 256 MB.
- **The drive or the gateway is full.** A session can store 1 GB, and all together 4 GB. Delete files on the **HyperWatch Transfer** drive, or end a session and try again after a minute.
- **A saved file does not download.** Save it in the **Download** folder of the **HyperWatch Transfer** drive. The limit is 32 MB for each file. Check whether the browser blocked the download.
- **Printing gives no PDF.** Only Admins can print, and only if **Printing (to a downloaded PDF)** is on. Print to **HyperWatch PDF** and keep the window open until it says that the file was downloaded. For a very large job, print fewer pages at a time.
- **No microphone.** Turn on **Microphone input** and start a new session. The browser needs a trusted certificate and your permission.

### The local managed gateway does not start

`GW_WSL2_HYPERVISOR_UNAVAILABLE`, or the item **WSL 2 virtualization** in System Check, means that Windows cannot start a VM on this server. Turn on [nested virtualization](GATEWAY-SETUP.md#what-the-local-managed-gateway-needs) in the Hyper-V host while the management VM is off.

In other cases, run **Repair** from the package of the installed version. It builds the gateway again and keeps your data. A very busy server is a common cause, because the steps have time limits. Lower the load first.

While Repair, Restore and Uninstall work, they can disable the Core service for about two minutes. If Setup is ended just then, Core stays disabled. Set its startup type back to **Automatic** and run the same action again.

### Gateway codes

These codes appear in Setup, in the Application event log or in `hyperwatch.log`. "The same action" means Repair, Uninstall or the Restore, from the same HyperWatch package on the same server. Your data is not affected.

| Code | Meaning | What to do |
| --- | --- | --- |
| `LOCAL_GATEWAY_UNQUALIFIED` | The package has no gateway that belongs to it. | Use the complete, verified download. |
| `GW_SELECTION_DISK_RESERVE` | Too little free space on the system drive. The message names the amount. | Make room. Old gateways can be [compressed](GATEWAY-SETUP.md#space-used-by-removed-gateways). |
| `GW_SELECTION_NATIVE_STARTUP_FAILED`, `…_CLOSED`, `…_UNCONFIRMED` | HyperWatch is installed, but the gateway did not start. | Lower the load of the server and run **Repair**. If it fails with the same reason, keep the message for support. |
| `GW_SELECTION_CORE_ADMISSION_UNCONFIRMED` | Core did not start the new gateway in time. | Run **Repair**. |
| `GW_SETUP_GATEWAY_RECONCILIATION_REQUIRED` | A new gateway was copied but not started. | Run **Repair**. To keep it for an analysis, see [here](GATEWAY-SETUP.md#keep-an-interrupted-installation-as-evidence). |
| `GW_INITIALIZED_ROLLBACK_PHASE`, `GW_KEY_RECOVERY_BLOCKED`, `GW_COMPLETION_UNFINISHED` | Building the gateway was cut off. Core keeps stopping. | Run **Repair** or **Uninstall**. If `GW_KEY_RECOVERY_BLOCKED` appears during that action, see the last row. |
| `GW_REMOVAL_INTERRUPTED`, `GW_INITIALIZED_ROLLBACK_UNCERTAIN_NO_REPLAY` | A removal of the gateway was cut off, for example by a power failure. | Run the same action again. It goes on where it stopped. |
| `GW_INITIALIZED_ROLLBACK_COMPLETE_RETRY_REQUIRED` | An unfinished gateway was removed. | Run **Repair** to build a new one. |
| `GW_MAINTENANCE_GATEWAY_MISSING` | The gateway was removed and not built again. | Run **Repair**. |
| `GW_REMOVAL_NOT_AUTHORIZED` | Something asked for a removal while Setup was not running. Nothing was removed. | Use Setup for the removal. |
| `GW_MAINTENANCE_NATIVE_HOLD` with `GW_REMOVAL_SLOW_DISK` | The disk is too slow to read the gateway files in time. Nothing was changed. | Wait until the server is less busy and run the same action again. |
| `GW_PROVISION_PROFILE_LOADED` | Windows still uses the profile of the gateway account. | Restart the server and run the same action again. |
| `GW_INTERRUPTED_IMPORT_DISK_IN_USE` | Another program, such as a backup or a virus scanner, has the Linux disk open. | Close it and run the same action again. |
| Another `GW_REMOVAL_RESUME_…` or `GW_INTERRUPTED_IMPORT_…`, `GW_MAINTENANCE_RECONCILIATION_REQUIRED`, or `GW_KEY_RECOVERY_BLOCKED` during Repair or Uninstall | Something that is left does not match HyperWatch's records. HyperWatch does not touch it. | Do not delete it by hand. Copy the HyperWatch backup folder to another machine, then restore the management VM from a checkpoint or backup taken before the action. |

HyperWatch 1.3.7 did not write the record that a cut-off removal needs to go on. Use the checkpoint or backup of the VM there.

## Backup and restore

### Restore fails

| Message | What to do |
| --- | --- |
| "Restore needs a healthy current database" | Nothing was changed. The restore cannot save the current data because the database is damaged. Run **Uninstall** without deleting the data, [install again](#install-again-after-an-uninstall-that-kept-its-data) and restore. If Uninstall cannot start Core because of the damaged database, restore the management VM from a checkpoint or backup. |
| "The local gateway had already been removed, so browser RDP is off" | HyperWatch runs with its earlier data, without a gateway. Run **Modify** and choose the local managed gateway again, or restore a backup that has one. |
| The restored application fails its checks | HyperWatch is stopped and disabled. See [what to do then](OPERATIONS.md#if-the-restored-application-fails-its-checks). |

### Services stay stopped after Repair

Repair and Modify start only the services that ran before, and those that HyperWatch stopped itself. The last page names the others. Start them, or set their startup type to **Automatic** if they are disabled.

## Prepare support evidence

Note the version of HyperWatch, the version of Windows, what you did, when it happened, and the exact message. Add the lines of the log around that time.

**Before you share anything, remove** passwords, keys and tokens, names of customers, people, hosts and VMs, IP addresses and web addresses, and paths with user names. Never share a database, a backup, `hyperwatch.env.ps1` or a whole log folder.

[Support](../SUPPORT.md) says where to ask. Report a security problem only [confidentially](../SECURITY.md).
