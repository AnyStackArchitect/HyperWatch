<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Install and deploy HyperWatch

This guide takes you from an empty Windows Server 2025 VM to a working HyperWatch 1.3.9 installation. It also covers Modify, Repair, Uninstall, the way from 1.3.7 to 1.3.9 and unattended Setup.

Plan about an hour for a first installation, plus the time to prepare a certificate and the accounts for your hosts.

- [What you need](#prerequisites)
- [Choose what to monitor](#choose-what-to-monitor)
- [Choose the gateway path](#choose-the-gateway-path)
- [Install](#clean-installation)
- [First sign-in and access](#first-sign-in-and-access)
- [Hosts with a stored credential](#winrm-over-https-for-hosts-with-a-stored-credential)
- [Modify, Repair and Uninstall](#same-version-modify-and-repair)
- [Update from an earlier version](#update-from-an-earlier-version)
- [Email relays](#alerting-and-smtp)
- [IIS and Windows Authentication](#publish-through-iis)
- [Network ports](#firewall-and-ports)
- [Unattended Setup](#unattended-production-setup)
- [Checks before production use](#deployment-acceptance)

## How it fits together

HyperWatch runs on one dedicated Windows Server 2025 VM, the **management VM**. Your browser talks only to IIS on that VM, over HTTPS. IIS signs you in with your Windows account. HyperWatch itself listens on `127.0.0.1:8787` and is not reachable from the network. A separate service, the Collector, reads your Hyper-V hosts and failover clusters.

```text
Browser
   |  HTTPS 443
   v
IIS on the management VM        Windows Authentication, /app/
   |  loopback only
   v
HyperWatch Core 127.0.0.1:8787
   |
HyperWatch Collector            its own Windows identity
   |  WinRM, CIM, failover cluster tools
   v
Hyper-V hosts and failover clusters
```

The account that you sign in with and the account that reads the hosts are separate. Neither needs to be a Domain Admin.

## Prerequisites

### The management VM

| Item | Requirement |
| --- | --- |
| Operating system | Windows Server 2025 with Desktop Experience, x64. Setup needs an elevated administrator. |
| Purpose | A dedicated VM. Setup refuses a server with the **Hyper-V**, **Failover Clustering** or **Active Directory Domain Services** role, so a domain controller cannot be used. The remote management tools for these roles are fine. |
| Domain | A domain member can use a group Managed Service Account and Kerberos. Failover clusters need Active Directory. Workgroup hosts can be read with a [stored credential](#winrm-over-https-for-hosts-with-a-stored-credential). |
| Free space | With the local managed gateway, System Check asks for about 6.3 GB on the system drive. Plan another 15 GB: each Repair, Modify and Restore [keeps the earlier gateway](GATEWAY-SETUP.md#space-used-by-removed-gateways), about 2.8 GB each time. Snapshot history can grow to 2 GiB for each monitored environment. |
| Windows updates | Install all of them before you start. IIS and .NET Framework, which HyperWatch uses, get their security fixes only this way. |
| Windows restart | No restart may be pending when you start. Updates of Windows and of Microsoft Edge can leave one behind, even soon after a restart. [Check it before you start](TROUBLESHOOTING.md#setup-stops-because-windows-needs-a-restart). |
| Name and certificate | A DNS name for the web address, and an HTTPS certificate for it. See [the certificate](#the-https-certificate). |
| Nested virtualization | Only for the local managed gateway when the management VM is itself a Hyper-V VM. See [gateway setup](GATEWAY-SETUP.md#what-the-local-managed-gateway-needs). |

Setup brings its own Node.js 24.24.0. You do not have to install Node.js.

Setup adds the Windows features that it needs: IIS with Windows Authentication and ASP.NET 4.x, and for clusters the Hyper-V, Failover Clustering and Cluster-Aware Updating management tools. It does not install a server role that makes the VM a Hyper-V host or a cluster node.

### Microsoft components that are not in the download

HyperWatch does not redistribute Microsoft installers. You get these from Microsoft:

| Component | When | Accepted file |
| --- | --- | --- |
| IIS URL Rewrite 2.1 x64 | Always | `rewrite_amd64_en-US.msi` or `iis-url-rewrite.msi` |
| IIS Application Request Routing 3.0 x64 | Always | `requestRouter_amd64.msi` or `iis-arr.msi` |
| Windows Subsystem for Linux 3.0.5.0 x64 | Only for the local managed gateway | `wsl.3.0.5.0.x64.msi` |

You can leave this to Setup. When a component is missing, Setup asks what to do: **Yes** downloads it directly from Microsoft, **No** lets you select a folder with files that you downloaded yourself, and **Cancel** goes back. Setup then opens Microsoft's own installer, and you read and decide on Microsoft's license terms there. The WSL installer has no license page, so Setup shows the WSL license and its third-party notices first, with a separate confirmation. Your choice in HyperWatch only allows the download and the installation. It never accepts Microsoft's terms for you.

HyperWatch checks each file against the exact size, SHA-256, Microsoft signature and product identity that it knows. It refuses any other version, also a newer one. For WSL that has a reason: version 3.0.5.0 has a Linux kernel fix that 3.0.3.0 lacks.

To prepare a server without internet access, download the files elsewhere and put them in a folder outside the HyperWatch package. You can also install them before Setup, from an elevated Windows PowerShell window in the extracted package. The two IIS components need the Windows role Web Server (IIS). If the server does not have it yet, add it first with `Install-WindowsFeature Web-Server`. Otherwise the script stops with `IIS_ROLE_REQUIRED`.

```powershell
# Allows scripts from a downloaded ZIP, only in this window.
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
# Shows what is missing. Downloads and installs nothing.
.\scripts\Prepare-HyperWatchPrerequisites.ps1 -Action Inspect -Component IIS
# Downloads from Microsoft, checks the files and opens Microsoft's installers.
.\scripts\Prepare-HyperWatchPrerequisites.ps1 -Action Install -Component IIS
# The same with files that you downloaded yourself.
.\scripts\Prepare-HyperWatchPrerequisites.ps1 -Action Install -Component IIS -OfflineDirectory C:\MicrosoftFiles
# WSL, only for the local managed gateway.
.\scripts\Prepare-HyperWatchPrerequisites.ps1 -Action Install -Component WSL -OfflineDirectory C:\MicrosoftFiles
```

If a different version of WSL is already installed, System Check blocks the local managed gateway. HyperWatch does not replace or remove it. Install exactly version 3.0.5.0 with Microsoft's own tools, restart if Windows asks for it, and run System Check again. Do not use `wsl --update` for this, because it installs Microsoft's newest version. Also do not use it [later](GATEWAY-SETUP.md#updates-of-wsl).

These components stay installed when you uninstall HyperWatch, because other software may use them. Copies of the license texts are in `docs/third-party/IIS` and `docs/third-party/WSL`.

### The HTTPS certificate

The certificate must be in the computer's personal store (`Cert:\LocalMachine\My`) with its private key, be valid now, contain the host name that you will use and allow **Server Authentication**. A certificate from your organization's certificate authority is the best choice, because your computers already trust it.

If you have none, Setup can create one: **Create new local cert** on the **Web Access** page makes a self-signed certificate that is valid for one year. Setup asks you to confirm that you know this and does not add it to the trusted root store. No computer trusts it until you install it there, not even the management VM. After the installation, export it on the management VM, in PowerShell as an administrator:

```powershell
$thumbprint = (Get-Content 'C:\ProgramData\HyperWatch-Setup\setup-state.json' -Raw | ConvertFrom-Json).iis.certificateThumbprint
Export-Certificate -Cert "Cert:\LocalMachine\My\$thumbprint" -FilePath 'C:\hyperwatch-web.cer'
$thumbprint
```

The `.cer` file has no private key. Import it on the management VM and on each computer that opens HyperWatch, or distribute it with a group policy. On another computer, compare the thumbprint before you import the file:

```powershell
(Get-PfxCertificate -FilePath 'C:\hyperwatch-web.cer').Thumbprint
Import-Certificate -FilePath 'C:\hyperwatch-web.cer' -CertStoreLocation 'Cert:\LocalMachine\Root'
```

A new installation creates a new certificate, so repeat this then and remove the old one from the trusted root store.

### Accounts

- **Your own account** installs HyperWatch and becomes its first Admin.
- **The collection account** reads the hosts. Setup does not ask for it. You set it later in **Connections**. Read [Permissions for collection](LEAST-PRIVILEGE-COLLECTION.md) before you create it.
- **A local Windows account** should be an Admin in HyperWatch too. Domain accounts work only as Reader while no domain controller answers. See [when a change of access takes effect](ADMINISTRATION.md#when-a-change-of-access-takes-effect).

## Choose what to monitor

Setup asks for a monitoring profile:

| Profile | Monitors | What Setup adds |
| --- | --- | --- |
| **Standalone** | Single Hyper-V hosts | Only IIS and what HyperWatch needs. No Hyper-V or cluster tools. |
| **Cluster** | Failover clusters and their VMs | The Hyper-V, Failover Clustering and Cluster-Aware Updating management tools. |
| **Both** | Both kinds, in one dashboard | The same tools as Cluster. |

You can go from Standalone or Cluster to **Both** later with **Modify**. You cannot remove a profile, because environments that you added could no longer be read.

HyperWatch 1.3.9 was tested with clusters of up to three nodes and 25 VMs. Larger clusters use the same collection for each node, but were not tested. See [supported scope](PUBLIC-DISTRIBUTION.md).

## Choose the gateway path

Monitoring needs no gateway. A gateway is only for **browser RDP**: opening the desktop of a VM in your browser. You choose it on the **Monitoring** page of Setup.

[![Core only monitors without a gateway. The managed option runs the gateway in WSL on the management VM. The unqualified external option uses a separate gateway. Both gateways connect to guest VMs over RDP.](images/hyperwatch-gateways.png)](images/hyperwatch-gateways.png)

| Choice in Setup | Choose it when | What you have to do |
| --- | --- | --- |
| **Core only (no gateway changes)** | You want monitoring, history and alerts. | Nothing. A new installation starts with browser RDP off. |
| **Local managed WSL gateway** | You want browser RDP and no second server. | The VM must be able to run WSL 2. Setup installs the Linux gateway that comes in the package. |
| **Existing external Guacamole gateway (unqualified)** | You already run Apache Guacamole and can maintain it. | You run and secure that server and pair it with HyperWatch. This path was not tested for this release. |
| **Keep current browser RDP settings** | Shown only for an existing installation. | Nothing changes. |

The RDP arrows in the figure show only the last part, from the gateway to the VM. Your browser always goes through HyperWatch and its sign-in for the local managed gateway.

Installing a gateway does not let anyone connect. An Admin still has to turn browser RDP on, approve each VM and decide whether Operators may connect. Installation and permission are two separate decisions. [Gateway setup](GATEWAY-SETUP.md) has the steps.

If you choose the local managed gateway, take a checkpoint or backup of the management VM before Install, Repair, Uninstall and Restore.

## Clean installation

1. **Download and verify.** Get the Windows ZIP, its release manifest and `SHA256SUMS.txt` from the [HyperWatch 1.3.9 release](https://github.com/AnyStackArchitect/HyperWatch/releases/tag/v1.3.9) and [check them](RELEASE-VERIFICATION.md). The package is **not signed**. The checksums show that the file is complete and unchanged. They do not prove who published it.
2. **Extract** the ZIP into a new, empty folder on a local drive.
3. Open the folder and launch **HyperWatch-Setup.exe** as an administrator. Windows can warn about an unknown publisher. If your organization has a process for unsigned software, follow it. Do not turn off Microsoft Defender or other protection. If Defender stops Setup, see [troubleshooting](TROUBLESHOOTING.md#microsoft-defender-stops-setup-or-removes-a-hyperwatch-file).

Setup checks its own files before it runs them. Then it leads you through these pages:

| Page | What you decide |
| --- | --- |
| **Welcome** | The action. Choose **Install**. |
| **Monitoring** | The [profile](#choose-what-to-monitor) and the [gateway](#choose-the-gateway-path). **Cluster** is selected at first, so change it if you monitor single hosts. |
| **Installation** | **Application path** (`C:\Program Files\HyperWatch`) and **Data path** (`C:\ProgramData\HyperWatch`). Folders with square brackets or a backtick in the path are refused. |
| **Web Access** | **HTTPS host name**, **HTTPS certificate**, **IIS site name**, **IIS application pool** and **IIS site path**. |
| **Administrator** | The Windows account that becomes the first HyperWatch Admin. |
| **System Check** | Nothing. Setup lists what is ready and what blocks the installation, the blocking items first. Correct them and select **Recheck**. |
| **Review** | Your last look before anything changes. |
| **Progress** | Nothing. Each step is shown as it runs. |
| **Result** | Whether it worked, where the log is, and the web address. |

Do not pre-create or manually adopt the HyperWatch IIS site/application pool for a clean install. Setup creates both and records that they belong to HyperWatch.

Adding the Windows features can take 15 minutes, and the page does not change much meanwhile.

**If Windows needs a restart,** Setup says **Restart required to finish** and stops before it installs HyperWatch. This is normal on a new server. Select **Restart now** and confirm it, or restart the VM yourself. Then sign in again with the same account. Setup opens by itself. Select **Resume** and then **Next**. If it does not open, start `HyperWatch-Setup.exe` again from the same folder. If nobody can sign in at the desktop, [finish it without the wizard](#when-windows-has-to-restart). HyperWatch is not installed until Setup shows its **Result** page.

**If the installation fails,** Setup removes what it created, and nothing else. The **Result** page names the step that failed, says whether the removal is proven, and gives the path of the log. See [troubleshooting](TROUBLESHOOTING.md).

A successful installation creates an all-users **HyperWatch** desktop Internet Shortcut. It opens the web address in the default browser. Uninstall removes it again, but a modified or unrelated existing shortcut is never overwritten or deleted. The checkbox **Launch HyperWatch when Setup closes** on the **Result** page opens the address right away.

Setup intentionally does **not** ask for a gMSA, a service account password or credentials of a Hyper-V host. After the first sign-in, use **Connections** to configure the primary Collector identity and to add your hosts and clusters.

### What Setup creates

- Three Windows services: **HyperWatch Core** (the application), **HyperWatch Collector** (reads the hosts) and **HyperWatch Host Helper** (a few narrow tasks that need the system account).
- Three local groups: **HyperWatch Administrators**, **HyperWatch Operators** and **HyperWatch Readers**.
- The IIS site, its application pool and the HTTPS binding.
- The folders for the application, data, web files and logs, readable only for those who need them.
- A protected record of all of this in `C:\ProgramData\HyperWatch-Setup`. Keep it. Repair and Uninstall use it to change only what belongs to HyperWatch.

## First sign-in and access

After assigning a HyperWatch role, **sign out of Windows and sign back in** before you test that access. Windows adds group memberships at sign-in. This also applies to the bootstrap administrator added during clean Setup. Closing and reopening the browser alone cannot refresh the memberships.

Then:

1. Open the web address and select **Sign in**. The page shows an empty dashboard and your role. For an Admin, **Finish configuring HyperWatch** lists what is still missing before monitoring works.
2. Open **Access** and add the people who need HyperWatch. Add at least one **local** account of this server to the Administrators. See [roles](ADMINISTRATION.md#roles).
3. Open **Connections**, set the collection identity if you use one, and add your first host or cluster with **Add environment**. Use **Test access** first. It shows each kind of data separately. See [connect hosts and clusters](ADMINISTRATION.md#hyper-v-environment-connections).
4. Wait for the first collection and check that the environment shows a current time and a health score. A score that shows as unknown means that something could not be read. The environment page says what.
5. Set up [email](ADMINISTRATION.md#notification-policy-and-smtp) and send a styled test.
6. Create a [backup](OPERATIONS.md#back-up).
7. If you installed a gateway, go on with [gateway setup](GATEWAY-SETUP.md#turn-on-browser-rdp).

### Emergency Admin recovery

If no one can sign in as Admin any more, run this on the management VM as a Windows administrator:

```powershell
& 'C:\Program Files\HyperWatch\scripts\Manage-HyperWatchAccessGroups.ps1' `
  -Mode RecoverAdmin `
  -Principal 'SERVER\RecoveryAdmin'
```

Use a local account of this server. A domain account becomes Admin only while its domain answers, which may be just what is missing. Then sign out of Windows and sign back in.

## WinRM over HTTPS for hosts with a stored credential

A standalone host that uses a stored Windows credential, such as a workgroup host, is read only over WinRM HTTPS (TCP 5986). HyperWatch must trust the certificate, and the certificate must contain the name or address that HyperWatch uses for the host. HyperWatch never sends a stored credential over HTTP. Hosts that are read with the Collector's own account do not need these steps.

1. **Get a certificate.** Use a Server Authentication certificate from a certificate authority that the management VM trusts, and install it with its private key in `Cert:\LocalMachine\My` on the Hyper-V host. The management VM must also reach the authority's revocation list. Without a certificate authority, create a self-signed certificate on the Hyper-V host. Replace the name and address with yours, and leave out `&IPAddress=...` if HyperWatch uses only the name:

   ```powershell
   $certificate = New-SelfSignedCertificate -Subject 'CN=hv01.example.local' `
     -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter (Get-Date).AddYears(2) `
     -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.1', '2.5.29.17={text}DNS=hv01.example.local&IPAddress=192.0.2.10')
   Export-Certificate -Cert $certificate -FilePath 'C:\hv01-winrm.cer'
   $certificate.Thumbprint
   ```

2. **Create the listener.** On the Hyper-V host, in PowerShell as an administrator, look for an existing HTTPS listener with `Get-ChildItem WSMan:\localhost\Listener`. If there is none, create one and let only the management VM through the firewall:

   ```powershell
   New-Item -Path 'WSMan:\localhost\Listener' -Transport HTTPS -Address * `
     -CertificateThumbPrint '<certificate thumbprint>' -Force
   New-NetFirewallRule -DisplayName 'WinRM HTTPS from HyperWatch' -Direction Inbound `
     -Protocol TCP -LocalPort 5986 -RemoteAddress '<management VM address>' -Action Allow
   ```

3. **Trust a self-signed certificate.** Copy only the `.cer` file to the management VM, never the private key. Compare its thumbprint with the one on the host, then import it for the whole computer. The Collector runs as a service, so a certificate that is trusted only for your own account does not help. Skip this step if the management VM already trusts the certificate authority.

   ```powershell
   Import-Certificate -FilePath 'C:\hv01-winrm.cer' -CertStoreLocation 'Cert:\LocalMachine\Root'
   ```

4. **Check it.** On the management VM, use exactly the name or address that you will enter in **Connections**. This command must succeed without any option that skips certificate checks:

   ```powershell
   Test-WSMan -ComputerName 'hv01.example.local' -UseSSL
   ```

   Then add the host in **Connections** with **Stored Windows credential** and select **Test access**.

When you renew the certificate, set the listener to the new thumbprint and import the new `.cer` file if it is self-signed. If the connection fails, see [troubleshooting](TROUBLESHOOTING.md#workgroup-standalone-https-connection-is-refused). Do not add the host to TrustedHosts. HyperWatch does not use it as proof of identity.

## Same-version Modify and Repair

Start `HyperWatch-Setup.exe` from the package of the **installed** version. The **Welcome** page then offers other actions.

| Action | What it does | What stays |
| --- | --- | --- |
| **Modify** | Adds the other monitoring profile, changes the gateway choice or replaces the HTTPS certificate. | Host name, IIS site and paths cannot be changed. |
| **Repair** | Puts back the program files, services and web configuration of the same version. | Data, collection account, monitoring profile and paths. |
| **Uninstall** | Removes HyperWatch, its services, groups, web site and the certificate that Setup created. | Your data and backups, unless you choose otherwise. IIS add-ons and WSL always stay. |
| **Resume** | Goes on after a restart that Setup asked for. | |

**Modify** may add monitoring capability and may replace the certificate for the same host name. It never removes a capability.

**Services that you stopped stay stopped.** Repair and Modify do not start a service that was stopped before, for example because it had crashed. The **Result** page names it. Start it before you rely on HyperWatch.

**With the local managed gateway,** Modify builds the gateway again from the package, and so does Repair, unless all three services were stopped before. Check the gateway afterwards. Follow [the first start after Repair](GATEWAY-SETUP.md#the-first-start-after-repair).

**Repair needs the Microsoft components.** If System Check reports one as missing, install it first. For the local managed gateway that includes the Windows feature Virtual Machine Platform.

### Uninstall options

Two checkboxes decide what else is removed. Both are cleared by default.

- **Delete HyperWatch application data and Setup-owned backups** removes the database, stored credentials, encryption key and the backups on this server. This cannot be undone. Copy a backup to another machine first if you may need it.
- **Remove prerequisites installed by HyperWatch Setup** removes the Windows features that Setup added, unless another site uses them. If you want to install HyperWatch on this server again, leave it cleared. URL Rewrite and ARR stay registered, but they stop working when IIS is removed. Before you install HyperWatch again, [remove both](#registered-microsoft-product-with-missing-iis-registration).

Uninstall removes only what Setup recorded as its own. If it finds a changed or unknown file in its folders, it keeps it and says so. Logs of the removal are in `C:\HyperWatch-Uninstall-Evidence`.

After an Uninstall that kept its data, a new Install does not use that data by itself. It stops and asks you to [move the old folders first](TROUBLESHOOTING.md#install-again-after-an-uninstall-that-kept-its-data).

### A Repair that waits for a restart

A restart that was recorded during **Repair** by an earlier Setup cannot be continued safely. Setup then says so. Leave the installation and its records as they are. Restore the management VM from a backup or checkpoint taken before the Repair, or [rebuild on a new server](OPERATIONS.md#rebuild-on-a-new-server) from a HyperWatch backup. Keep the old VM until the new one works.

## Update from an earlier version

Setup does not update an installed version in place. The way from 1.3.7 to 1.3.9 on the same server is: back up, uninstall the earlier version, install 1.3.9 and restore the backup. HyperWatch does not collect data or send alerts in the meantime.

This procedure was tested from 1.3.7, on one server with the local managed gateway and one standalone host. It was not tested with a cluster, an external gateway or a version before 1.3.7. Versions before 1.3.9 were not published in this repository.

> **Before you start: history over 2 GiB is removed.** HyperWatch 1.3.9 keeps at most 2 GiB of snapshot history for each environment. If yours has more, the older part is removed after the restore, a little with each poll. The complete history then exists only in the backup that you make in step 1. Keep that backup and the package of the earlier version as long as you may need the old history.

**Prepare while the earlier version still runs:**

- Take a checkpoint or backup of the management VM. It is the quickest way back.
- Read [what changes when you come from 1.3.7](../CHANGELOG.md#if-you-come-from-137).
- Check the [prerequisites](#prerequisites). Setup 1.3.9 refuses a server with the Hyper-V, Failover Clustering or Active Directory Domain Services role.
- Have both packages ready. Only the package of the installed version can uninstall it.
- For each standalone host whose **Authentication** in **Connections** shows **Stored**, set up [WinRM over HTTPS](#winrm-over-https-for-hosts-with-a-stored-credential) now. Otherwise it stops updating after the update.
- Write down what a backup does not bring back: the monitoring profile, HTTPS host name, certificate, collection account and gateway choice, the **members of the three HyperWatch groups** in **Access**, and each setting that you added to `config\hyperwatch.env.ps1`.

**Then update:**

1. Create a validated backup, with **Create validated backup** in **System** or with [`Backup-HyperWatch.ps1`](OPERATIONS.md#back-up). It is stored in `C:\ProgramData\HyperWatch-Backups`. Copy it to protected storage outside this server too. It contains encryption keys. A restore does not bring back what happens after this backup.
2. Start `HyperWatch-Setup.exe` from the package of the **installed** version and choose **Uninstall**. Leave **Delete HyperWatch application data and Setup-owned backups** and **Remove prerequisites installed by HyperWatch Setup** cleared. The Uninstall of 1.3.7 also removes the three HyperWatch groups and a certificate that Setup created.
3. Move the earlier data out of the way, and restart if Windows asks for it: steps 1 to 3 of [Install again after an Uninstall that kept its data](TROUBLESHOOTING.md#install-again-after-an-uninstall-that-kept-its-data). Install 1.3.9 with the choices that you wrote down, and check that its web address opens.
4. Add the group members again in **Access**, and your own settings to the new `config\hyperwatch.env.ps1`, for example `HYPERWATCH_SMTP_ALLOWLIST`. HyperWatch Core keeps that file open while it runs, so run `Stop-Service HyperWatchCore` before you save it and `Start-Service HyperWatchCore` afterwards. An external gateway also needs its key again. The restore keeps what is set here and ignores the values in the backup.
5. Open PowerShell as an administrator and restore the backup from the folder that you moved:

   ```powershell
   & 'C:\Program Files\HyperWatch\scripts\Restore-HyperWatchBackup.ps1' `
     -InstallPath 'C:\Program Files\HyperWatch' `
     -BackupPath 'C:\HyperWatch-earlier\HyperWatch-Backups\hyperwatch-...' `
     -ExternalBootstrapReady
   ```

   `-ExternalBootstrapReady` confirms that the server is prepared: HyperWatch is installed, and its certificate and accounts are in place.

6. Check the points listed after [Restore](OPERATIONS.md#check-after-a-restore), and that each environment shows a new collection time. Keep the moved folders until you are sure that nothing is missing.

If the backup comes from a server with the local managed gateway, choose that gateway again in step 3. The restore then builds a new gateway from the 1.3.9 package.

**To go back,** restore the checkpoint or backup of the management VM.

## Alerting and SMTP

Email through a public relay on port 25, 465, 587 or 2525 needs no preparation on the server. Set it up in **Email**, see [administration](ADMINISTRATION.md#notification-policy-and-smtp).

An **internal relay**, for example Exchange on a private address, or another port must be approved on the server first. This is a decision of the server administrator, so an Admin in the browser cannot change it:

1. Run `Stop-Service HyperWatchCore`.
2. Add one line to `C:\Program Files\HyperWatch\config\hyperwatch.env.ps1`. Edit the file in place, so that it keeps its permissions:

   ```powershell
   $env:HYPERWATCH_SMTP_ALLOWLIST = '[{"host":"mail.example.local","port":25,"addresses":["10.20.30.40"]}]'
   ```

3. Run `Start-Service HyperWatchCore`, then use **Test connection** in **Email**.

The value is a JSON list. Each entry has these fields:

| Field | Meaning |
| --- | --- |
| `host` | The exact name that you enter as SMTP server. |
| `port` | The port of the relay. |
| `addresses` | The exact IP addresses of the relay. Needed for every private, loopback, link-local or other special address. Leave it out for a public relay. |
| `tlsServername` | The name in the relay's certificate, if it differs from `host`. |

Once the list is set, HyperWatch uses only the relays in it. A list that is empty or cannot be read blocks all email. HyperWatch resolves the name once and connects only to an approved address.

A relay that needs a password needs STARTTLS or implicit TLS. HyperWatch does not send a password over an unencrypted connection.

## Publish through IIS

Setup creates and maintains the web site. You need this part only to check it or to answer a security review.

- The site has one HTTPS binding with your certificate. There is no HTTP binding.
- The site root is anonymous. It holds only the sign-in page and its images and never passes a request on.
- `/app/` requires Windows Authentication and SSL. Negotiate comes before NTLM. Requests go to `http://127.0.0.1:8787` through Application Request Routing.
- The application pool is dedicated to HyperWatch, uses .NET CLR v4.0 and the integrated pipeline.
- Setup turns on the proxy function of ARR for the server and allows exactly five server variables: `HTTP_X_HYPERWATCH_USER`, `HTTP_X_HYPERWATCH_USER_SID`, `HTTP_X_HYPERWATCH_ROLE`, `HTTP_X_HYPERWATCH_PROXY_SECRET` and `HTTP_X_HYPERWATCH_PROXY_REQUEST`. Uninstall takes back what Setup added.
- The protected `app\web.config` contains a key. Only SYSTEM, local Administrators and the application pool can read it.

The protected application `web.config` does not set IIS authentication or SSL sections. Windows Server locks these sections by default, and setting them there causes IIS 500.19. Setup sets them for the site in the server configuration.

After IIS has signed the user in, a small module in `/app/` reads the user's HyperWatch groups and passes user and role to HyperWatch with a signature that is valid once and only for 30 seconds. HyperWatch accepts it only from the same computer. A header that a browser sends itself is removed. [Architecture](ARCHITECTURE.md#sign-in-and-roles) has the details.

Do not turn on Anonymous Authentication for `/app/`, and do not make port 8787 reachable from the network.

### Registered Microsoft product with missing IIS registration

System Check can say that URL Rewrite or ARR is installed but its IIS part is missing. This happens when IIS was removed and added again, for example by an Uninstall of HyperWatch that also removed the Windows features. HyperWatch does not repair Microsoft products.

If no other software on this server uses URL Rewrite or ARR, uninstall both in **Programs and Features**. Setup then reports them as missing and gets them from Microsoft again.

If you want to keep the product, repair it with the original Microsoft MSI and its maintenance page. **Repair** in **Programs and Features** also needs this file. Restart if it asks for that, then select **Recheck**. To check a downloaded MSI first:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\Prepare-HyperWatchPrerequisites.ps1 -Action Acquire -Component ARR -OfflineDirectory C:\MicrosoftFiles
```

Use `-Component Rewrite` for URL Rewrite. The result must show `inputValidated` as true.

## Firewall and ports

| From | To | Port | When |
| --- | --- | --- | --- |
| Browsers | Management VM | TCP 443. Setup does not offer another port. | Always |
| Management VM | Cluster nodes and standalone hosts that are read with the Collector's own account | WinRM: TCP 5985, and TCP 5986 where it is set up. Clusters also need the remote management ports of Failover Clustering (RPC). | For these hosts |
| Management VM | Standalone hosts with a stored credential | TCP 5986 | For these hosts |
| Management VM | Domain controllers | TCP 389, and what a domain member needs | Domain accounts as Admin or Operator |
| Management VM | SMTP relay | The port of the relay | Email |
| Management VM | Each approved VM | TCP 3389 | Local managed gateway |
| External gateway | Each approved VM | TCP 3389 | External gateway |
| Browsers | External gateway | HTTPS | External gateway |

Never make TCP 8787 reachable. With an external gateway, keep `guacd` (TCP 4822) private to that gateway. Operators' computers do not need RDP access to the VMs for browser RDP.

## Unattended production Setup

You can install without the wizard. [Install the Microsoft components](#microsoft-components-that-are-not-in-the-download) first, because unattended Setup does not open Microsoft's installers. Someone has to sign in at the desktop of the VM once for that, because Microsoft's installers show their license terms there.

Write a plan as one JSON object. Never put a password in it. It must be in a local folder that only SYSTEM and Administrators can write to. This creates one:

```powershell
New-Item -ItemType Directory 'C:\HyperWatch-Plans'
icacls 'C:\HyperWatch-Plans' /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'
```

Save the plan there, for example as `install.json`:

```json
{
  "Action": "Install",
  "MonitoringProfile": "Standalone",
  "HostName": "hyperwatch.example.local",
  "BootstrapAdministrator": "MANAGEMENT\\Administrator",
  "CreateLocalCertificate": true,
  "AllowUntrustedSelfSignedCertificate": true,
  "ConfirmPrerequisiteChanges": true
}
```

Then run it from an elevated PowerShell window in the folder of the extracted package:

```powershell
$result = 'C:\HyperWatch-Plans\result.txt'
$process = Start-Process .\HyperWatch-Setup.exe -ArgumentList '--unattended "C:\HyperWatch-Plans\install.json"' -RedirectStandardOutput $result -Wait -PassThru
$process.ExitCode
Get-Content $result -Tail 1
```

Setup ends with exit code 0 only when the action succeeded. Otherwise the last line of the result is one JSON record. `BLOCKED` means that nothing was installed. If the record names a `createdCertificateThumbprint`, only that certificate was added. The phase says why, for example `ServerRole` for a server with a role that is not supported, `CleanInstall` for data of an earlier installation, or `PendingRestart` when Windows has to restart first. For any other failure, read the log in `C:\ProgramData\HyperWatch-Setup\logs`. If that folder does not exist, Setup has taken back a new installation, and the log is in the newest folder in `C:\HyperWatch-Uninstall-Evidence`, under `previous-setup\logs`. `MICROSOFT_PREREQUISITE_AUTHORIZATION_REQUIRED` in the log means that a Microsoft component is missing or incomplete. If the log has only its first lines, Setup refused the plan itself. Compare it with the table and with the choices of an installation that was started before.

| Field | Values |
| --- | --- |
| `Action` | `Install`, `Modify`, `Repair` or `Uninstall` |
| `MonitoringProfile` | `Standalone`, `Cluster` or `Both`. Required for `Install`. Give it for `Modify` too: without it Setup takes `Cluster`, and it refuses a Modify that would remove an installed profile. |
| `GatewayMode` | `CoreOnly` (the default for a new installation), `LocalManagedWsl`, `External` or `Preserve` |
| `ExternalGatewayUrl` | Only with `External`: the HTTPS address of your gateway |
| `HostName` | The HTTPS host name |
| `BootstrapAdministrator` | The first HyperWatch Admin. Required for `Install`. |
| `CertificateThumbprint` | An existing certificate that this server trusts, instead of `CreateLocalCertificate` |
| `CreateLocalCertificate`, `AllowUntrustedSelfSignedCertificate` | `true` creates a self-signed certificate. Both are needed, and only for `Install`. After a restart, they take the certificate that Setup has already created. |
| `ConfirmPrerequisiteChanges` | `true` allows Setup to add Windows features. It does not accept Microsoft license terms. |
| `InstallPath`, `DataPath`, `SiteName`, `IisAppPoolName`, `IisSitePath`, `SetupStateRoot` | Optional. The defaults are the same as in the wizard. |
| `RemoveData`, `RemoveOwnedPrerequisites` | Only for `Uninstall`. Without them, data and Windows features stay. |
| `RecoverRetainedData`, `CleanupFailedInstall` | Only for `Uninstall`, after a removal or an installation that did not finish. See [troubleshooting](TROUBLESHOOTING.md#clean-up-a-failed-first-install). |

Setup refuses a plan with unknown or repeated fields, and a plan file that others can change. All values are text or `true` and `false`.

### When Windows has to restart

If the added Windows features need a restart, Setup stops before it installs HyperWatch. The exit code is 1 and the result says `FAILED`, but the log contains `REBOOT_REQUIRED`. Restart the VM and run the same command with the same plan again. Setup goes on where it stopped and uses the certificate that it has already created.

This also finishes an installation that you started in the wizard, when nobody can sign in at the desktop after the restart. Use a plan with the same choices, among them the same `MonitoringProfile`. If they differ, Setup changes nothing, and the log contains `PREREQUISITE_RESUME_CONTEXT_CHANGED`. If the wizard created the certificate, give `CreateLocalCertificate` and `AllowUntrustedSelfSignedCertificate`, not its thumbprint.

## Deployment acceptance

The release was [tested on Windows Server 2025](RELEASE-VERIFICATION.md#what-was-tested), but not in your environment. Before you rely on HyperWatch, check these points there:

- The web address opens without a certificate warning on your users' computers.
- A Reader, an Operator and an Admin each see what they should, and a user without a group is refused.
- A local Admin account can sign in.
- Each host and cluster shows a current collection time, and **Test permissions** shows no failed item.
- When you block a test host, HyperWatch says so and does not show old values as current.
- A test email arrives.
- All three services come back after a restart of the VM.
- A backup is validated, copied to another place, and restored once on a test server.
- With browser RDP: an approved user can connect and disconnect, a user without permission cannot, and copy and paste works as described in [copy and paste](ADMINISTRATION.md#copy-and-paste).

Setup was tested at 100%, 125% and 150% display scaling. At all three, every control can be reached, but some pages need scrolling. At 150%, one checkbox on **Web Access** loses its last word, "manually".
