<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Browser RDP gateway setup

Browser RDP opens the desktop of a VM in your browser. It needs a gateway that speaks RDP for the browser. Monitoring works without one.

There are two ways to get a gateway. You choose one on the **Monitoring** page of HyperWatch Setup, during Install or later with **Modify**:

- **Local managed WSL gateway.** Setup installs a small Linux system in WSL 2 on the management VM. It contains Apache Guacamole 1.6.0 and comes in the HyperWatch package. This is the tested way.
- **Existing external Guacamole gateway (unqualified).** You connect HyperWatch to a Guacamole server that you already run. HyperWatch 1.3.9 was not tested with one. You are responsible for that server.

The [deployment guide](DEPLOYMENT-WINDOWS.md#choose-the-gateway-path) helps you to choose. [Architecture of the gateway](MANAGED-RDP-ARCHITECTURE.md) describes how it works.

- [What the local managed gateway needs](#what-the-local-managed-gateway-needs)
- [Turn on browser RDP](#turn-on-browser-rdp)
- [Prepare a VM](#prepare-a-vm)
- [Maintenance](#maintenance-of-the-local-managed-gateway)
- [Recovery](#recovery-of-the-local-managed-gateway)
- [External gateway](#existing-external-gateway)

## What the local managed gateway needs

| Item | Requirement |
| --- | --- |
| WSL | Exactly version 3.0.5.0, x64, from Microsoft. Setup finds out whether it is missing and helps you to get it. See [Microsoft components](DEPLOYMENT-WINDOWS.md#microsoft-components-that-are-not-in-the-download). |
| Windows feature | Virtual Machine Platform. Setup turns it on after you confirm the change. Windows then needs a restart. |
| Virtualization | The management VM must be able to run a VM itself. If it is a Hyper-V VM, turn this on in its host. |
| Free space | About 6.3 GB on the system drive. |
| Backup | A checkpoint or backup of the management VM before Install, Repair, Uninstall and Restore. |

To turn on nested virtualization, shut down the management VM and run this on its Hyper-V host:

```powershell
Set-VMProcessor -VMName '<management VM>' -ExposeVirtualizationExtensions $true
```

Unattended Setup and Repair do not open Microsoft's installers. Install WSL before you use them.

Setup creates a separate Windows account that owns the Linux system. No one signs in with it. WSL and Virtual Machine Platform stay installed when you remove HyperWatch.

When Setup ends, the gateway is installed and running, and browser RDP is still off.

## Turn on browser RDP

1. Open **Remote Access** as an Admin.
2. Under **Gateway deployment**, choose **Local managed WSL gateway**.
3. Select **Enable browser RDP**. If the checkbox is not available, the line below it says why.
4. Open **Advanced gateway, launch and redirection settings** and decide:
   - whether Operators may connect: **Allow Operator role to connect**. Without it, only Admins can. Readers never can.
   - which [session features](ADMINISTRATION.md#session-features) are allowed. Copy and paste of text is on. Printing, file transfer, sound and microphone are off. Printing and file transfer work only for Admins, whatever you choose.
5. Select **Save remote access policy**.

Then prepare each VM.

## Prepare a VM

Each VM needs one approval by an Admin before anyone can open its desktop. HyperWatch does not trust an address only because a VM reports it.

1. In the VM, turn on Remote Desktop and keep **Network Level Authentication** on. HyperWatch connects to TCP 3389. Another port is not supported. Let the management VM reach that port, and no one else who does not need it.
2. In HyperWatch, open the environment, find the VM and select **Configure RDP target**.
3. Enter the DNS name or IP address, or take one that the VM reported, and select **Approve target**.
4. Select **Read certificate**. The window shows the RDP certificate of the VM with its SHA-256 fingerprint. Compare the fingerprint with the one in the VM. This command in the VM shows the certificate that Remote Desktop really uses. The shorter command in the window takes the first one from the store of Remote Desktop, which is the same in most VMs:

   ```powershell
   $thumbprint = (Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'").SSLCertificateSHA1Hash
   $certificate = Get-ChildItem 'Cert:\LocalMachine\Remote Desktop', 'Cert:\LocalMachine\My' | Where-Object Thumbprint -eq $thumbprint | Select-Object -First 1
   'sha256:' + [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($certificate.RawData)).Replace('-', ':').ToLower()
   ```

5. If both are the same, select **Approve this certificate**.
6. Select **Connect** and sign in to Windows in the new window. HyperWatch never stores that password.

Windows makes a new RDP certificate from time to time, about twice a year for the self-signed one. The VM then shows **RDP certificate not approved** until you approve the new one.

After you save a change in **Connections**, HyperWatch opens desktops of that environment again only after the next successful collection with the new settings. Until then **Connect** fails. Wait for that collection or select **Refresh now**.

To check the whole path once, connect, copy a text in both directions, select **Disconnect** and connect again. A saved setting or a running gateway alone does not prove that a user can open a desktop.

## Maintenance of the local managed gateway

### The first start after Repair

If the services run when you start Repair, Repair removes the gateway and builds a new one from the package. It needs the same free space as an installation. If all three services were stopped before and the gateway is in order, Repair keeps the gateway, leaves the services stopped and says that the gateway still has to be checked. In both cases, check it afterwards:

1. Start the services, if they are stopped:

   ```powershell
   Start-Service HyperWatchHostHelper, HyperWatchCollector, HyperWatchCore
   ```

2. Run the self-test with the gateway check, in a PowerShell window as an administrator who is also a HyperWatch Admin:

   ```powershell
   & 'C:\Program Files\HyperWatch\scripts\Test-HyperWatchInstallation.ps1' -InstallPath 'C:\Program Files\HyperWatch' -ServiceRuntime -VerifyManagedGateway
   ```

   It needs an HTTPS certificate that this server trusts. If Setup created yours, [install it as trusted](DEPLOYMENT-WINDOWS.md#the-https-certificate) first. It reports whether the gateway runs and whether browser RDP is turned on. It works only after **Local managed WSL gateway** was saved on the **Remote Access** page. Before that it stops with `Authenticated HTTPS and Managed gateway readiness were not verified.`

3. Open one remote desktop, sign in and select **Disconnect**.

### Updates of the Linux system

The Linux system does not update itself, and there is no supported way to update single packages in it or to exchange only its image. Do not change it by hand: Repair, Modify and Restore can replace it with the one from the package, and your change would be lost. The packages change only with the version of HyperWatch. `gateway-bundle\dependency-inventory.json` in the package lists the versions that it has.

### Updates of WSL

WSL itself belongs to Windows, and HyperWatch does not stop an update of it. But this version of HyperWatch knows only WSL 3.0.5.0. With any other version, also a newer one, Setup refuses Repair and Modify until 3.0.5.0 is installed again. HyperWatch never changes the version itself. The gateway has not been tested with another version.

So do not run `wsl --update` on the management VM. If Windows Update offers a newer WSL there, do not install it. `wsl --version` shows the installed version. An update of WSL would not change the packages of the Linux system, because those are part of the gateway image.

### Backup and restore

A HyperWatch backup contains the settings of browser RDP, not the Linux system. Restore removes the old gateway and builds a new one from the installed package, when the backup comes from an installation with the local managed gateway. The approvals of targets and certificates come back with the database. See [backup and restore](OPERATIONS.md#back-up).

### Space used by removed gateways

When a gateway is removed or replaced, HyperWatch keeps its files as an archive under `C:\ProgramData\HyperWatch-GatewayArchives`. That happens with each Repair, Modify, Restore and Uninstall, and each archive takes about 2.8 GB. This command lists them with their size:

```powershell
& 'C:\Program Files\HyperWatch\scripts\Manage-HyperWatchGatewayArchives.ps1'
```

To save space without losing the archive, compress one during a maintenance window:

1. Stop the services: `Stop-Service HyperWatchCore, HyperWatchCollector, HyperWatchHostHelper`
2. Run the script again with `-Action CompressCompleted -ArchiveId <ID from the list>`. It uses NTFS compression and checks the files afterwards.
3. Start the services again.

HyperWatch does not use an archive again. It is only evidence of what was removed. HyperWatch never deletes one, also not in an Uninstall that removes all data. If you do not need it, delete its folder yourself after the Repair, Restore or Uninstall has succeeded.

### Limits for file transfer and printing

The gateway limits what sessions can store: 1 GB and 10,000 files and folders for each session, and 4 GB for all together. See [session features](ADMINISTRATION.md#session-features). It empties the folder of a session about a minute after the session ends.

## Recovery of the local managed gateway

HyperWatch deletes only what its own records prove that it created. If something was changed or is missing, it stops and leaves it alone. Never delete the gateway account, its folder under `C:\ProgramData\HyperWatch-GatewayData` or HyperWatch records by hand, and do not run `wsl --unregister`. That makes a repair harder.

In most cases the way out is the same: **run Repair from the package of the installed version.** Repair removes an unfinished gateway and builds it again. Your data stays. **Uninstall** and a **Restore** remove an unfinished gateway too. If the same action stops again with the same code, look it up in [gateway codes](TROUBLESHOOTING.md#gateway-codes).

HyperWatch Core never removes a gateway by itself. It does that only while Setup or a Restore runs and asks for it.

### Keep an interrupted installation as evidence

`GW_SETUP_GATEWAY_RECONCILIATION_REQUIRED` means that Setup had copied the new gateway but could not start it. **Repair** deletes that copy and builds the gateway again. If you want to keep the interrupted state for an analysis, run this first, from the extracted package in an elevated PowerShell window:

```powershell
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File '.\scripts\Repair-HyperWatchGatewayPublication.ps1'
```

It stops Core, moves the interrupted copy to `C:\ProgramData\HyperWatch-Setup\gateway-publication-history` and puts back the earlier configuration. It does not install a gateway. If it is interrupted itself, run it again with `-Resume`. With other folders than the defaults, add `-InstallPath`, `-DataPath` and `-SetupStateRoot`. The archive can contain private settings, so keep it private. Then run **Repair**.

## Existing external gateway

This path was not tested for 1.3.9. Before you use it for real work, check each point under [what to check](#what-to-check) yourself.

### Who does what

| HyperWatch does | You do |
| --- | --- |
| Keeps the HTTPS address of the gateway | Install, update and secure the Linux server, Guacamole and `guacd` |
| Checks the certificate and the shared key | Provide a trusted HTTPS certificate and renew it |
| Issues a short-lived, encrypted launch token for one approved VM | Limit and clean up storage for file transfer and printing |
| Records who opened which VM and when | End sessions, for example when someone loses access |

HyperWatch does not install anything on that server, does not sign in to it and does not remove it. It can also not pause or close its sessions.

Your gateway needs the Guacamole web application, its **JSON authentication** extension and `guacd`, in versions that fit together. The local gateway of this release uses Guacamole 1.6.0. Keep `guacd` (TCP 4822) reachable only for the web application, because it does not check who connects. Apache describes the [architecture](https://guacamole.apache.org/doc/gug/guacamole-architecture.html) and [JSON authentication](https://guacamole.apache.org/doc/gug/json-auth.html).

### Pair the gateway

Both sides need the same secret key: 128 bits, written as 32 hexadecimal characters. Use a new random key for this purpose only.

1. In Setup, choose **Existing external Guacamole gateway (unqualified)** and enter the **External gateway HTTPS endpoint**, including the path of the web application, for example `https://guacamole.example.com/guacamole/`.
2. Set the key as `json-secret-key` in the JSON authentication extension of your gateway.
3. On the management VM, stop Core and edit the protected settings file **in place**, so that it keeps its permissions:

   ```powershell
   Stop-Service HyperWatchCore
   notepad 'C:\Program Files\HyperWatch\config\hyperwatch.env.ps1'
   ```

   Add or change this one line. The file accepts only plain values, no commands:

   ```powershell
   $env:HYPERWATCH_GUACAMOLE_JSON_SECRET = '<32 hexadecimal characters>'
   ```

   Then run `Start-Service HyperWatchCore`.

4. In **Remote Access**, select **Use selected endpoint** and select **Save remote access policy** with **Enable browser RDP** still cleared.
5. Select **Check saved gateway**. HyperWatch checks the certificate and proves with a test token that both keys match. This does not open a desktop.
6. Select **Enable browser RDP** and save again. The check counts for five minutes. If it is older, repeat it.
7. [Prepare a VM](#prepare-a-vm) and open its desktop.

A connection needs a successful check that is less than five minutes old. If a VM shows **Gateway not configured or not ready**, an Admin selects **Check saved gateway** again.

The key is readable text in that file, and a HyperWatch backup contains the file. Protect both. Never put the key in a chat, a ticket, a screenshot or a script.

### Change the key

1. Clear **Enable browser RDP** and save. New connections stop. Open sessions go on until you end them on the gateway.
2. Change the key on both sides and restart Core and the web application.
3. Check the saved gateway, turn browser RDP on again and open one desktop.

After a restore on a new server, the key of that server counts, not the one in the backup. See [rebuild on a new server](OPERATIONS.md#rebuild-on-a-new-server).

### File transfer and printing with an external gateway

HyperWatch asks `guacd` to use the folder `/var/lib/hyperwatch-gateway/transfer/<session>` and to create it. The parent folder must exist, and the account that runs `guacd` must be able to write to it. Printing also needs Ghostscript on that server.

HyperWatch does not limit or clean up this folder on an external gateway. Put it on a file system of its own with a fixed size, and delete old folders yourself.

### What to check

- The certificate is trusted by the browsers **and** by the management VM. A browser that opens the page does not prove the second.
- A wrong key, an untrusted certificate and a stopped gateway each lead to an error and not to a desktop.
- An Operator without permission and a Reader cannot connect.
- A real desktop opens, stays open, and ends with **Disconnect**.
- You know how to end a session on the gateway when someone loses access.
- `guacd` is not reachable from other computers.
