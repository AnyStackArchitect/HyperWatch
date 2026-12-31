<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Security model

This page says what HyperWatch protects, how, and what remains your task. To report a security problem, see the [security policy](../SECURITY.md).

## In short

- HyperWatch only reads your hosts. It runs only its own fixed queries there. It has no function to change them or to run commands of a user's choice.
- Browsers reach it only through IIS, with HTTPS and Windows Authentication.
- The server checks the role for every request.
- The account that reads the hosts is separate from the users and from the web application.
- Browser RDP is off until you turn it on, and is separate from monitoring.
- What HyperWatch cannot read is shown as unknown, never as healthy.

**The management VM is the point to protect.** An administrator of this server, or of the Hyper-V host that it runs on, can read and change everything in HyperWatch, including the stored credentials.

## What is protected

| What | How |
| --- | --- |
| Stored credentials of hosts | Encrypted. Only the Collector uses them. The browser never gets them back. |
| Password for email, key for the gateway | Encrypted or in protected files. Never shown in the browser. |
| The account of the Collector | Windows keeps it. HyperWatch does not store the password of a service account. |
| Program, settings, data, logs and backups | Folder permissions for the system, the administrators and the HyperWatch services |
| The package | A list of SHA-256 checksums in the package, bound to Setup. Setup checks it before it changes anything. |
| Backups | A list of checksums and a check of the database. A backup also contains the encryption key, so protect it like a password. |

## Borders

### Browser and IIS

Without a sign-in, IIS shows only the sign-in page and its images. The application under `/app/` needs Windows Authentication.

### IIS and HyperWatch Core

Core listens only on the server itself. It accepts an identity only with a valid, fresh signature that was not used before. Do not make its port reachable from the network.

### Users and roles

With every request, HyperWatch compares the Windows sign-in with the current members of its groups. For domain users it also asks the domain. These checks can only take access away. If the domain does not answer, a domain user can only read. See [when a change of access takes effect](ADMINISTRATION.md#when-a-change-of-access-takes-effect).

### Host Helper

Host Helper runs as Local System, because a few tasks need it. Only the HyperWatch services can talk to it, over a protected channel on the server. It knows a fixed list of tasks and does not run commands for others.

### HyperWatch and your hosts

Give the collection account [only what it needs](LEAST-PRIVILEGE-COLLECTION.md). It is not a Domain Admin. Stored credentials go only over HTTPS with a trusted certificate. HyperWatch does not use CredSSP.

### Email

HyperWatch sends only to public relays on the usual ports, or to the relays that an administrator of the server has [approved](DEPLOYMENT-WINDOWS.md#alerting-and-smtp). An Admin in the browser cannot make it connect to other internal addresses.

### Browser RDP

Browser RDP moves data between a VM and a user's computer. Turn on only what you need.

- HyperWatch connects only to an address and a certificate that an Admin has approved for this VM. Network Level Authentication is required.
- It does not store passwords, key presses, the picture, clipboard text, files or print jobs.
- Clipboard text is allowed in both directions by default. Printing, the transfer drive, audio and microphone are off. Printing and the drive are only for Admins.
- A text of your computer goes to the VM only when you press Ctrl+V there or select **Send copied text**. After that, every program in the same Windows session can read it, as on any Windows computer.
- If **Clipboard copy** is off, the window still learns that something was copied in the VM, but not what.
- With the local managed gateway, HyperWatch closes a session within seconds when the policy, the approval or the access of the user changes. If the window does not answer at that moment, the session is paused, and the connection to the VM can stay open for up to 30 seconds. Nothing passes through it in that time.
- The local managed gateway [limits the storage](MANAGED-RDP-ARCHITECTURE.md#session-data-and-storage) that a VM can fill. An external gateway does none of this. Its owner is responsible for it.

Allow TCP 3389 of your VMs only from the gateway.

## Threats and answers

| Threat | Answer |
| --- | --- |
| Someone pretends to be another user | Windows Authentication, removed headers, a signed identity that can be used once |
| A user calls functions that the page does not show | The server checks the role for each function. A new function without a rule is for Admins only. |
| Someone who left still has a browser open | Membership and the state of the account are checked with every request |
| The collection account is misused | An account of its own, only reading rights, a test for each permission |
| Host Helper is misused | A fixed list of tasks, checked callers, limits for size and time |
| A changed package | [Published SHA-256 values](RELEASE-VERIFICATION.md), a checksum for each file |
| A changed or incomplete backup | Checked before anything is stopped or replaced |
| Old or missing data looks healthy | It is marked as stale or unknown, and an alert stays open until its end is proven |
| A changed component | Nothing is installed with npm. All components are [pinned](SUPPLY-CHAIN.md) by version and SHA-256. |

## What remains open

- **The package is not signed.** Windows cannot show who published it. The SHA-256 values prove that you have the published file, but they come from the same place as the file. See [release verification](RELEASE-VERIFICATION.md).
- **The local gateway contains Linux components that do not update by themselves.** They change only with a new version of HyperWatch.
- **Your environment decides the rest:** Kerberos names, trusts between domains, the rights of the collection account, certificates, TLS settings, firewalls, and the updates of Windows. Test these with your own servers.

## Your tasks

- Keep Windows on the management VM up to date, and restrict who can sign in to it.
- Use a certificate that your browsers trust.
- Limit TCP 443 of the management VM to the people who need it, and TCP 3389 of the VMs to the gateway.
- Protect backups, and keep a copy on another machine.
- Remove people who leave from the groups.
