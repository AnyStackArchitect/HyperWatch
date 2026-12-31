<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Changelog

## 1.3.9

The first public release of HyperWatch. Earlier versions were not published here. If you already use version 1.3.7, read [If you come from 1.3.7](#if-you-come-from-137) before you do anything.

### Monitoring

- Standalone Hyper-V hosts and failover clusters in one page, read from the management server. Nothing is installed on the hosts.
- A [health score](docs/MONITORING.md#health-score) with fixed rules. Missing or old data is shown as unknown or stale, never as healthy.
- [Failure capacity](docs/MONITORING.md#failure-capacity) for one, two and three failed nodes, and a [forecast](docs/MONITORING.md#storage-forecast) for each Cluster Shared Volume.
- Up to 30 days of [history](docs/MONITORING.md#history), at most 2 GiB for each environment.
- [Alerts](docs/MONITORING.md#alerts) with limits for everything, for one environment or for one resource, email, and [maintenance windows](docs/MONITORING.md#maintenance).

### Access

- Windows Authentication through IIS and three roles: Reader, Operator and Admin. The server checks membership and the state of the account [with every request](docs/ADMINISTRATION.md#when-a-change-of-access-takes-effect).
- A gMSA or a service account for collection, or a credential for one standalone host over WinRM with HTTPS.

### Browser RDP

- Optional and off by default, through a Linux gateway that Setup installs in WSL 2, or through your own Guacamole server. The latter was not tested for this release.
- Each VM needs an approved address and certificate. Operators can connect only if the policy allows it.
- [Copy and paste](docs/ADMINISTRATION.md#copy-and-paste) of text in both directions, and optional file transfer, printing to PDF, sound and microphone. File transfer and printing are only for Admins and have [limits](docs/ADMINISTRATION.md#session-features).
- A window that does not answer is [paused and then closed](docs/ADMINISTRATION.md#a-window-that-does-not-answer). Sessions end after 8 hours.

### Installation

- One package for all choices, with a graphical and an [unattended](docs/DEPLOYMENT-WINDOWS.md#unattended-production-setup) Setup for Install, Modify, Repair and Uninstall. Repair and Uninstall go on after they were interrupted.
- Backup and restore with checks before anything is replaced.
- Node.js 24.24.0 and ws 8.23.4 are in the package.
- The license is AGPL-3.0-only with an [attribution term](NOTICE.md).

### Known limits

- The package is [not signed](docs/RELEASE-VERIFICATION.md#what-this-proves).
- Setup does not update an installed version in place.
- RDP does not say when a program has finished a paste, or when a copy was started. In rare cases, a very slow program inserts a later text, or a slow copy replaces a newer text, without a message. See [what the window cannot know](docs/CLIPBOARD-RULES.md#what-the-window-cannot-know).
- Only text is copied between your computer and the remote desktop, not pictures or files.
- Some things were [not tested](docs/PUBLIC-DISTRIBUTION.md#what-was-not-tested), among them clusters with more than three nodes or more than 25 VMs.

### If you come from 1.3.7

Version 1.3.8 was not released. This list has what you will notice.

**Before the update**

- **Back up, uninstall, install, restore.** Follow [update from an earlier version](docs/DEPLOYMENT-WINDOWS.md#update-from-an-earlier-version).
- **History over 2 GiB is removed.** For each environment, only 2 GiB of history stay after the update. The complete history then exists only in your backup of 1.3.7.
- **Uninstall of 1.3.7 removes more than the program.** It also removes the three HyperWatch groups and the certificate that Setup created. Write down the members of the groups, your choices in Setup and your own settings in `config\hyperwatch.env.ps1`.
- **The license changed.** Version 1.3.7 and earlier stay under the MIT License. 1.3.9 is AGPL-3.0-only.

**Monitoring and access**

- **Standalone hosts with a stored credential need HTTPS.** A host that was read over HTTP stops updating until [WinRM over HTTPS](docs/DEPLOYMENT-WINDOWS.md#winrm-over-https-for-hosts-with-a-stored-credential) works with a trusted certificate.
- **Email through an internal relay needs an approval on the server.** Without `HYPERWATCH_SMTP_ALLOWLIST`, email goes only to public relays on ports 25, 465, 587 and 2525. See [alerting and SMTP](docs/DEPLOYMENT-WINDOWS.md#alerting-and-smtp).
- **Without an answer from the domain, domain users can only read.** Admins and Operators with a domain account work as Reader until a domain controller answers. Keep a local account in **HyperWatch Administrators**.
- **Removed access works at once.** A user who is removed from a group or disabled loses access within seconds, also with an open browser.
- **Incomplete data gives an unknown health score.** 1.3.7 could still show a number.
- **No domain controller.** Setup refuses to install on one. Uninstall still works there.

**Browser RDP**

- **Each VM needs an approval.** An Admin approves the address and the certificate once in **Configure RDP target**. Until then, **Connect** is not available. An approval that is already in your backup comes back with it. The address that a VM reports is only a suggestion.
- **File transfer and printing are only for Admins.** Operators no longer get them, even if the policy allows them.
- **A paste with the mouse can insert an older text.** Right-click and **Paste** in the remote desktop inserts what is on the clipboard there, not what you just copied on your computer. There is no message. Press Ctrl+V, or select **Send copied text** first.
- **A new text can wait.** After a Ctrl+V, a different text goes to the remote desktop at the earliest three seconds later, and up to six seconds after several quick ones. If the window knows that it cannot deliver the right text, it pastes nothing and says why.
- **A window that does not answer is paused** after about 9 seconds, and its session closes after 30 seconds. If the user's account is disabled, deleted or removed from its group in that time, the paused session can stay connected until the 30 seconds are over. It shows no picture and takes no input.
- **Sessions end after 8 hours** instead of 30 minutes.
