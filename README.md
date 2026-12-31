<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

[![HyperWatch — monitoring for Microsoft Hyper-V.](docs/images/hyperwatch-banner.png)](docs/images/hyperwatch-banner.png)

Health, capacity, history and alerts for your Hyper-V hosts and failover clusters, in one web page on your own server. Nothing is installed on the hosts.

**[Download](https://github.com/AnyStackArchitect/HyperWatch/releases/tag/v1.3.9)** · **[Verify](docs/RELEASE-VERIFICATION.md)** · **[Install](docs/DEPLOYMENT-WINDOWS.md)** · **[Documentation](docs/README.md)**

# HyperWatch 1.3.9

[![The HyperWatch dashboard with three environments, their health scores and the active alerts](docs/screenshots/dashboard.png)](docs/screenshots/dashboard.png)

*The dashboard with made-up data. [More screenshots](docs/SCREENSHOTS.md)*

## What it does

- **Health.** A score from 0 to 100 for each host and cluster, with the reasons. What cannot be read is shown as unknown, never as healthy.
- **Capacity.** Processor, memory and storage, when a volume will be full, and whether your VMs still fit if a node fails.
- **Alerts.** Limits that you can change for everything or for one host, volume or VM. Email with maintenance windows, so that planned work does not wake anyone.
- **History.** Up to 30 days of values, VM moves, checkpoints, updates and failures.
- **Browser RDP, if you want it.** Admins and Operators open the desktop of an approved VM in the browser. It is off until you turn it on.

HyperWatch reads and shows. It does not create, move or patch VMs, does not change clusters, and does not run commands of your choice on your hosts. It runs only its own fixed queries there.

## How it works

[![The admin browser reaches IIS over HTTPS on a Windows Server 2025 management VM. Core uses the Host Helper for local tasks and the Collector to query Hyper-V hosts and failover clusters.](docs/images/hyperwatch-architecture.png)](docs/images/hyperwatch-architecture.png)

The arrows show who sends a request to whom. You sign in to IIS with your Windows account. A separate account, which you choose, reads the hosts. The figure shows monitoring only. Browser RDP has its [own path](docs/MANAGED-RDP-ARCHITECTURE.md). [Architecture](docs/ARCHITECTURE.md) explains the parts.

## What you need

- **A VM only for HyperWatch,** with Windows Server 2025 with Desktop Experience. Setup refuses a server with the Hyper-V, Failover Clustering or domain controller role.
- **An HTTPS certificate** for its name. Setup can create one for a test.
- **An account that may read your hosts,** best a gMSA. It does not need to be a Domain Admin. See [permissions](docs/LEAST-PRIVILEGE-COLLECTION.md).
- **Microsoft's URL Rewrite and Application Request Routing.** Setup gets them from Microsoft or takes files that you have downloaded.
- **For the local gateway of browser RDP:** WSL 2, nested virtualization and more disk space.

The [deployment guide](docs/DEPLOYMENT-WINDOWS.md#prerequisites) has the exact list.

## Choose in Setup

There is one download for all of these. You can change your choice later.

| Choice | You get |
| --- | --- |
| **Core only (no gateway changes)** | Monitoring, history, alerts and administration. Start with this one if you are not sure. |
| **Local managed WSL gateway** | The same, and browser RDP through a Linux gateway that Setup installs on the management VM |
| **Existing external Guacamole gateway (unqualified)** | The same, and browser RDP through a Guacamole server that you run yourself. This was not tested for 1.3.9. |

## Quick start

**You have version 1.3.7?** Setup does not update it in place. History is now limited to 2 GiB for each environment, so back up first and follow [these steps](docs/DEPLOYMENT-WINDOWS.md#update-from-an-earlier-version).

1. Download `HyperWatch-1.3.9-windows.zip`, `HyperWatch-1.3.9-windows.release.json` and `SHA256SUMS.txt` from the [release](https://github.com/AnyStackArchitect/HyperWatch/releases/tag/v1.3.9).
2. [Check the SHA-256](docs/RELEASE-VERIFICATION.md#quick-check). The package is not signed.
3. Extract the ZIP into a new folder on the management VM and run `HyperWatch-Setup.exe`.
4. Open the address that Setup shows, and sign in with your Windows account.
5. In **Connections**, set the collection account and add your first host or cluster. **Test access** shows whether all rights are there.

## Limits you should know

- **Not signed.** Windows shows an unknown publisher. The SHA-256 proves that the file is unchanged, not who published it.
- **Clusters were tested with up to three nodes and 25 VMs.** Larger clusters should work, but were not tested. See [what was tested](docs/PUBLIC-DISTRIBUTION.md#what-was-tested).
- **History:** 30 days, and at most 2 GiB for each environment. Then samples are thinned out, older ones first.
- **Copy and paste in browser RDP** is for text only. If a program in the VM is very slow, a paste can insert the wrong text. The [rules](docs/CLIPBOARD-RULES.md#what-the-window-cannot-know) list the known cases.
- **Setup was tested at 100%, 125% and 150% display scaling.** At all three, every control can be reached, but some pages need scrolling. At 150%, one checkbox on **Web Access** loses its last word, "manually".
- **No update in place** and no high availability. HyperWatch is one server with one database. Back it up.

The [roadmap](https://github.com/AnyStackArchitect/HyperWatch/blob/main/ROADMAP.md) shows what is planned for the next version.

## Security

Browsers reach HyperWatch only through IIS, with HTTPS and Windows Authentication. The server checks the role of the user, Reader, Operator or Admin, for every request. The [security model](docs/THREAT-MODEL.md) says how HyperWatch protects itself and what remains your task.

Report security problems confidentially to **contact@anystackarchitect.com**, not in an issue. See the [security policy](SECURITY.md).

## Help

Start with [troubleshooting](docs/TROUBLESHOOTING.md). For questions and bugs, use the [issues](https://github.com/AnyStackArchitect/HyperWatch/issues), without names, addresses or passwords. [Support](SUPPORT.md) is best effort.

## Build it yourself

HyperWatch is written in JavaScript, PowerShell and C#, and needs no `npm install`: the one package it uses, `ws`, is part of the source. [Build and test](docs/BUILDING.md) has all steps, also for the Linux gateway. Changes are welcome, see [contributing](https://github.com/AnyStackArchitect/HyperWatch/blob/v1.3.9/CONTRIBUTING.md).

## License

HyperWatch was originally created by **Eric Black** / AnyStackArchitect. Copyright (c) 2026 Eric Black.

It is free software under the [GNU Affero General Public License, version 3 only](LICENSE) (AGPL-3.0-only). If you give it to others, or let them use your changed version over a network, you have to offer them its source. [NOTICE.md](NOTICE.md) adds one term: a changed version must say that it is based on HyperWatch by Eric Black.

The components of others keep [their own licenses](docs/COMPONENT-DISTRIBUTION.md), and their [source](docs/CORRESPONDING-SOURCE.md) is part of the release.

Microsoft, Windows and Hyper-V are trademarks of Microsoft. HyperWatch is not a Microsoft product.
