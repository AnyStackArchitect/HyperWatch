<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Supported scope

What HyperWatch 1.3.9 is made for, what was tested, and what was not.

## Where it runs

| | Supported |
| --- | --- |
| Management server | A dedicated VM with Windows Server 2025 with Desktop Experience, x64 |
| Not allowed on this server | The roles Hyper-V, Failover Clustering and Active Directory Domain Services. Setup refuses them. |
| What it monitors | Standalone Hyper-V hosts and failover clusters. Tested with hosts that run Windows Server 2025 |
| Browser | A current Microsoft Edge or Google Chrome |
| Gateway for browser RDP | None, or the local managed gateway in WSL 2 |

HyperWatch is one Windows package for every installation. You choose in Setup what to monitor and whether to use browser RDP.

## What was tested

HyperWatch 1.3.9 was tested on Windows Server 2025. The release page says which build each test used. The tests covered:

- Setup on a clean system, Repair, Uninstall with and without deleting the data, and each of these after an interruption
- all pages of Setup at 100%, 125% and 150% display scaling, with every control reached by the Tab key
- the update from 1.3.7 with backup, uninstall, installation and restore
- a restart of the services and of the server
- monitoring of a standalone Hyper-V host over HTTPS with a stored credential
- monitoring of a failover cluster with **three** nodes and 25 VMs, with a gMSA
- monitoring of a failover cluster with one node and no VMs in a test domain, with a gMSA
- browser RDP through the local managed gateway to a VM with Windows Server 2025, in Microsoft Edge: sign-in, text in both directions, menus inside the VM, disconnect and reconnect

The pages of HyperWatch were tested in Edge and Chrome. The [release page](https://github.com/AnyStackArchitect/HyperWatch/releases/tag/v1.3.9) has the results of the automatic tests with the numbers of passed, failed and skipped tests.

## What was not tested

These can work, but nobody has proven it for this release:

- **Clusters with more than three nodes or more than 25 VMs.** HyperWatch has the functions for them, but its limits were not stress-tested.
- **Hosts with another version than Windows Server 2025.** HyperWatch does not refuse them. One of the made-up hosts in the [screenshots](SCREENSHOTS.md) has Windows Server 2022. That is only sample data.
- **An external Guacamole gateway.** Setup calls this choice "unqualified".
- **VMs with another system than Windows Server 2025** in browser RDP, including Linux with xrdp
- **Firefox and Safari** with a real remote desktop
- **Updates** from versions before 1.3.7, and updates of an installation with a cluster or an external gateway
- **A management server in another environment than ours.** Test your own domain, trusts, certificates and group policies.
- **Setup at display scalings above 150%**

## What can fail

- Text that you paste can be the wrong one if a program in the VM is very slow. See [what the window cannot know](CLIPBOARD-RULES.md#what-the-window-cannot-know).
- Microsoft Defender or another program can block a file, because the package is new and [not signed](RELEASE-VERIFICATION.md#what-this-proves).
- A very busy management server can exceed the time limits of the local gateway. Setup then says so, and [Repair](GATEWAY-SETUP.md) builds the gateway again.

## Support

HyperWatch is free. Help is best effort, without guaranteed response times. See [support](../SUPPORT.md) and the [security policy](../SECURITY.md).

HyperWatch is licensed under [AGPL-3.0-only](../LICENSE) with one [attribution term](../NOTICE.md). Other components keep [their own licenses](COMPONENT-DISTRIBUTION.md).
