<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Architecture

HyperWatch answers these questions about Hyper-V: What is unhealthy? What is filling up? What is under pressure? What changed? What happens if a node fails?

It does not replace Failover Cluster Manager, Hyper-V Manager, Windows Admin Center or System Center. It does not create, move or patch anything.

[![The admin browser reaches IIS over HTTPS on a Windows Server 2025 management VM. Core uses the Host Helper for local tasks and the Collector to query Hyper-V hosts and failover clusters.](images/hyperwatch-architecture.png)](images/hyperwatch-architecture.png)

The arrows show who sends a request to whom. The figure shows monitoring only. For browser RDP, see its [own page](MANAGED-RDP-ARCHITECTURE.md).

## Parts

| Part | Runs as | Task |
| --- | --- | --- |
| IIS site | Application pool | HTTPS and Windows Authentication. A small module of HyperWatch passes the signed identity and role on. |
| HyperWatch Core | Local Service | Web application, database, health, alerts, email. Listens only on the server itself. |
| HyperWatch Collector | The account that you choose | Reads hosts and clusters. Keeps the stored credentials of standalone hosts. |
| HyperWatch Host Helper | Local System | A few fixed tasks: change the account of the Collector, change the members of the three HyperWatch groups, start and stop the local gateway. |
| Database | | One SQLite file on the management VM. There is no database server. |

HyperWatch installs nothing on your Hyper-V hosts.

## Sign-in and roles

The people who use HyperWatch and the account that reads the hosts are separate.

1. The browser connects to IIS over HTTPS. IIS signs the user in with Windows Authentication.
2. IIS removes every identity header that the browser may have sent.
3. The HyperWatch module in IIS compares the Windows sign-in with the current members of the three HyperWatch groups. For a domain user it also asks the domain. It then writes the user, the SID and the role into a header and signs it with a key that only IIS and Core know.
4. Core accepts this header only from the server itself, only with a valid signature, only for a short time and only once.
5. Core checks the role for every request.

A user in several groups gets the highest role. See [roles](ADMINISTRATION.md#roles) and [when a change of access takes effect](ADMINISTRATION.md#when-a-change-of-access-takes-effect).

## Collection

The Collector asks each environment at its polling interval. It uses the PowerShell modules for Failover Clustering and Hyper-V, CIM, PowerShell remoting and performance counters. It only reads.

- **Clusters** are read with the account of the Collector, over Kerberos. HyperWatch finds the nodes by itself and proves the identity of each node in Active Directory before it signs in to it.
- **Standalone hosts** are read with the account of the Collector or with a stored credential. A stored credential is used only over HTTPS with a trusted certificate. In a domain, the account of the Collector prefers HTTPS and can use Kerberos over HTTP, which encrypts the messages.

A standalone host is recognized by its hardware ID. That is how a host can join a cluster and [keep its history](ADMINISTRATION.md#hyper-v-environment-connections).

A failed poll does not replace the last good one. A value that could not be read stays unknown in the database, in the health score, in the history and in emails. It never becomes zero.

## Health, capacity and forecast

These are fixed calculations. The same data always gives the same result. [Monitoring](MONITORING.md) explains them:

- [Health score](MONITORING.md#health-score)
- [Failure capacity](MONITORING.md#failure-capacity)
- [Storage forecast](MONITORING.md#storage-forecast)

## Email

HyperWatch puts each email into a queue in the database before it sends it. After an error or a restart, it goes on with the queue, in order and with growing pauses.

## In the source

| File | Task |
| --- | --- |
| `src/server.mjs`, `src/routes.mjs` | The local web server and its functions |
| `src/auth.mjs` | Checks the signed identity and the role |
| `iis/HyperWatch.WindowsAuthBridge.cs` | The module in IIS |
| `src/runtime.mjs` | Polling, alerts, email and recurring tasks |
| `collector/Get-HyperWatchSnapshot.ps1` | Reads hosts and clusters |
| `src/health.mjs`, `src/thresholds.mjs` | Health score, alerts, failure capacity |
| `src/trends.mjs`, `src/trend-calculations.mjs` | Growth and forecast |
| `src/history.mjs`, `src/telemetry-budget.mjs` | History and its limits |
| `services/` | The three Windows services |
| `installer/`, `scripts/` | Setup, backup, restore and the build |
| `public/` | The pages in the browser. They use no npm packages. |

[Building](BUILDING.md) explains how to build and test HyperWatch.
