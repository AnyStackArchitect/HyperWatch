<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Monitor hosts and clusters

This page explains what HyperWatch shows and how to read it. To add hosts and change settings, see [administration](ADMINISTRATION.md). The [gallery](SCREENSHOTS.md) shows the pages.

- [The dashboard](#the-dashboard)
- [Current, delayed, stale and unknown](#current-delayed-stale-and-unknown)
- [Health score](#health-score)
- [Clusters](#clusters)
- [Standalone hosts](#standalone-hosts)
- [Failure capacity](#failure-capacity)
- [Storage forecast](#storage-forecast)
- [Alerts](#alerts)
- [History](#history)
- [Maintenance](#maintenance)

## The dashboard

**Overview** shows all environments. An environment is one failover cluster or one standalone Hyper-V host.

| Part | What it tells you |
| --- | --- |
| The tiles at the top | How many environments, hosts and VMs there are, and how many alerts are active |
| **Hyper-V Environments** | One card for each environment with its health score and the time of the last successful poll. Select it to open the environment. |
| **Active Alerts** | What needs attention now |

HyperWatch reads each environment at its polling interval. You choose 30 seconds, 1 minute or 5 minutes when you add it, and can later set any value from 30 to 3,600 seconds in **Connections**. An Operator or Admin can select **Refresh now** to read at once.

## Current, delayed, stale and unknown

HyperWatch shows when a value is old or missing.

| Shown | Meaning |
| --- | --- |
| A time such as "2 min ago" | The last successful poll. |
| **Delayed** | No successful poll for twice the polling interval, at least 2 minutes. |
| **Stale** | No successful poll for five times the interval, at least 5 minutes. The values are old. |
| **Last attempt failed** | The last poll did not work. The values before it stay visible. |
| **Unknown** or "—" | The value could not be read. It is not zero and not healthy. |

An alert that can no longer be checked stays open and is marked **Unverified: recovery not confirmed**. A missing value never closes an alert.

## Health score

The **Hyper-V Health Score** goes from 0 to 100. It starts with full points in each part and loses points for each active alert:

| Part | Cluster | Standalone host | Points for a critical alert | Points for a warning |
| --- | ---: | ---: | ---: | ---: |
| Storage | 30 | 25 | 8 | 4 |
| Compute | 30 | 45 | 7 for a cluster, 12 for a host | 3 for a cluster, 5 for a host |
| Resiliency | 25 | Does not apply | 10 | 5 |
| Operations | 15 | 30 | 3 for a cluster, 5 for a host | 2 for a cluster, 3 for a host |

A part cannot go below zero. The same alerts always give the same score.

The score is **Unknown** when required data is missing, for example the memory of a host, the checkpoints of a VM, the quorum or the state of Cluster-Aware Updating. That stays so if you turn off the alerts for missing data. A cluster with the Cluster-Aware Updating role needs the Cluster-Aware Updating tools on the management VM, which Setup installs.

## Clusters

A cluster page shows:

- **Current State**: nodes that are up, quorum, volumes with redirected I/O and stale checkpoints
- **Failure Capacity**: see [below](#failure-capacity)
- **Cluster-Aware Updating**: the last run, its result, and whether all nodes have the same Windows build. HyperWatch only reads this. It does not start updates.
- **Workload Placement**: running VMs, memory and processor load for each node. HyperWatch does not move VMs and does not recommend a move.
- **Cluster Shared Volumes**: use, growth, latency, IOPS and the [forecast](#storage-forecast)
- **Hosts**: processor, free memory, network, Windows build and pending restart
- **Virtual Machines**: owner, state, load, memory, disks, checkpoints, observed moves, and whether [browser RDP](ADMINISTRATION.md#browser-rdp) is ready

**Only VMs that are a role of the cluster are shown.** A VM that runs on a node without being highly available does not appear in HyperWatch, and it has no alerts and no browser RDP.

A VM that moves between two polls and back is not seen, so the number of moves is a lower limit.

A cluster with one node and no VMs was tested in a real environment. Clusters with more nodes or with VMs were not. See [supported scope](PUBLIC-DISTRIBUTION.md#what-was-not-tested).

## Standalone hosts

A standalone host has no quorum, no Cluster Shared Volumes and no other nodes. HyperWatch does not show these parts and does not take points off for them. You see the host with its processor, memory, network, build and pending restart, and its VMs with checkpoints, virtual disks and guest addresses.

HyperWatch shows the size of the virtual disks. It does not measure how full the volume is that they are on.

## Failure capacity

For a cluster, HyperWatch calculates whether the running VMs would still fit if one, two or three nodes failed (N+1, N+2, N+3).

- **Memory:** for each running VM the larger one of assigned and startup memory, compared with the memory of the nodes that are left.
- **Processor:** the current load, compared with the logical processors that are left. All logical processors count the same.
- HyperWatch assumes that the **largest** nodes fail.
- Both must fit. If one of them cannot be calculated, the result is unknown.

This is a planning aid. It does not count the memory of VMs that are not a role of the cluster. It does not know affinity rules, reserved memory, priorities or load that comes later, and it does not promise that every VM starts.

With the default policy, HyperWatch reports a critical alert if one node could not be replaced, and a warning if two could not.

## Storage forecast

For each Cluster Shared Volume, HyperWatch estimates when it will be full:

- It needs at least 5 samples over at least one day.
- It uses the median of all slopes between the samples (Theil-Sen), so that a single jump does not decide the result. It uses at most 129 samples, spread evenly.
- **High** confidence needs at least 8 samples over 3 days that mostly point up. **Medium** needs a trend that points up in about two thirds of all pairs. With **low** or **insufficient** confidence there is no date.

The default policy warns 30 days before and reports a critical alert 14 days before the volume is full. The forecast continues what happened so far. It knows nothing about a large copy that you plan for tomorrow.

## Alerts

These are the conditions and the default limits. An Admin can change the limits for everything, for one environment or for one host, volume or VM, and can turn most conditions off. See [alert policy](ADMINISTRATION.md#alert-policy).

| Condition | Warning | Critical | Clusters | Standalone |
| --- | --- | --- | --- | --- |
| Volume use | 80% | 90% | Yes | |
| Volume projected full | 30 days | 14 days | Yes | |
| Volume latency | 15 ms | 25 ms | Yes | |
| Volume with redirected I/O | | Yes | Yes | |
| Host processor | 80% | 90% | Yes | Yes |
| Host free memory | 15% | 8% | Yes | Yes |
| Host not available | Paused | Down | Yes | Down only |
| Pending restart of a host | Yes | | Yes | Yes |
| Oldest checkpoint of a VM | 7 days | | Yes | Yes |
| Moves of a VM in 24 hours | 4 | | Yes | |
| Last successful Cluster-Aware Updating run | 30 days | 45 days | Yes | |
| No successful Cluster-Aware Updating run in the last 60 days | | Yes | Yes | |
| Last Cluster-Aware Updating run | Partly successful | Failed | Yes | |
| Self-updating of the cluster turned off | Yes | | Yes | |
| Different Windows builds on the nodes | Yes | | Yes | |
| Cluster group | Partly online | Failed | Yes | |
| Cluster resource | Not online in an online group | Failed | Yes | |
| Failure capacity | 2 nodes, or not known | 1 node | Yes | |
| Failed polls in a row | | 1 | Yes | Yes |
| Missing data | Yes | | Yes | Yes |

These conditions have no switch and are always reported: a volume with redirected I/O, a host that is not available, a pending restart, and the state of cluster groups and resources. A [maintenance window](#maintenance) holds back their emails.

What you can do with an alert, in **History** under **Alert history**:

- **Acknowledge** tells others that someone takes care of it. The alert stays active until its cause is gone.
- **Add note** records what you found.

An alert ends by itself when HyperWatch reads that the cause is gone. You cannot close it by hand.

[Email](ADMINISTRATION.md#notification-policy-and-smtp) sends new alerts, escalations and resolved alerts. If the relay is not available, HyperWatch keeps the messages and tries again.

## History

**History** shows one environment over **24 hours**, **7 days** or **30 days**:

- **CSV history**: use, latency and IOPS of each volume
- **Host history**: processor and free memory
- **CAU and patch activity**: results of updates and changes of the Windows build
- **Operational timeline**: what changed, such as a node that went down, a VM that moved, or a poll that failed
- **Alert history**: all alerts, with filters for state, severity, category and resource

Long periods are drawn from up to 512 samples, and the page says so. A gap means that HyperWatch has no value for that time. It does not mean that nothing happened.

Two events next to each other in the timeline do not prove that one caused the other.

HyperWatch keeps 30 days, and at most [2 GiB for each environment](OPERATIONS.md#how-much-space-hyperwatch-needs).

## Maintenance

Plan work on your hosts with a maintenance window, so that HyperWatch does not send alert emails about it.

1. Open **Maintenance** as an Operator or Admin and select **Schedule maintenance**.
2. Choose the scope: **Entire estate**, one **Environment** or **Selected resources**.
3. Enter the reason and the times. Without an end time, the window stays active until someone ends it.

During the window, HyperWatch goes on reading, evaluating and recording. Only the alert emails for the scope are held back. **Suppressed email events** lists them.

HyperWatch sends one email when a window starts and one when it ends. Turn this off with **Maintenance start and end** in **Email**.
