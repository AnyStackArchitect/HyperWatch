<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Screenshots

These are real pictures of HyperWatch 1.3.9 on Windows Server 2025. The environments, VMs, users and measurements in them are made up, so not all dates and times fit together. The addresses are from ranges that are reserved for documentation. The remote desktop is a real session with a test VM that has a neutral name.

[Dashboard](#dashboard) · [Cluster](#cluster) · [Standalone host](#standalone-host) · [History and forecast](#history-and-forecast) · [Alerts](#alerts) · [Remote desktop](#remote-desktop-in-the-browser) · [Administration](#administration) · [Setup](#setup)

## Dashboard

The first page after sign-in shows the health of every environment, how much capacity is left, and what needs attention.

![The HyperWatch dashboard with three environments, their health scores and the active alerts](screenshots/dashboard.png)

## Cluster

A cluster page shows whether the cluster can lose a host, the state of its updates, its hosts and its VMs.

![The page of a six-node cluster with its health score, failure capacity and update state](screenshots/cluster.png)

Further down are the Cluster Shared Volumes, the hosts and the alerts of the cluster.

![The Cluster Shared Volumes of the same cluster with usage, forecast and latency, above the hosts and alerts](screenshots/storage.png)

## Standalone host

A host without a cluster has the same page, without the cluster parts.

![The page of a single Hyper-V host with its VMs](screenshots/standalone.png)

## History and forecast

HyperWatch keeps up to 30 days of history on your server and estimates when a volume will be full.

![Charts of the health score, the free capacity and the volumes over 30 days](screenshots/history.png)

## Alerts

Each alert says what was measured and when it started. Operators can acknowledge an alert and add a note.

![The alert history with state, severity and time, and the buttons Acknowledge and Add note](screenshots/alerts.png)

Admins set the limits, for everything or for one environment or resource.

![The alert policy with the kinds of alerts and the limits for storage](screenshots/alert-policy.png)

## Remote desktop in the browser

With a gateway, Admins and Operators open the desktop of an approved VM in the browser. [Gateway setup](GATEWAY-SETUP.md) explains the choices.

The open window shows the **HyperWatch Transfer** drive, which carries files between your computer and the VM.

![A Windows Server desktop in the browser with the session controls and the HyperWatch Transfer drive in File Explorer](screenshots/remote-desktop.png)

## Administration

**Connections** has the account that reads the hosts, and the address of each cluster and host. The picture shows the account right after Setup. Replace it before you add a cluster.

![The connections with the collection account and the settings of an environment](screenshots/connections.png)

In **Access**, Windows users get one of three roles: Reader, Operator or Admin. The security identifiers in this picture are shortened.

![The access page with users, groups and their roles](screenshots/access.png)

**System** shows the version, the state of the program and the database, and what HyperWatch keeps.

![The system page with version, database state, storage and collector](screenshots/system.png)

## Setup

Setup starts with the action, here a new installation.

![Setup 1.3.9 on the Welcome page with Install selected](screenshots/setup-welcome.png)

You choose what to monitor and whether you want browser remote desktop.

![The Monitoring page with the monitoring profile and the gateway choice](screenshots/setup-monitoring.png)

The system check names everything that is missing before anything is changed.

![The System Check page with no blocking prerequisites](screenshots/setup-system-check.png)

The last page before the installation lists every change.

![The Review page with the planned changes](screenshots/setup-review.png)
