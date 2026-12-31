<!-- Copyright (c) 2026 Eric Black
     SPDX-License-Identifier: AGPL-3.0-only -->

# Permissions for collection

HyperWatch reads your Hyper-V hosts with an account that is separate from the people who use HyperWatch. This page helps you to choose that account and to give it no more than it needs.

HyperWatch only reads. It has no function to change a cluster, create or move a VM, install updates or run commands of your choice on a host. It does not need a Domain Admin.

## Choose the account

| Your hosts | Use | Where the account is kept |
| --- | --- | --- |
| Failover clusters, and standalone hosts in the domain | A **group Managed Service Account (gMSA)** for the Collector service | In Active Directory. Windows changes its password. HyperWatch never sees it. |
| The same, but you cannot use a gMSA | A normal domain account as **service account** | In the Windows service. You enter the password once in HyperWatch. HyperWatch does not store it. |
| Standalone hosts in a workgroup, or with an account of their own | A **stored Windows credential** for that host | Encrypted in the protected store of the Collector on the management VM. |

Use an account only for this purpose. Do not use an administrator's personal account.

Setup starts the Collector with a built-in account that has no rights on your hosts. You change it after the installation, in **Connections**.

### A gMSA

1. Create the gMSA in Active Directory and allow the computer account of the management VM to retrieve its password. Microsoft describes this in [Group Managed Service Accounts](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-managed-service-accounts/group-managed-service-accounts/manage-group-managed-service-accounts).
2. Give it the [rights on the hosts](#rights-on-the-hosts).
3. In **Connections**, under **Primary collection identity**, choose **gMSA (preferred)**, enter the name with `$` at the end, such as `EXAMPLE\hyperwatch$`, and select **Validate identity**.
4. Select **Apply identity**. If HyperWatch asks for it, select **Restart Collector**.

### A service account

The account needs the right **Log on as a service** on the management VM, also after your group policies are applied. HyperWatch starts a small test service with the account before it changes the Collector. If that fails, the Collector keeps its account.

To replace a service account by another one, you enter the password of the old one again. HyperWatch needs it to go back if the new one fails.

### A stored credential

You enter it with the host in **Connections**. It is used for this one host only, and only over [WinRM with HTTPS and a trusted certificate](DEPLOYMENT-WINDOWS.md#winrm-over-https-for-hosts-with-a-stored-credential). HyperWatch never falls back to HTTP, does not use CredSSP and does not add TrustedHosts entries.

## Rights on the hosts

The account must be able to read all of this:

| What | Clusters | Standalone hosts | Used for |
| --- | --- | --- | --- |
| Failover Clustering | Yes | | Nodes, groups, owners, volumes, quorum |
| Active Directory computer objects of the nodes | Yes | | To prove the identity of a node before signing in to it |
| Hyper-V | Yes | Yes | VMs, memory, checkpoints, virtual disks, guest network |
| CIM / WMI | Yes | Yes | Windows version, processors, memory, the ID of the host |
| PowerShell remoting | Yes | Yes | Build number, pending restart |
| Performance counters | Yes | Yes | Processor, network, volume latency and IOPS |
| Cluster-Aware Updating | If the role is set up | | State and reports of updates |

**Which groups give these rights** depends on your Windows version and policies. What we know from tests:

- **Membership in the local Administrators group of each host works.** All release tests with standalone hosts used such an account.
- **A smaller set was enough for test clusters.** A gMSA that was not a local administrator was used on a cluster with three nodes and 25 VMs, and on a Windows Server 2025 cluster with one node and no VMs. A larger cluster or the Cluster-Aware Updating role can need more. In both tests, all data was complete and the account had these rights:
  - member of **Hyper-V Administrators**, **Performance Monitor Users** and **Remote Management Users** on each node
  - read access to the cluster: `Grant-ClusterAccess -User 'CONTOSO\gmsa-hyperwatch$' -ReadOnly`
  - **Enable Account** and **Remote Enable** on the WMI namespace `root/cimv2`, given to the group Hyper-V Administrators
  - on each node, the namespace `root/MSCluster` allowed remote access for all authenticated users. Check that on yours.
- **A smaller set was not enough on a standalone host.** In a test of an earlier build on Windows 11, an account in **Hyper-V Administrators** and **Remote Management Users**, with read access to the WMI namespaces `root/cimv2` and `root/StandardCimv2`, could not read the ID of the host, the performance counters and the processor load. HyperWatch then refuses to add the host.

If you want less than local Administrators, start with a test host, add rights one by one, and use the permission test after each step. Do not add the account to Domain Admins.

## Test it

1. In **Connections**, select **Test access** for a new environment or **Test permissions** for an existing one. Each kind of data is tested and shown for itself.
2. For each failed line, give only the right that is missing. A line that does not apply, such as Cluster-Aware Updating without that role, is shown as not applicable.
3. Wait for the next collection. The environment must show a current time and a health score. If something cannot be read, the score is unknown and an alert says what is missing. HyperWatch does not show missing data as zero or as healthy.
4. Take away one right on a test host and check that HyperWatch says so. Then give it back.

After you change the account of the Collector, HyperWatch forgets the results of earlier permission tests. Run them again.

## On the management VM

HyperWatch uses three services. Only the Collector gets an account of your choice:

| Service | Account |
| --- | --- |
| HyperWatch Core | Built-in Local Service, fixed |
| HyperWatch Collector | Yours |
| HyperWatch Host Helper | Local System, fixed. It does a few fixed tasks, such as changing the account of the Collector and the members of the three HyperWatch groups. It cannot run commands for others. |

Do not change the accounts of Core and Host Helper, and do not add the collection account to the administrators of the management VM.

See also [connections](ADMINISTRATION.md#hyper-v-environment-connections), [security model](THREAT-MODEL.md) and [troubleshooting](TROUBLESHOOTING.md#cluster-collection-fails).
