// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import {defaultThresholdPolicy, resolveAlertFamilyEnabled, resolveThresholds} from './thresholds.mjs';

const finite = value => ['number','string'].includes(typeof value) && String(value).trim() !== '' && Number.isFinite(Number(value)) ? Number(value) : null;
const round1 = value => finite(value) == null ? null : Math.round(Number(value) * 10) / 10;
const positive = value => finite(value) != null && Number(value) > 0 ? Number(value) : null;
const cpuPercent = value => finite(value) != null && Number(value) >= 0 && Number(value) <= 100 ? Number(value) : null;

export function capacityModel(nodes, vms, {vmInventoryComplete = true, vmInventoryExpectedCount = null} = {}) {
  const upNodes = nodes.filter(node => String(node.state).toLowerCase() === 'up');
  const workloadNodes = nodes.filter(node => ['up','paused'].includes(String(node.state).toLowerCase()));
  const runningVms = vms.filter(vm => String(vm.state).toLowerCase() === 'running');
  const cpuModelPresent = workloadNodes.some(node => Object.prototype.hasOwnProperty.call(node, 'logicalProcessorCount'));
  const unknownMemoryNodes = upNodes.filter(node => positive(node.memoryTotalBytes) == null);
  const unknownCpuNodes = cpuModelPresent
    ? workloadNodes.filter(node => positive(node.logicalProcessorCount) == null || !Number.isInteger(Number(node.logicalProcessorCount)) || cpuPercent(node.cpuPercent) == null)
    : [];
  const unknownVms = runningVms.filter(vm =>
    positive(vm.memoryAssignedBytes) == null ||
    positive(vm.memoryStartupBytes) == null
  );

  const inventoryReasons = [];
  if (!nodes.length) inventoryReasons.push('no cluster node inventory was returned');
  else if (!upNodes.length) inventoryReasons.push('no cluster nodes are currently Up');
  if (vmInventoryComplete === false) {
    const expected = finite(vmInventoryExpectedCount);
    inventoryReasons.push(expected != null && Number.isInteger(expected) && expected >= 0
      ? `clustered VM inventory is incomplete (expected ${expected}, collected ${vms.length})`
      : 'clustered VM inventory is incomplete');
  }

  const memoryReasons = [...inventoryReasons];
  if (unknownMemoryNodes.length) memoryReasons.push(`${unknownMemoryNodes.length} online host${unknownMemoryNodes.length === 1 ? '' : 's'} missing memory capacity`);
  if (unknownVms.length) memoryReasons.push(`${unknownVms.length} running VM${unknownVms.length === 1 ? '' : 's'} missing valid assigned/startup memory`);
  const cpuReasons = cpuModelPresent ? [...inventoryReasons] : ['snapshot predates CPU-capacity modeling'];
  if (cpuModelPresent && unknownCpuNodes.length) cpuReasons.push(`${unknownCpuNodes.length} Up/Paused workload host${unknownCpuNodes.length === 1 ? '' : 's'} missing logical-processor capacity or valid CPU utilization`);
  if (cpuModelPresent) {
    const workloadNames=new Set(workloadNodes.map(node=>String(node.name || '').trim().toLowerCase()).filter(Boolean));
    const unobservedRunningVms=runningVms.filter(vm=>{
      const owner=String(vm.host || '').trim().toLowerCase();
      return !owner || !workloadNames.has(owner);
    });
    if (unobservedRunningVms.length) {
      cpuReasons.push(`${unobservedRunningVms.length} running VM${unobservedRunningVms.length === 1 ? '' : 's'} owned by a host without usable Up/Paused CPU telemetry`);
    }
  }

  const memoryAvailable = memoryReasons.length === 0;
  const cpuAvailable = cpuModelPresent && cpuReasons.length === 0;
  const available = cpuModelPresent ? memoryAvailable && cpuAvailable : memoryAvailable;

  const totalMemoryBytes = memoryAvailable
    ? upNodes.reduce((sum, node) => sum + Number(node.memoryTotalBytes), 0)
    : null;
  const modeledVmMemoryBytes = memoryAvailable
    ? runningVms.reduce((sum, vm) => sum + Math.max(Number(vm.memoryAssignedBytes), Number(vm.memoryStartupBytes)), 0)
    : null;

  const totalLogicalProcessors = cpuAvailable
    ? upNodes.reduce((sum, node) => sum + Number(node.logicalProcessorCount), 0)
    : null;
  const observedCpuDemandProcessorPercent = cpuAvailable
    ? workloadNodes.reduce((sum, node) => sum + Number(node.logicalProcessorCount) * Number(node.cpuPercent), 0)
    : null;
  const totalCpuCapacityProcessorPercent = totalLogicalProcessors == null ? null : totalLogicalProcessors * 100;

  const memorySorted = memoryAvailable
    ? [...upNodes].sort((a, b) => Number(b.memoryTotalBytes) - Number(a.memoryTotalBytes))
    : [];
  const cpuSorted = cpuAvailable
    ? [...upNodes].sort((a, b) => Number(b.logicalProcessorCount) - Number(a.logicalProcessorCount))
    : [];
  // Model every failure count the configured cluster could be sized for. Nodes
  // that are already down leave fewer survivors, never fewer scenarios.
  const maxFailures = Math.min(3, Math.max(0, nodes.length - 1));
  const scenarios = memoryAvailable || cpuAvailable
    ? Array.from({length:maxFailures}, (_, index) => index + 1).map(failures => {
    const memoryLostHosts = memoryAvailable ? memorySorted.slice(0, failures).map(node => node.name) : [];
    const memoryLost = memoryAvailable
      ? memorySorted.slice(0, failures).reduce((sum, node) => sum + Number(node.memoryTotalBytes), 0)
      : null;
    const remainingMemory = memoryAvailable ? Math.max(0, totalMemoryBytes - memoryLost) : null;
    const memoryHeadroom = memoryAvailable && remainingMemory > 0
      ? ((remainingMemory - modeledVmMemoryBytes) / remainingMemory) * 100
      : memoryAvailable ? -100 : null;
    const memorySufficient = memoryAvailable ? remainingMemory > 0 && remainingMemory >= modeledVmMemoryBytes : null;

    const cpuLostHosts = cpuAvailable ? cpuSorted.slice(0, failures).map(node => node.name) : [];
    const lostLogicalProcessors = cpuAvailable
      ? cpuSorted.slice(0, failures).reduce((sum, node) => sum + Number(node.logicalProcessorCount), 0)
      : null;
    const remainingLogicalProcessors = cpuAvailable ? Math.max(0, totalLogicalProcessors - lostLogicalProcessors) : null;
    const remainingCpuCapacity = remainingLogicalProcessors == null ? null : remainingLogicalProcessors * 100;
    const cpuHeadroom = cpuAvailable && remainingCpuCapacity > 0
      ? ((remainingCpuCapacity - observedCpuDemandProcessorPercent) / remainingCpuCapacity) * 100
      : cpuAvailable ? -100 : null;
    const cpuSufficient = cpuAvailable
      ? remainingCpuCapacity > 0 && remainingCpuCapacity >= observedCpuDemandProcessorPercent
      : null;

    return {
      failures,
      remainingCapacityBytes: remainingMemory,
      headroomPercent: round1(memoryHeadroom),
      memoryHeadroomPercent: round1(memoryHeadroom),
      memorySufficient,
      memoryLostHosts,
      remainingLogicalProcessors,
      remainingCpuCapacityProcessorPercent: remainingCpuCapacity,
      observedCpuDemandProcessorPercent,
      cpuHeadroomPercent: round1(cpuHeadroom),
      cpuSufficient,
      cpuLostHosts,
      sufficient: memorySufficient == null || cpuSufficient == null ? (cpuModelPresent ? null : memorySufficient) : memorySufficient && cpuSufficient
    };
  })
    : [];

  const memorySurvivableNodeFailures = memoryAvailable
    ? scenarios.reduce((count, scenario) => scenario.memorySufficient && scenario.failures === count + 1 ? scenario.failures : count, 0)
    : null;
  const cpuSurvivableNodeFailures = cpuAvailable
    ? scenarios.reduce((count, scenario) => scenario.cpuSufficient && scenario.failures === count + 1 ? scenario.failures : count, 0)
    : null;
  const survivableNodeFailures = available
    ? scenarios.reduce((count, scenario) => scenario.sufficient && scenario.failures === count + 1 ? scenario.failures : count, 0)
    : null;

  const currentMemoryHeadroomPercent = memoryAvailable && totalMemoryBytes > 0
    ? round1(((totalMemoryBytes - modeledVmMemoryBytes) / totalMemoryBytes) * 100)
    : null;
  const currentCpuHeadroomPercent = cpuAvailable && totalCpuCapacityProcessorPercent > 0
    ? round1(((totalCpuCapacityProcessorPercent - observedCpuDemandProcessorPercent) / totalCpuCapacityProcessorPercent) * 100)
    : null;

  return {
    modelVersion: cpuModelPresent ? 2 : 1,
    modelBasis: cpuModelPresent
      ? 'memory uses max(assigned,startup) for running VMs; CPU uses current observed Up/Paused host utilization weighted by logical processors, treats logical processors as equal capacity units, and is not a scheduler guarantee'
      : 'legacy memory-only failure-capacity model',
    available,
    reason: available ? '' : [...new Set([...memoryReasons, ...(cpuModelPresent ? cpuReasons : [])])].join('; '),
    memoryAvailable,
    memoryReason: memoryAvailable ? '' : memoryReasons.join('; '),
    cpuAvailable,
    cpuReason: cpuAvailable ? '' : cpuReasons.join('; '),
    totalMemoryBytes,
    usedVmMemoryBytes: modeledVmMemoryBytes,
    modeledVmMemoryBytes,
    totalLogicalProcessors,
    totalCpuCapacityProcessorPercent,
    observedCpuDemandProcessorPercent,
    currentHeadroomPercent: currentMemoryHeadroomPercent,
    currentMemoryHeadroomPercent,
    currentCpuHeadroomPercent,
    memorySurvivableNodeFailures,
    cpuSurvivableNodeFailures,
    survivableNodeFailures,
    scenarios
  };
}

export function placementModel(nodes, vms, {vmInventoryComplete = true} = {}) {
  const eligibleNodes=(nodes || []).filter(node => ['up','paused'].includes(String(node?.state || '').toLowerCase()));
  const runningVms=(vms || []).filter(vm => String(vm?.state || '').toLowerCase() === 'running');
  const reasons=[];
  if (!eligibleNodes.length) reasons.push('no Up/Paused hosts are available for placement analysis');
  if (vmInventoryComplete === false) reasons.push('clustered VM inventory is incomplete');

  const hosts=new Map();
  for (const node of eligibleNodes) {
    const total=positive(node.memoryTotalBytes);
    if (total == null) reasons.push(`host ${node.name || 'Unknown'} is missing memory capacity`);
    hosts.set(String(node.name || '').toLowerCase(),{
      name:String(node.name || ''),
      state:String(node.state || ''),
      memoryTotalBytes:total,
      runningVmCount:0,
      modeledVmMemoryBytes:0,
      modeledMemoryUtilizationPercent:null,
      cpuPercent:cpuPercent(node.cpuPercent)
    });
  }

  for (const vm of runningVms) {
    const hostKey=String(vm.host || '').toLowerCase();
    const host=hosts.get(hostKey);
    if (!host) {
      reasons.push(`running VM ${vm.name || vm.id || 'Unknown'} has no eligible owner host`);
      continue;
    }
    const assigned=positive(vm.memoryAssignedBytes);
    const startup=positive(vm.memoryStartupBytes);
    if (assigned == null || startup == null) {
      reasons.push(`running VM ${vm.name || vm.id || 'Unknown'} is missing valid assigned/startup memory`);
      continue;
    }
    host.runningVmCount++;
    host.modeledVmMemoryBytes += Math.max(assigned,startup);
  }

  const available=reasons.length === 0;
  const rows=[...hosts.values()].map(host=>({
    ...host,
    modeledMemoryUtilizationPercent:available && host.memoryTotalBytes > 0
      ? round1((host.modeledVmMemoryBytes / host.memoryTotalBytes) * 100)
      : null
  })).sort((a,b)=>a.name.localeCompare(b.name));

  if (!available) {
    return {
      available:false,
      reason:[...new Set(reasons)].join('; '),
      hosts:rows,
      runningVmCount:runningVms.length,
      vmCountSpread:null,
      modeledMemoryUtilizationSpreadPercent:null,
      cpuUtilizationSpreadPercent:null,
      mostLoadedHost:null,
      leastLoadedHost:null
    };
  }

  const vmCounts=rows.map(row=>row.runningVmCount);
  const memoryUtilization=rows.map(row=>row.modeledMemoryUtilizationPercent);
  const knownCpu=rows.map(row=>row.cpuPercent).filter(value=>value != null);
  const mostLoaded=[...rows].sort((a,b)=>b.modeledMemoryUtilizationPercent-a.modeledMemoryUtilizationPercent || a.name.localeCompare(b.name))[0] || null;
  const leastLoaded=[...rows].sort((a,b)=>a.modeledMemoryUtilizationPercent-b.modeledMemoryUtilizationPercent || a.name.localeCompare(b.name))[0] || null;

  return {
    available:true,
    reason:'',
    basis:'running VM count and modeled VM memory footprint by current owner; no placement action is implied',
    hosts:rows,
    runningVmCount:runningVms.length,
    vmCountSpread:vmCounts.length ? Math.max(...vmCounts)-Math.min(...vmCounts) : 0,
    modeledMemoryUtilizationSpreadPercent:memoryUtilization.length ? round1(Math.max(...memoryUtilization)-Math.min(...memoryUtilization)) : 0,
    cpuUtilizationSpreadPercent:knownCpu.length === rows.length && knownCpu.length
      ? round1(Math.max(...knownCpu)-Math.min(...knownCpu))
      : null,
    mostLoadedHost:mostLoaded?.name || null,
    leastLoadedHost:leastLoaded?.name || null
  };
}

// A gap in stored history (historyOnly) leaves the current state fully known.
const isCollectionSignal = signal => signal?.historyOnly !== true && String(signal?.category || 'collection').trim().toLowerCase() === 'collection';

// Whether a cluster poll returned everything its health score depends on. The
// alert policy is not an argument: turning alerts off must not make a gap look
// healthy. Anything not proven counts as missing. A node that is Down has its own
// critical alert and is not asked for telemetry. Without the Cluster-Aware Updating
// role, its run history is optional.
function clusterEvidenceComplete({nodes, csvs, vms, signals, cau, quorum, vmInventory}) {
  const reachable = (nodes || []).filter(node => ['up','paused'].includes(String(node?.state).toLowerCase()));
  return (nodes || []).length > 0 &&
    nodes.every(node => ['up','paused','down'].includes(String(node?.state).toLowerCase())) &&
    !(signals || []).some(isCollectionSignal) &&
    vmInventory?.complete === true &&
    !!quorum?.type && quorum.type !== 'Unknown' && typeof quorum.healthy === 'boolean' &&
    cau?.available === true && !cau.collectionError &&
    (cau.configured === false || (cau.configured === true && typeof cau.enabled === 'boolean' && cau.reportHistoryKnown === true)) &&
    (reachable.length !== nodes.length || cau.buildComparable === true) &&
    reachable.every(node => cpuPercent(node.cpuPercent) != null && positive(node.logicalProcessorCount) != null &&
      positive(node.memoryTotalBytes) != null && finite(node.memoryFreeBytes) != null &&
      Number(node.memoryFreeBytes) >= 0 && Number(node.memoryFreeBytes) <= Number(node.memoryTotalBytes) &&
      typeof node.pendingReboot === 'boolean') &&
    (csvs || []).every(csv => finite(csv?.usedPercent) != null && typeof csv.redirected === 'boolean' && csv.performanceComplete === true) &&
    (vms || []).every(vm => !!vm?.state && vm.checkpointStatusKnown === true && finite(vm.checkpointCount) != null &&
      (Number(vm.checkpointCount) === 0 || finite(vm.oldestCheckpointAgeDays) != null) &&
      vm.storageStatusKnown === true && finite(vm.vhdBytes) != null && vm.guestNetworkStatusKnown === true &&
      (String(vm.state).toLowerCase() !== 'running' || (positive(vm.memoryAssignedBytes) != null && positive(vm.memoryStartupBytes) != null)));
}

// The health of a stored or received snapshot. Without an explicit statement that
// the evidence was complete, the score is unknown.
export function provenHealth(health) {
  const known = health && typeof health === 'object' && !Array.isArray(health) ? health : {};
  return known.evidenceComplete === true ? known : {...known, score:null, evidenceComplete:false};
}

export function evaluate({clusterId, clusterName, nodes, csvs, vms, capacity, signals = [], cau = null, quorum = null, vmInventory = null, thresholdPolicy = defaultThresholdPolicy()}) {
  const now = new Date().toISOString();
  const alertByFingerprint = new Map();
  const rank = severity => severity === 'critical' ? 2 : severity === 'warning' ? 1 : 0;
  const add = (severity, category, resource, title, message, conditionKey = title, resourceKind = 'cluster') => {
    const fingerprint = `${clusterId}|${category}|${resource}|${conditionKey}`;
    const alert = {
      id: crypto.createHash('sha1').update(fingerprint).digest('hex'),
      clusterId, clusterName, severity, category, resourceKind, resource, title, message,
      firstSeenAt: now, lastSeenAt: now, active: true, fingerprint
    };
    const existing = alertByFingerprint.get(fingerprint);
    if (!existing || rank(severity) > rank(existing.severity)) alertByFingerprint.set(fingerprint, alert);
  };
  const addResource = (resourceKind, severity, category, resource, title, message, conditionKey = title) =>
    add(severity, category, resource, title, message, conditionKey, resourceKind);

  for (const signal of signals) {
    if (String(signal.category || '').toLowerCase() === 'collection' &&
        !resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'cluster', clusterName, 'collection')) continue;
    add(signal.severity, signal.category, signal.resource, signal.title, signal.message, signal.conditionKey || signal.title, signal.resourceKind || 'cluster');
  }

  for (const csv of csvs) {
    const thresholds = resolveThresholds(thresholdPolicy, clusterId, 'csv', csv.name);
    const used = finite(csv.usedPercent);
    if (resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'csv', csv.name, 'csvCapacity') && used != null && Number.isFinite(used)) {
      if (used >= thresholds.csvCapacityCriticalPercent) addResource('csv', 'critical', 'storage', csv.name, 'CSV capacity critical', `${csv.name} is ${used.toFixed(1)}% full (critical threshold ${thresholds.csvCapacityCriticalPercent}%).`, 'CSV capacity');
      else if (used >= thresholds.csvCapacityWarningPercent) addResource('csv', 'warning', 'storage', csv.name, 'CSV capacity warning', `${csv.name} is ${used.toFixed(1)}% full (warning threshold ${thresholds.csvCapacityWarningPercent}%).`, 'CSV capacity');
    }
    if (csv.redirected) addResource('csv', 'critical', 'storage', csv.name, 'CSV redirected I/O', `${csv.name} is in redirected I/O${csv.redirectedReason ? `: ${csv.redirectedReason}` : '.'}`);
    const projectedDays = finite(csv.projectedFullDays);
    if (resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'csv', csv.name, 'csvProjectedExhaustion') && projectedDays != null && projectedDays >= 0 && projectedDays <= thresholds.csvProjectedCriticalDays) addResource('csv', 'critical', 'capacity', csv.name, 'CSV projected exhaustion', `${csv.name} is projected to fill in about ${Math.ceil(projectedDays)} days (critical threshold ${thresholds.csvProjectedCriticalDays} days).`);
    else if (resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'csv', csv.name, 'csvProjectedExhaustion') && projectedDays != null && projectedDays >= 0 && projectedDays <= thresholds.csvProjectedWarningDays) addResource('csv', 'warning', 'capacity', csv.name, 'CSV projected exhaustion', `${csv.name} is projected to fill in about ${Math.ceil(projectedDays)} days (warning threshold ${thresholds.csvProjectedWarningDays} days).`);
    if (resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'csv', csv.name, 'csvLatency') && finite(csv.latencyMs) != null && Number(csv.latencyMs) >= 0) {
      const latency = Number(csv.latencyMs);
      if (latency >= thresholds.csvLatencyCriticalMs) addResource('csv', 'critical', 'storage', csv.name, 'CSV latency critical', `${csv.name} average I/O latency is ${latency.toFixed(1)} ms (critical threshold ${thresholds.csvLatencyCriticalMs} ms).`, 'CSV latency');
      else if (latency >= thresholds.csvLatencyWarningMs) addResource('csv', 'warning', 'storage', csv.name, 'CSV latency high', `${csv.name} average I/O latency is ${latency.toFixed(1)} ms (warning threshold ${thresholds.csvLatencyWarningMs} ms).`, 'CSV latency');
    }
  }

  for (const node of nodes) {
    const thresholds = resolveThresholds(thresholdPolicy, clusterId, 'host', node.name);
    const nodeState = String(node.state).toLowerCase();
    if (nodeState === 'paused') addResource('host', 'warning', 'cluster', node.name, 'Cluster node paused', `${node.name} reports state ${node.state}.`, 'Cluster node availability');
    else if (nodeState !== 'up') addResource('host', 'critical', 'cluster', node.name, 'Cluster node not up', `${node.name} reports state ${node.state}.`, 'Cluster node availability');
    const totalMemory = finite(node.memoryTotalBytes);
    const freeMemory = finite(node.memoryFreeBytes);
    if (resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'host', node.name, 'hostMemory') && totalMemory != null && freeMemory != null && Number.isFinite(totalMemory) && totalMemory > 0 && Number.isFinite(freeMemory) && freeMemory >= 0 && freeMemory <= totalMemory) {
      const freePct = freeMemory / totalMemory * 100;
      if (freePct <= thresholds.hostMemoryFreeCriticalPercent) addResource('host', 'critical', 'compute', node.name, 'Host memory critical', `${node.name} has ${freePct.toFixed(1)}% memory available (critical threshold ${thresholds.hostMemoryFreeCriticalPercent}%).`, 'Host memory');
      else if (freePct <= thresholds.hostMemoryFreeWarningPercent) addResource('host', 'warning', 'compute', node.name, 'Host memory pressure', `${node.name} has ${freePct.toFixed(1)}% memory available (warning threshold ${thresholds.hostMemoryFreeWarningPercent}%).`, 'Host memory');
    }
    if (resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'host', node.name, 'hostCpu') && cpuPercent(node.cpuPercent) != null) {
      const cpu = Number(node.cpuPercent);
      if (cpu >= thresholds.hostCpuCriticalPercent) addResource('host', 'critical', 'compute', node.name, 'Host CPU critical', `${node.name} CPU is ${cpu.toFixed(0)}% (critical threshold ${thresholds.hostCpuCriticalPercent}%).`, 'Host CPU');
      else if (cpu >= thresholds.hostCpuWarningPercent) addResource('host', 'warning', 'compute', node.name, 'Host CPU high', `${node.name} CPU is ${cpu.toFixed(0)}% (warning threshold ${thresholds.hostCpuWarningPercent}%).`, 'Host CPU');
    }
    if (node.pendingReboot) addResource('host', 'warning', 'operations', node.name, 'Host pending reboot', `${node.name} reports a pending Windows reboot.`);
  }

  const collectionAlertsEnabled = resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'cluster', clusterName, 'collection');
  const cauAlertsEnabled = resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'cluster', clusterName, 'cau');
  if (collectionAlertsEnabled && cau?.collectionError) add('warning', 'collection', clusterName, 'CAU status collection failed', cau.collectionError);
  if (collectionAlertsEnabled && cau && cau.available === false) {
    add('warning', 'collection', clusterName, 'CAU telemetry unavailable', 'Cluster-Aware Updating cmdlets are unavailable on the HyperWatch collector host.');
  }
  if (cauAlertsEnabled && cau?.available) {
    const patchThresholds = resolveThresholds(thresholdPolicy, clusterId, 'cluster', clusterName);
    if (cau.configured === true && cau.enabled === false) {
      add('warning', 'patching', clusterName, 'CAU self-updating disabled', 'The Cluster-Aware Updating self-updating role is configured but does not report an enabled/online state.', 'CAU configuration state');
    }
    if (cau.configured === true && cau.reportHistoryKnown === true && !cau.lastSuccessfulRunAt) {
      const historyDays = finite(cau.historyLookbackDays);
      if (Number.isFinite(historyDays) && historyDays >= patchThresholds.cauPatchAgeCriticalDays) {
        add('critical', 'patching', clusterName, 'CAU successful run overdue or absent', `HyperWatch found no completed successful CAU run in the last ${Math.floor(historyDays)} days (critical threshold ${patchThresholds.cauPatchAgeCriticalDays} days).`, 'CAU successful run history');
      } else {
        add('warning', 'patching', clusterName, 'CAU has no successful run history', 'The self-updating CAU role is configured, but HyperWatch found no completed successful CAU run in the collected report window.', 'CAU successful run history');
      }
    }
    const result = String(cau.lastRun?.result || '').trim();
    const normalizedResult = result.toLowerCase();
    const completedRunKnown = !!cau.lastRun?.endedAt || positive(cau.lastRun?.nodesTotal) != null;
    if (completedRunKnown && normalizedResult.includes('partial')) {
      add('warning', 'patching', clusterName, 'CAU last run partial', `The last Cluster-Aware Updating run reports ${result || 'Partial'}.`, 'CAU last run outcome');
    } else if (completedRunKnown && cau.lastRun?.successful === false && normalizedResult !== 'unknown') {
      add('critical', 'patching', clusterName, 'CAU last run unsuccessful', `The last Cluster-Aware Updating run reports ${result || 'an unsuccessful result'}.`, 'CAU last run outcome');
    }
    if (cau.buildMismatch) {
      const builds = (cau.nodeBuilds || []).filter(item => item.build).map(item => `${item.node}: ${item.build}`).join(', ');
      add('warning', 'patching', clusterName, 'Cluster node build mismatch', `Cluster nodes are not on the same Windows build${builds ? `: ${builds}` : '.'}`);
    }
    if (cau.lastSuccessfulRunAt) {
      const successfulRunAt = new Date(cau.lastSuccessfulRunAt).getTime();
      if (Number.isFinite(successfulRunAt)) {
        const runAgeDays = Math.max(0, (Date.now() - successfulRunAt) / 86400000);
        if (runAgeDays >= patchThresholds.cauPatchAgeCriticalDays) add('critical', 'patching', clusterName, 'CAU run age critical', `The last successful CAU run was ${Math.floor(runAgeDays)} days ago (critical threshold ${patchThresholds.cauPatchAgeCriticalDays} days).`, 'CAU run age');
        else if (runAgeDays >= patchThresholds.cauPatchAgeWarningDays) add('warning', 'patching', clusterName, 'CAU run age warning', `The last successful CAU run was ${Math.floor(runAgeDays)} days ago (warning threshold ${patchThresholds.cauPatchAgeWarningDays} days).`, 'CAU run age');
      }
    }
  }

  for (const vm of vms) {
    const thresholds = resolveThresholds(thresholdPolicy, clusterId, 'vm', vm.name);
    if (resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'vm', vm.name, 'staleCheckpoints') && positive(vm.checkpointCount) != null && finite(vm.oldestCheckpointAgeDays) != null && vm.oldestCheckpointAgeDays >= thresholds.staleCheckpointWarningDays) {
      addResource('vm', 'warning', 'operations', vm.name, 'Stale VM checkpoint', `${vm.name} has ${vm.checkpointCount} checkpoint(s); oldest is ${Math.floor(vm.oldestCheckpointAgeDays ?? 0)} days old (warning threshold ${thresholds.staleCheckpointWarningDays} days).`);
    }
    if (resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'vm', vm.name, 'vmMovement') && finite(vm.recentHostMoves24h) != null && vm.recentHostMoves24h >= thresholds.vmMovesWarningCount24h) {
      const observedHours = finite(vm.hostMoveObservationHours);
      const window = observedHours != null && Number.isFinite(observedHours) && observedHours >= 0 && observedHours < 23.5
        ? `the observed ${Math.max(0.1, observedHours).toFixed(1)} hours`
        : observedHours != null && Number.isFinite(observedHours) && observedHours >= 23.5
          ? 'the last 24 hours'
          : 'the available observation window';
      addResource('vm', 'warning', 'operations', vm.name, 'Frequent VM host moves', `${vm.name} has at least ${vm.recentHostMoves24h} observed host changes in ${window} (warning threshold ${thresholds.vmMovesWarningCount24h}). This is a sampled lower bound, not a complete migration event count.${vm.hostMoveObservationGaps && !vm.hostMoveObservationSampled ? ' Observation gaps are present.' : ''}`);
    }
  }

  if (resolveAlertFamilyEnabled(thresholdPolicy, clusterId, 'cluster', clusterName, 'failureCapacity')) {
    const capacityThresholds = resolveThresholds(thresholdPolicy, clusterId, 'cluster', clusterName);
    const criticalTarget = capacityThresholds.failureCapacityCriticalFailures;
    const warningTarget = capacityThresholds.failureCapacityWarningFailures;
    const criticalScenario = (capacity?.scenarios || []).find(scenario => scenario.failures === criticalTarget);
    const warningScenario = (capacity?.scenarios || []).find(scenario => scenario.failures === warningTarget);
    const dimensionDetail = scenario => {
      const failed=[];
      if (scenario?.memorySufficient === false) failed.push('modeled memory capacity');
      if (scenario?.cpuSufficient === false) failed.push('observed CPU headroom');
      return failed.length ? failed.join(' and ') : 'combined modeled capacity';
    };

    if (capacity?.available === false) {
      add('warning', 'resiliency', clusterName, 'Failure capacity model unavailable', `HyperWatch cannot calculate combined N+ memory/CPU capacity: ${capacity.reason || 'required telemetry is incomplete'}.`);
      if (capacity?.memoryAvailable === true) {
        if (criticalScenario?.memorySufficient === false) {
          add('critical', 'resiliency', clusterName, `N+${criticalTarget} memory capacity unavailable`, `The cluster does not have enough modeled memory capacity to survive ${criticalTarget} node failure${criticalTarget === 1 ? '' : 's'}; combined CPU/memory capacity remains Unknown.`, 'Failure capacity memory');
        } else if (warningScenario?.memorySufficient === false) {
          add('warning', 'resiliency', clusterName, `N+${warningTarget} memory capacity unavailable`, `The cluster does not have enough modeled memory capacity to survive ${warningTarget} node failures; combined CPU/memory capacity remains Unknown.`, 'Failure capacity memory');
        }
      }
      if (capacity?.cpuAvailable === true) {
        if (criticalScenario?.cpuSufficient === false) {
          add('critical', 'resiliency', clusterName, `N+${criticalTarget} CPU capacity unavailable`, `The cluster does not have enough observed CPU headroom to survive ${criticalTarget} node failure${criticalTarget === 1 ? '' : 's'}; combined CPU/memory capacity remains Unknown.`, 'Failure capacity CPU');
        } else if (warningScenario?.cpuSufficient === false) {
          add('warning', 'resiliency', clusterName, `N+${warningTarget} CPU capacity unavailable`, `The cluster does not have enough observed CPU headroom to survive ${warningTarget} node failures; combined CPU/memory capacity remains Unknown.`, 'Failure capacity CPU');
        }
      }
    } else if (capacity?.available === true) {
      if (criticalScenario && criticalScenario.sufficient === false) {
        add('critical', 'resiliency', clusterName, `N+${criticalTarget} capacity unavailable`, `The cluster does not have enough ${dimensionDetail(criticalScenario)} to survive ${criticalTarget} node failure${criticalTarget === 1 ? '' : 's'}.`, 'Failure capacity');
      } else if (warningScenario && warningScenario.sufficient === false) {
        add('warning', 'resiliency', clusterName, `N+${warningTarget} capacity unavailable`, `The cluster does not have enough ${dimensionDetail(warningScenario)} to survive ${warningTarget} node failures.`, 'Failure capacity');
      }
    }
  }

  const alerts = [...alertByFingerprint.values()];

  return {alerts, health:healthFromAlerts(alerts,'cluster',{evidenceComplete:clusterEvidenceComplete({nodes,csvs,vms,signals,cau,quorum,vmInventory})})};
}

export function healthFromAlerts(alerts,targetType='cluster',{evidenceComplete=false}={}){
  evidenceComplete=evidenceComplete===true;
  if(targetType==='standalone'){
    const penalty=(categories,critical,warning)=>alerts.filter(a=>categories.includes(a.category))
      .reduce((sum,a)=>sum+(a.severity==='critical'?critical:warning),0);
    const storage=Math.max(0,25-penalty(['storage','capacity'],8,4));
    const compute=Math.max(0,45-penalty(['compute'],12,5));
    const operations=Math.max(0,30-penalty(['operations','collection'],5,3));
    const score=storage+compute+operations;
    return {model:'standalone',storage,compute,resiliency:null,operations,score:evidenceComplete?score:null,evidenceComplete,
      dimensions:{storage:{score:storage,max:25},compute:{score:compute,max:45},operations:{score:operations,max:30}}};
  }
  const penalty = (categories, critical, warning) => alerts
    .filter(alert => categories.includes(alert.category))
    .reduce((sum, alert) => sum + (alert.severity === 'critical' ? critical : warning), 0);

  const storage = Math.max(0, 30 - penalty(['storage', 'capacity'], 8, 4));
  const compute = Math.max(0, 30 - penalty(['compute'], 7, 3));
  const resiliency = Math.max(0, 25 - penalty(['resiliency', 'cluster'], 10, 5));
  const operations = Math.max(0, 15 - penalty(['operations', 'collection', 'patching'], 3, 2));

  return {storage,compute,resiliency,operations,score:evidenceComplete?storage+compute+resiliency+operations:null,evidenceComplete};
}


export function evaluateStandalone({
  targetId,
  targetName,
  nodes = [],
  vms = [],
  signals = [],
  thresholdPolicy = defaultThresholdPolicy()
}) {
  const now = new Date().toISOString();
  const alertByFingerprint = new Map();
  const rank = severity => severity === 'critical' ? 2 : severity === 'warning' ? 1 : 0;
  const add = (severity, category, resource, title, message, conditionKey = title, resourceKind = 'standalone') => {
    const fingerprint = `${targetId}|${category}|${resource}|${conditionKey}`;
    const alert = {
      id: crypto.createHash('sha1').update(fingerprint).digest('hex'),
      clusterId: targetId,
      clusterName: targetName,
      targetId,
      targetName,
      targetType:'standalone',
      severity, category, resourceKind, resource, title, message,
      firstSeenAt: now, lastSeenAt: now, active: true, fingerprint
    };
    const existing=alertByFingerprint.get(fingerprint);
    if (!existing || rank(severity) > rank(existing.severity)) alertByFingerprint.set(fingerprint,alert);
  };
  const addResource=(kind,severity,category,resource,title,message,conditionKey=title)=>
    add(severity,category,resource,title,message,conditionKey,kind);

  // Alert-family policy controls presentation and notifications, not whether
  // the underlying standalone evidence is complete enough to score.
  let evidenceComplete=true;
  const markEvidenceIncomplete=()=>{evidenceComplete=false;};
  const collectionEnabled=resolveAlertFamilyEnabled(thresholdPolicy,targetId,'cluster',targetName,'collection');
  for (const signal of Array.isArray(signals) ? signals : []) {
    const category=String(signal?.category || 'collection').trim().toLowerCase() || 'collection';
    if (isCollectionSignal(signal)) markEvidenceIncomplete();
    if (category === 'collection' && !collectionEnabled) continue;
    add(
      signal?.severity || 'warning',
      category,
      signal?.resource || targetName,
      signal?.title || 'Standalone telemetry incomplete',
      signal?.message || 'Required standalone telemetry is incomplete.',
      signal?.conditionKey || signal?.title || 'Standalone telemetry incomplete',
      signal?.resourceKind || 'standalone'
    );
  }

  if (!nodes.length) {
    markEvidenceIncomplete();
    if (collectionEnabled) {
      add('warning','collection',targetName,'Standalone host telemetry unavailable',
        'HyperWatch does not have a proven host telemetry sample for this standalone Hyper-V target.',
        'Standalone host telemetry','host');
    }
  }

  for (const node of nodes) {
    const name=String(node?.name || targetName);
    const thresholds=resolveThresholds(thresholdPolicy,targetId,'host',name);
    const state=String(node?.state || 'Unknown').toLowerCase();
    if (state !== 'up') addResource('host','critical','compute',name,'Standalone host unavailable',
      `${name} reports state ${node?.state || 'Unknown'}.`,'Standalone host availability');

    const totalMemory=finite(node?.memoryTotalBytes);
    const freeMemory=finite(node?.memoryFreeBytes);
    const memoryKnown=totalMemory != null && freeMemory != null && totalMemory > 0 && freeMemory >= 0 && freeMemory <= totalMemory;
    if (!memoryKnown) markEvidenceIncomplete();
    if (resolveAlertFamilyEnabled(thresholdPolicy,targetId,'host',name,'hostMemory')) {
      if (memoryKnown) {
        const freePct=freeMemory/totalMemory*100;
        if (freePct <= thresholds.hostMemoryFreeCriticalPercent) addResource('host','critical','compute',name,'Host memory critical',
          `${name} has ${freePct.toFixed(1)}% memory available (critical threshold ${thresholds.hostMemoryFreeCriticalPercent}%).`,'Host memory');
        else if (freePct <= thresholds.hostMemoryFreeWarningPercent) addResource('host','warning','compute',name,'Host memory pressure',
          `${name} has ${freePct.toFixed(1)}% memory available (warning threshold ${thresholds.hostMemoryFreeWarningPercent}%).`,'Host memory');
      } else if (collectionEnabled) {
        addResource('host','warning','collection',name,'Host memory telemetry unknown',
          'HyperWatch could not prove total/free physical memory for this standalone host.','Host memory telemetry');
      }
    }

    const cpu=cpuPercent(node?.cpuPercent);
    if (cpu == null) markEvidenceIncomplete();
    if (resolveAlertFamilyEnabled(thresholdPolicy,targetId,'host',name,'hostCpu')) {
      if (cpu != null) {
        if (cpu >= thresholds.hostCpuCriticalPercent) addResource('host','critical','compute',name,'Host CPU critical',
          `${name} CPU is ${cpu.toFixed(0)}% (critical threshold ${thresholds.hostCpuCriticalPercent}%).`,'Host CPU');
        else if (cpu >= thresholds.hostCpuWarningPercent) addResource('host','warning','compute',name,'Host CPU high',
          `${name} CPU is ${cpu.toFixed(0)}% (warning threshold ${thresholds.hostCpuWarningPercent}%).`,'Host CPU');
      } else if (collectionEnabled) {
        addResource('host','warning','collection',name,'Host CPU telemetry unknown',
          'HyperWatch could not prove current CPU utilization for this standalone host.','Host CPU telemetry');
      }
    }
    if (node?.pendingReboot === true) addResource('host','warning','operations',name,'Host pending reboot',`${name} reports a pending Windows reboot.`);
    if (node?.pendingReboot == null) {
      markEvidenceIncomplete();
      if (collectionEnabled) addResource('host','warning','collection',name,'Pending reboot state unknown',
        'HyperWatch could not prove the pending-reboot state for this standalone host.','Pending reboot telemetry');
    }
  }

  for (const vm of vms) {
    const name=String(vm?.name || vm?.id || 'Unknown VM');
    const thresholds=resolveThresholds(thresholdPolicy,targetId,'vm',name);
    if (vm?.checkpointStatusKnown === false) markEvidenceIncomplete();
    if (resolveAlertFamilyEnabled(thresholdPolicy,targetId,'vm',name,'staleCheckpoints')) {
      if (vm?.checkpointStatusKnown === false) {
        if (collectionEnabled) addResource('vm','warning','collection',name,'VM checkpoint telemetry unknown',
          `Checkpoint state could not be proven for ${name}.`,'VM checkpoint telemetry');
      } else if (positive(vm?.checkpointCount) != null && finite(vm.oldestCheckpointAgeDays) != null &&
                 vm.oldestCheckpointAgeDays >= thresholds.staleCheckpointWarningDays) {
        addResource('vm','warning','operations',name,'Stale VM checkpoint',
          `${name} has ${vm.checkpointCount} checkpoint(s); oldest is ${Math.floor(vm.oldestCheckpointAgeDays ?? 0)} days old (warning threshold ${thresholds.staleCheckpointWarningDays} days).`);
      }
    }
    if (vm?.storageStatusKnown === false) {
      markEvidenceIncomplete();
      if (collectionEnabled) addResource('vm','warning','collection',name,'VM storage telemetry unknown',
        `VHD metadata could not be proven for ${name}; HyperWatch will not infer standalone storage capacity.`,'VM storage telemetry');
    }
  }

  const alerts=[...alertByFingerprint.values()];
  return {alerts,health:healthFromAlerts(alerts,'standalone',{evidenceComplete})};
}
