// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

const allowed=new Set(['cluster','standalone']);

export function normalizeMonitoringCapabilities(value=process.env.HYPERWATCH_MONITORING_CAPABILITIES || 'cluster') {
  const raw=Array.isArray(value) ? value : String(value || '').split(',');
  const result=[...new Set(raw.map(item=>String(item||'').trim().toLowerCase()).filter(Boolean))];
  if (!result.length) throw new Error('At least one HyperWatch monitoring capability must be enabled.');
  for (const item of result) if (!allowed.has(item)) throw new Error(`Unsupported HyperWatch monitoring capability: ${item}`);
  return result.sort();
}

export function monitoringCapabilities() {
  return normalizeMonitoringCapabilities();
}

export function capabilityEnabled(targetType) {
  return monitoringCapabilities().includes(String(targetType || '').trim().toLowerCase());
}

export function requireCapability(targetType) {
  const normalized=String(targetType || '').trim().toLowerCase();
  if (!allowed.has(normalized)) throw new Error('Target type must be cluster or standalone.');
  if (!capabilityEnabled(normalized)) {
    throw new Error(`${normalized === 'cluster' ? 'Failover Cluster' : 'Standalone Hyper-V'} monitoring is not installed. Use Modify Setup to add this capability.`);
  }
  return normalized;
}
