// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export const DEFAULT_THRESHOLDS = Object.freeze({
  csvCapacityWarningPercent: 80,
  csvCapacityCriticalPercent: 90,
  csvProjectedWarningDays: 30,
  csvProjectedCriticalDays: 14,
  csvLatencyWarningMs: 15,
  csvLatencyCriticalMs: 25,
  hostCpuWarningPercent: 80,
  hostCpuCriticalPercent: 90,
  hostMemoryFreeWarningPercent: 15,
  hostMemoryFreeCriticalPercent: 8,
  staleCheckpointWarningDays: 7,
  vmMovesWarningCount24h: 4,
  cauPatchAgeWarningDays: 30,
  cauPatchAgeCriticalDays: 45,
  failureCapacityCriticalFailures: 1,
  failureCapacityWarningFailures: 2,
  collectionFailureWarningCount: 1,
  collectionFailureCriticalCount: 1
});

export const THRESHOLD_SCHEMA = Object.freeze([
  {key:'csvCapacityWarningPercent', label:'CSV capacity warning', group:'Storage', unit:'%', min:1, max:99, step:1, applies:['csv']},
  {key:'csvCapacityCriticalPercent', label:'CSV capacity critical', group:'Storage', unit:'%', min:2, max:100, step:1, applies:['csv']},
  {key:'csvProjectedWarningDays', label:'Projected full warning', group:'Storage', unit:'days', min:1, max:3650, step:1, applies:['csv']},
  {key:'csvProjectedCriticalDays', label:'Projected full critical', group:'Storage', unit:'days', min:1, max:3649, step:1, applies:['csv']},
  {key:'csvLatencyWarningMs', label:'CSV latency warning', group:'Storage', unit:'ms', min:0.1, max:10000, step:0.1, applies:['csv']},
  {key:'csvLatencyCriticalMs', label:'CSV latency critical', group:'Storage', unit:'ms', min:0.2, max:10000, step:0.1, applies:['csv']},
  {key:'hostCpuWarningPercent', label:'Host CPU warning', group:'Compute', unit:'%', min:1, max:99, step:1, applies:['host','standalone']},
  {key:'hostCpuCriticalPercent', label:'Host CPU critical', group:'Compute', unit:'%', min:2, max:100, step:1, applies:['host','standalone']},
  {key:'hostMemoryFreeWarningPercent', label:'Free memory warning', group:'Compute', unit:'%', min:1, max:100, step:1, applies:['host','standalone']},
  {key:'hostMemoryFreeCriticalPercent', label:'Free memory critical', group:'Compute', unit:'%', min:0, max:99, step:1, applies:['host','standalone']},
  {key:'staleCheckpointWarningDays', label:'Stale checkpoint', group:'VM Operations', unit:'days', min:1, max:3650, step:1, applies:['vm','standalone']},
  {key:'vmMovesWarningCount24h', label:'VM moves in 24 hours', group:'VM Operations', unit:'moves', min:1, max:1000, step:1, applies:['vm']},
  {key:'cauPatchAgeWarningDays', label:'CAU success age warning', group:'Patching', unit:'days', min:1, max:3650, step:1, applies:['cluster']},
  {key:'cauPatchAgeCriticalDays', label:'CAU success age critical', group:'Patching', unit:'days', min:2, max:3650, step:1, applies:['cluster']},
  {key:'failureCapacityCriticalFailures', label:'Failure capacity critical target', group:'Resiliency', unit:'node failures', min:1, max:2, step:1, integer:true, applies:['cluster']},
  {key:'failureCapacityWarningFailures', label:'Failure capacity warning target', group:'Resiliency', unit:'node failures', min:2, max:3, step:1, integer:true, applies:['cluster']},
  {key:'collectionFailureWarningCount', label:'Consecutive poll failures warning', group:'Collection', unit:'failed polls', min:1, max:100, step:1, integer:true, applies:['cluster','standalone']},
  {key:'collectionFailureCriticalCount', label:'Consecutive poll failures critical', group:'Collection', unit:'failed polls', min:1, max:100, step:1, integer:true, applies:['cluster','standalone']}
]);

export const ALERT_FAMILY_SCHEMA = Object.freeze([
  {key:'csvCapacity', label:'CSV capacity', applies:['csv']},
  {key:'csvProjectedExhaustion', label:'Projected exhaustion', applies:['csv']},
  {key:'csvLatency', label:'CSV latency', applies:['csv']},
  {key:'hostCpu', label:'Host CPU', applies:['host','standalone']},
  {key:'hostMemory', label:'Host free memory', applies:['host','standalone']},
  {key:'staleCheckpoints', label:'Stale checkpoints', applies:['vm','standalone']},
  {key:'vmMovement', label:'VM movement', applies:['vm']},
  {key:'cau', label:'CAU / patch age', applies:['cluster']},
  {key:'failureCapacity', label:'Failure capacity', applies:['cluster']},
  {key:'collection', label:'Collection conditions', applies:['cluster','standalone']}
]);

export const DEFAULT_ALERT_FAMILIES = Object.freeze(
  Object.fromEntries(ALERT_FAMILY_SCHEMA.map(item => [item.key, true]))
);

const schemaByKey = new Map(THRESHOLD_SCHEMA.map(item => [item.key, item]));
const resourceKinds = new Set(['csv','host','vm']);
const familyKeys = new Set(ALERT_FAMILY_SCHEMA.map(item => item.key));

function numericValue(key, value) {
  const meta = schemaByKey.get(key);
  if (!meta) return undefined;
  if (typeof value === 'boolean' || value == null || (typeof value === 'string' && !value.trim()) || !['number','string'].includes(typeof value)) {
    throw new Error(`${meta.label} must be a numeric value.`);
  }
  const number = Number(value);
  if (!Number.isFinite(number) || number < meta.min || number > meta.max) {
    throw new Error(`${meta.label} must be between ${meta.min} and ${meta.max} ${meta.unit}.`);
  }
  if (meta.integer === true && !Number.isInteger(number)) {
    throw new Error(`${meta.label} must be a whole number.`);
  }
  return number;
}

function sanitizeValues(input, {partial = true, allowedKeys = null} = {}) {
  const result = partial ? {} : {...DEFAULT_THRESHOLDS};
  if (!input || typeof input !== 'object' || Array.isArray(input)) return result;
  for (const [key, value] of Object.entries(input)) {
    if (!schemaByKey.has(key) || (allowedKeys && !allowedKeys.has(key)) || value == null || value === '') continue;
    result[key] = numericValue(key, value);
  }
  return result;
}

function validateRelationships(values, scopeLabel) {
  const requireLess = (warningKey, criticalKey) => {
    if (!(values[warningKey] < values[criticalKey])) {
      throw new Error(`${scopeLabel}: ${schemaByKey.get(warningKey).label} must be lower than ${schemaByKey.get(criticalKey).label}.`);
    }
  };
  const requireGreater = (warningKey, criticalKey) => {
    if (!(values[warningKey] > values[criticalKey])) {
      throw new Error(`${scopeLabel}: ${schemaByKey.get(warningKey).label} must be higher than ${schemaByKey.get(criticalKey).label}.`);
    }
  };
  const requireLessOrEqual = (warningKey, criticalKey) => {
    if (!(values[warningKey] <= values[criticalKey])) {
      throw new Error(`${scopeLabel}: ${schemaByKey.get(warningKey).label} must be less than or equal to ${schemaByKey.get(criticalKey).label}.`);
    }
  };

  requireLess('csvCapacityWarningPercent','csvCapacityCriticalPercent');
  requireGreater('csvProjectedWarningDays','csvProjectedCriticalDays');
  requireLess('csvLatencyWarningMs','csvLatencyCriticalMs');
  requireLess('hostCpuWarningPercent','hostCpuCriticalPercent');
  requireGreater('hostMemoryFreeWarningPercent','hostMemoryFreeCriticalPercent');
  requireLess('cauPatchAgeWarningDays','cauPatchAgeCriticalDays');
  requireLess('failureCapacityCriticalFailures','failureCapacityWarningFailures');
  requireLessOrEqual('collectionFailureWarningCount','collectionFailureCriticalCount');
}

export function defaultThresholdPolicy() {
  return {
    global: {...DEFAULT_THRESHOLDS},
    clusters: {},
    resources: {},
    families: {global: {...DEFAULT_ALERT_FAMILIES}, clusters: {}, resources: {}}
  };
}

function assertSafeKey(value, label) {
  const key = String(value);
  if (!key || ['__proto__','prototype','constructor'].includes(key.toLowerCase())) {
    throw new Error(`${label} contains an unsafe key.`);
  }
  return key;
}

function sanitizeFamilyValues(input, {partial = true, allowedKeys = null} = {}) {
  const result = partial ? {} : {...DEFAULT_ALERT_FAMILIES};
  if (!input || typeof input !== 'object' || Array.isArray(input)) return result;
  for (const [key, value] of Object.entries(input)) {
    if (!familyKeys.has(key) || (allowedKeys && !allowedKeys.has(key))) continue;
    if (typeof value !== 'boolean') throw new Error(`Alert family ${key} must be true or false.`);
    result[key] = value;
  }
  return result;
}

function findCaseInsensitive(map, name) {
  if (!map || !name) return {};
  if (Object.prototype.hasOwnProperty.call(map, name)) return map[name] || {};
  const wanted = String(name).toLowerCase();
  const match = Object.keys(map).find(key => key.toLowerCase() === wanted);
  return match ? (map[match] || {}) : {};
}

export function normalizeThresholdPolicy(input = {}) {
  const policy = {
    global: sanitizeValues(input.global, {partial:false}),
    clusters: {},
    resources: {}
  };
  validateRelationships(policy.global, 'Global thresholds');

  if (input.clusters && typeof input.clusters === 'object' && !Array.isArray(input.clusters)) {
    for (const [clusterIdRaw, raw] of Object.entries(input.clusters)) {
      const clusterId = assertSafeKey(clusterIdRaw, 'Cluster threshold scope');
      const values = sanitizeValues(raw);
      if (!Object.keys(values).length) continue;
      validateRelationships({...policy.global, ...values}, `Cluster ${clusterId}`);
      policy.clusters[clusterId] = values;
    }
  }

  if (input.resources && typeof input.resources === 'object' && !Array.isArray(input.resources)) {
    for (const [clusterIdRaw, rawKinds] of Object.entries(input.resources)) {
      const clusterId = assertSafeKey(clusterIdRaw, 'Resource threshold scope');
      if (!rawKinds || typeof rawKinds !== 'object' || Array.isArray(rawKinds)) continue;
      const clusterBase = {...policy.global, ...(policy.clusters[clusterId] || {})};
      const kinds = {};

      for (const [kind, rawResources] of Object.entries(rawKinds)) {
        if (!resourceKinds.has(kind) || !rawResources || typeof rawResources !== 'object' || Array.isArray(rawResources)) continue;
        const resources = {};
        const seenNames = new Set();
        const allowedKeys = new Set(THRESHOLD_SCHEMA.filter(item => item.applies.includes(kind)).map(item => item.key));
        for (const [resourceNameRaw, raw] of Object.entries(rawResources)) {
          const resourceName = assertSafeKey(resourceNameRaw, 'Resource threshold name');
          const normalizedName = resourceName.toLowerCase();
          if (seenNames.has(normalizedName)) throw new Error(`Duplicate ${kind} threshold override for ${resourceName}.`);
          seenNames.add(normalizedName);
          const values = sanitizeValues(raw, {allowedKeys});
          if (!Object.keys(values).length) continue;
          validateRelationships({...clusterBase, ...values}, `${kind} ${resourceName}`);
          resources[resourceName] = values;
        }
        if (Object.keys(resources).length) kinds[kind] = resources;
      }

      if (Object.keys(kinds).length) policy.resources[clusterId] = kinds;
    }
  }

  const rawFamilies = input.families && typeof input.families === 'object' && !Array.isArray(input.families)
    ? input.families
    : {};
  policy.families = {
    global: sanitizeFamilyValues(rawFamilies.global, {partial:false}),
    clusters: {},
    resources: {}
  };

  if (rawFamilies.clusters && typeof rawFamilies.clusters === 'object' && !Array.isArray(rawFamilies.clusters)) {
    for (const [clusterIdRaw, raw] of Object.entries(rawFamilies.clusters)) {
      const clusterId = assertSafeKey(clusterIdRaw, 'Cluster alert-family scope');
      const values = sanitizeFamilyValues(raw);
      if (Object.keys(values).length) policy.families.clusters[clusterId] = values;
    }
  }

  if (rawFamilies.resources && typeof rawFamilies.resources === 'object' && !Array.isArray(rawFamilies.resources)) {
    for (const [clusterIdRaw, rawKinds] of Object.entries(rawFamilies.resources)) {
      const clusterId = assertSafeKey(clusterIdRaw, 'Resource alert-family scope');
      if (!rawKinds || typeof rawKinds !== 'object' || Array.isArray(rawKinds)) continue;
      const kinds = {};
      for (const [kind, rawResources] of Object.entries(rawKinds)) {
        if (!resourceKinds.has(kind) || !rawResources || typeof rawResources !== 'object' || Array.isArray(rawResources)) continue;
        const allowedKeys = new Set(ALERT_FAMILY_SCHEMA.filter(item => item.applies.includes(kind)).map(item => item.key));
        const resources = {};
        const seenNames = new Set();
        for (const [resourceNameRaw, raw] of Object.entries(rawResources)) {
          const resourceName = assertSafeKey(resourceNameRaw, 'Resource alert-family name');
          const normalizedName = resourceName.toLowerCase();
          if (seenNames.has(normalizedName)) throw new Error(`Duplicate ${kind} alert-family override for ${resourceName}.`);
          seenNames.add(normalizedName);
          const values = sanitizeFamilyValues(raw, {allowedKeys});
          if (Object.keys(values).length) resources[resourceName] = values;
        }
        if (Object.keys(resources).length) kinds[kind] = resources;
      }
      if (Object.keys(kinds).length) policy.families.resources[clusterId] = kinds;
    }
  }

  return policy;
}

export function resolveThresholds(policyInput, clusterId, kind = 'cluster', resourceName = '') {
  const policy = policyInput?.global ? policyInput : defaultThresholdPolicy();
  const cluster = policy.clusters?.[clusterId] || {};
  const resource = resourceKinds.has(kind)
    ? findCaseInsensitive(policy.resources?.[clusterId]?.[kind], resourceName)
    : {};
  return {...DEFAULT_THRESHOLDS, ...(policy.global || {}), ...cluster, ...resource};
}

export function thresholdSchemaForClient() {
  return THRESHOLD_SCHEMA.map(item => ({...item, defaultValue: DEFAULT_THRESHOLDS[item.key]}));
}

export function alertFamilySchemaForClient() {
  return ALERT_FAMILY_SCHEMA.map(item => ({...item, defaultEnabled: DEFAULT_ALERT_FAMILIES[item.key]}));
}

export function resolveAlertFamilyEnabled(policyInput, clusterId, kind = 'cluster', resourceName = '', familyKey) {
  if (!familyKeys.has(familyKey)) throw new Error(`Unknown alert family: ${familyKey}`);
  const policy = policyInput?.families ? policyInput : normalizeThresholdPolicy(policyInput || {});
  const cluster = policy.families?.clusters?.[clusterId] || {};
  const resource = resourceKinds.has(kind)
    ? findCaseInsensitive(policy.families?.resources?.[clusterId]?.[kind], resourceName)
    : {};
  if (Object.prototype.hasOwnProperty.call(resource, familyKey)) return resource[familyKey];
  if (Object.prototype.hasOwnProperty.call(cluster, familyKey)) return cluster[familyKey];
  return policy.families?.global?.[familyKey] !== false;
}

export function clearClusterThresholds(policyInput, clusterId) {
  const policy = normalizeThresholdPolicy(policyInput);
  delete policy.clusters[clusterId];
  delete policy.resources[clusterId];
  if (policy.families?.clusters) delete policy.families.clusters[clusterId];
  if (policy.families?.resources) delete policy.families.resources[clusterId];
  return policy;
}
