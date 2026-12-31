// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

const scopeTypes = new Set(['global','cluster','resource']);
const resourceKinds = new Set(['csv','host','vm']);

function cleanText(value, label, max, {required = false, allowNewlines = false} = {}) {
  const raw = String(value ?? '');
  const text = (allowNewlines ? raw.replace(/\r\n?/g, '\n') : raw).trim();
  if (required && !text) throw new Error(`${label} is required.`);
  const unsafe = allowNewlines ? /\0/.test(text) : /[\r\n\0]/.test(text);
  if (text.length > max || unsafe) throw new Error(`${label} is invalid.`);
  return text;
}

function isoTime(value, label, {required = false} = {}) {
  if (value == null || value === '') {
    if (required) throw new Error(`${label} is required.`);
    return null;
  }
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) throw new Error(`${label} is invalid.`);
  return date.toISOString();
}

function normalizeResources(input) {
  if (!Array.isArray(input)) return [];
  if (input.length > 100) throw new Error('Maintenance cannot include more than 100 resources.');
  const seen = new Set();
  const resources = [];
  for (const raw of input) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('Maintenance resource is invalid.');
    const kind = String(raw.kind || '').trim().toLowerCase();
    const name = cleanText(raw.name, 'Maintenance resource name', 256, {required:true});
    if (!resourceKinds.has(kind)) throw new Error(`Maintenance resource kind is invalid: ${kind || 'blank'}.`);
    const key = `${kind}|${name.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    resources.push({kind,name});
  }
  return resources;
}

export function normalizeMaintenanceWindow(input = {}, {defaultStartAt = new Date().toISOString()} = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Maintenance request must be an object.');
  const scopeType = String(input.scopeType || '').trim().toLowerCase();
  if (!scopeTypes.has(scopeType)) throw new Error('Maintenance scope must be global, environment, or resource.');

  const startsAt = isoTime(input.startsAt ?? defaultStartAt, 'Maintenance start', {required:true});
  const endsAt = isoTime(input.endsAt, 'Maintenance end');
  if (endsAt && new Date(endsAt).getTime() <= new Date(startsAt).getTime()) {
    throw new Error('Maintenance end must be after the start.');
  }

  const reason = cleanText(input.reason, 'Maintenance reason', 120, {required:true});
  const description = cleanText(input.description, 'Maintenance description', 1000, {allowNewlines:true});
  const clusterId = cleanText(input.clusterId, 'Maintenance environment', 128);
  const resources = normalizeResources(input.resources);

  if (scopeType === 'global') {
    if (clusterId || resources.length) throw new Error('Global maintenance cannot include an environment or resource selection.');
  } else if (!clusterId) {
    throw new Error('Environment and resource maintenance require an environment.');
  }

  if (scopeType === 'cluster' && resources.length) {
    throw new Error('Environment maintenance cannot include resource selections.');
  }
  if (scopeType === 'resource' && !resources.length) {
    throw new Error('Resource maintenance requires at least one selected resource.');
  }

  return {
    scopeType,
    clusterId: scopeType === 'global' ? '' : clusterId,
    resources: scopeType === 'resource' ? resources : [],
    startsAt,
    endsAt,
    reason,
    description
  };
}

export function maintenanceStatus(window, now = new Date()) {
  if (!window) return 'ended';
  const current = now instanceof Date ? now.getTime() : new Date(now).getTime();
  const start = new Date(window.startsAt).getTime();
  const hasScheduledEnd = window.endsAt != null && window.endsAt !== '';
  const end = hasScheduledEnd ? new Date(window.endsAt).getTime() : null;
  const hasManualEnd = window.endedAt != null && window.endedAt !== '';
  const manualEnd = hasManualEnd ? new Date(window.endedAt).getTime() : null;

  if (!Number.isFinite(current) || !Number.isFinite(start)) return 'ended';
  if (hasScheduledEnd && !Number.isFinite(end)) return 'ended';
  if (hasManualEnd && !Number.isFinite(manualEnd)) return 'ended';
  if (hasManualEnd && current >= manualEnd) return 'ended';
  if (current < start) return 'upcoming';
  if (hasScheduledEnd && current >= end) return 'ended';
  return 'active';
}

export function maintenanceMatchesAlert(window, alert, now = new Date()) {
  if (maintenanceStatus(window, now) !== 'active' || !alert) return false;
  if (window.scopeType === 'global') return true;
  if (String(window.clusterId || '') !== String(alert.clusterId || '')) return false;
  if (window.scopeType === 'cluster') return true;
  if (window.scopeType !== 'resource') return false;

  const alertKind = String(alert.resourceKind || '').toLowerCase();
  const alertName = String(alert.resource || '').toLowerCase();
  if (!resourceKinds.has(alertKind) || !alertName) return false;
  const resources = Array.isArray(window.resources) ? window.resources : [];
  return resources.some(resource =>
    String(resource?.kind || '').toLowerCase() === alertKind &&
    String(resource?.name || '').toLowerCase() === alertName
  );
}

export const maintenanceSchemaForClient = () => ({
  scopeTypes: [
    {key:'global', label:'Entire estate'},
    {key:'cluster', label:'Environment'},
    {key:'resource', label:'Selected resources'}
  ],
  resourceKinds: [
    {key:'csv', label:'CSV'},
    {key:'host', label:'Host'},
    {key:'vm', label:'VM'}
  ],
  maxResources: 100
});
