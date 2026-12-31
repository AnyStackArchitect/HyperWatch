// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export const NOTIFICATION_CATEGORIES = Object.freeze([
  {key:'storage', label:'Storage', applies:['cluster']},
  {key:'capacity', label:'Capacity', applies:['cluster']},
  {key:'compute', label:'Compute', applies:['cluster','standalone']},
  {key:'cluster', label:'Cluster', applies:['cluster']},
  {key:'operations', label:'VM and host operations', applies:['cluster','standalone']},
  {key:'patching', label:'Patching / CAU', applies:['cluster']},
  {key:'resiliency', label:'Failure capacity / resiliency', applies:['cluster']},
  {key:'collection', label:'Collection', applies:['cluster','standalone']},
  {key:'notification', label:'Notification delivery', applies:['cluster','standalone']},
  {key:'maintenance', label:'Maintenance start and end', applies:['cluster','standalone']}
]);

const categoryKeys = new Set(NOTIFICATION_CATEGORIES.map(item => item.key));
const eventKeys = ['new','escalated','resolved'];

export const defaultNotificationPolicy = () => ({
  id: 'default-email',
  name: 'Default email policy',
  minSeverity: 'warning',
  events: {
    new: true,
    escalated: true,
    resolved: true
  },
  categories: Object.fromEntries(NOTIFICATION_CATEGORIES.map(item => [item.key, true])),
  recipients: []
});

function recipientList(value) {
  const raw = Array.isArray(value)
    ? value
    : String(value || '').split(/[;,\n]/);
  const seen = new Set();
  const recipients = [];

  for (const item of raw) {
    const address = String(item || '').trim();
    if (!address) continue;
    if (address.length > 320 || /[<>\s\r\n]/.test(address)) {
      throw new Error('Notification recipient list contains an invalid email address.');
    }
    const key = address.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      recipients.push(address);
    }
  }

  if (recipients.length > 100) throw new Error('Notification policy cannot contain more than 100 recipients.');
  if (recipients.join(',').length > 4000) throw new Error('Notification recipient list is too long.');
  return recipients;
}

function booleanMap(input, keys, defaults, label) {
  if (input == null) return {...defaults};
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error(`${label} must be an object.`);
  }
  const result = {...defaults};
  for (const [key, value] of Object.entries(input)) {
    if (!keys.has(key)) throw new Error(`${label} contains an unknown key: ${key}.`);
    if (typeof value !== 'boolean') throw new Error(`${label} ${key} must be true or false.`);
    result[key] = value;
  }
  return result;
}

export function notificationPolicyFromLegacySmtp(smtp = {}) {
  const policy = defaultNotificationPolicy();
  policy.minSeverity = smtp?.minSeverity === 'critical' ? 'critical' : 'warning';
  policy.events.resolved = smtp?.sendResolved !== false;
  policy.recipients = recipientList(smtp?.to || '');
  return policy;
}

export function normalizeNotificationPolicy(input = {}, {legacySmtp = null} = {}) {
  const fallback = legacySmtp ? notificationPolicyFromLegacySmtp(legacySmtp) : defaultNotificationPolicy();
  if (!input || typeof input !== 'object' || Array.isArray(input)) return fallback;

  const policy = {
    ...fallback,
    id: 'default-email',
    name: String(input.name ?? fallback.name).trim(),
    minSeverity: String(input.minSeverity ?? fallback.minSeverity).trim().toLowerCase(),
    events: booleanMap(input.events, new Set(eventKeys), fallback.events, 'Notification events'),
    categories: booleanMap(input.categories, categoryKeys, fallback.categories, 'Notification categories'),
    recipients: recipientList(input.recipients ?? fallback.recipients)
  };

  if (!policy.name || policy.name.length > 80 || /[\r\n\0]/.test(policy.name)) {
    throw new Error('Notification policy name is invalid.');
  }
  if (!['warning','critical'].includes(policy.minSeverity)) {
    throw new Error('Notification minimum severity must be warning or critical.');
  }
  if (!Object.values(policy.events).some(Boolean)) {
    throw new Error('Notification policy must enable at least one lifecycle event.');
  }

  return policy;
}

export function notificationPolicyAllows(policyInput, transition) {
  const policy = normalizeNotificationPolicy(policyInput);
  const alert = transition?.alert;
  if (!alert) return false;

  const type = String(transition.type || '');
  if (!eventKeys.includes(type) || policy.events[type] !== true) return false;
  if (policy.minSeverity === 'critical' && alert.severity !== 'critical') return false;

  const category = String(alert.category || '').toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(policy.categories, category)) return false;
  return policy.categories[category] === true;
}

export function notificationPolicySchemaForClient() {
  return {
    events: [
      {key:'new', label:'New alerts'},
      {key:'escalated', label:'Escalations'},
      {key:'resolved', label:'Resolved alerts'}
    ],
    categories: NOTIFICATION_CATEGORIES.map(item => ({...item}))
  };
}
