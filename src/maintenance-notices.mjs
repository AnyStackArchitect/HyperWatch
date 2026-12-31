// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// HW-36: maintenance start and end notices. A notice is due once per window
// and kind: "started" when a window becomes active, "ended" when a window that
// was announced as started is no longer active (scheduled end, manual end, or
// the window disappeared). State lives in the settings table so no schema
// change is needed.
import {maintenanceStatus} from './maintenance.mjs';

export const MAINTENANCE_NOTICE_SETTING = 'maintenance-notices';
const retentionMs = 30 * 24 * 60 * 60 * 1000;
const maxRetryMs = 15 * 60 * 1000;

const windowSnapshot = window => ({
  id: window.id,
  scopeType: window.scopeType,
  clusterId: window.clusterId || '',
  clusterName: window.clusterName || '',
  resources: Array.isArray(window.resources) ? window.resources.slice(0, 100) : [],
  startsAt: window.startsAt,
  endsAt: window.endsAt || null,
  endedAt: window.endedAt || null,
  reason: window.reason,
  description: window.description || '',
  createdBy: window.createdBy || '',
  endedBy: window.endedBy || ''
});

export function normalizeNoticeState(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const result = {};
  for (const [id, entry] of Object.entries(value)) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    result[id] = {...entry};
  }
  return result;
}

// Windows announced as started whose end has not been announced.
export const announcedWindowIds = stateInput => Object.entries(normalizeNoticeState(stateInput))
  .filter(([, entry]) => entry.startedAt && !entry.endedAt).map(([id]) => id);

export function dueMaintenanceNotices(windows, stateInput, now = new Date().toISOString()) {
  const state = normalizeNoticeState(stateInput);
  const at = Date.parse(now);
  const due = [];
  const seen = new Set();
  for (const window of Array.isArray(windows) ? windows : []) {
    if (!window?.id) continue;
    seen.add(window.id);
    const entry = state[window.id] || {};
    const status = maintenanceStatus(window, now);
    if (!entry.startedAt && status === 'active') due.push({kind: 'started', window: windowSnapshot(window)});
    else if (entry.startedAt && !entry.endedAt && status === 'ended') due.push({kind: 'ended', window: windowSnapshot(window)});
  }
  for (const [id, entry] of Object.entries(state)) {
    if (seen.has(id) || !entry.startedAt || entry.endedAt || !entry.window) continue;
    due.push({kind: 'ended', window: {...entry.window, endedAt: entry.window.endedAt || now}});
  }
  return due.filter(notice => {
    const retry = state[notice.window.id]?.retry;
    // A wait longer than the longest delay means that the clock was set back.
    const wait = retry?.kind === notice.kind ? Date.parse(retry.nextAttemptAt) - at : 0;
    return !(wait > 0 && wait <= maxRetryMs);
  });
}

export function markNoticeSent(stateInput, notice, now = new Date().toISOString()) {
  const state = normalizeNoticeState(stateInput);
  const entry = {...(state[notice.window.id] || {})};
  delete entry.retry;
  if (notice.kind === 'started') { entry.startedAt = now; entry.window = notice.window; }
  else entry.endedAt = now;
  state[notice.window.id] = entry;
  return pruneNoticeState(state, now);
}

// A notice that cannot be delivered because nobody should receive it (category
// off, no recipients, SMTP disabled) is recorded as handled so it is not sent
// late when settings change.
export const markNoticeSkipped = markNoticeSent;

export function markNoticeFailed(stateInput, notice, error, now = new Date().toISOString(), baseMs = 30000) {
  const state = normalizeNoticeState(stateInput);
  const entry = {...(state[notice.window.id] || {})};
  const attempts = (entry.retry?.kind === notice.kind ? Number(entry.retry.attempts) || 0 : 0) + 1;
  const delay = Math.min(maxRetryMs, baseMs * (2 ** Math.min(attempts - 1, 6)));
  entry.retry = {kind: notice.kind, attempts, nextAttemptAt: new Date(Date.parse(now) + delay).toISOString(),
    error: String(error?.message || error || 'delivery failed').replace(/[\r\n\0]+/g, ' ').slice(0, 300)};
  state[notice.window.id] = entry;
  return state;
}

export function pruneNoticeState(stateInput, now = new Date().toISOString()) {
  const state = normalizeNoticeState(stateInput);
  const cutoff = Date.parse(now) - retentionMs;
  for (const [id, entry] of Object.entries(state)) {
    if (entry.endedAt && Date.parse(entry.endedAt) < cutoff) delete state[id];
  }
  return state;
}
