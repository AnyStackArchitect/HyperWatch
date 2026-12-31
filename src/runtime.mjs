// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import {collectTarget} from './collector-service-client.mjs';
import {
  notificationRecipientsFor, completeDeliveredNotification, activeMaintenanceWindows, commitFailedPoll, commitSuccessfulPoll, completeNotificationEvent, failNotificationEvent, getCluster, getLatestSnapshot, getSnapshotAt, getNotificationOutboxStatus,
  getSetting, insertCluster, listMaintenanceWindowsForNotices, listTargets, listDeliverableNotificationEvents, notificationRetryLimitMs, prepareNotificationDelivery, reconcileMaintenanceNotificationRecovery, recordSuppressedNotification, saveSetting, saveSettings,
  ensureTargetStableIdentity, reduceStoredHistory, upsertAlerts, ownsRuntimeData
} from './db.mjs';
import {renderAlertEmail, renderMaintenanceEmail} from './email.mjs';
import {MAINTENANCE_NOTICE_SETTING, announcedWindowIds, dueMaintenanceNotices, markNoticeFailed, markNoticeSent, markNoticeSkipped} from './maintenance-notices.mjs';
import {defaultSmtp, sendMail} from './smtp.mjs';
import {protect, unprotect} from './secrets.mjs';
import {defaultThresholdPolicy, normalizeThresholdPolicy, resolveAlertFamilyEnabled, resolveThresholds} from './thresholds.mjs';
import {normalizeNotificationPolicy, notificationPolicyFromLegacySmtp} from './notification-policy.mjs';
import {maintenanceMatchesAlert} from './maintenance.mjs';
import {log} from './log.mjs';

const inFlight = new Map();
const backgroundPollingPauses = new Map();
const maxConcurrentPolls = Math.max(1, Math.min(16, Math.trunc(Number(process.env.HYPERWATCH_MAX_CONCURRENT_POLLS) || 3)));
let activeCollectors = 0;
const collectorWaiters = [];
let collectorSweep = {status:'not-run',startedAt:null,completedAt:null,total:0,succeeded:0,failed:0,cancelled:0,error:null};
let notificationDrain = null;
let pollingStarted = false;
let collectionPauseReason = '';
const notificationSystemId = '__hyperwatch__';
const smtpRetryBaseMs = Math.max(1000, Math.min(60000, Number(process.env.HYPERWATCH_SMTP_RETRY_BASE_MS) || 15000));
let lastBackgroundJob = {
  name:null,
  status:'not-run',
  startedAt:null,
  completedAt:null,
  error:null
};

async function runBackgroundJob(name, action) {
  const startedAt=new Date().toISOString();
  lastBackgroundJob={name,status:'running',startedAt,completedAt:null,error:null};
  try {
    const result=await action();
    lastBackgroundJob={name,status:'succeeded',startedAt,completedAt:new Date().toISOString(),error:null};
    return result;
  } catch (error) {
    lastBackgroundJob={
      name,
      status:'failed',
      startedAt,
      completedAt:new Date().toISOString(),
      error:String(error?.message || error || 'Background job failed').replace(/[\r\n]+/g,' ').slice(0,1000)
    };
    throw error;
  }
}

export const getRuntimeStatus = () => ({
  pollingStarted,
  collector:{
    maxConcurrent:maxConcurrentPolls,
    active:activeCollectors,
    queued:collectorWaiters.length,
    inFlightClusterIds:[...inFlight.keys()],
    paused:Boolean(collectionPauseReason),
    pauseReason:collectionPauseReason || null
  },
  smtpDrainActive:Boolean(notificationDrain),
  lastBackgroundJob:{...lastBackgroundJob},
  collectorSweep:{...collectorSweep}
});

export async function acquireCollectorSlot({signal}={}) {
  signal?.throwIfAborted();
  if (activeCollectors >= maxConcurrentPolls || collectorWaiters.length) {
    await new Promise((resolve,reject) => {
      const waiter={wake:()=>{signal?.removeEventListener('abort',abort);resolve();}};
      const abort=()=>{
        const index=collectorWaiters.indexOf(waiter);
        if(index<0)return;
        collectorWaiters.splice(index,1);
        signal?.removeEventListener('abort',abort);
        reject(signal.reason);
      };
      collectorWaiters.push(waiter);
      signal?.addEventListener('abort',abort,{once:true});
    });
  } else activeCollectors++;
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const next = collectorWaiters.shift();
    // Transfer the occupied slot before waking the waiter. New arrivals cannot
    // steal capacity while the waiter's promise continuation is pending.
    if (next) next.wake();
    else activeCollectors--;
  };
}

export const loadSmtp = () => {
  const raw = getSetting('smtp', defaultSmtp());
  const {passwordEnc = '', ...safe} = raw || {};
  const smtp = {...defaultSmtp(), ...safe, password: unprotect(passwordEnc)};
  if (!Object.prototype.hasOwnProperty.call(raw || {}, 'auth')) {
    smtp.auth = String(smtp.username || '').trim() ? 'login' : 'none';
  }
  return smtp;
};

export const saveSmtp = settings => {
  const {password, ...rest} = settings;
  saveSetting('smtp', {...rest, passwordEnc: protect(password || '')});
  if (settings.enabled) queueMicrotask(() => drainNotificationOutbox().catch(error => {
    log.error('SMTP notification drain failed after settings update:', error);
  }));
};

export const loadNotificationPolicy = (smtp = loadSmtp()) => {
  const raw = getSetting('notification-policy', null);
  return raw
    ? normalizeNotificationPolicy(raw, {legacySmtp:smtp})
    : notificationPolicyFromLegacySmtp(smtp);
};

export const saveNotificationPolicy = policy => {
  const normalized = normalizeNotificationPolicy(policy, {legacySmtp:loadSmtp()});
  saveSetting('notification-policy', normalized);
  return normalized;
};

export const saveEmailSettings = (smtp, policy) => {
  const normalizedPolicy = normalizeNotificationPolicy(policy, {legacySmtp:smtp});
  const {password, ...rest} = smtp;
  saveSettings([
    ['smtp', {...rest, passwordEnc: protect(password || '')}],
    ['notification-policy', normalizedPolicy]
  ]);
  if (smtp.enabled) queueMicrotask(() => drainNotificationOutbox().catch(error => {
    log.error('SMTP notification drain failed after settings update:', error);
  }));
  return {smtp, policy: normalizedPolicy};
};

export const loadSmtpDeliveryStatus = () => ({
  ...getSetting('smtpDeliveryStatus', {
    lastSuccessAt: null,
    lastError: null,
    lastErrorAt: null
  }),
  ...getNotificationOutboxStatus()
});

export const loadThresholdPolicy = () => {
  const raw = getSetting('thresholds', defaultThresholdPolicy());
  return normalizeThresholdPolicy(raw);
};

export const saveThresholdPolicy = policy => {
  const normalized = normalizeThresholdPolicy(policy);
  saveSetting('thresholds', normalized);
  return normalized;
};

function notificationFailureAlert(error, attempts, at) {
  const title = 'SMTP delivery failed';
  const fingerprint = `${notificationSystemId}|notification|Email notifications|${title}`;
  return {
    id: crypto.createHash('sha1').update(fingerprint).digest('hex'),
    clusterId: notificationSystemId,
    clusterName: 'HyperWatch',
    severity: attempts >= 3 ? 'critical' : 'warning',
    category: 'notification',
    resource: 'Email notifications',
    title,
    message: `HyperWatch could not deliver alert email after ${attempts} attempt${attempts === 1 ? '' : 's'}: ${error.message}`,
    firstSeenAt: at,
    lastSeenAt: at,
    active: true,
    fingerprint
  };
}

function recordNotificationFailure(error, attempts) {
  const at = new Date().toISOString();
  const message = error?.message || String(error);
  saveSetting('smtpDeliveryStatus', {
    ...getSetting('smtpDeliveryStatus', {}),
    lastError: message,
    lastErrorAt: at
  });
  upsertAlerts([notificationFailureAlert(new Error(message), attempts, at)], notificationSystemId, {resolveMissing: true});
}

function clearNotificationFailureIfRecovered() {
  const outbox = getNotificationOutboxStatus();
  if (outbox.lastError) return;
  const at = new Date().toISOString();
  saveSetting('smtpDeliveryStatus', {
    ...getSetting('smtpDeliveryStatus', {}),
    lastSuccessAt: at,
    lastError: null,
    lastErrorAt: null
  });
  upsertAlerts([], notificationSystemId, {resolveMissing: true});
}

function enqueueNotifications(transitions) {
  if (!transitions?.length) return;
  queueMicrotask(() => drainNotificationOutbox().catch(error => {
    log.error('SMTP notification drain failed:', error.message);
  }));
}

export async function drainNotificationOutbox() {
  // Settings changes enqueue microtasks. A restart handoff may relinquish the
  // runtime before they run; only its current owner may send queued messages.
  if (!ownsRuntimeData()) return;
  if (notificationDrain) return notificationDrain;

  notificationDrain = (async () => {
    try {
      reconcileMaintenanceNotificationRecovery();
    } catch (error) {
      log.error('Maintenance notification recovery reconciliation failed:', error.message);
      return;
    }

    try {
      await deliverMaintenanceNotices();
    } catch (error) {
      log.error('Maintenance notice delivery failed:', error.message);
    }

    for (const queued of listDeliverableNotificationEvents()) {
      if (!ownsRuntimeData()) return;
      let smtp, notificationPolicy;
      try {
        smtp = loadSmtp();
        if (!smtp.enabled) return;
        notificationPolicy = loadNotificationPolicy(smtp);
      } catch (error) {
        recordNotificationFailure(error, 1);
        return;
      }
      // The previous SMTP submission yielded. Polling, deletion and settings
      // changes may have superseded any remaining item in this batch.
      const item = prepareNotificationDelivery(queued);
      if (!item) continue;
      if (item.payloadError) {
        completeNotificationEvent(item.id);
        recordNotificationFailure(new Error(`Queued notification ${item.id} was corrupt and was discarded: ${item.payloadError}`), Math.max(1, Number(item.attempts || 0) + 1));
        continue;
      }

      const transition = item.transition;
      const alert = transition?.alert;
      if (!alert) {
        completeNotificationEvent(item.id);
        recordNotificationFailure(new Error(`Queued notification ${item.id} was invalid and was discarded.`), Math.max(1, Number(item.attempts || 0) + 1));
        continue;
      }
      const recipients=notificationRecipientsFor(transition,notificationPolicy);
      if (!recipients.length) {
        // Policy may still allow the event class, but an empty current recipient
        // set is not a deliverable message. Drop the queued item cleanly instead
        // of attempting SMTP with an empty envelope recipient.
        completeNotificationEvent(item.id);
        continue;
      }

      const maintenanceWindows = activeMaintenanceWindows().filter(window => maintenanceMatchesAlert(window, alert));
      if (maintenanceWindows.length) {
        recordSuppressedNotification(transition, maintenanceWindows, new Date().toISOString(), item.snapshotCollectedAt);
        completeNotificationEvent(item.id);
        continue;
      }

      try {
        let snapshot;
        try {
          snapshot = item.snapshotCollectedAt
            ? getSnapshotAt(alert.clusterId, item.snapshotCollectedAt)
            : getLatestSnapshot(alert.clusterId);
        } catch (snapshotError) {
          log.error(`Alert email context snapshot could not be read for outbox item ${item.id}; sending the alert without snapshot context:`, snapshotError);
          snapshot = undefined;
        }
        const transport={...smtp,to:recipients.join(', ')};
        const message=renderAlertEmail({transition,snapshot,settings:transport});
        const {accepted}=await sendMail(transport,message);
        completeDeliveredNotification(item.id,transition,accepted);
        clearNotificationFailureIfRecovered();
      } catch (error) {
        const attempts = Number(item.attempts || 0) + 1;
        const delayMs = Math.min(notificationRetryLimitMs, smtpRetryBaseMs * (2 ** Math.min(attempts - 1, 6)));
        const nextAttemptAt = new Date(Date.now() + delayMs).toISOString();
        failNotificationEvent(item.id, error.message, nextAttemptAt);
        recordNotificationFailure(error, attempts);
        log.error(`SMTP alert delivery failed (attempt ${attempts}):`, error.message);
        break;
      }
    }
  })().finally(() => {
    notificationDrain = null;
  });

  return notificationDrain;
}


// HW-36: email when a maintenance window starts and when it ends. Runs inside
// the single notification drain (startup, every 30 s, and after changes).
async function deliverMaintenanceNotices(now = new Date().toISOString()) {
  let state = getSetting(MAINTENANCE_NOTICE_SETTING, {});
  const due = dueMaintenanceNotices(listMaintenanceWindowsForNotices(announcedWindowIds(state), now), state, now);
  if (!due.length) return;
  const smtp = loadSmtp();
  const policy = loadNotificationPolicy(smtp);
  const recipients = smtp.enabled && policy.categories?.maintenance === true ? policy.recipients : [];
  for (const notice of due) {
    if (!ownsRuntimeData()) return;
    if (!recipients.length) {
      state = markNoticeSkipped(state, notice, now);
      saveSetting(MAINTENANCE_NOTICE_SETTING, state);
      continue;
    }
    try {
      const transport = {...smtp, to: recipients.join(', ')};
      await sendMail(transport, renderMaintenanceEmail({kind: notice.kind, window: notice.window, settings: transport}));
      state = markNoticeSent(getSetting(MAINTENANCE_NOTICE_SETTING, {}), notice, new Date().toISOString());
      saveSetting(MAINTENANCE_NOTICE_SETTING, state);
      clearNotificationFailureIfRecovered();
    } catch (error) {
      state = markNoticeFailed(getSetting(MAINTENANCE_NOTICE_SETTING, {}), notice, error, new Date().toISOString(), smtpRetryBaseMs);
      saveSetting(MAINTENANCE_NOTICE_SETTING, state);
      recordNotificationFailure(error, state[notice.window.id]?.retry?.attempts || 1);
      log.error('Maintenance notice SMTP delivery failed:', error.message);
      return;
    }
  }
}

function collectionFailureTitle(target) {
  return target?.targetType === 'standalone' ? 'Standalone host poll failed' : 'Cluster poll failed';
}

function collectionFailureFingerprint(cluster) {
  const title = collectionFailureTitle(cluster);
  return `${cluster.id}|collection|${cluster.name}|${title}`;
}

function collectionFailureAlert(cluster, error, at, consecutiveFailures, thresholds) {
  const title = collectionFailureTitle(cluster);
  const fingerprint = collectionFailureFingerprint(cluster);
  const severity = consecutiveFailures >= thresholds.collectionFailureCriticalCount ? 'critical' : 'warning';
  const thresholdLabel = severity === 'critical'
    ? thresholds.collectionFailureCriticalCount
    : thresholds.collectionFailureWarningCount;
  return {
    id: crypto.createHash('sha1').update(fingerprint).digest('hex'),
    clusterId: cluster.id,
    clusterName: cluster.name,
    severity,
    category: 'collection',
    resourceKind: cluster.targetType === 'standalone' ? 'standalone' : 'cluster',
    resource: cluster.name,
    title,
    message: `HyperWatch could not complete polling for ${cluster.name}: ${error.message} Consecutive failed polls: ${consecutiveFailures} (current ${severity} threshold ${thresholdLabel}).`,
    firstSeenAt: at,
    lastSeenAt: at,
    active: true,
    fingerprint
  };
}

async function runPoll(cluster,{expectedClusterIdentity='',signal}={}) {
  const release = await acquireCollectorSlot({signal});
  const attemptAt = new Date().toISOString();
  try {
    signal?.throwIfAborted();
    cluster=getCluster(cluster.id);
    if (!cluster) return null;
    const snapshot = await collectTarget(cluster, loadThresholdPolicy());
    signal?.throwIfAborted();
    // Keep the revision captured before collection. Identity binding may advance
    // that revision, but must never adopt an unrelated concurrent mutation.
    const afterCollection=getCluster(cluster.id);
    if (!afterCollection || afterCollection.configurationRevision!==cluster.configurationRevision) return null;
    if (cluster.targetType === 'standalone' && snapshot?.stableIdentity) {
      cluster=ensureTargetStableIdentity(cluster.id,snapshot.stableIdentity) || cluster;
      if (snapshot.collection) snapshot.collection.configurationRevision=cluster.configurationRevision;
    }
    if (cluster.targetType === 'cluster') {
      const observedClusterIdentity=String(snapshot?.clusterIdentity || '').trim().toLowerCase();
      if (!observedClusterIdentity) {
        const error=new Error(`Cluster identity was not returned for ${cluster.name}; refusing to commit unbound cluster telemetry.`);
        error.code='HYPERWATCH_CLUSTER_IDENTITY_UNPROVEN';
        throw error;
      }
      const previousSnapshot=getLatestSnapshot(cluster.id);
      const previousType=String(previousSnapshot?.targetType || 'cluster').trim().toLowerCase();
      const persistedSnapshotIdentity=previousType==='cluster'
        ? String(previousSnapshot?.clusterIdentity || '').trim().toLowerCase()
        : '';
      const durableTargetIdentity=String(cluster.stableIdentity || '').trim().toLowerCase();
      const requiredClusterIdentity=String(
        durableTargetIdentity || persistedSnapshotIdentity || expectedClusterIdentity || ''
      ).trim().toLowerCase();
      if (requiredClusterIdentity && observedClusterIdentity!==requiredClusterIdentity) {
        const error=new Error(`Cluster identity mismatch for ${cluster.name}; refusing to merge telemetry from a different failover cluster.`);
        error.code='HYPERWATCH_CLUSTER_IDENTITY_MISMATCH';
        throw error;
      }
      if (!durableTargetIdentity) {
        cluster=ensureTargetStableIdentity(cluster.id,observedClusterIdentity) || cluster;
        if (snapshot.collection) snapshot.collection.configurationRevision=cluster.configurationRevision;
      }
    }
    const current=getCluster(cluster.id);
    if (!current || current.configurationRevision!==cluster.configurationRevision) return null;
    const transitions = commitSuccessfulPoll(snapshot);
    enqueueNotifications(transitions);
    return snapshot;
  } catch (e) {
    if(signal?.aborted)throw e;
    const currentCluster = cluster && getCluster(cluster.id);
    if (!currentCluster || currentCluster.configurationRevision!==cluster.configurationRevision) return null;
    const errorMessage = String(e?.message || e || 'Unknown poll failure').replace(/[\r\n]+/g, ' ').slice(0, 4000);
    const thresholdPolicy = loadThresholdPolicy();
    const thresholds = resolveThresholds(thresholdPolicy, currentCluster.id, 'cluster', currentCluster.name);
    const collectionEnabled = resolveAlertFamilyEnabled(
      thresholdPolicy,
      currentCluster.id,
      'cluster',
      currentCluster.name,
      'collection'
    );
    const failureFingerprint = collectionFailureFingerprint(currentCluster);
    const transitions = commitFailedPoll(
      currentCluster.id,
      attemptAt,
      errorMessage,
      consecutiveFailures => {
        if (!collectionEnabled || consecutiveFailures < thresholds.collectionFailureWarningCount) return null;
        return collectionFailureAlert(
          currentCluster,
          new Error(errorMessage),
          attemptAt,
          consecutiveFailures,
          thresholds
        );
      },
      {resolveFingerprint: failureFingerprint}
    );
    enqueueNotifications(transitions);
    throw e;
  } finally {
    release();
  }
}

export const isClusterPollInFlight = id => inFlight.has(id);
// Authentication proof may outlast a polling interval. Reserve only this
// target's scheduled work; explicit polls retain all existing safety checks.
export function pauseTargetBackgroundPolling(id) {
  const token=Symbol('target authentication');
  const holders=backgroundPollingPauses.get(id) || new Set();
  holders.add(token);backgroundPollingPauses.set(id,holders);
  return () => {
    holders.delete(token);
    if(!holders.size && backgroundPollingPauses.get(id)===holders)backgroundPollingPauses.delete(id);
  };
}
export const hasClusterPollsInFlight = () => inFlight.size > 0;
export const isCollectionPaused = () => Boolean(collectionPauseReason);
export const setCollectionPause = reason => {
  collectionPauseReason = String(reason || 'collection identity transition').trim() || 'collection identity transition';
};
export const clearCollectionPause = (expectedReason = '') => {
  if (expectedReason && collectionPauseReason !== expectedReason) return false;
  collectionPauseReason = '';
  return true;
};

export function pollOne(cluster,{expectedClusterIdentity='',signal}={}) {
  if (collectionPauseReason) {
    const error = new Error(`Collection polling is paused while ${collectionPauseReason}.`);
    error.code = 'HYPERWATCH_COLLECTION_PAUSED';
    return Promise.reject(error);
  }
  const existing = inFlight.get(cluster.id);
  if (existing) return existing;

  const promise = runPoll(cluster,{expectedClusterIdentity,signal}).finally(() => {
    if (inFlight.get(cluster.id) === promise) inFlight.delete(cluster.id);
  });
  inFlight.set(cluster.id, promise);
  return promise;
}

export function seedDemo() {
  if (process.env.HYPERWATCH_SEED_DEMO !== 'true' || listTargets().length) return;
  for (const [name, endpoint] of [
    ['HV-PROD-01', 'hv-prod-01.contoso.local'],
    ['HV-PROD-02', 'hv-prod-02.contoso.local'],
    ['HV-DR-01', 'hv-dr-01.contoso.local']
  ]) {
    const cluster = {
      id: crypto.randomUUID(),
      name,
      endpoint,
      pollIntervalSeconds: 60,
      enabled: true,
      collectionProfileId: 'primary',
      createdAt: new Date().toISOString(),
      lastError: null
    };
    insertCluster(cluster);
    pollOne(cluster).catch(error => log.error(`Demo cluster poll failed for ${cluster.name}:`, error));
  }
}

export function startPolling() {
  if (pollingStarted) return;
  pollingStarted = true;

  queueMicrotask(() => runBackgroundJob('smtp-startup-drain', () => drainNotificationOutbox()).catch(error => {
    log.error('SMTP startup drain failed:', error.message);
  }));
  setInterval(() => runBackgroundJob('smtp-retry-drain', () => drainNotificationOutbox()).catch(error => {
    log.error('SMTP retry drain failed:', error.message);
  }), 30000).unref();

  setInterval(() => {
    runCollectorSweep().catch(error => log.error('Collector sweep failed:', error.message));
  }, 10000).unref();

  setTimeout(() => {
    reduceStoredHistories().catch(error => log.error('History reduction failed:', error.message));
  }, 15000).unref();
}

// Runs once after each start. A pass can block HyperWatch Core for a moment, so
// requests and polls get a turn after each one. What is left when HyperWatch Core
// stops is done after the next start.
export async function reduceStoredHistories(rest=delay=>new Promise(resolve=>{setTimeout(resolve,delay).unref();})) {
  for (const {id} of listTargets()) {
    try {
      for (;;) {
        while (collectionPauseReason) await rest(10000);
        if (!reduceStoredHistory(id)) break;
        await rest(1000);
      }
    } catch (error) {
      log.error('History reduction failed for one environment:', error.message);
    }
    await rest(0);
  }
}

export function runCollectorSweep() {
  const startedAt=new Date().toISOString();
  const sweep={status:'running',startedAt,completedAt:null,total:0,succeeded:0,failed:0,cancelled:0,error:null};
  collectorSweep=sweep;
  lastBackgroundJob={name:'collector-sweep',...collectorSweep};
  return (async()=>{
    if(collectionPauseReason){sweep.status='skipped';return;}
    const now=Date.now();
    // An attempt later than now means that the clock was set back. Waiting for
    // that time would stop all monitoring for as long, without any message.
    const waiting=item=>{const elapsed=now-Date.parse(item.lastAttemptAt);return elapsed>=0 && elapsed<item.pollIntervalSeconds*1000;};
    const targets=listTargets().filter(item=>item.enabled && !backgroundPollingPauses.has(item.id) && !waiting(item));
    sweep.total=targets.length;
    // Each tick examines newly due targets. pollOne coalesces work per target;
    // an unfinished target cannot suppress another target's next interval.
    const results=await Promise.allSettled(targets.map(target=>Promise.resolve().then(()=>pollOne(target))));
    for(const result of results){
      if(result.status==='rejected'){
        sweep.failed++;
        log.error('Collector sweep poll failed:',result.reason);
      }else if(result.value==null)sweep.cancelled++;
      else sweep.succeeded++;
    }
    sweep.status=!targets.length?'skipped':sweep.succeeded===targets.length?'succeeded':
      sweep.succeeded?'partial-failure':'failed';
    if(sweep.failed || sweep.cancelled)sweep.error=
      `${sweep.failed} polls failed; ${sweep.cancelled} polls did not commit.`;
  })().catch(error=>{
    sweep.status='failed';
    sweep.error=String(error?.message || error).replace(/[\r\n]+/g,' ').slice(0,1000);
    throw error;
  }).finally(()=>{
    sweep.completedAt=new Date().toISOString();
    if(collectorSweep===sweep)lastBackgroundJob={name:'collector-sweep',...sweep};
  });
}
