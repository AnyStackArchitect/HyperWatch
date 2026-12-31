// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {readOperatorHistory} from './history-query.mjs';
import {alertRecoveryEvidence} from './alert-observation.mjs';
import {healthFromAlerts,provenHealth} from './health.mjs';
import {parseStoredSnapshot} from './snapshot-validation.mjs';
import {defaultThresholdPolicy, resolveAlertFamilyEnabled} from './thresholds.mjs';
import {evidenceJson} from './evidence-json.mjs';
import {
  MAX_PENDING_NOTIFICATIONS, SNAPSHOT_BUDGET_BYTES, assertActiveAlertCount, boundedAlerts, enforceSnapshotBudget, forgetSnapshotTotal,
  pruneClosedAlerts, pruneHeldNotifications, serializeSnapshot
} from './telemetry-budget.mjs';
import {DatabaseSync} from 'node:sqlite';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {acquireRuntimeLease, ownsRuntimeLease} from './runtime-lease.mjs';
import {normalizeNotificationPolicy, notificationPolicyAllows, notificationPolicyFromLegacySmtp} from './notification-policy.mjs';
import {maintenanceMatchesAlert, maintenanceStatus} from './maintenance.mjs';
import {assertRuntimeSchema, initializeNewDatabase} from './lifecycle.mjs';

const packageJson = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

const dataDir = process.env.HYPERWATCH_DATA_DIR || path.resolve('data');
if(fs.existsSync(path.join(dataDir,'.hyperwatch-lifecycle.lock')))throw new Error('Lifecycle maintenance is active or recovery is required. Runtime startup is blocked.');
fs.mkdirSync(dataDir, {recursive: true});
const runtimeLease = acquireRuntimeLease(dataDir);
export const ownsRuntimeData = () => ownsRuntimeLease(dataDir);

const databasePath = path.join(dataDir, 'hyperwatch.db');
const databaseWasAbsent = !fs.existsSync(databasePath) || fs.statSync(databasePath).size === 0;

let openedDatabase;
try {
  openedDatabase = new DatabaseSync(databasePath);
} catch (error) {
  runtimeLease.release();
  throw error;
}
export const db = openedDatabase;

// The runtime lease belongs to this database lifetime. Tests and controlled
// shutdown paths close the database before deleting/replacing its data directory,
// so release the singleton lock in the same ownership boundary.
const closeDatabase = db.close.bind(db);
db.close = (...args) => {
  try {
    return closeDatabase(...args);
  } finally {
    runtimeLease.release();
  }
};
const nonRecoveryClosures = new Set(['policy-disabled','policy-threshold','resource-removed','resource-renamed','condition-replaced']);

// Older schema-9 installations kept closure causes only in the bounded event log.
// Capture the last lifecycle transition before pruning can remove it. Notes and
// acknowledgements are independent of state, and an older occurrence cannot qualify.
function preserveLegacyAlertClosures() {
  const missing = db.prepare(`
    SELECT a.fingerprint,a.first_seen_at FROM alerts a
    LEFT JOIN settings s ON s.key='alert-terminal:' || a.fingerprint
    WHERE a.active=0 AND a.resolved_at IS NULL AND s.key IS NULL
  `);
  const lastTransition = db.prepare(`
    SELECT event_type,occurred_at,metadata_json FROM alert_events
    WHERE fingerprint=? AND event_type IN ('opened','resolved','policy-disabled','resource-removed','resource-renamed','condition-replaced','policy-threshold')
    ORDER BY id DESC LIMIT 1
  `);
  const insert = db.prepare('INSERT INTO settings(key,value_json) VALUES(?,?)');
  db.exec('BEGIN');
  try {
    for (const row of missing.iterate()) {
      const last = lastTransition.get(row.fingerprint);
      if (!last || !nonRecoveryClosures.has(last.event_type) || last.occurred_at < row.first_seen_at) continue;
      const metadata = parseJsonOrNull(last.metadata_json);
      if (metadata?.firstSeenAt && metadata.firstSeenAt !== row.first_seen_at) continue;
      insert.run('alert-terminal:'+row.fingerprint, JSON.stringify({
        occurrence:row.first_seen_at, state:last.event_type, reason:metadata?.resolutionReason || null
      }));
    }
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

try {
  db.exec('PRAGMA journal_mode=WAL;');
  db.exec('PRAGMA busy_timeout=5000;');

  if (databaseWasAbsent) initializeNewDatabase(db, {appVersion:packageJson.version});
  else {
    assertRuntimeSchema(db);
    preserveLegacyAlertClosures();
  }
} catch (error) {
  // A startup/schema failure happens after singleton ownership was acquired.
  // Release both the database handle and runtime lease before propagating it so
  // a recovery process is not blocked by a failed importer that stays alive.
  try { db.close(); } catch {}
  throw error;
}

function parseJsonOrNull(value) {
  if (!value) return null;
  try { return JSON.parse(value); } catch { return null; }
}

function clusterRevision(row){
  try{
    const explicit=getSetting('cluster-revision:'+row.id,null);
    if(explicit!=null)return typeof explicit==='string'&&explicit.length>0&&explicit.length<=128?explicit:null;
  }catch{return null;}
  return crypto.createHash('sha256').update([
    row.id,row.created_at,row.endpoint.toLowerCase(),row.collection_profile_id||'primary',
    row.target_type||'cluster',row.stable_identity||'',row.authentication_mode||'integrated',
    row.credential_username||'',row.credential_secret_ref||''
  ].join('\0')).digest('hex');
}

const mapCluster = r => ({
  id: r.id,
  name: r.name,
  endpoint: r.endpoint,
  pollIntervalSeconds: r.poll_interval_seconds,
  enabled: !!r.enabled,
  createdAt: r.created_at,
  lastAttemptAt: r.last_attempt_at ?? r.last_poll_at,
  lastSuccessfulPollAt: r.last_success_at ?? (r.last_error ? null : r.last_poll_at),
  lastPollAt: r.last_success_at ?? (r.last_error ? null : r.last_poll_at),
  lastError: r.last_error,
  collectionProfileId: r.collection_profile_id || 'primary',
  targetType: r.target_type || 'cluster',
  stableIdentity: r.stable_identity || null,
  authenticationMode: r.authentication_mode || 'integrated',
  credentialUsername: r.credential_username || null,
  credentialSecretRef: r.credential_secret_ref || null,
  configurationRevision:clusterRevision(r),
  lastDiagnosticsAt: r.last_diagnostics_at || null,
  lastDiagnostics: parseJsonOrNull(r.last_diagnostics_json),
  consecutiveFailures: Math.max(0, Number(r.consecutive_failures) || 0)
});

const mapAlert = r => ({
  id: r.id,
  clusterId: r.cluster_id,
  clusterName: r.cluster_name,
  severity: r.severity,
  category: r.category,
  resourceKind: r.resource_kind || 'cluster',
  resource: r.resource,
  title: r.title,
  message: r.message,
  firstSeenAt: r.first_seen_at,
  lastSeenAt: r.last_seen_at,
  active: !!r.active,
  fingerprint: r.fingerprint,
  resolvedAt: r.resolved_at,
  acknowledgedAt: r.acknowledged_at || null,
  acknowledgedBy: r.acknowledged_by || null
});

const historyText = (value, max = 1000) => {
  if (value == null) return '';
  return String(value).replace(/[\r\n\0]+/g, ' ').slice(0, max);
};

function terminalObservation(row) {
  if (row.resolved_at) return {state:'resolved',reason:null};
  const terminal = parseJsonOrNull(row.terminal_json);
  if (terminal?.occurrence === row.first_seen_at && nonRecoveryClosures.has(terminal.state)) return terminal;
  return {state:'closed',reason:null};
}

const alertStateFromRow = row => {
  if (!row.active) return terminalObservation(row).state;
  if (Number(row?.suppressed || 0)) return 'suppressed';
  if (row?.acknowledged_at) return 'acknowledged';
  return 'active';
};

const mapAlertWithState = row => ({
  ...mapAlert(row),
  suppressedByMaintenance: !!Number(row?.suppressed || 0),
  state: alertStateFromRow(row)
});

function recordOperationalEventInternal(event = {}) {
  const occurredAt = historyText(event.occurredAt || new Date().toISOString(), 64);
  const clusterId = historyText(event.clusterId, 128);
  const kind = historyText(event.kind || 'observation', 80);
  const resourceKind = historyText(event.resourceKind || 'cluster', 32);
  const resource = historyText(event.resource || event.clusterName || 'Cluster', 256);
  const title = historyText(event.title || 'Operational event', 300);
  const detail = historyText(event.detail || '', 2000);
  if (!clusterId || !occurredAt || !kind || !title) return 0;
  const evidence = event.evidence && typeof event.evidence === 'object' && !Array.isArray(event.evidence)
    ? evidenceJson(event.evidence,8000)
    : null;
  const eventKey = historyText(event.eventKey, 128) || crypto.createHash('sha256').update(JSON.stringify([
    clusterId, occurredAt, kind, resourceKind, resource, title, detail
  ])).digest('hex');
  return Number(db.prepare(`
    INSERT OR IGNORE INTO operational_events(
      event_key,cluster_id,cluster_name,occurred_at,kind,resource_kind,resource,title,detail,evidence_json
    ) VALUES(?,?,?,?,?,?,?,?,?,?)
  `).run(
    eventKey, clusterId, historyText(event.clusterName, 256), occurredAt, kind, resourceKind,
    resource, title, detail, evidence
  ).changes || 0);
}

function recordAlertEventInternal(event = {}) {
  const alert = event.alert || {};
  const occurredAt = historyText(event.occurredAt || alert.lastSeenAt || alert.firstSeenAt || new Date().toISOString(), 64);
  const fingerprint = String(alert.fingerprint || event.fingerprint || '');
  if (!fingerprint || !alert.clusterId) return 0;
  const eventType = historyText(event.eventType || event.type || 'observed', 64);
  const eventKey = historyText(event.eventKey, 128) || crypto.createHash('sha256').update(JSON.stringify([
    fingerprint,eventType,occurredAt,event.actor || '',event.note || '',event.previousSeverity || ''
  ])).digest('hex');
  const metadata = event.metadata && typeof event.metadata === 'object' && !Array.isArray(event.metadata)
    ? evidenceJson(event.metadata,8000)
    : null;
  return Number(db.prepare(`
    INSERT OR IGNORE INTO alert_events(
      event_key,fingerprint,cluster_id,cluster_name,occurred_at,event_type,severity,category,resource_kind,
      resource,title,message,actor,note,metadata_json
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
  `).run(
    eventKey,fingerprint,historyText(alert.clusterId,128),historyText(alert.clusterName,256),occurredAt,eventType,
    historyText(alert.severity || 'warning',32),historyText(alert.category || 'unknown',80),
    historyText(alert.resourceKind || 'cluster',32),historyText(alert.resource || 'Cluster',256),
    historyText(alert.title || 'Alert',300),historyText(alert.message || '',2000),
    historyText(event.actor,256) || null,historyText(event.note,2000) || null,metadata
  ).changes || 0);
}

function pruneHistoryInternal(now = new Date().toISOString()) {
  const at = new Date(now).getTime();
  const cutoff = new Date((Number.isFinite(at) ? at : Date.now()) - 90 * 86400000).toISOString();
  db.prepare('DELETE FROM alert_events WHERE occurred_at<?').run(cutoff);
  db.prepare('DELETE FROM operational_events WHERE occurred_at<?').run(cutoff);
  const alertBoundary = db.prepare('SELECT id FROM alert_events ORDER BY id DESC LIMIT 1 OFFSET 99999').get();
  if (alertBoundary) db.prepare('DELETE FROM alert_events WHERE id<?').run(alertBoundary.id);
  const eventBoundary = db.prepare('SELECT id FROM operational_events ORDER BY id DESC LIMIT 1 OFFSET 99999').get();
  if (eventBoundary) db.prepare('DELETE FROM operational_events WHERE id<?').run(eventBoundary.id);
}

function recordAlertTransitionsInternal(transitions = []) {
  for (const transition of Array.isArray(transitions) ? transitions : []) {
    const alert = transition?.alert;
    if (!alert?.fingerprint || !alert?.clusterId) continue;
    const occurredAt = transition.occurredAt || (transition.type === 'resolved'
      ? (alert.resolvedAt || alert.lastSeenAt || new Date().toISOString())
      : (alert.lastSeenAt || alert.firstSeenAt || new Date().toISOString()));
    const eventType = transition.type === 'new' ? 'opened' : transition.type;
    const terminalKey = 'alert-terminal:'+alert.fingerprint;
    if (nonRecoveryClosures.has(eventType)) {
      saveSetting(terminalKey,{occurrence:alert.firstSeenAt,state:eventType,reason:transition.resolutionReason || null});
    } else if (eventType === 'opened' || eventType === 'resolved') {
      db.prepare('DELETE FROM settings WHERE key=?').run(terminalKey);
    }
    recordAlertEventInternal({
      alert,eventType,occurredAt,
      metadata:{firstSeenAt:alert.firstSeenAt,previousSeverity:transition.previousSeverity||null,resolutionReason:transition.resolutionReason||null}
    });
    const verb = eventType === 'policy-disabled' ? 'disabled by policy' : eventType === 'policy-threshold' ? 'closed below the current policy threshold' : eventType === 'resource-removed' ? 'closed after resource removal' : eventType === 'resource-renamed' ? 'continued under the resource\'s current name' : eventType === 'condition-replaced' ? 'continued under a replacement alert' : eventType === 'opened' ? 'opened' : eventType === 'escalated' ? 'escalated' : eventType === 'resolved' ? 'resolved' : eventType;
    recordOperationalEventInternal({
      eventKey:crypto.createHash('sha256').update(JSON.stringify(['alert',alert.fingerprint,eventType,occurredAt,transition.previousSeverity||''])).digest('hex'),
      clusterId:alert.clusterId,
      clusterName:alert.clusterName,
      occurredAt,
      kind:`alert-${eventType}`,
      resourceKind:alert.resourceKind || 'cluster',
      resource:alert.resource,
      title:`Alert ${verb}: ${alert.title}`,
      detail:alert.message,
      evidence:{
        fingerprint:alert.fingerprint,
        severity:alert.severity,
        category:alert.category,
        previousSeverity:transition.previousSeverity || null,resolutionReason:transition.resolutionReason||null
      }
    });
  }
}

function finiteHistoryNumber(value) {
  if (!['number','string'].includes(typeof value) || String(value).trim() === '') return null;
  const number = Number(value);
  return !Number.isFinite(number) ? null : number;
}

function recordSnapshotOperationalEventsInternal(previous, current) {
  if (!previous || !current || previous.clusterId !== current.clusterId) return;
  const previousType=String(previous.targetType || 'cluster').toLowerCase();
  const currentType=String(current.targetType || 'cluster').toLowerCase();
  if(previousType!==currentType) return;
  const environmentResourceKind=currentType==='standalone'?'standalone':'cluster';
  const at = current.collectedAt || new Date().toISOString();
  const clusterId = current.clusterId;
  const clusterName = current.clusterName || previous.clusterName || clusterId;
  const emit = event => recordOperationalEventInternal({clusterId,clusterName,occurredAt:at,...event});
  const byName = items => new Map((items || []).map(item => [String(item?.name || '').toLowerCase(),item]).filter(([key]) => key));
  const hostTransitions=[];
  const vmMoves=[];
  const previousNodes = byName(previous.nodes);
  for (const node of current.nodes || []) {
    const prior = previousNodes.get(String(node?.name || '').toLowerCase());
    if (!prior) continue;
    const before = String(prior.state || '').toLowerCase();
    const after = String(node.state || '').toLowerCase();
    if (before && after && before !== after) {
      hostTransitions.push({host:node.name,previousState:prior.state || null,currentState:node.state || null});
      emit({
        kind:'host-state',resourceKind:'host',resource:node.name,title:`Host state changed: ${node.name}`,
        detail:`${prior.state || 'Unknown'} -> ${node.state || 'Unknown'}`,
        evidence:{previousState:prior.state || null,currentState:node.state || null}
      });
    }
  }

  const previousVms = new Map((previous.vms || []).map(vm => [String(vm?.id || vm?.name || '').toLowerCase(),vm]).filter(([key]) => key));
  for (const vm of current.vms || []) {
    const prior = previousVms.get(String(vm?.id || vm?.name || '').toLowerCase());
    if (!prior) continue;
    const before = String(prior.host || '');
    const after = String(vm.host || '');
    if (before && after && before.toLowerCase() !== after.toLowerCase()) {
      vmMoves.push({vm:vm.name || vm.id,vmId:vm.id || null,previousHost:before,currentHost:after});
      emit({
        kind:'vm-move',resourceKind:'vm',resource:vm.name || vm.id,title:`VM moved: ${vm.name || vm.id}`,
        detail:`${before} -> ${after}`,evidence:{previousHost:before,currentHost:after,vmId:vm.id || null}
      });
    }
  }

  if (vmMoves.length >= 2) {
    emit({
      kind:'vm-relocation-burst',resourceKind:environmentResourceKind,resource:clusterName,title:'Multiple VM relocations observed',
      detail:`${vmMoves.length} VM owner changes were observed in the same successful collection interval. This is correlation only; HyperWatch is not asserting why they moved.`,
      evidence:{moveCount:vmMoves.length,moves:vmMoves.slice(0,50),basis:'same successful collection interval',causal:false}
    });
  }
  if (currentType==='cluster' && hostTransitions.length && vmMoves.length) {
    emit({
      kind:'failover-correlation',resourceKind:'cluster',resource:clusterName,title:'Host transition and VM relocation observed together',
      detail:`${hostTransitions.length} host-state change(s) and ${vmMoves.length} VM owner change(s) were observed in the same successful collection interval. HyperWatch does not assert causality.`,
      evidence:{hostTransitions:hostTransitions.slice(0,20),moves:vmMoves.slice(0,50),basis:'same successful collection interval',causal:false}
    });
  }

  const previousCsvs = byName(previous.csvs);
  for (const csv of current.csvs || []) {
    const prior = previousCsvs.get(String(csv?.name || '').toLowerCase());
    if (!prior) continue;
    const beforeUsed = finiteHistoryNumber(prior.usedPercent);
    const afterUsed = finiteHistoryNumber(csv.usedPercent);
    if (beforeUsed != null && afterUsed != null && Math.abs(afterUsed-beforeUsed) >= 5) emit({
      kind:'csv-capacity',resourceKind:'csv',resource:csv.name,title:`CSV utilization changed: ${csv.name}`,
      detail:`${beforeUsed.toFixed(1)}% -> ${afterUsed.toFixed(1)}%`,
      evidence:{previousUsedPercent:beforeUsed,currentUsedPercent:afterUsed}
    });
    const beforeLatency = finiteHistoryNumber(prior.latencyMs);
    const afterLatency = finiteHistoryNumber(csv.latencyMs);
    if (beforeLatency != null && afterLatency != null && Math.abs(afterLatency-beforeLatency) >= 5) emit({
      kind:'csv-latency',resourceKind:'csv',resource:csv.name,title:`CSV latency changed: ${csv.name}`,
      detail:`${beforeLatency.toFixed(1)} ms -> ${afterLatency.toFixed(1)} ms`,
      evidence:{previousLatencyMs:beforeLatency,currentLatencyMs:afterLatency}
    });
  }

  const beforeScore = finiteHistoryNumber(provenHealth(previous?.health).score);
  const afterScore = finiteHistoryNumber(provenHealth(current?.health).score);
  if ((previous?.health && current?.health && (beforeScore == null) !== (afterScore == null) &&
      previous.health.evidenceComplete !== current.health.evidenceComplete) ||
      (beforeScore != null && afterScore != null && Math.abs(afterScore-beforeScore) >= 5)) emit({
    kind:'health-score',resourceKind:environmentResourceKind,resource:clusterName,title:'Hyper-V Health Score changed',
    detail:`${beforeScore ?? 'Unknown'} -> ${afterScore ?? 'Unknown'}`,
    evidence:{previousScore:beforeScore,currentScore:afterScore,activeAlertTitles:(current.alerts || []).map(alert => alert.title).slice(0,20)}
  });

  const beforeHeadroom = previous?.capacity?.available === false ? null : finiteHistoryNumber(previous?.capacity?.currentHeadroomPercent);
  const afterHeadroom = current?.capacity?.available === false ? null : finiteHistoryNumber(current?.capacity?.currentHeadroomPercent);
  const beforeFailures = previous?.capacity?.available === false ? null : finiteHistoryNumber(previous?.capacity?.survivableNodeFailures);
  const afterFailures = current?.capacity?.available === false ? null : finiteHistoryNumber(current?.capacity?.survivableNodeFailures);
  if ((beforeFailures != null && afterFailures != null && beforeFailures !== afterFailures) ||
      (beforeHeadroom != null && afterHeadroom != null && Math.abs(afterHeadroom-beforeHeadroom) >= 5)) {
    emit({
      kind:'failure-capacity',resourceKind:'cluster',resource:clusterName,title:'Failure capacity changed',
      detail:`N+${beforeFailures ?? '?'} / ${beforeHeadroom == null ? '?' : beforeHeadroom.toFixed(1)+'%'} headroom -> N+${afterFailures ?? '?'} / ${afterHeadroom == null ? '?' : afterHeadroom.toFixed(1)+'%'} headroom`,
      evidence:{previousFailures:beforeFailures,currentFailures:afterFailures,previousHeadroomPercent:beforeHeadroom,currentHeadroomPercent:afterHeadroom}
    });
  }

  const beforeRun = previous?.cau?.lastRun || {};
  const afterRun = current?.cau?.lastRun || {};
  const beforeRunKey = [beforeRun.endedAt || beforeRun.startedAt || '',beforeRun.result || ''].join('|');
  const afterRunKey = [afterRun.endedAt || afterRun.startedAt || '',afterRun.result || ''].join('|');
  if (afterRunKey !== '|' && afterRunKey !== beforeRunKey) emit({
    kind:'cau-run',resourceKind:'cluster',resource:clusterName,title:'CAU activity changed',
    detail:`Latest CAU result: ${afterRun.result || 'Unknown'}`,
    evidence:{startedAt:afterRun.startedAt || null,endedAt:afterRun.endedAt || null,result:afterRun.result || null}
  });
  // Null while the builds cannot be compared, for example while a node restarts.
  const buildState = cau => cau.buildComparable === false ? null : cau.buildMismatch === true;
  if (previous?.cau && current?.cau && buildState(previous.cau) !== buildState(current.cau)) emit({
    kind:'patch-build',resourceKind:'cluster',resource:clusterName,title:'Host build consistency changed',
    detail:buildState(current.cau) == null ? 'Host builds cannot be compared now.' : current.cau.buildMismatch ? 'A host build mismatch is now observed.' : 'Observed host builds are now consistent.',
    evidence:{buildMismatch:buildState(current.cau)}
  });
}

const mapMaintenanceWindow = row => {
  const parsedResources = parseJsonOrNull(row.resources_json);
  const resources = Array.isArray(parsedResources)
    ? parsedResources
      .filter(resource => resource && typeof resource === 'object' && !Array.isArray(resource))
      .map(resource => ({
        kind:String(resource.kind || '').trim().toLowerCase(),
        name:String(resource.name || '').trim()
      }))
      .filter(resource => ['csv','host','vm'].includes(resource.kind) && resource.name)
    : [];
  return {
    id: row.id,
    scopeType: row.scope_type,
    clusterId: row.cluster_id || '',
    clusterName: row.cluster_name || '',
    resources,
    startsAt: row.starts_at,
    endsAt: row.ends_at || null,
    reason: row.reason,
    description: row.description || '',
    createdAt: row.created_at,
    createdBy: row.created_by,
    updatedAt: row.updated_at,
    updatedBy: row.updated_by,
    endedAt: row.ended_at || null,
    endedBy: row.ended_by || null
  };
};

const notificationEventKey = transition => {
  const alert = transition?.alert;
  if (!alert?.fingerprint || !alert?.clusterId) return null;
  return crypto.createHash('sha256').update(JSON.stringify([
    alert.fingerprint,
    transition.type,
    alert.firstSeenAt || '',
    alert.lastSeenAt || '',
    alert.severity || '',
    alert.resolvedAt || '',
    transition.previousSeverity || '',
    transition.maintenanceRecovery === true ? 'maintenance-recovery' : '',
    transition.maintenanceEndedAt || ''
  ])).digest('hex');
};

export const listTargets = () => db.prepare('SELECT * FROM clusters ORDER BY name').all().map(mapCluster);
export const listClusters = () => db.prepare("SELECT * FROM clusters WHERE target_type='cluster' ORDER BY name").all().map(mapCluster);
export const listStandaloneTargets = () => db.prepare("SELECT * FROM clusters WHERE target_type='standalone' ORDER BY name").all().map(mapCluster);

export const getTarget = id => {
  const r = db.prepare('SELECT * FROM clusters WHERE id=?').get(id);
  return r ? mapCluster(r) : undefined;
};
export const getCluster = getTarget;

export const getTargetByEndpoint = endpoint => {
  const r = db.prepare('SELECT * FROM clusters WHERE lower(endpoint)=lower(?) LIMIT 1').get(endpoint);
  return r ? mapCluster(r) : undefined;
};
export const getClusterByEndpoint = getTargetByEndpoint;

export const getTargetByStableIdentity = stableIdentity => {
  const value=String(stableIdentity || '').trim();
  if (!value) return undefined;
  const r=db.prepare("SELECT * FROM clusters WHERE stable_identity IS NOT NULL AND lower(stable_identity)=lower(?) LIMIT 1").get(value);
  return r ? mapCluster(r) : undefined;
};

const insertTargetRow = c => db.prepare(
  'INSERT INTO clusters(id,name,endpoint,poll_interval_seconds,enabled,created_at,last_poll_at,last_error,last_attempt_at,last_success_at,collection_profile_id,target_type,stable_identity,authentication_mode,credential_username,credential_secret_ref,last_diagnostics_at,last_diagnostics_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'
).run(
  c.id, c.name, c.endpoint, c.pollIntervalSeconds, c.enabled ? 1 : 0, c.createdAt,
  null, c.lastError ?? null, null, null, c.collectionProfileId || 'primary',
  c.targetType || 'cluster', c.stableIdentity || null, c.authenticationMode || 'integrated',
  c.credentialUsername || null, c.credentialSecretRef || null, null, null
);
export function insertTarget(c,{completeVaultReservation=false}={}){
  if(!completeVaultReservation)return insertTargetRow(c);
  db.exec('BEGIN');
  try{
    const result=insertTargetRow(c);
    clearVaultCleanupFailure(c.credentialSecretRef);
    db.exec('COMMIT');return result;
  }catch(error){db.exec('ROLLBACK');throw error;}
}
export const insertCluster = insertTarget;

function closeTargetAlertsForTypeChangeInternal(id,beforeType,targetType,at=new Date().toISOString()){
  const rows=db.prepare('SELECT * FROM alerts WHERE cluster_id=? AND active=1').all(id);
  const transitions=[];
  for(const row of rows){
    db.prepare('UPDATE alerts SET active=0,resolved_at=NULL WHERE fingerprint=? AND cluster_id=? AND active=1')
      .run(row.fingerprint,id);
    transitions.push({
      type:'resource-removed',
      resolutionReason:`Environment type changed from ${beforeType} to ${targetType}; the prior-model alert occurrence was closed.`,
      occurredAt:at,
      alert:{...mapAlert(row),active:false,resolvedAt:null}
    });
  }
  saveSetting('alert-observation:'+id,{});
  recordAlertTransitionsInternal(transitions);
  routeNotificationTransitionsInternal(transitions,at,null);
  return transitions;
}

export function updateTargetConfiguration(id,values,{commitCredentialChange=false}={}){
  const before=getTarget(id);
  if(!before)throw Error('Hyper-V environment not found');
  const targetType=values.targetType || before.targetType || 'cluster';
  if (!['cluster','standalone'].includes(targetType)) throw Error('Invalid Hyper-V environment type');
  const stableIdentity=values.stableIdentity === undefined ? before.stableIdentity : (values.stableIdentity || null);
  const authenticationMode=String(values.authenticationMode ?? before.authenticationMode ?? 'integrated').trim().toLowerCase();
  if (!['integrated','stored'].includes(authenticationMode)) throw Error('Invalid Hyper-V authentication mode');
  const credentialUsername=authenticationMode==='stored'
    ? (values.credentialUsername === undefined ? before.credentialUsername : (values.credentialUsername || null))
    : null;
  const credentialSecretRef=authenticationMode==='stored'
    ? (values.credentialSecretRef === undefined ? before.credentialSecretRef : (values.credentialSecretRef || null))
    : null;
  if (targetType==='cluster' && authenticationMode!=='integrated') throw Error('Failover Cluster targets require integrated authentication');
  if (authenticationMode==='stored' && (!credentialUsername || !credentialSecretRef)) throw Error('Stored authentication requires credential username and secret reference');
  db.exec('BEGIN');
  try{
    const result=db.prepare('UPDATE clusters SET name=?,endpoint=?,poll_interval_seconds=?,enabled=?,collection_profile_id=?,target_type=?,stable_identity=?,authentication_mode=?,credential_username=?,credential_secret_ref=? WHERE id=?')
      .run(values.name,values.endpoint,values.pollIntervalSeconds,values.enabled?1:0,values.collectionProfileId||'primary',targetType,stableIdentity,authenticationMode,credentialUsername,credentialSecretRef,id);
    if(before.name!==values.name||before.endpoint.toLowerCase()!==values.endpoint.toLowerCase()||before.collectionProfileId!==(values.collectionProfileId||'primary')||
       before.enabled!==!!values.enabled||before.pollIntervalSeconds!==values.pollIntervalSeconds||
       before.targetType!==targetType||String(before.stableIdentity||'').toLowerCase()!==String(stableIdentity||'').toLowerCase()||
       before.authenticationMode!==authenticationMode||String(before.credentialUsername||'')!==String(credentialUsername||'')||
       String(before.credentialSecretRef||'')!==String(credentialSecretRef||'')){
      saveSetting('cluster-revision:'+id,crypto.randomUUID());
    }
    if(before.targetType!==targetType){
      // Historical snapshots remain attached to the environment ID, but live
      // collection state belongs to the old collector model and must not bleed
      // into the first poll of the new model.
      db.prepare(`
        UPDATE clusters
        SET last_poll_at=NULL,
            last_attempt_at=NULL,
            last_success_at=NULL,
            last_error=NULL,
            consecutive_failures=0,
            last_diagnostics_at=NULL,
            last_diagnostics_json=NULL
        WHERE id=?
      `).run(id);
      closeTargetAlertsForTypeChangeInternal(id,before.targetType,targetType);
    }
    if(commitCredentialChange){
      if(credentialSecretRef)clearVaultCleanupFailure(credentialSecretRef);
      if(before.credentialSecretRef && before.credentialSecretRef!==credentialSecretRef){
        recordVaultCleanupFailure({operation:'target-auth-retire-old-secret',targetId:id,secretRef:before.credentialSecretRef,
          endpoint:before.endpoint,username:before.credentialUsername,error:new Error('Credential retirement is pending.')});
      }
      clearClusterDiagnostics(id);
    }
    db.exec('COMMIT');return result;
  }catch(error){db.exec('ROLLBACK');throw error;}
}
export const updateClusterConfiguration = updateTargetConfiguration;

export function ensureTargetStableIdentity(id, observedIdentity) {
  const value=String(observedIdentity || '').trim().toLowerCase();
  if (!value) return getTarget(id);
  const current=getTarget(id);
  if (!current) throw Error('Hyper-V environment not found');
  if (current.stableIdentity) {
    if (String(current.stableIdentity).toLowerCase() !== value) {
      throw Error(`Stable identity mismatch for ${current.name}; refusing to merge telemetry from a different host.`);
    }
    return current;
  }
  const duplicate=getTargetByStableIdentity(value);
  if (duplicate && duplicate.id !== id) throw Error('Stable host identity is already assigned to another Hyper-V environment.');
  db.exec('BEGIN');
  try {
    db.prepare('UPDATE clusters SET stable_identity=? WHERE id=? AND stable_identity IS NULL').run(value,id);
    saveSetting('cluster-revision:'+id,crypto.randomUUID());
    db.exec('COMMIT');
  } catch(error) { db.exec('ROLLBACK'); throw error; }
  return getTarget(id);
}

export const saveClusterDiagnostics = (id, diagnostics, at = new Date().toISOString()) => db.prepare(
  'UPDATE clusters SET last_diagnostics_at=?,last_diagnostics_json=? WHERE id=?'
).run(at, JSON.stringify(diagnostics), id);

export const clearClusterDiagnostics = id => db.prepare(
  'UPDATE clusters SET last_diagnostics_at=NULL,last_diagnostics_json=NULL WHERE id=?'
).run(id);

// Stored-credential targets do not use the Collector account.
export const clearIntegratedClusterDiagnostics = () => db.prepare(
  "UPDATE clusters SET last_diagnostics_at=NULL,last_diagnostics_json=NULL WHERE authentication_mode='integrated'"
).run();

export const updateClusterSuccess = (id, at) => db.prepare(
  'UPDATE clusters SET last_poll_at=?,last_attempt_at=?,last_success_at=?,last_error=NULL,consecutive_failures=0 WHERE id=?'
).run(at, at, at, id);

export const updateClusterFailure = (id, at, error) => db.prepare(
  'UPDATE clusters SET last_attempt_at=?,last_error=?,consecutive_failures=consecutive_failures+1 WHERE id=?'
).run(at, error, id);

export function deleteCluster(id, {maintenanceActor = null, at = new Date().toISOString(), thresholdPolicy = null} = {}) {
  db.exec('BEGIN');
  try {
    if (maintenanceActor) {
      db.prepare(`
        UPDATE maintenance_windows
        SET ended_at=?,ended_by=?,updated_at=?,updated_by=?
        WHERE cluster_id=? AND ended_at IS NULL AND (ends_at IS NULL OR ends_at>?)
      `).run(at, maintenanceActor, at, maintenanceActor, id, at);
    }
    const fingerprints = db.prepare('SELECT fingerprint FROM alerts WHERE cluster_id=?').all(id);
    for (const row of fingerprints) db.prepare('DELETE FROM notification_state WHERE fingerprint=?').run(row.fingerprint);
    db.prepare('DELETE FROM snapshots WHERE cluster_id=?').run(id);
    db.prepare('DELETE FROM notification_outbox WHERE cluster_id=?').run(id);
    db.prepare("DELETE FROM settings WHERE key IN (SELECT 'alert-terminal:' || fingerprint FROM alerts WHERE cluster_id=?)").run(id);
    db.prepare('DELETE FROM settings WHERE key IN (?,?)').run('alert-observation:'+id,'cluster-revision:'+id);
    db.prepare('DELETE FROM alerts WHERE cluster_id=?').run(id);
    db.prepare('DELETE FROM alert_events WHERE cluster_id=?').run(id);
    db.prepare('DELETE FROM operational_events WHERE cluster_id=?').run(id);
    db.prepare('DELETE FROM remote_access_sessions WHERE cluster_id=?').run(id);
    db.prepare('DELETE FROM clusters WHERE id=?').run(id);
    if (thresholdPolicy !== null) {
      db.prepare(
        'INSERT INTO settings(key,value_json) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json'
      ).run('thresholds', JSON.stringify(thresholdPolicy));
    }
    db.exec('COMMIT');
    forgetSnapshotTotal(db, id);
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

export function saveSnapshot(received) {
  const snapshot = {...received,health:provenHealth(received.health)};
  const previousRow = db.prepare('SELECT payload_json FROM snapshots WHERE cluster_id=? AND collected_at<? ORDER BY collected_at DESC,id DESC LIMIT 1').get(snapshot.clusterId,snapshot.collectedAt);
  let previous = null;
  try { previous = previousRow?.payload_json ? JSON.parse(previousRow.payload_json) : null; } catch { previous = null; }
  const payload = serializeSnapshot(snapshot);
  db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)')
    .run(snapshot.clusterId, snapshot.collectedAt, payload.json);
  recordSnapshotOperationalEventsInternal(previous, snapshot);
  pruneHistoryInternal(snapshot.collectedAt);
  enforceSnapshotBudget(db, snapshot.clusterId, payload.bytes).commit();
}

function recordHistoryReducedInternal(clusterId, name, resourceKind, occurredAt) {
  recordOperationalEventInternal({
    // One event per environment per day is enough to explain the reduced history.
    eventKey:crypto.createHash('sha256').update(JSON.stringify(['history-reduced',clusterId,occurredAt.slice(0,10)])).digest('hex'),
    clusterId,clusterName:name,occurredAt,
    kind:'history-reduced',resourceKind,resource:name,
    title:'Older history reduced',
    detail:'Stored snapshots reached the storage limit for this environment. HyperWatch removed extra samples, starting with older ones.'
  });
}

// A successful poll keeps the history of its environment within the limit. An
// environment that is disabled or cannot be reached has none, but an older version
// or a restored backup can have left it more than that. So this removes the same
// samples, in the same bounded passes, and returns whether another pass is needed.
// The current state and the age limit are left alone: nothing new replaces them.
export function reduceStoredHistory(id) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const cluster = db.prepare('SELECT name,target_type FROM clusters WHERE id=?').get(id);
    if (!cluster) { db.exec('ROLLBACK'); return false; }
    const budget = enforceSnapshotBudget(db, id, 0, {expire:false,keep:currentSnapshotRow(id,'id')?.id});
    if (budget.evicted) recordHistoryReducedInternal(id,cluster.name,
      String(cluster.target_type).toLowerCase()==='standalone' ? 'standalone' : 'cluster',new Date().toISOString());
    db.exec('COMMIT');
    budget.commit();
    return budget.evicted>0 && budget.totalBytes>SNAPSHOT_BUDGET_BYTES;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

// The state now is the sample of the last successful poll. The latest time does
// not prove that: after the clock was set back, older samples are dated later
// until the clock has caught up.
function currentSnapshotRow(id, column = 'payload_json') {
  return db.prepare(`
    SELECT s.${column} FROM clusters c JOIN snapshots s ON s.cluster_id=c.id AND s.collected_at=c.last_success_at
    WHERE c.id=? ORDER BY s.id DESC LIMIT 1
  `).get(id) ?? db.prepare(`SELECT ${column} FROM snapshots WHERE cluster_id=? ORDER BY collected_at DESC,id DESC LIMIT 1`).get(id);
}

export function getLatestSnapshot(id) {
  const r = currentSnapshotRow(id);
  return r ? parseStoredSnapshot(r.payload_json) : undefined;
}

export function getSnapshotAt(id, collectedAt) {
  if (!collectedAt) return undefined;
  const r = db.prepare('SELECT payload_json FROM snapshots WHERE cluster_id=? AND collected_at=? ORDER BY id DESC LIMIT 1').get(id, collectedAt);
  return r ? parseStoredSnapshot(r.payload_json) : undefined;
}

export function getSampledSnapshotsSince(id, sinceIso, bucketSeconds = 300) {
  const rows = db.prepare(`
    SELECT s.payload_json
    FROM snapshots s
    JOIN (
      SELECT MAX(id) AS id
      FROM snapshots
      WHERE cluster_id=? AND collected_at>=?
      GROUP BY CAST(CAST(strftime('%s', collected_at) AS INTEGER) / ? AS INTEGER)
    ) sampled ON sampled.id=s.id
    ORDER BY s.collected_at ASC
  `).all(id, sinceIso, Math.max(1, Number(bucketSeconds) || 300));
  return rows.map(r => parseStoredSnapshot(r.payload_json)).filter(Boolean);
}

export function getSampledSnapshotHistory(id,sinceIso,bucketSeconds=300) {
  return readOperatorHistory(db,id,sinceIso,bucketSeconds);
}

const severityRank = severity => severity === 'critical' ? 2 : severity === 'warning' ? 1 : 0;

function upsertAlertsInternal(alerts, clusterId, {resolveMissing = true, recoveryEvidence = null} = {}) {
  const now = new Date().toISOString();
  const seen = new Set(alerts.map(a => a.fingerprint));
  const existingActive = db.prepare('SELECT * FROM alerts WHERE cluster_id=? AND active=1').all(clusterId);
  const transitions = [];

  for (const alert of alerts) {
    const priorRow = db.prepare('SELECT * FROM alerts WHERE fingerprint=?').get(alert.fingerprint);
    const prior = priorRow ? mapAlert(priorRow) : null;
    const isNewOccurrence = !prior || !prior.active;
    const firstSeenAt = isNewOccurrence ? alert.firstSeenAt : prior.firstSeenAt;

    db.prepare(`
      INSERT INTO alerts(
        id,cluster_id,cluster_name,severity,category,resource_kind,resource,title,message,
        first_seen_at,last_seen_at,active,fingerprint,resolved_at
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?,NULL)
      ON CONFLICT(fingerprint) DO UPDATE SET
        cluster_id=excluded.cluster_id,
        cluster_name=excluded.cluster_name,
        severity=excluded.severity,
        category=excluded.category,
        resource_kind=excluded.resource_kind,
        resource=excluded.resource,
        title=excluded.title,
        message=excluded.message,
        first_seen_at=excluded.first_seen_at,
        last_seen_at=excluded.last_seen_at,
        active=1,
        resolved_at=NULL
    `).run(
      alert.id, alert.clusterId, alert.clusterName, alert.severity, alert.category,
      alert.resourceKind || 'cluster', alert.resource, alert.title, alert.message, firstSeenAt, alert.lastSeenAt, alert.fingerprint
    );

    const escalated = !isNewOccurrence && severityRank(alert.severity) > severityRank(prior.severity);
    if (isNewOccurrence || escalated) {
      db.prepare('UPDATE alerts SET acknowledged_at=NULL,acknowledged_by=NULL WHERE fingerprint=?').run(alert.fingerprint);
    }
    const current = {...alert, firstSeenAt, active: true, resolvedAt: null, acknowledgedAt:null, acknowledgedBy:null};
    if (isNewOccurrence) {
      transitions.push({type: 'new', alert: current});
    } else if (escalated) {
      transitions.push({type: 'escalated', alert: current, previousSeverity: prior.severity});
    }
  }

  if (resolveMissing) {
    for (const row of existingActive) {
      if (seen.has(row.fingerprint)) continue;
      const evidence=recoveryEvidence?recoveryEvidence(mapAlert(row)):{close:true,state:'resolved',reason:'observed-healthy'};
      if(!evidence.close)continue;
      const resolvedAt=evidence.state==='resolved'?now:null;
      db.prepare('UPDATE alerts SET active=0,resolved_at=? WHERE fingerprint=?').run(resolvedAt,row.fingerprint);
      transitions.push({type:evidence.state,resolutionReason:evidence.reason,occurredAt:now,alert:{...mapAlert(row),active:false,resolvedAt}});
    }
  }

  return transitions;
}

function closeFailedPollAlert(clusterId, fingerprint, at) {
  const row = db.prepare('SELECT * FROM alerts WHERE cluster_id=? AND fingerprint=? AND active=1').get(clusterId,fingerprint);
  if (!row) return [];
  const policy = getSetting('thresholds',defaultThresholdPolicy());
  const enabled = resolveAlertFamilyEnabled(policy,clusterId,'cluster',row.cluster_name,'collection');
  db.prepare('UPDATE alerts SET active=0,resolved_at=NULL WHERE fingerprint=?').run(fingerprint);
  return [{
    type:enabled ? 'policy-threshold' : 'policy-disabled',
    resolutionReason:enabled
      ? 'Polling still failed. The consecutive failure count is below the current warning threshold.'
      : 'Polling still failed. Collection alerts are disabled by policy.',
    occurredAt:at,
    alert:{...mapAlert(row),active:false,resolvedAt:null}
  }];
}

export function upsertAlerts(alerts, clusterId, options = {}) {
  db.exec('BEGIN');
  try {
    const transitions = upsertAlertsInternal(alerts, clusterId, options);
    recordAlertTransitionsInternal(transitions);
    pruneHistoryInternal();
    db.exec('COMMIT');
    return transitions;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function storedEmailRoutingState() {
  const smtpRow = db.prepare("SELECT value_json FROM settings WHERE key='smtp'").get();
  let smtp = {};
  try {
    smtp = smtpRow ? JSON.parse(smtpRow.value_json) : {};
  } catch {
    smtp = {};
  }

  const policyRow = db.prepare("SELECT value_json FROM settings WHERE key='notification-policy'").get();
  let policy;
  try {
    policy = policyRow
      ? normalizeNotificationPolicy(JSON.parse(policyRow.value_json), {legacySmtp:smtp})
      : notificationPolicyFromLegacySmtp(smtp);
  } catch {
    policy = notificationPolicyFromLegacySmtp(smtp);
  }

  return {enabled: smtp?.enabled === true, policy};
}

function deliveredOccurrence(transition){
  const alert=transition?.alert;
  if(!alert?.fingerprint)return null;
  const row=db.prepare('SELECT last_message FROM notification_state WHERE fingerprint=?').get(alert.fingerprint);
  const receipt=parseJsonOrNull(row?.last_message);
  return receipt?.format===1&&receipt.occurrence===alert.firstSeenAt&&Array.isArray(receipt.recipients)&&receipt.closed!==true?receipt:null;
}
export function notificationRecipientsFor(transition,policyInput,{includePending=false}={}){
  const policy=normalizeNotificationPolicy(policyInput);
  const normal=notificationPolicyAllows(policy,transition);
  if(transition?.type!=='resolved')return normal?policy.recipients:[];
  if(policy.events.resolved!==true||policy.categories[transition.alert?.category]!==true)return [];
  const delivered=new Set((deliveredOccurrence(transition)?.recipients||[]).map(address=>String(address).toLowerCase()));
  let pendingEligible=false;
  if(includePending){
    for(const row of db.prepare('SELECT payload_json FROM notification_outbox WHERE fingerprint=?').all(transition.alert.fingerprint)){
      const value=parseJsonOrNull(row.payload_json),prior=value?.transition||value;
      if(prior?.type!=='resolved'&&prior?.alert?.firstSeenAt===transition.alert.firstSeenAt&&notificationPolicyAllows(policy,prior)){pendingEligible=true;break;}
    }
  }
  // Remember the occurrence, not permanent permission to email an address. Explicit
  // removal of a recipient/category or disabled resolution delivery is still honored.
  return policy.recipients.filter(address=>normal||pendingEligible||delivered.has(address.toLowerCase()));
}
function emailEligibleTransitions(transitions){
  const routing=storedEmailRoutingState();
  if(!routing.enabled)return [];
  // Event/category/severity eligibility is necessary but not sufficient for
  // delivery: without a current recipient there is nowhere safe to send it.
  return(transitions||[]).filter(transition=>notificationRecipientsFor(transition,routing.policy,{includePending:true}).length>0);
}
export function completeDeliveredNotification(id,transition,recipients,at=new Date().toISOString()){
  db.exec('BEGIN');
  try{
    const pending=db.prepare('SELECT fingerprint FROM notification_outbox WHERE id=?').get(id);
    if(!pending){db.exec('COMMIT');return false;} // Deletion during delivery must not recreate state.
    if(pending.fingerprint!==transition?.alert?.fingerprint)throw Error('Delivery receipt does not match its outbox item');
    const previous=deliveredOccurrence(transition);
    const combined=[...new Map([...(previous?.recipients||[]),...recipients].map(address=>[address.toLowerCase(),address])).values()];
    const receipt={format:1,occurrence:transition.alert.firstSeenAt,recipients:combined,closed:transition.type==='resolved',
      highestNotifiedSeverity:previous?.highestNotifiedSeverity==='critical'||transition.alert.severity==='critical'?'critical':'warning'};
    db.prepare(`INSERT INTO notification_state(fingerprint,last_message,last_sent_at) VALUES(?,?,?)
      ON CONFLICT(fingerprint) DO UPDATE SET last_message=excluded.last_message,last_sent_at=excluded.last_sent_at`)
      .run(transition.alert.fingerprint,JSON.stringify(receipt),at);
    db.prepare('DELETE FROM notification_outbox WHERE id=?').run(id);
    db.exec('COMMIT');return true;
  }catch(error){db.exec('ROLLBACK');throw error;}
}

export function listMaintenanceWindows({includeEnded = true, now = new Date().toISOString(), limit = 500} = {}) {
  const safeLimit = Math.max(1, Math.min(1000, Math.trunc(Number(limit) || 500)));
  const rows = includeEnded
    ? db.prepare('SELECT * FROM maintenance_windows ORDER BY starts_at DESC,created_at DESC LIMIT ?').all(safeLimit)
    : db.prepare('SELECT * FROM maintenance_windows WHERE ended_at IS NULL AND (ends_at IS NULL OR ends_at>?) ORDER BY starts_at ASC,created_at ASC LIMIT ?').all(now, safeLimit);
  return rows.map(mapMaintenanceWindow);
}

// Every open window, plus the named ones whatever their state. History paging
// must never decide whether a window has ended.
export function listMaintenanceWindowsForNotices(ids, now = new Date().toISOString()) {
  const open = listMaintenanceWindows({includeEnded:false, now, limit:1000});
  const seen = new Set(open.map(window => window.id));
  return [...open, ...[...new Set(ids)].filter(id => !seen.has(id)).map(getMaintenanceWindow).filter(Boolean)];
}

export const getMaintenanceWindow = id => {
  const row = db.prepare('SELECT * FROM maintenance_windows WHERE id=?').get(id);
  return row ? mapMaintenanceWindow(row) : undefined;
};

export function listEndedMaintenanceWindows(now = new Date().toISOString(), limit = 200) {
  const safeLimit = Math.max(1, Math.min(1000, Math.trunc(Number(limit) || 200)));
  return db.prepare(`
    SELECT *
    FROM maintenance_windows
    WHERE ended_at IS NOT NULL OR (ends_at IS NOT NULL AND ends_at<=?)
    ORDER BY COALESCE(ended_at,ends_at) DESC,created_at DESC
    LIMIT ?
  `).all(now, safeLimit).map(mapMaintenanceWindow);
}

export function insertMaintenanceWindow(window, actor, at = new Date().toISOString()) {
  db.prepare(`
    INSERT INTO maintenance_windows(
      id,scope_type,cluster_id,cluster_name,resources_json,starts_at,ends_at,reason,description,
      created_at,created_by,updated_at,updated_by,ended_at,ended_by
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,NULL,NULL)
  `).run(
    window.id, window.scopeType, window.clusterId || null, window.clusterName || '', JSON.stringify(window.resources || []),
    window.startsAt, window.endsAt || null, window.reason, window.description || '',
    at, actor, at, actor
  );
  return getMaintenanceWindow(window.id);
}

export function updateMaintenanceWindow(id, window, actor, at = new Date().toISOString()) {
  const existing = getMaintenanceWindow(id);
  if (!existing) return undefined;
  if (existing.endedAt) throw new Error('Ended maintenance windows cannot be changed.');
  db.prepare(`
    UPDATE maintenance_windows
    SET scope_type=?,cluster_id=?,cluster_name=?,resources_json=?,starts_at=?,ends_at=?,reason=?,description=?,updated_at=?,updated_by=?
    WHERE id=?
  `).run(
    window.scopeType, window.clusterId || null, window.clusterName || '', JSON.stringify(window.resources || []),
    window.startsAt, window.endsAt || null, window.reason, window.description || '',
    at, actor, id
  );
  return getMaintenanceWindow(id);
}

export function endMaintenanceWindow(id, actor, at = new Date().toISOString()) {
  const existing = getMaintenanceWindow(id);
  if (!existing) return undefined;
  if (existing.endedAt) return existing;
  db.prepare('UPDATE maintenance_windows SET ended_at=?,ended_by=?,updated_at=?,updated_by=? WHERE id=?')
    .run(at, actor, at, actor, id);
  return getMaintenanceWindow(id);
}


export function activeMaintenanceWindows(now = new Date().toISOString()) {
  return listMaintenanceWindows({includeEnded:false, now}).filter(window => maintenanceStatus(window, now) === 'active');
}

function matchingMaintenanceWindows(alert, now = new Date().toISOString()) {
  return activeMaintenanceWindows(now).filter(window => maintenanceMatchesAlert(window, alert, now));
}

function recordSuppressedNotificationInternal(transition, maintenanceWindows, now = new Date().toISOString(), snapshotCollectedAt = null) {
  const alert = transition?.alert;
  const eventKey = notificationEventKey(transition);
  if (!eventKey || !alert || !maintenanceWindows?.length) return 0;
  const result = db.prepare(`
    INSERT OR IGNORE INTO suppressed_notifications(
      event_key,cluster_id,fingerprint,transition_type,payload_json,suppressed_at,maintenance_window_ids_json,maintenance_windows_json
    ) VALUES(?,?,?,?,?,?,?,?)
  `).run(
    eventKey,
    alert.clusterId,
    alert.fingerprint,
    String(transition.type || 'new'),
    JSON.stringify({transition, snapshotCollectedAt}),
    now,
    JSON.stringify(maintenanceWindows.map(window => window.id)),
    JSON.stringify(maintenanceWindows.map(window => ({
      id: window.id,
      scopeType: window.scopeType,
      clusterId: window.clusterId || '',
      clusterName: window.clusterName || '',
      resources: window.resources || [],
      startsAt: window.startsAt,
      endsAt: window.endsAt || null,
      reason: window.reason,
      description: window.description || ''
    })))
  );
  const cutoff = new Date(Date.now() - 90 * 86400000).toISOString();
  db.prepare('DELETE FROM suppressed_notifications WHERE released_at IS NOT NULL AND suppressed_at < ?').run(cutoff);
  const capBoundary = db.prepare('SELECT id FROM suppressed_notifications WHERE released_at IS NOT NULL ORDER BY id DESC LIMIT 1 OFFSET 49999').get();
  if (capBoundary) db.prepare('DELETE FROM suppressed_notifications WHERE released_at IS NOT NULL AND id < ?').run(capBoundary.id);
  return Number(result.changes || 0);
}

export function recordSuppressedNotification(transition, maintenanceWindows, now = new Date().toISOString(), snapshotCollectedAt = null) {
  const recorded = recordSuppressedNotificationInternal(transition, maintenanceWindows, now, snapshotCollectedAt);
  if (recorded) pruneHeldNotifications(db, transition.alert.clusterId);
  return recorded;
}

export function listSuppressedNotifications(limit = 100) {
  const safeLimit = Math.max(1, Math.min(500, Math.trunc(Number(limit) || 100)));
  return db.prepare(`
    SELECT * FROM suppressed_notifications
    ORDER BY suppressed_at DESC,id DESC
    LIMIT ?
  `).all(safeLimit).map(row => {
    let payload = null;
    let maintenanceWindowIds = [];
    let maintenanceWindows = [];
    try { payload = JSON.parse(row.payload_json); } catch {}
    try { maintenanceWindowIds = JSON.parse(row.maintenance_window_ids_json); } catch {}
    try { maintenanceWindows = JSON.parse(row.maintenance_windows_json || '[]'); } catch {}
    return {
      id: row.id,
      eventKey: row.event_key,
      clusterId: row.cluster_id,
      fingerprint: row.fingerprint,
      transitionType: row.transition_type,
      transition: payload?.transition || null,
      snapshotCollectedAt: payload?.snapshotCollectedAt || null,
      suppressedAt: row.suppressed_at,
      maintenanceWindowIds: Array.isArray(maintenanceWindowIds) ? maintenanceWindowIds : [],
      maintenanceWindows: Array.isArray(maintenanceWindows) ? maintenanceWindows : [],
      releasedAt: row.released_at || null,
      releaseAction: row.release_action || null
    };
  });
}

function releaseSuppressedFingerprintInternal(fingerprint, at, action) {
  return db.prepare(`
    UPDATE suppressed_notifications
    SET released_at=?,release_action=?
    WHERE fingerprint=? AND released_at IS NULL
  `).run(at, action, fingerprint);
}

function discardPendingMaintenanceRecoveryInternal(fingerprint) {
  if (!fingerprint) return 0;
  const rows = db.prepare('SELECT id,payload_json FROM notification_outbox WHERE fingerprint=?').all(fingerprint);
  let removed = 0;
  const del = db.prepare('DELETE FROM notification_outbox WHERE id=?');
  for (const row of rows) {
    let payload;
    try { payload = JSON.parse(row.payload_json); } catch { continue; }
    const transition = payload?.transition || payload;
    if (transition?.maintenanceRecovery !== true) continue;
    removed += Number(del.run(row.id).changes || 0);
  }
  return removed;
}

function pendingNotificationRepresentsAlertState(item, alert) {
  if (!item || item.payloadError || !alert) return false;
  const transition = item.transition;
  const pendingAlert = transition?.alert;
  if (!transition || !pendingAlert) return false;
  if (String(pendingAlert.fingerprint || '') !== String(alert.fingerprint || '')) return false;
  if (String(pendingAlert.firstSeenAt || '') !== String(alert.firstSeenAt || '')) return false;

  if (alert.active) {
    return transition.type !== 'resolved' &&
      pendingAlert.active !== false &&
      String(pendingAlert.severity || '') === String(alert.severity || '');
  }

  return transition.type === 'resolved' &&
    pendingAlert.active === false &&
    String(pendingAlert.resolvedAt || '') === String(alert.resolvedAt || '');
}

function reconcilePendingNotificationStateInternal(alert) {
  if (!alert?.fingerprint) return {hasCurrent:false,removed:0};
  const rows = db.prepare('SELECT * FROM notification_outbox WHERE fingerprint=? ORDER BY id ASC').all(alert.fingerprint);
  const del = db.prepare('DELETE FROM notification_outbox WHERE id=?');
  let hasCurrent = false;
  let removed = 0;

  for (const row of rows) {
    const item = mapNotificationOutboxRow(row);
    if (item.payloadError) continue;
    if (!hasCurrent && pendingNotificationRepresentsAlertState(item, alert)) {
      hasCurrent = true;
      continue;
    }
    removed += Number(del.run(row.id).changes || 0);
  }

  return {hasCurrent,removed};
}

function alertFreshEnoughForMaintenanceRecovery(alert, now = new Date().toISOString()) {
  const cluster = db.prepare('SELECT poll_interval_seconds,last_error,last_attempt_at,last_success_at,last_poll_at FROM clusters WHERE id=?').get(alert.clusterId);
  if (!cluster) return false;
  const nowMs = new Date(now).getTime();
  const failedPoll = cluster.last_error != null;
  const stateProofAt = failedPoll ? cluster.last_attempt_at : (cluster.last_success_at || cluster.last_poll_at);
  if (failedPoll) {
    // A failed attempt proves only its own collection failure.
    if (alert.category !== 'collection' || !['Cluster poll failed','Standalone host poll failed'].includes(alert.title) ||
        alert.lastSeenAt !== stateProofAt) return false;
  } else {
    const observation = getSetting('alert-observation:'+alert.clusterId,{})?.[alert.fingerprint];
    if (observation ? observation.state !== 'observed' : alert.lastSeenAt !== stateProofAt) return false;
  }
  const stateProofMs = new Date(stateProofAt).getTime();
  const alertSeenMs = new Date(alert.lastSeenAt || '').getTime();
  if (![nowMs, stateProofMs, alertSeenMs].every(Number.isFinite)) return false;
  const freshnessMs = Math.max(Number(cluster.poll_interval_seconds || 60) * 2, 120) * 1000;
  return nowMs - stateProofMs <= freshnessMs && nowMs - alertSeenMs <= freshnessMs;
}

function activeAfterMaintenance(alert) {
  return {...alert,message:`Condition remains active after maintenance ended. ${alert.message}`};
}

export function prepareNotificationDelivery(item, now = new Date().toISOString()) {
  if (!db.prepare('SELECT 1 FROM notification_outbox WHERE id=?').get(item.id)) return null;
  const transition = item.transition;
  if (transition?.maintenanceRecovery !== true || !transition.alert) return item;
  const row = db.prepare('SELECT * FROM alerts WHERE fingerprint=?').get(item.fingerprint);
  const alert = row && mapAlert(row);
  if (alert?.active && alert.firstSeenAt === transition.alert.firstSeenAt &&
      alert.severity === transition.alert.severity && alertFreshEnoughForMaintenanceRecovery(alert,now)) {
    if (alert.lastSeenAt === transition.alert.lastSeenAt && activeAfterMaintenance(alert).message === transition.alert.message) return item;
    const snapshot = currentSnapshotRow(alert.clusterId,'collected_at');
    return {...item,snapshotCollectedAt:snapshot?.collected_at || null,
      transition:{...transition,alert:activeAfterMaintenance({...alert,targetType:transition.alert.targetType})}};
  }

  // The queued ACTIVE can lose its evidence between reconciliation and SMTP.
  // Return the matching suppression to reconciliation so a later observed poll
  // can generate a current message. Leave historical and newer releases alone.
  db.exec('BEGIN');
  try {
    if (alert?.active && alert.firstSeenAt === transition.alert.firstSeenAt) {
      db.prepare(`UPDATE suppressed_notifications SET released_at=NULL,release_action=NULL
        WHERE fingerprint=? AND released_at=? AND release_action='queued'`)
        .run(item.fingerprint,transition.maintenanceEndedAt);
    }
    db.prepare('DELETE FROM notification_outbox WHERE id=?').run(item.id);
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
  return null;
}

export function reconcileMaintenanceNotificationRecovery(now = new Date().toISOString()) {
  db.exec('BEGIN');
  try {
    const routing = storedEmailRoutingState();
    if (!routing.enabled) {
      db.exec('COMMIT');
      return {queued:0,released:0};
    }

    const fingerprints = db.prepare(`
      SELECT fingerprint,MAX(id) AS latest_id
      FROM suppressed_notifications
      WHERE released_at IS NULL
      GROUP BY fingerprint
      ORDER BY latest_id ASC
    `).all();
    const activeWindows = activeMaintenanceWindows(now);

    let queued = 0;
    let released = 0;
    for (const item of fingerprints) {
      const alertRow = db.prepare('SELECT * FROM alerts WHERE fingerprint=?').get(item.fingerprint);
      if (!alertRow) {
        released += Number(releaseSuppressedFingerprintInternal(item.fingerprint, now, 'resolved').changes || 0);
        continue;
      }

      const targetType=String(getTarget(alertRow.cluster_id)?.targetType || 'cluster').toLowerCase()==='standalone'
        ? 'standalone'
        : 'cluster';
      const alert = {...mapAlert(alertRow),targetType};
      if (!alert.active) {
        const closure={type:'resolved',alert};
        const hadDelivery=!!deliveredOccurrence(closure);
        if(alert.resolvedAt&&hadDelivery&&activeWindows.some(window=>maintenanceMatchesAlert(window,alert,now)))continue;
        if(alert.resolvedAt&&hadDelivery&&notificationRecipientsFor(closure,routing.policy).length&&
          !activeWindows.some(window=>maintenanceMatchesAlert(window,alert,now))){
          const inserted=queueNotificationEventsInternal([closure],now,alert.lastSeenAt||null);
          queued+=inserted;
          released+=Number(releaseSuppressedFingerprintInternal(item.fingerprint,now,inserted?'queued':'superseded').changes||0);
          continue;
        }
        const pendingState = reconcilePendingNotificationStateInternal(alert);
        released += Number(releaseSuppressedFingerprintInternal(
          item.fingerprint,
          now,
          pendingState.hasCurrent ? 'superseded' : alert.resolvedAt ? 'resolved' : 'closed-without-recovery'
        ).changes || 0);
        continue;
      }

      if (activeWindows.some(window => maintenanceMatchesAlert(window, alert, now))) continue;
      if (!alertFreshEnoughForMaintenanceRecovery(alert, now)) continue;

      const pendingState = reconcilePendingNotificationStateInternal(alert);
      if (pendingState.hasCurrent) {
        released += Number(releaseSuppressedFingerprintInternal(item.fingerprint, now, 'superseded').changes || 0);
        continue;
      }

      const transition = {
        type:'new',
        maintenanceRecovery:true,
        maintenanceEndedAt:now,
        alert:activeAfterMaintenance(alert)
      };

      let action = 'policy-suppressed';
      if (notificationPolicyAllows(routing.policy, transition)) {
        const snapshotRow = currentSnapshotRow(alert.clusterId,'collected_at');
        const inserted = queueNotificationEventsInternal([transition], now, snapshotRow?.collected_at || null);
        queued += inserted;
        action = inserted ? 'queued' : 'superseded';
      }
      released += Number(releaseSuppressedFingerprintInternal(item.fingerprint, now, action).changes || 0);
    }

    db.exec('COMMIT');
    return {queued,released};
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function routeNotificationTransitionsInternal(transitions, now = new Date().toISOString(), snapshotCollectedAt = null) {
  const allTransitions = Array.isArray(transitions) ? transitions : [];
  for (const transition of allTransitions) {
    if (transition?.maintenanceRecovery === true) continue;
    const fingerprint = transition?.alert?.fingerprint;
    if (fingerprint) discardPendingMaintenanceRecoveryInternal(fingerprint);
    if(fingerprint&&nonRecoveryClosures.has(transition.type)){
      // A policy/removal closure supersedes this occurrence's pending delivery.
      // An earlier occurrence may still have an ordered opening and real recovery.
      const pending=db.prepare('SELECT * FROM notification_outbox WHERE fingerprint=?').all(fingerprint);
      const remove=db.prepare('DELETE FROM notification_outbox WHERE id=?');
      for(const row of pending){
        if(mapNotificationOutboxRow(row).transition?.alert?.firstSeenAt===transition.alert.firstSeenAt) remove.run(row.id);
      }
      releaseSuppressedFingerprintInternal(fingerprint,now,transition.type);
    }
  }

  const eligible = emailEligibleTransitions(allTransitions);
  const deliverable = [];
  let suppressed = 0;
  for (const transition of eligible) {
    const windows = matchingMaintenanceWindows(transition?.alert, now);
    if (windows.length) {
      suppressed += recordSuppressedNotificationInternal(transition, windows, now, snapshotCollectedAt);
    } else {
      const fingerprint = transition?.alert?.fingerprint;
      if (fingerprint) releaseSuppressedFingerprintInternal(fingerprint, now, 'superseded');
      deliverable.push(transition);
    }
  }
  if (suppressed) {
    for (const clusterId of new Set(eligible.map(transition => transition.alert.clusterId))) pruneHeldNotifications(db, clusterId);
  }
  return {queued: queueNotificationEventsInternal(deliverable, now, snapshotCollectedAt), suppressed};
}

function queueNotificationEventsInternal(transitions, now = new Date().toISOString(), snapshotCollectedAt = null) {
  if (!Array.isArray(transitions) || !transitions.length) return 0;
  const stmt = db.prepare(`
    INSERT OR IGNORE INTO notification_outbox(
      event_key,cluster_id,fingerprint,transition_type,payload_json,created_at,attempts,next_attempt_at,last_attempt_at,last_error
    ) VALUES(?,?,?,?,?,?,0,?,NULL,NULL)
  `);
  let queued = 0;
  const pending = new Map();
  for (const transition of transitions) {
    const alert = transition?.alert;
    const eventKey = notificationEventKey(transition);
    if (!eventKey || !alert?.clusterId) continue;
    if (!pending.has(alert.clusterId)) pending.set(alert.clusterId, Number(
      db.prepare('SELECT COUNT(*) AS count FROM notification_outbox WHERE cluster_id=?').get(alert.clusterId).count));
    if (pending.get(alert.clusterId) >= MAX_PENDING_NOTIFICATIONS) continue;
    const result = stmt.run(
      eventKey,
      alert.clusterId,
      alert.fingerprint,
      String(transition.type || 'new'),
      JSON.stringify({transition, snapshotCollectedAt}),
      now,
      now
    );
    queued += Number(result.changes || 0);
    pending.set(alert.clusterId, pending.get(alert.clusterId) + Number(result.changes || 0));
  }
  return queued;
}

function closeReplacedVmAlertOccurrencesInternal(alerts, clusterId, previousObservations, vmIdentity, at) {
  const transitions = [];
  for (const alert of Array.isArray(alerts) ? alerts : []) {
    if (alert?.resourceKind !== 'vm' || !alert.fingerprint) continue;
    const priorId = String(previousObservations?.[alert.fingerprint]?.resourceId || '').trim();
    const currentId = String(vmIdentity(alert) || '').trim();
    if (!priorId || !currentId || priorId.toLowerCase() === currentId.toLowerCase()) continue;

    const row = db.prepare('SELECT * FROM alerts WHERE fingerprint=? AND cluster_id=? AND active=1')
      .get(alert.fingerprint, clusterId);
    if (!row) continue;

    // The display fingerprint intentionally stays name-based. Close the old stable VM
    // occurrence first so a replacement VM with the same name starts a fresh occurrence.
    db.prepare('UPDATE alerts SET active=0,resolved_at=NULL WHERE fingerprint=?').run(alert.fingerprint);
    transitions.push({
      type:'resource-removed',
      resolutionReason:'Stable VM identity changed for the same resource name; the prior VM alert occurrence was closed before evaluating the replacement.',
      occurredAt:at,
      alert:{...mapAlert(row),active:false,resolvedAt:null}
    });
  }
  return transitions;
}

export function commitSuccessfulPoll(snapshot) {
  db.exec('BEGIN');
  try {
    snapshot.alerts = boundedAlerts(snapshot.alerts);
    const previousRow = currentSnapshotRow(snapshot.clusterId);
    let previous = null;
    try { previous = previousRow?.payload_json ? JSON.parse(previousRow.payload_json) : null; } catch { previous = null; }
    const priorCluster = db.prepare('SELECT name,last_error,target_type FROM clusters WHERE id=?').get(snapshot.clusterId);
    const observations={};
    const policy=getSetting('thresholds',defaultThresholdPolicy());
    const previousObservations=getSetting('alert-observation:'+snapshot.clusterId,{});
    const resourceIdentity=(alert,source)=>{
      if(alert.resourceKind==='host' && source?.targetType==='standalone')return source.stableIdentity||null;
      if(alert.resourceKind!=='vm')return null;
      const matches=(source?.vms||[]).filter(vm=>String(vm.name).toLowerCase()===String(alert.resource).toLowerCase());
      return matches.length===1?String(matches[0].id||'')||null:null;
    };
    const recoveryEvidence=alert=>{
      const resourceId=previousObservations?.[alert.fingerprint]?.resourceId||resourceIdentity(alert,previous);
      const result=alertRecoveryEvidence(alert,snapshot,policy,previous,resourceId);
      observations[alert.fingerprint]={...result,resourceId};return result;
    };
    const identityTransitions=closeReplacedVmAlertOccurrencesInternal(
      snapshot.alerts,
      snapshot.clusterId,
      previousObservations,
      alert=>resourceIdentity(alert,snapshot),
      snapshot.collectedAt || new Date().toISOString()
    );
    for(const alert of snapshot.alerts||[])observations[alert.fingerprint]={state:'observed',resourceId:resourceIdentity(alert,snapshot)};
    const pollTargetType=String(snapshot.targetType || priorCluster?.target_type || 'cluster').toLowerCase()==='standalone'
      ? 'standalone'
      : 'cluster';
    const transitions=[
      ...identityTransitions,
      ...upsertAlertsInternal(snapshot.alerts||[],snapshot.clusterId,{resolveMissing:true,recoveryEvidence})
    ].map(transition => transition?.alert
      ? {...transition,alert:{...transition.alert,targetType:pollTargetType}}
      : transition);
    saveSetting('alert-observation:'+snapshot.clusterId,observations);
    recordAlertTransitionsInternal(transitions);
    routeNotificationTransitionsInternal(transitions,new Date().toISOString(),snapshot.collectedAt);
    const effectiveAlerts=mapObservedAlerts(db.prepare('SELECT * FROM alerts WHERE cluster_id=? AND active=1').all(snapshot.clusterId));
    // Unverified alerts stay active across polls, so check the accumulated set too.
    assertActiveAlertCount(effectiveAlerts.length);
    const hasUnverified=effectiveAlerts.some(alert=>alert.observationState==='unverified');
    const evidenceComplete=snapshot.health?.evidenceComplete===true;
    const scoredHealth=pollTargetType==='standalone'||hasUnverified
      ? healthFromAlerts(effectiveAlerts,pollTargetType,{evidenceComplete})
      : provenHealth(snapshot.health);
    const storedSnapshot={...snapshot,targetType:pollTargetType,alerts:effectiveAlerts,
      health:hasUnverified?{...scoredHealth,observationComplete:false}:scoredHealth};

    const payload = serializeSnapshot(storedSnapshot);
    db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)')
      .run(snapshot.clusterId, snapshot.collectedAt, payload.json);
    recordSnapshotOperationalEventsInternal(previous, storedSnapshot);
    if (priorCluster?.last_error) {
      const resourceKind=pollTargetType==='standalone'?'standalone':'cluster';
      recordOperationalEventInternal({
        clusterId:snapshot.clusterId,clusterName:snapshot.clusterName || priorCluster.name,occurredAt:snapshot.collectedAt,
        kind:'collection-recovered',resourceKind,resource:snapshot.clusterName || priorCluster.name,
        title:'Collection recovered',
        detail:resourceKind==='standalone'
          ? 'The standalone host poll completed successfully after a previous collection failure.'
          : 'The cluster poll completed successfully after a previous collection failure.',
        evidence:{previousError:historyText(priorCluster.last_error,1000)}
      });
    }
    const budget = enforceSnapshotBudget(db, snapshot.clusterId, payload.bytes);
    if (budget.evicted) recordHistoryReducedInternal(snapshot.clusterId,snapshot.clusterName || priorCluster?.name,pollTargetType,snapshot.collectedAt);
    pruneClosedAlerts(db, snapshot.clusterId);

    const clusterUpdate = db.prepare('UPDATE clusters SET last_poll_at=?,last_attempt_at=?,last_success_at=?,last_error=NULL,consecutive_failures=0 WHERE id=?')
      .run(snapshot.collectedAt, snapshot.collectedAt, snapshot.collectedAt, snapshot.clusterId);
    if (Number(clusterUpdate.changes || 0) !== 1) throw new Error('Hyper-V environment disappeared during successful poll commit');
    pruneHistoryInternal(snapshot.collectedAt);

    db.exec('COMMIT');
    budget.commit();
    Object.assign(snapshot,{alerts:storedSnapshot.alerts,health:storedSnapshot.health});
    return transitions;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

export function commitFailedPoll(clusterId, attemptAt, errorMessage, alertOrFactory, {resolveFingerprint = null} = {}) {
  db.exec('BEGIN');
  try {
    const priorCluster = db.prepare('SELECT name,last_error,consecutive_failures,target_type FROM clusters WHERE id=?').get(clusterId);
    const clusterUpdate = db.prepare('UPDATE clusters SET last_attempt_at=?,last_error=?,consecutive_failures=consecutive_failures+1 WHERE id=?')
      .run(attemptAt, errorMessage, clusterId);
    if (Number(clusterUpdate.changes || 0) !== 1) throw new Error('Hyper-V environment disappeared during failed poll commit');

    const state = db.prepare('SELECT consecutive_failures FROM clusters WHERE id=?').get(clusterId);
    const consecutiveFailures = Math.max(1, Number(state?.consecutive_failures) || 1);
    if (priorCluster && !priorCluster.last_error) {
      const resourceKind=String(priorCluster.target_type || 'cluster').toLowerCase()==='standalone'?'standalone':'cluster';
      recordOperationalEventInternal({
        clusterId,clusterName:priorCluster.name || clusterId,occurredAt:attemptAt,kind:'collection-failed',
        resourceKind,resource:priorCluster.name || clusterId,title:'Collection failed',
        detail:historyText(errorMessage,2000),evidence:{consecutiveFailures}
      });
    }
    const alert = typeof alertOrFactory === 'function'
      ? alertOrFactory(consecutiveFailures)
      : alertOrFactory;

    let transitions = alert
      ? upsertAlertsInternal([alert], clusterId, {resolveMissing:false})
      : [];
    if (alert) {
      const key = 'alert-observation:'+clusterId;
      const observations = getSetting(key,{});
      if (observations?.[alert.fingerprint] && observations[alert.fingerprint].state !== 'observed') {
        observations[alert.fingerprint] = {state:'observed'};
        saveSetting(key,observations);
      }
    } else if (resolveFingerprint) {
      transitions = closeFailedPollAlert(clusterId, resolveFingerprint, attemptAt);
    }
    const pollTargetType=String(priorCluster?.target_type || 'cluster').toLowerCase()==='standalone'
      ? 'standalone'
      : 'cluster';
    transitions=transitions.map(transition => transition?.alert
      ? {...transition,alert:{...transition.alert,targetType:pollTargetType}}
      : transition);
    recordAlertTransitionsInternal(transitions);

    const latestSnapshot = currentSnapshotRow(clusterId,'collected_at');
    routeNotificationTransitionsInternal(transitions, new Date().toISOString(), latestSnapshot?.collected_at || null);
    pruneHistoryInternal(attemptAt);
    db.exec('COMMIT');
    return transitions;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function mapObservedAlerts(rows){
  const cache=new Map();
  return rows.map(row=>{
    if(!cache.has(row.cluster_id))cache.set(row.cluster_id,getSetting('alert-observation:'+row.cluster_id,{}));
    const observation=cache.get(row.cluster_id)?.[row.fingerprint];
    const current = row.active ? observation : terminalObservation(row);
    return {...mapAlertWithState(row),observationState:current?.state || 'observed',observationReason:current?.reason || null};
  });
}
export const listActiveAlerts = () => mapObservedAlerts(db.prepare(`
  SELECT a.*,EXISTS(SELECT 1 FROM suppressed_notifications s WHERE s.fingerprint=a.fingerprint AND s.released_at IS NULL) AS suppressed
  FROM alerts a WHERE a.active=1 ORDER BY CASE a.severity WHEN 'critical' THEN 0 ELSE 1 END,a.last_seen_at DESC
`).all());

export function listAlertHistory(filters = {}) {
  const conditions=['1=1'];
  const params=[];
  const clusterId=historyText(filters.clusterId,128);
  const severity=['warning','critical'].includes(String(filters.severity||'').toLowerCase()) ? String(filters.severity).toLowerCase() : '';
  const category=historyText(filters.category,80).toLowerCase();
  const resource=historyText(filters.resource,256).toLowerCase();
  const search=historyText(filters.search,256).toLowerCase();
  const state=['active','acknowledged','suppressed','resolved'].includes(String(filters.state||'').toLowerCase()) ? String(filters.state).toLowerCase() : '';
  const since=historyText(filters.since,64);
  const limit=Math.max(1,Math.min(1000,Math.trunc(Number(filters.limit)||250)));
  if(clusterId){conditions.push('a.cluster_id=?');params.push(clusterId);}
  if(since){conditions.push('COALESCE(a.resolved_at,a.last_seen_at)>=?');params.push(since);}
  if(severity){conditions.push('lower(a.severity)=?');params.push(severity);}
  if(category){conditions.push('lower(a.category)=?');params.push(category);}
  if(resource){conditions.push('lower(a.resource) LIKE ?');params.push('%'+resource+'%');}
  if(search){
    conditions.push("lower(a.title || ' ' || a.message || ' ' || a.resource || ' ' || a.cluster_name) LIKE ?");
    params.push('%'+search+'%');
  }
  const suppressedSql='EXISTS(SELECT 1 FROM suppressed_notifications s WHERE s.fingerprint=a.fingerprint AND s.released_at IS NULL)';
  if(state==='resolved') conditions.push('a.active=0 AND a.resolved_at IS NOT NULL');
  else if(state==='suppressed') conditions.push('a.active=1 AND '+suppressedSql);
  else if(state==='acknowledged') conditions.push('a.active=1 AND a.acknowledged_at IS NOT NULL AND NOT '+suppressedSql);
  else if(state==='active') conditions.push('a.active=1 AND a.acknowledged_at IS NULL AND NOT '+suppressedSql);
  const rows=db.prepare(`
    SELECT a.*, ${suppressedSql} AS suppressed,s.value_json AS terminal_json
    FROM alerts a LEFT JOIN settings s ON s.key='alert-terminal:' || a.fingerprint
    WHERE ${conditions.join(' AND ')}
    ORDER BY COALESCE(a.resolved_at,a.last_seen_at) DESC,a.last_seen_at DESC
    LIMIT ?
  `).all(...params,limit);
  return mapObservedAlerts(rows);
}

export function listAlertEvents(filters = {}) {
  const conditions=['1=1'];
  const params=[];
  const fingerprint=String(filters.fingerprint || '');
  const clusterId=historyText(filters.clusterId,128);
  const since=historyText(filters.since,64);
  const limit=Math.max(1,Math.min(2000,Math.trunc(Number(filters.limit)||500)));
  if(fingerprint){conditions.push('fingerprint=?');params.push(fingerprint);}
  if(clusterId){conditions.push('cluster_id=?');params.push(clusterId);}
  if(since){conditions.push('occurred_at>=?');params.push(since);}
  return db.prepare(`
    SELECT * FROM alert_events
    WHERE ${conditions.join(' AND ')}
    ORDER BY occurred_at DESC,id DESC
    LIMIT ?
  `).all(...params,limit).map(row=>({
    id:row.id,fingerprint:row.fingerprint,clusterId:row.cluster_id,clusterName:row.cluster_name,
    occurredAt:row.occurred_at,eventType:row.event_type,severity:row.severity,category:row.category,
    resourceKind:row.resource_kind,resource:row.resource,title:row.title,message:row.message,
    actor:row.actor||null,note:row.note||null,metadata:parseJsonOrNull(row.metadata_json)
  }));
}

export function acknowledgeAlert(fingerprint, actor, note = '', at = new Date().toISOString()) {
  const key=String(fingerprint || '');
  const by=historyText(actor,256);
  if(!key||!by) throw new Error('Alert fingerprint and actor are required.');
  db.exec('BEGIN');
  try{
    const row=db.prepare('SELECT * FROM alerts WHERE fingerprint=?').get(key);
    if(!row){db.exec('ROLLBACK');return undefined;}
    if(!row.active){
      const terminal=db.prepare('SELECT value_json FROM settings WHERE key=?').get('alert-terminal:'+key);
      db.exec('ROLLBACK');
      return mapAlertWithState({...row,terminal_json:terminal?.value_json});
    }
    if(row.acknowledged_at){
      db.exec('ROLLBACK');
      const current=db.prepare(`
        SELECT a.*, EXISTS(SELECT 1 FROM suppressed_notifications s WHERE s.fingerprint=a.fingerprint AND s.released_at IS NULL) AS suppressed
        FROM alerts a WHERE a.fingerprint=?
      `).get(key);
      return mapAlertWithState(current);
    }
    db.prepare('UPDATE alerts SET acknowledged_at=?,acknowledged_by=? WHERE fingerprint=?').run(at,by,key);
    const alert={...mapAlert(row),acknowledgedAt:at,acknowledgedBy:by};
    recordAlertEventInternal({alert,eventType:'acknowledged',occurredAt:at,actor:by,note});
    recordOperationalEventInternal({
      clusterId:alert.clusterId,clusterName:alert.clusterName,occurredAt:at,kind:'alert-acknowledged',
      resourceKind:alert.resourceKind,resource:alert.resource,title:`Alert acknowledged: ${alert.title}`,
      detail:note?historyText(note,2000):`Acknowledged by ${by}`,
      evidence:{fingerprint:key,actor:by}
    });
    pruneHistoryInternal(at);
    db.exec('COMMIT');
    const updated=db.prepare(`
      SELECT a.*, EXISTS(SELECT 1 FROM suppressed_notifications s WHERE s.fingerprint=a.fingerprint AND s.released_at IS NULL) AS suppressed
      FROM alerts a WHERE a.fingerprint=?
    `).get(key);
    return mapAlertWithState(updated);
  }catch(error){db.exec('ROLLBACK');throw error;}
}

export function addAlertNote(fingerprint, actor, note, at = new Date().toISOString()) {
  const key=String(fingerprint || '');
  const by=historyText(actor,256);
  const text=historyText(note,2000);
  if(!key||!by||!text) throw new Error('Alert fingerprint, actor, and note are required.');
  db.exec('BEGIN');
  try{
    const row=db.prepare('SELECT * FROM alerts WHERE fingerprint=?').get(key);
    if(!row){db.exec('ROLLBACK');return undefined;}
    const alert=mapAlert(row);
    recordAlertEventInternal({alert,eventType:'note',occurredAt:at,actor:by,note:text});
    recordOperationalEventInternal({
      clusterId:alert.clusterId,clusterName:alert.clusterName,occurredAt:at,kind:'alert-note',
      resourceKind:alert.resourceKind,resource:alert.resource,title:`Operator note: ${alert.title}`,
      detail:text,evidence:{fingerprint:key,actor:by}
    });
    pruneHistoryInternal(at);
    db.exec('COMMIT');
    return {fingerprint:key,actor:by,note:text,occurredAt:at};
  }catch(error){db.exec('ROLLBACK');throw error;}
}

export function listOperationalEvents(filters = {}) {
  const conditions=['1=1'];
  const params=[];
  const clusterId=historyText(filters.clusterId,128);
  const since=historyText(filters.since,64);
  const kind=historyText(filters.kind,80).toLowerCase();
  const limit=Math.max(1,Math.min(2000,Math.trunc(Number(filters.limit)||500)));
  if(clusterId){conditions.push('cluster_id=?');params.push(clusterId);}
  if(since){conditions.push('occurred_at>=?');params.push(since);}
  if(kind){conditions.push('lower(kind)=?');params.push(kind);}
  const events=db.prepare(`
    SELECT * FROM operational_events
    WHERE ${conditions.join(' AND ')}
    ORDER BY occurred_at DESC,id DESC
    LIMIT ?
  `).all(...params,limit).map(row=>({
    id:row.id,clusterId:row.cluster_id,clusterName:row.cluster_name,occurredAt:row.occurred_at,
    kind:row.kind,resourceKind:row.resource_kind,resource:row.resource,title:row.title,detail:row.detail,
    evidence:parseJsonOrNull(row.evidence_json)
  }));
  const groupsByCluster=new Map();
  for(const event of events){
    const time=new Date(event.occurredAt).getTime();
    if(!Number.isFinite(time)) continue;
    if(!groupsByCluster.has(event.clusterId)) groupsByCluster.set(event.clusterId,[]);
    const groups=groupsByCluster.get(event.clusterId);
    const current=groups.at(-1);
    if(!current || current.anchorTime-time>300000){
      groups.push({anchorTime:time,events:[event]});
    } else {
      current.events.push(event);
    }
  }
  for(const groups of groupsByCluster.values()){
    for(const group of groups){
      if(group.events.length<2) continue;
      const correlationId=crypto.createHash('sha1').update(group.events.map(event=>event.id).sort((a,b)=>a-b).join(',')).digest('hex').slice(0,12);
      for(const event of group.events){
        event.correlation={
          id:correlationId,
          relatedCount:group.events.length-1,
          basis:'same-environment rolling 5-minute observation window',
          causal:false
        };
      }
    }
  }
  return events;
}

export function queueNotificationEvents(transitions) {
  db.exec('BEGIN');
  try {
    const queued = queueNotificationEventsInternal(transitions);
    db.exec('COMMIT');
    return queued;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

export const notificationRetryLimitMs = 15 * 60 * 1000;

export function listDeliverableNotificationEvents(now = new Date().toISOString(), limit = 25) {
  const safeLimit = Math.max(1, Math.min(100, Math.trunc(Number(limit) || 25)));
  // No retry waits longer than this. A later time means that the clock was set back.
  const latest = new Date(Date.parse(now) + notificationRetryLimitMs).toISOString();
  return db.prepare(`
    SELECT current.*
    FROM notification_outbox current
    WHERE (current.next_attempt_at<=? OR current.next_attempt_at>? OR datetime(current.next_attempt_at) IS NULL)
      AND NOT EXISTS (
        SELECT 1
        FROM notification_outbox older
        WHERE older.fingerprint=current.fingerprint
          AND older.id<current.id
      )
    ORDER BY current.id ASC
    LIMIT ?
  `).all(now, latest, safeLimit).map(row => mapNotificationOutboxRow(row));
}

function mapNotificationOutboxRow(row) {
  let transition = null;
  let payloadError = null;
  let snapshotCollectedAt = null;
  try {
    const parsed = JSON.parse(row.payload_json);
    if (parsed && typeof parsed === 'object' && parsed.transition) {
      transition = parsed.transition;
      snapshotCollectedAt = parsed.snapshotCollectedAt || null;
    } else {
      transition = parsed;
    }
  } catch (error) {
    payloadError = error.message;
  }
  return {
    id: row.id,
    eventKey: row.event_key,
    clusterId: row.cluster_id,
    fingerprint: row.fingerprint,
    transitionType: row.transition_type,
    transition,
    snapshotCollectedAt,
    payloadError,
    createdAt: row.created_at,
    attempts: row.attempts,
    nextAttemptAt: row.next_attempt_at,
    lastAttemptAt: row.last_attempt_at,
    lastError: row.last_error
  };
}

export function listDueNotificationEvents(limit = 25) {
  const safeLimit = Math.max(1, Math.min(100, Math.trunc(Number(limit) || 25)));
  return db.prepare(`
    SELECT * FROM notification_outbox
    ORDER BY id ASC
    LIMIT ?
  `).all(safeLimit).map(row => mapNotificationOutboxRow(row));
}

export const completeNotificationEvent = id =>
  db.prepare('DELETE FROM notification_outbox WHERE id=?').run(id);

export const failNotificationEvent = (id, error, nextAttemptAt, attemptedAt = new Date().toISOString()) =>
  db.prepare(`
    UPDATE notification_outbox
    SET attempts=attempts+1,last_attempt_at=?,last_error=?,next_attempt_at=?
    WHERE id=?
  `).run(attemptedAt, String(error || '').slice(0, 2000), nextAttemptAt, id);

export function getNotificationOutboxStatus() {
  const summary = db.prepare(`
    SELECT COUNT(*) AS pending, MIN(created_at) AS oldest_created_at
    FROM notification_outbox
  `).get();
  const failed = db.prepare(`
    SELECT attempts,last_error,last_attempt_at,next_attempt_at
    FROM notification_outbox
    WHERE last_error IS NOT NULL
    ORDER BY last_attempt_at DESC,id DESC
    LIMIT 1
  `).get();
  return {
    pending: Number(summary?.pending || 0),
    oldestCreatedAt: summary?.oldest_created_at || null,
    lastError: failed?.last_error || null,
    lastErrorAt: failed?.last_attempt_at || null,
    nextRetryAt: failed?.next_attempt_at || null,
    attempts: Number(failed?.attempts || 0)
  };
}

export function checkDatabaseHealth() {
  try {
    const result = db.prepare('SELECT 1 AS ready').get();
    return {ok: Number(result?.ready) === 1, result: Number(result?.ready) === 1 ? 'ready' : 'Unexpected database response'};
  } catch (error) {
    return {ok: false, result: error.message || String(error)};
  }
}

export const vaultCleanupState=()=>{
  const value=getSetting('collector-vault-cleanup',{failures:[]});
  return value && typeof value==='object' && Array.isArray(value.failures)?value:{failures:[]};
};
export function recordVaultCleanupFailure({operation,targetId,secretRef,endpoint,username,reconcileAfter,error}){
  const state=vaultCleanupState(),ref=String(secretRef||'');
  const prior=state.failures.find(item=>String(item?.secretRef||'')===ref)||{};
  const failure={...prior,operation:String(operation||'unknown').slice(0,80),targetId:String(targetId||'').slice(0,128),
    secretRef:ref.slice(0,128),at:new Date().toISOString(),
    ...(endpoint===undefined?{}:{endpoint:String(endpoint).slice(0,255)}),
    ...(username===undefined?{}:{username:String(username).slice(0,256)}),
    ...(reconcileAfter===undefined?{}:{reconcileAfter}),
    error:String(error?.message||error||'Collector vault cleanup failed').replace(/[\r\n\0]+/g,' ').slice(0,1000)};
  saveSetting('collector-vault-cleanup',{ok:false,failures:[...state.failures.filter(item=>String(item?.secretRef||'')!==ref),failure],updatedAt:failure.at});
  return failure;
}
export function clearVaultCleanupFailure(secretRef){
  const failures=vaultCleanupState().failures.filter(item=>String(item?.secretRef||'')!==String(secretRef||''));
  saveSetting('collector-vault-cleanup',{ok:failures.length===0,failures,updatedAt:new Date().toISOString()});
}

export function getSetting(key, fallback) {
  const r = db.prepare('SELECT value_json FROM settings WHERE key=?').get(key);
  return r ? JSON.parse(r.value_json) : fallback;
}

export const saveSetting = (key, val) => db.prepare(
  'INSERT INTO settings(key,value_json) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json'
).run(key, JSON.stringify(val));

export function saveSettings(entries) {
  if (!Array.isArray(entries) || !entries.length) return;
  db.exec('BEGIN');
  try {
    const stmt=db.prepare(
      'INSERT INTO settings(key,value_json) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json'
    );
    for (const [key,value] of entries) stmt.run(String(key),JSON.stringify(value));
    db.exec('COMMIT');
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}


const auditText = (value, max = 512) => {
  if (value == null) return null;
  return String(value).replace(/[\r\n\0]+/g, ' ').slice(0, max);
};

const remoteAccessText = (value, max = 512) => {
  if (value == null) return null;
  return String(value).replace(/[\r\n\0]+/g, ' ').slice(0, max);
};

const mapRemoteAccessSession = row => row ? ({
  id:row.id,
  actor:row.actor,
  role:row.role,
  clusterId:row.cluster_id,
  clusterName:row.cluster_name,
  vmId:row.vm_id,
  vmName:row.vm_name,
  target:row.target || null,
  provider:row.provider,
  state:row.state,
  startedAt:row.started_at,
  endedAt:row.ended_at || null,
  failure:row.failure || null
}) : null;

export function createRemoteAccessSession(session) {
  const requestedState = String(session?.state || 'issued');
  const row = {
    id:remoteAccessText(session?.id, 80),
    actor:remoteAccessText(session?.actor, 256),
    role:remoteAccessText(session?.role, 32),
    clusterId:remoteAccessText(session?.clusterId, 128),
    clusterName:remoteAccessText(session?.clusterName, 256),
    vmId:remoteAccessText(session?.vmId, 128),
    vmName:remoteAccessText(session?.vmName, 256),
    target:remoteAccessText(session?.target, 255) || '',
    provider:remoteAccessText(session?.provider, 32),
    state:['issued','failed'].includes(requestedState) ? requestedState : 'issued',
    startedAt:remoteAccessText(session?.startedAt || new Date().toISOString(), 64),
    failure:remoteAccessText(session?.failure, 1000)
  };
  if (!row.id || !row.actor || !row.clusterId || !row.vmId || !row.provider) {
    throw new Error('Remote access session metadata is incomplete.');
  }
  const endedAt = row.state === 'failed' ? row.startedAt : null;
  db.prepare(`
    INSERT INTO remote_access_sessions(
      id,actor,role,cluster_id,cluster_name,vm_id,vm_name,target,provider,state,started_at,ended_at,failure
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
  `).run(
    row.id,row.actor,row.role,row.clusterId,row.clusterName,row.vmId,row.vmName,row.target,row.provider,row.state,row.startedAt,endedAt,row.failure
  );
  const cutoff = new Date(Date.now() - 90 * 86400000).toISOString();
  db.prepare('DELETE FROM remote_access_sessions WHERE started_at < ?').run(cutoff);
  const capBoundary = db.prepare('SELECT started_at,id FROM remote_access_sessions ORDER BY started_at DESC,id DESC LIMIT 1 OFFSET 49999').get();
  if (capBoundary) {
    db.prepare('DELETE FROM remote_access_sessions WHERE started_at < ? OR (started_at=? AND id < ?)').run(
      capBoundary.started_at,capBoundary.started_at,capBoundary.id
    );
  }
  return getRemoteAccessSession(row.id);
}

export function getRemoteAccessSession(id) {
  return mapRemoteAccessSession(db.prepare('SELECT * FROM remote_access_sessions WHERE id=?').get(id));
}

export function endRemoteAccessSession(id, actor, {state = 'ended', failure = null, at = new Date().toISOString()} = {}) {
  const safeState = ['ended','failed'].includes(String(state)) ? String(state) : 'ended';
  const result = db.prepare(`
    UPDATE remote_access_sessions
    SET state=?,ended_at=?,failure=?
    WHERE id=? AND ended_at IS NULL
  `).run(safeState,remoteAccessText(at,64),remoteAccessText(failure,1000),id);
  return Number(result.changes || 0) ? getRemoteAccessSession(id) : getRemoteAccessSession(id);
}

// Core owns every session of the local gateway. After a restart none of them is
// open, so a row without an end belongs to a session that ended with Core.
export function endInterruptedRemoteAccessSessions(provider, failure, at = new Date().toISOString()) {
  return Number(db.prepare(`
    UPDATE remote_access_sessions
    SET state='ended',ended_at=?,failure=?
    WHERE provider=? AND ended_at IS NULL
  `).run(remoteAccessText(at,64),remoteAccessText(failure,1000),remoteAccessText(provider,32)).changes || 0);
}

export function listRemoteAccessSessions(limit = 100) {
  const safeLimit = Math.max(1, Math.min(500, Math.trunc(Number(limit) || 100)));
  return db.prepare('SELECT * FROM remote_access_sessions ORDER BY started_at DESC,id DESC LIMIT ?')
    .all(safeLimit).map(mapRemoteAccessSession);
}

export function recordAuditEvent(event = {}) {
  const details = event.details && typeof event.details === 'object' && !Array.isArray(event.details)
    ? evidenceJson(event.details,4000)
    : null;
  const occurredAt = auditText(event.occurredAt || new Date().toISOString(), 64);
  const result=db.prepare(`
    INSERT INTO audit_events(
      occurred_at,event_type,actor,role,auth_type,action,method,path,outcome,status_code,remote_address,details_json
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
  `).run(
    occurredAt,
    auditText(event.eventType || 'unknown', 80),
    auditText(event.actor, 256),
    auditText(event.role, 32),
    auditText(event.authType, 32),
    auditText(event.action, 120),
    auditText(event.method, 16),
    auditText(event.path, 1000),
    auditText(event.outcome || 'unknown', 32),
    Number.isInteger(Number(event.statusCode)) ? Number(event.statusCode) : null,
    auditText(event.remoteAddress, 128),
    details
  );

  const cutoff = new Date(Date.now() - 90 * 86400000).toISOString();
  db.prepare('DELETE FROM audit_events WHERE occurred_at < ?').run(cutoff);
  const capBoundary = db.prepare('SELECT id FROM audit_events ORDER BY id DESC LIMIT 1 OFFSET 49999').get();
  if (capBoundary) db.prepare('DELETE FROM audit_events WHERE id < ?').run(capBoundary.id);
  return Number(result.lastInsertRowid);
}

export function completeAuditEvent(id, event = {}) {
  const auditId=Number(id);
  if(!Number.isSafeInteger(auditId) || auditId<1)throw new Error('Valid audit event id required');
  const details = event.details && typeof event.details === 'object' && !Array.isArray(event.details)
    ? evidenceJson(event.details,4000)
    : null;
  const result=db.prepare(`
    UPDATE audit_events
    SET outcome=?,status_code=?,details_json=?
    WHERE id=?
  `).run(
    auditText(event.outcome || 'unknown',32),
    event.statusCode != null && Number.isInteger(Number(event.statusCode)) ? Number(event.statusCode) : null,
    details,
    auditId
  );
  return result.changes===1;
}

export function listAuditEvents(limit = 100) {
  const safeLimit = Math.max(1, Math.min(500, Math.trunc(Number(limit) || 100)));
  return db.prepare(`
    SELECT *
    FROM audit_events
    ORDER BY occurred_at DESC,id DESC
    LIMIT ?
  `).all(safeLimit).map(row => {
    let details = null;
    if (row.details_json) {
      try { details = JSON.parse(row.details_json); } catch { details = null; }
    }
    return {
      id: row.id,
      occurredAt: row.occurred_at,
      eventType: row.event_type,
      actor: row.actor,
      role: row.role,
      authType: row.auth_type,
      action: row.action,
      method: row.method,
      path: row.path,
      outcome: row.outcome,
      statusCode: row.status_code,
      remoteAddress: row.remote_address,
      details
    };
  });
}
