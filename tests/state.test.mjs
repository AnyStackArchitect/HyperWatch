// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const temp = await mkdtemp(path.join(os.tmpdir(), 'hyperwatch-dbtest-'));
process.env.HYPERWATCH_DATA_DIR = temp;
delete process.env.HYPERWATCH_SEED_DEMO;

const db = await import('../src/db.mjs');
const runtime = await import('../src/runtime.mjs');
const {enrichTrends} = await import('../src/trends.mjs');
const {capacityModel,evaluate} = await import('../src/health.mjs');

after(async () => {
  db.db.close();
  await rm(temp, {recursive: true, force: true, maxRetries: 5, retryDelay: 100});
});

const cluster = {
  id: 'c1',
  name: 'HV-TEST',
  endpoint: 'hv-test.local',
  pollIntervalSeconds: 60,
  enabled: true,
  createdAt: new Date().toISOString(),
  lastError: null
};

test('demo data is opt-in', () => {
  runtime.seedDemo();
  assert.equal(db.listClusters().length, 0);
});

test('alert lifecycle is transition-based, not message-based', () => {
  db.insertCluster(cluster);
  const makeAlert = (severity, message) => ({
    id: 'a1',
    clusterId: cluster.id,
    clusterName: cluster.name,
    severity,
    category: 'storage',
    resource: 'CSV01',
    title: 'CSV capacity',
    message,
    firstSeenAt: new Date().toISOString(),
    lastSeenAt: new Date().toISOString(),
    active: true,
    fingerprint: 'c1|storage|CSV01|CSV capacity'
  });

  let transitions = db.upsertAlerts([makeAlert('warning', 'CSV01 is 81.0% full.')], cluster.id);
  assert.deepEqual(transitions.map(x => x.type), ['new']);

  transitions = db.upsertAlerts([makeAlert('warning', 'CSV01 is 82.0% full.')], cluster.id);
  assert.equal(transitions.length, 0);

  transitions = db.upsertAlerts([makeAlert('critical', 'CSV01 is 91.0% full.')], cluster.id);
  assert.deepEqual(transitions.map(x => x.type), ['escalated']);

  transitions = db.upsertAlerts([], cluster.id);
  assert.deepEqual(transitions.map(x => x.type), ['resolved']);

  transitions = db.upsertAlerts([makeAlert('critical', 'CSV01 is 91.0% full.')], cluster.id);
  assert.deepEqual(transitions.map(x => x.type), ['new']);
});

test('failed collection attempts do not overwrite last successful poll', () => {
  const successAt = new Date(Date.now() - 60000).toISOString();
  const failedAt = new Date().toISOString();
  db.updateClusterSuccess(cluster.id, successAt);
  db.updateClusterFailure(cluster.id, failedAt, 'timeout');
  const current = db.getCluster(cluster.id);
  assert.equal(current.lastSuccessfulPollAt, successAt);
  assert.equal(current.lastAttemptAt, failedAt);
  assert.equal(current.lastError, 'timeout');
  assert.equal(current.consecutiveFailures, 1);
});

test('trend enrichment is time-based and detects VM host changes without quadratic scanning', () => {
  const base = Date.now() - 6 * 3600000;
  const hosts = ['N1', 'N2', 'N1'];
  for (let i = 0; i < hosts.length; i++) {
    db.saveSnapshot({
      clusterId: cluster.id,
      clusterName: cluster.name,
      collectedAt: new Date(base + i * 2 * 3600000).toISOString(),
      nodes: [],
      csvs: [{name: 'CSV01', sizeBytes: 1000, freeBytes: 600 - i * 100}],
      vms: [{id: 'vm1', host: hosts[i]}],
      alerts: [],
      health: {score: 100}
    });
  }

  const csvs = [{name: 'CSV01', sizeBytes: 1000, freeBytes: 300}];
  const vms = [{id: 'vm1', host: 'N1'}];
  enrichTrends(cluster.id, csvs, vms);

  assert.ok(csvs[0].growthBytesPerDay > 0);
  assert.equal(csvs[0].forecastConfidence,'insufficient');
  assert.equal(csvs[0].projectedFullDays,null);
  assert.ok(/at least 5 valid samples at distinct observation times|at least 1 day of observation/.test(csvs[0].forecastReason));
  assert.equal(vms[0].recentHostMoves24h, 2);
});


test('cluster endpoints are matched case-insensitively', () => {
  const found = db.getClusterByEndpoint('HV-TEST.LOCAL');
  assert.equal(found?.id, cluster.id);
});


test('cluster connection configuration and permission diagnostics persist independently of snapshots', () => {
  const connectionCluster = {
    id:'c-connection',
    name:'HV-CONNECTION',
    endpoint:'hv-connection.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(connectionCluster);
  let stored=db.getCluster(connectionCluster.id);
  assert.equal(stored.collectionProfileId,'primary');
  assert.equal(stored.lastDiagnostics,null);

  db.updateClusterConfiguration(connectionCluster.id,{
    name:'HV-CONNECTION-UPDATED',
    endpoint:'hv-connection-updated.local',
    pollIntervalSeconds:120,
    enabled:false,
    collectionProfileId:'primary'
  });
  const diagnostics={
    ok:false,
    identity:'CONTOSO\\svc-hyperwatch$',
    checkedAt:new Date().toISOString(),
    checks:[
      {id:'cluster',label:'Failover Cluster state',status:'ok',detail:'Connected.'},
      {id:'cim',label:'CIM host telemetry',status:'failed',detail:'Access denied.'}
    ]
  };
  db.saveClusterDiagnostics(connectionCluster.id, diagnostics, diagnostics.checkedAt);

  stored=db.getCluster(connectionCluster.id);
  assert.equal(stored.name,'HV-CONNECTION-UPDATED');
  assert.equal(stored.endpoint,'hv-connection-updated.local');
  assert.equal(stored.pollIntervalSeconds,120);
  assert.equal(stored.enabled,false);
  assert.equal(stored.collectionProfileId,'primary');
  assert.equal(stored.lastDiagnosticsAt,diagnostics.checkedAt);
  assert.deepEqual(stored.lastDiagnostics,diagnostics);

  db.deleteCluster(connectionCluster.id);
});


test('schema 9 target authentication metadata is target-scoped and revision-bound', () => {
  const standalone={
    id:'c-auth-standalone',
    name:'HV-AUTH-STANDALONE',
    endpoint:'hv-auth-standalone.local',
    targetType:'standalone',
    stableIdentity:'auth-standalone-guid',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  const other={
    id:'c-auth-other',
    name:'HV-AUTH-OTHER',
    endpoint:'hv-auth-other.local',
    targetType:'standalone',
    stableIdentity:'auth-other-guid',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  const clusterTarget={
    id:'c-auth-cluster',
    name:'HV-AUTH-CLUSTER',
    endpoint:'hv-auth-cluster.local',
    targetType:'cluster',
    stableIdentity:'auth-cluster-guid',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertTarget(standalone);
  db.insertTarget(other);
  db.insertTarget(clusterTarget);
  try {
    const initial=db.getTarget(standalone.id);
    assert.equal(initial.authenticationMode,'integrated');
    assert.equal(initial.credentialUsername,null);
    assert.equal(initial.credentialSecretRef,null);
    const initialRevision=initial.configurationRevision;

    db.updateTargetConfiguration(standalone.id,{
      ...initial,
      authenticationMode:'stored',
      credentialUsername:'HV-AUTH-STANDALONE\\hwmonitor',
      credentialSecretRef:'secret-auth-standalone-v1'
    });
    const stored=db.getTarget(standalone.id);
    assert.equal(stored.authenticationMode,'stored');
    assert.equal(stored.credentialUsername,'HV-AUTH-STANDALONE\\hwmonitor');
    assert.equal(stored.credentialSecretRef,'secret-auth-standalone-v1');
    assert.notEqual(stored.configurationRevision,initialRevision);

    assert.throws(
      ()=>db.updateTargetConfiguration(other.id,{
        ...db.getTarget(other.id),
        authenticationMode:'stored',
        credentialUsername:'HV-AUTH-OTHER\\hwmonitor',
        credentialSecretRef:'secret-auth-standalone-v1'
      }),
      /UNIQUE constraint failed/
    );

    assert.throws(
      ()=>db.updateTargetConfiguration(clusterTarget.id,{
        ...db.getTarget(clusterTarget.id),
        authenticationMode:'stored',
        credentialUsername:'CONTOSO\\svc-hw',
        credentialSecretRef:'cluster-secret'
      }),
      /require integrated authentication/
    );

    db.updateTargetConfiguration(standalone.id,{
      ...stored,
      authenticationMode:'integrated'
    });
    const integrated=db.getTarget(standalone.id);
    assert.equal(integrated.authenticationMode,'integrated');
    assert.equal(integrated.credentialUsername,null);
    assert.equal(integrated.credentialSecretRef,null);
    assert.notEqual(integrated.configurationRevision,stored.configurationRevision);
  } finally {
    db.deleteCluster(standalone.id);
    db.deleteCluster(other.id);
    db.deleteCluster(clusterTarget.id);
  }
});


test('permission diagnostics can be invalidated per cluster and globally', () => {
  const first = {
    id:'c-diag-first', name:'HV-DIAG-FIRST', endpoint:'hv-diag-first.local',
    pollIntervalSeconds:60, enabled:true, collectionProfileId:'primary',
    createdAt:new Date().toISOString(), lastError:null
  };
  const second = {
    id:'c-diag-second', name:'HV-DIAG-SECOND', endpoint:'hv-diag-second.local',
    pollIntervalSeconds:60, enabled:true, collectionProfileId:'primary',
    createdAt:new Date().toISOString(), lastError:null
  };
  db.insertCluster(first);
  db.insertCluster(second);
  const diagnostics={ok:true,checkedAt:new Date().toISOString(),checks:[{id:'cluster',status:'ok'}]};
  db.saveClusterDiagnostics(first.id,diagnostics,diagnostics.checkedAt);
  db.saveClusterDiagnostics(second.id,diagnostics,diagnostics.checkedAt);

  db.clearClusterDiagnostics(first.id);
  assert.equal(db.getCluster(first.id).lastDiagnostics,null);
  assert.ok(db.getCluster(second.id).lastDiagnostics);

  db.clearIntegratedClusterDiagnostics();
  assert.equal(db.getCluster(second.id).lastDiagnostics,null);

  db.deleteCluster(first.id);
  db.deleteCluster(second.id);
});

test('real health-rule warning to critical becomes one escalation transition', () => {
  const c = {
    id: 'c-escalate',
    name: 'HV-ESC',
    endpoint: 'hv-esc.local',
    pollIntervalSeconds: 60,
    enabled: true,
    createdAt: new Date().toISOString(),
    lastError: null
  };
  db.insertCluster(c);
  const nodesWarning = [
    {name:'N1',state:'Up',cpuPercent:85,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50}
  ];
  const warning = evaluate({clusterId:c.id,clusterName:c.name,nodes:nodesWarning,csvs:[],vms:[],capacity:capacityModel(nodesWarning,[])});
  let transitions = db.upsertAlerts(warning.alerts,c.id);
  assert.ok(transitions.some(t=>t.type==='new' && t.alert.title==='Host CPU high'));

  const nodesCritical = nodesWarning.map(n=>n.name==='N1'?{...n,cpuPercent:95}:n);
  const critical = evaluate({clusterId:c.id,clusterName:c.name,nodes:nodesCritical,csvs:[],vms:[],capacity:capacityModel(nodesCritical,[])});
  transitions = db.upsertAlerts(critical.alerts,c.id);
  const cpuTransitions = transitions.filter(t=>t.alert.resource==='N1' && t.alert.category==='compute');
  assert.deepEqual(cpuTransitions.map(t=>t.type),['escalated']);
  assert.equal(cpuTransitions[0].previousSeverity,'warning');
  assert.equal(cpuTransitions[0].alert.title,'Host CPU critical');
});

test('deleting a cluster during an in-flight poll does not recreate data', async () => {
  const c = {
    id: 'c-race',
    name: 'HV-RACE',
    endpoint: 'hv-race.local',
    pollIntervalSeconds: 60,
    enabled: true,
    createdAt: new Date().toISOString(),
    lastError: null
  };
  db.insertCluster(c);
  process.env.HYPERWATCH_COLLECTOR_MODE='mock';
  process.env.HYPERWATCH_MOCK_DELAY_MS='120';
  try {
    const poll = runtime.pollOne(c);
    await new Promise(resolve=>setTimeout(resolve,20));
    db.deleteCluster(c.id);
    await poll;
    assert.equal(db.getCluster(c.id),undefined);
    assert.equal(db.getLatestSnapshot(c.id),undefined);
    assert.equal(db.listActiveAlerts().some(a=>a.clusterId===c.id),false);
  } finally {
    delete process.env.HYPERWATCH_MOCK_DELAY_MS;
  }
});


test('successful poll persistence is atomic when alert-state commit fails', () => {
  const c = {
    id: 'c-atomic',
    name: 'HV-ATOMIC',
    endpoint: 'hv-atomic.local',
    pollIntervalSeconds: 60,
    enabled: true,
    createdAt: new Date().toISOString(),
    lastError: null
  };
  db.insertCluster(c);
  const priorSuccess = new Date(Date.now() - 60000).toISOString();
  db.updateClusterSuccess(c.id, priorSuccess);

  const oldAlert = {
    id: 'collision-id',
    clusterId: c.id,
    clusterName: c.name,
    severity: 'warning',
    category: 'storage',
    resource: 'CSV01',
    title: 'Old condition',
    message: 'old',
    firstSeenAt: priorSuccess,
    lastSeenAt: priorSuccess,
    active: true,
    fingerprint: 'atomic-old-fingerprint'
  };
  db.upsertAlerts([oldAlert], c.id);

  const collectedAt = new Date().toISOString();
  const snapshot = {
    clusterId: c.id,
    clusterName: c.name,
    collectedAt,
    nodes: [],
    csvs: [],
    vms: [],
    alerts: [{
      ...oldAlert,
      fingerprint: 'atomic-new-fingerprint',
      title: 'New condition',
      message: 'new'
    }],
    health: {score: 90}
  };

  assert.throws(() => db.commitSuccessfulPoll(snapshot));
  assert.equal(
    db.db.prepare('SELECT COUNT(*) AS count FROM snapshots WHERE cluster_id=?').get(c.id).count,
    0
  );
  assert.equal(db.getCluster(c.id).lastSuccessfulPollAt, priorSuccess);
  assert.equal(
    db.db.prepare('SELECT COUNT(*) AS count FROM alerts WHERE fingerprint=?').get('atomic-new-fingerprint').count,
    0
  );
  assert.equal(
    db.db.prepare('SELECT active FROM alerts WHERE fingerprint=?').get('atomic-old-fingerprint').active,
    1
  );
});


test('successful poll queues eligible email transition in the same persistence flow', () => {
  const c = {
    id: 'c-mail-atomic',
    name: 'HV-MAIL-ATOMIC',
    endpoint: 'hv-mail-atomic.local',
    pollIntervalSeconds: 60,
    enabled: true,
    createdAt: new Date().toISOString(),
    lastError: null
  };
  db.insertCluster(c);
  db.saveSetting('smtp', {enabled:true,minSeverity:'warning',sendResolved:true,to:'ops@invalid.test'});

  const now = new Date().toISOString();
  const snapshot = {
    clusterId:c.id,
    clusterName:c.name,
    collectedAt:now,
    nodes:[],
    csvs:[],
    vms:[],
    health:{score:90},
    alerts:[{
      id:'mail-atomic-alert',
      clusterId:c.id,
      clusterName:c.name,
      severity:'critical',
      category:'storage',
      resource:'CSV01',
      title:'Atomic email condition',
      message:'test',
      firstSeenAt:now,
      lastSeenAt:now,
      active:true,
      fingerprint:'mail-atomic-fingerprint'
    }]
  };

  const transitions=db.commitSuccessfulPoll(snapshot);
  assert.deepEqual(transitions.map(t=>t.type),['new']);
  const queued=db.listDueNotificationEvents();
  assert.equal(queued.length,1);
  assert.equal(queued[0].fingerprint,'mail-atomic-fingerprint');
  assert.equal(db.getCluster(c.id).lastSuccessfulPollAt,now);

  db.completeNotificationEvent(queued[0].id);
  db.saveSetting('smtp', {enabled:false,minSeverity:'warning',sendResolved:true});
});

test('poll transaction rolls back snapshot, alert and outbox if environment row is missing', () => {
  db.saveSetting('smtp', {enabled:true,minSeverity:'warning',sendResolved:true,to:'ops@invalid.test'});
  const now=new Date().toISOString();
  const snapshot={
    clusterId:'missing-cluster',
    clusterName:'MISSING',
    collectedAt:now,
    nodes:[],
    csvs:[],
    vms:[],
    health:{score:50},
    alerts:[{
      id:'missing-alert',
      clusterId:'missing-cluster',
      clusterName:'MISSING',
      severity:'critical',
      category:'storage',
      resource:'CSV01',
      title:'Missing cluster alert',
      message:'test',
      firstSeenAt:now,
      lastSeenAt:now,
      active:true,
      fingerprint:'missing-cluster-fingerprint'
    }]
  };

  assert.throws(()=>db.commitSuccessfulPoll(snapshot),/Hyper-V environment disappeared/);
  assert.equal(db.db.prepare('SELECT COUNT(*) AS count FROM snapshots WHERE cluster_id=?').get('missing-cluster').count,0);
  assert.equal(db.db.prepare('SELECT COUNT(*) AS count FROM alerts WHERE cluster_id=?').get('missing-cluster').count,0);
  assert.equal(db.db.prepare('SELECT COUNT(*) AS count FROM notification_outbox WHERE cluster_id=?').get('missing-cluster').count,0);
  db.saveSetting('smtp', {enabled:false,minSeverity:'warning',sendResolved:true});
});


test('repeated warning-to-critical escalations remain distinct email events and pin their source snapshots', () => {
  const c = {
    id: 'c-repeat-escalation',
    name: 'HV-REPEAT',
    endpoint: 'hv-repeat.local',
    pollIntervalSeconds: 60,
    enabled: true,
    createdAt: new Date().toISOString(),
    lastError: null
  };
  db.insertCluster(c);
  db.saveSetting('smtp', {enabled:true,minSeverity:'warning',sendResolved:true,to:'ops@invalid.test'});

  const fingerprint='repeat-escalation-fingerprint';
  const makeSnapshot=(severity, collectedAt) => ({
    clusterId:c.id,
    clusterName:c.name,
    collectedAt,
    nodes:[],
    csvs:[],
    vms:[],
    health:{score:90},
    alerts:[{
      id:'repeat-escalation-alert',
      clusterId:c.id,
      clusterName:c.name,
      severity,
      category:'compute',
      resource:'NODE01',
      title:severity==='critical'?'Host CPU critical':'Host CPU high',
      message:severity,
      firstSeenAt:collectedAt,
      lastSeenAt:collectedAt,
      active:true,
      fingerprint
    }]
  });

  const times=[1,2,3,4].map(minutes=>new Date(Date.now()+minutes*60000).toISOString());
  db.commitSuccessfulPoll(makeSnapshot('warning',times[0]));
  db.commitSuccessfulPoll(makeSnapshot('critical',times[1]));
  db.commitSuccessfulPoll(makeSnapshot('warning',times[2]));
  db.commitSuccessfulPoll(makeSnapshot('critical',times[3]));

  const queued=db.listDueNotificationEvents(10);
  assert.deepEqual(queued.map(item=>item.transitionType),['new','escalated','escalated']);
  assert.deepEqual(queued.map(item=>item.snapshotCollectedAt),[times[0],times[1],times[3]]);

  for(const item of queued) db.completeNotificationEvent(item.id);
  db.saveSetting('smtp', {enabled:false,minSeverity:'warning',sendResolved:true});
});


test('authentication and privileged actions persist as queryable audit events with bounded age', () => {
  const now=new Date();
  db.recordAuditEvent({
    occurredAt:new Date(now.getTime()-91*86400000).toISOString(),
    eventType:'authentication',
    actor:'CONTOSO\\old-user',
    role:'Reader',
    authType:'windows',
    method:'GET',
    path:'/api/auth/me',
    outcome:'success',
    statusCode:200,
    remoteAddress:'127.0.0.1'
  });
  db.recordAuditEvent({
    occurredAt:new Date(now.getTime()-1000).toISOString(),
    eventType:'authentication',
    actor:'CONTOSO\\alice',
    role:'Admin',
    authType:'windows',
    method:'GET',
    path:'/api/auth/me',
    outcome:'success',
    statusCode:200,
    remoteAddress:'127.0.0.1'
  });
  db.recordAuditEvent({
    occurredAt:now.toISOString(),
    eventType:'action',
    actor:'CONTOSO\\alice',
    role:'Admin',
    authType:'windows',
    action:'access.update',
    method:'PUT',
    path:'/api/settings/access',
    outcome:'success',
    statusCode:200,
    remoteAddress:'127.0.0.1',
    details:{scope:'role-groups'}
  });

  const events=db.listAuditEvents(10);
  const access=events.find(event=>event.action==='access.update');
  assert.equal(access?.actor,'CONTOSO\\alice');
  assert.equal(access?.outcome,'success');
  assert.deepEqual(access?.details,{scope:'role-groups'});
  assert.ok(events.some(event=>event.eventType==='authentication'&&event.actor==='CONTOSO\\alice'));
  assert.equal(events.some(event=>event.actor==='CONTOSO\\old-user'),false);
});

test('privileged action completion updates the same attributed audit event',()=>{
  const startedAt=new Date().toISOString();
  const id=db.recordAuditEvent({eventType:'privileged.action',actor:'CONTOSO\\audit-admin',role:'Admin',authType:'windows',
    action:'system.backup',method:'POST',path:'/api/system/backup',outcome:'attempted',remoteAddress:'127.0.0.1',
    details:{operationId:'audit-operation-1',phase:'attempt',startedAt}});
  assert.equal(db.completeAuditEvent(id,{outcome:'success',statusCode:201,
    details:{operationId:'audit-operation-1',phase:'complete',startedAt,completedAt:new Date().toISOString(),schemaVersion:9}}),true);
  const event=db.listAuditEvents(100).find(candidate=>candidate.id===id);
  assert.equal(event?.actor,'CONTOSO\\audit-admin');
  assert.equal(event?.action,'system.backup');
  assert.equal(event?.outcome,'success');
  assert.equal(event?.statusCode,201);
  assert.equal(event?.details?.operationId,'audit-operation-1');
  assert.equal(event?.details?.phase,'complete');
});



test('cluster poll failures honor thresholds and collection-family suppression', async () => {
  const c={
    id:'c-collection-policy',
    name:'HV-COLLECTION-POLICY',
    endpoint:'hv-collection-policy.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);

  const priorPolicy=runtime.loadThresholdPolicy();
  const priorMode=process.env.HYPERWATCH_COLLECTOR_MODE;
  try {
    runtime.saveThresholdPolicy({
      clusters:{
        [c.id]:{
          collectionFailureWarningCount:2,
          collectionFailureCriticalCount:3
        }
      },
      families:{clusters:{[c.id]:{collection:true}}}
    });
    process.env.HYPERWATCH_COLLECTOR_MODE='invalid-mode-for-test';

    await assert.rejects(runtime.pollOne(c),/Unsupported collector mode/);
    assert.equal(db.getCluster(c.id).consecutiveFailures,1);
    assert.equal(db.listActiveAlerts().some(a=>a.clusterId===c.id&&a.title==='Cluster poll failed'),false);

    await assert.rejects(runtime.pollOne(c),/Unsupported collector mode/);
    assert.equal(db.getCluster(c.id).consecutiveFailures,2);
    let alert=db.listActiveAlerts().find(a=>a.clusterId===c.id&&a.title==='Cluster poll failed');
    assert.equal(alert?.severity,'warning');
    assert.match(alert?.message||'',/Consecutive failed polls: 2/);

    await assert.rejects(runtime.pollOne(c),/Unsupported collector mode/);
    assert.equal(db.getCluster(c.id).consecutiveFailures,3);
    alert=db.listActiveAlerts().find(a=>a.clusterId===c.id&&a.title==='Cluster poll failed');
    assert.equal(alert?.severity,'critical');

    const disabled=runtime.loadThresholdPolicy();
    disabled.families.clusters[c.id]={collection:false};
    runtime.saveThresholdPolicy(disabled);
    await assert.rejects(runtime.pollOne(c),/Unsupported collector mode/);
    assert.equal(db.getCluster(c.id).consecutiveFailures,4);
    assert.equal(db.listActiveAlerts().some(a=>a.clusterId===c.id&&a.title==='Cluster poll failed'),false);

    const history=()=>db.listAlertHistory({clusterId:c.id}).find(item=>item.fingerprint===alert.fingerprint);
    assert.equal(history().state,'policy-disabled');
    assert.equal(history().resolvedAt,null);
    assert.match(db.getCluster(c.id).lastError,/Unsupported collector mode/);

    const enabled=runtime.loadThresholdPolicy();
    enabled.families.clusters[c.id].collection=true;
    runtime.saveThresholdPolicy(enabled);
    await assert.rejects(runtime.pollOne(c),/Unsupported collector mode/);
    assert.equal(history().state,'active');

    enabled.clusters[c.id].collectionFailureWarningCount=8;
    enabled.clusters[c.id].collectionFailureCriticalCount=8;
    runtime.saveThresholdPolicy(enabled);
    await assert.rejects(runtime.pollOne(c),/Unsupported collector mode/);
    assert.equal(history().state,'policy-threshold');
    assert.equal(history().resolvedAt,null);
    assert.equal(db.getCluster(c.id).consecutiveFailures,6);
    assert.equal(db.listAlertEvents({fingerprint:alert.fingerprint}).some(e=>e.eventType==='resolved'),false);

    await assert.rejects(runtime.pollOne(c),/Unsupported collector mode/);
    await assert.rejects(runtime.pollOne(c),/Unsupported collector mode/);
    assert.equal(history().state,'active');
    process.env.HYPERWATCH_COLLECTOR_MODE='mock';
    await runtime.pollOne(c);
    assert.equal(history().state,'resolved');
    assert.equal(db.listAlertEvents({fingerprint:alert.fingerprint}).filter(e=>e.eventType==='resolved').length,1);
    assert.equal(db.getCluster(c.id).consecutiveFailures,0);
    assert.equal(db.getCluster(c.id).lastError,null);
  } finally {
    runtime.saveThresholdPolicy(priorPolicy);
    if (priorMode == null) delete process.env.HYPERWATCH_COLLECTOR_MODE;
    else process.env.HYPERWATCH_COLLECTOR_MODE=priorMode;
  }
});

