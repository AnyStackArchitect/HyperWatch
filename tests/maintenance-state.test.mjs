// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const temp = await mkdtemp(path.join(os.tmpdir(), 'hyperwatch-maintenance-state-'));
process.env.HYPERWATCH_DATA_DIR = temp;
process.env.HYPERWATCH_SMTP_RETRY_BASE_MS = '1000';

const db = await import('../src/db.mjs');
const runtime = await import('../src/runtime.mjs');

after(async () => {
  db.db.close();
  await rm(temp, {recursive:true, force:true, maxRetries:5, retryDelay:100});
});

const notificationPolicy = {
  name:'Default email policy',
  minSeverity:'warning',
  events:{new:true, escalated:true, resolved:true},
  categories:{
    storage:true, capacity:true, compute:true, resiliency:true,
    cluster:true, operations:true, collection:true, patching:true, notification:true
  },
  recipients:['ops@test.local']
};

const cluster = {
  id:'maintenance-cluster',
  name:'HV-MAINT',
  endpoint:'hv-maint.local',
  pollIntervalSeconds:60,
  enabled:true,
  collectionProfileId:'primary',
  createdAt:new Date().toISOString(),
  lastError:null
};

db.insertCluster(cluster);

const observedFixtureConditions=new Set();
const makeAlert = ({fingerprint, resource='APP01', resourceKind='vm', category='operations', severity='warning', title='Maintenance test'}) => {
  const now = new Date().toISOString();
  observedFixtureConditions.add(fingerprint);
  return {
    id:fingerprint,
    clusterId:cluster.id,
    clusterName:cluster.name,
    severity,
    category,
    resourceKind,
    resource,
    title,
    message:title,
    firstSeenAt:now,
    lastSeenAt:now,
    active:true,
    fingerprint
  };
};

// Maintenance-only synthetic conditions are explicitly evaluated; absence is not assumed healthy.
const snapshot = alerts => ({
  observedConditions:[...observedFixtureConditions],
  clusterId:cluster.id,
  clusterName:cluster.name,
  collectedAt:new Date().toISOString(),
  nodes:[{name:'NODE01'}],
  csvs:[{name:'CSV01'}],
  vms:[{name:'APP01'}],
  alerts,
  health:{score:90,evidenceComplete:true}
});

test('maintenance window persistence records lifecycle ownership',()=>{
  const created=db.insertMaintenanceWindow({
    id:'mw-owner',
    scopeType:'cluster',
    clusterId:cluster.id,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Patch work',
    description:'Approved maintenance'
  },'CONTOSO\\operator');

  assert.equal(created.createdBy,'CONTOSO\\operator');
  assert.equal(created.updatedBy,'CONTOSO\\operator');
  assert.equal(created.endedAt,null);

  const updated=db.updateMaintenanceWindow('mw-owner',{...created,reason:'Storage work'},'CONTOSO\\admin');
  assert.equal(updated.reason,'Storage work');
  assert.equal(updated.updatedBy,'CONTOSO\\admin');

  const ended=db.endMaintenanceWindow('mw-owner','CONTOSO\\operator');
  assert.equal(ended.endedBy,'CONTOSO\\operator');
  assert.ok(ended.endedAt);
});

test('malformed persisted maintenance resources are sanitized instead of breaking reads',()=>{
  db.insertMaintenanceWindow({
    id:'mw-corrupt-resources',
    scopeType:'resource',
    clusterId:cluster.id,
    clusterName:cluster.name,
    resources:[{kind:'vm',name:'APP01'}],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Corruption guard',
    description:''
  },'CONTOSO\\operator');

  db.db.prepare('UPDATE maintenance_windows SET resources_json=? WHERE id=?')
    .run(JSON.stringify([null,{kind:'vm',name:'APP01'},{kind:'',name:'broken'},{kind:'bogus',name:'X'},'bad']), 'mw-corrupt-resources');

  const stored=db.getMaintenanceWindow('mw-corrupt-resources');
  assert.deepEqual(stored.resources,[{kind:'vm',name:'APP01'}]);
  assert.doesNotThrow(()=>db.activeMaintenanceWindows());
  db.endMaintenanceWindow('mw-corrupt-resources','CONTOSO\\operator');
});

test('active maintenance suppresses delivery but not alert lifecycle and delivery resumes after end',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  db.insertMaintenanceWindow({
    id:'mw-global',
    scopeType:'global',
    clusterId:'',
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Estate work',
    description:''
  },'CONTOSO\\operator');

  const alert=makeAlert({fingerprint:'maint-global-alert'});
  const transitions=db.commitSuccessfulPoll(snapshot([alert]));
  assert.deepEqual(transitions.map(item=>item.type),['new']);
  assert.ok(db.listActiveAlerts().some(item=>item.fingerprint==='maint-global-alert'));
  assert.equal(db.listDueNotificationEvents().length,0);

  const suppressed=db.listSuppressedNotifications();
  assert.equal(suppressed.length,1);
  assert.equal(suppressed[0].fingerprint,'maint-global-alert');
  assert.deepEqual(suppressed[0].maintenanceWindowIds,['mw-global']);
  assert.equal(suppressed[0].maintenanceWindows?.[0]?.reason,'Estate work');
  assert.equal(suppressed[0].maintenanceWindows?.[0]?.scopeType,'global');
  assert.ok(db.getLatestSnapshot(cluster.id));
  assert.equal(db.getLatestSnapshot(cluster.id).health.score,90);

  db.endMaintenanceWindow('mw-global','CONTOSO\\operator');
  const resolved=db.commitSuccessfulPoll(snapshot([]));
  assert.deepEqual(resolved.map(item=>item.type),['resolved']);
  const queued=db.listDueNotificationEvents();
  assert.equal(queued.length,1);
  assert.equal(queued[0].transition.type,'resolved');
  db.completeNotificationEvent(queued[0].id);
});

test('resource maintenance suppresses only matching resource notifications',()=>{
  db.insertMaintenanceWindow({
    id:'mw-resource',
    scopeType:'resource',
    clusterId:cluster.id,
    resources:[{kind:'vm',name:'APP01'}],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Application maintenance',
    description:''
  },'CONTOSO\\operator');

  const vmAlert=makeAlert({fingerprint:'maint-vm-alert'});
  const csvAlert=makeAlert({
    fingerprint:'maint-csv-alert',
    resource:'CSV01',
    resourceKind:'csv',
    category:'storage',
    title:'CSV warning'
  });
  db.commitSuccessfulPoll(snapshot([vmAlert,csvAlert]));

  const suppressed=db.listSuppressedNotifications().find(item=>item.fingerprint==='maint-vm-alert');
  assert.ok(suppressed);
  assert.equal(db.listSuppressedNotifications().some(item=>item.fingerprint==='maint-csv-alert'),false);
  const queued=db.listDueNotificationEvents();
  assert.equal(queued.length,1);
  assert.equal(queued[0].fingerprint,'maint-csv-alert');
  db.completeNotificationEvent(queued[0].id);
  db.endMaintenanceWindow('mw-resource','CONTOSO\\operator');
});

test('queued retry is suppressed if maintenance becomes active before delivery',async()=>{
  const transition={
    type:'new',
    alert:makeAlert({fingerprint:'maint-retry-alert',resource:'NODE01',resourceKind:'host',category:'compute',title:'CPU warning'})
  };
  assert.equal(db.queueNotificationEvents([transition]),1);

  db.insertMaintenanceWindow({
    id:'mw-retry',
    scopeType:'cluster',
    clusterId:cluster.id,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Emergency maintenance',
    description:''
  },'CONTOSO\\operator');

  await runtime.drainNotificationOutbox();
  assert.equal(db.listDueNotificationEvents().length,0);
  const suppressed=db.listSuppressedNotifications().find(item=>item.fingerprint==='maint-retry-alert');
  assert.ok(suppressed);
  assert.deepEqual(suppressed.maintenanceWindowIds,['mw-retry']);
});


test('cluster removal ends maintenance but preserves maintenance and suppression evidence',()=>{
  const removable={
    id:'maintenance-delete',
    name:'HV-DELETE',
    endpoint:'hv-delete.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(removable);
  const window=db.insertMaintenanceWindow({
    id:'mw-delete',
    scopeType:'cluster',
    clusterId:removable.id,
    clusterName:removable.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Deletion evidence',
    description:''
  },'CONTOSO\\operator');

  const transition={
    type:'new',
    alert:{
      id:'delete-alert',
      clusterId:removable.id,
      clusterName:removable.name,
      severity:'warning',
      category:'operations',
      resourceKind:'cluster',
      resource:removable.name,
      title:'Delete evidence alert',
      message:'test',
      firstSeenAt:new Date().toISOString(),
      lastSeenAt:new Date().toISOString(),
      active:true,
      fingerprint:'delete-evidence-fingerprint'
    }
  };
  db.recordSuppressedNotification(transition,[window]);
  db.ensureTargetStableIdentity(removable.id,'stable-fixture');
  db.commitSuccessfulPoll({clusterId:removable.id,clusterName:removable.name,collectedAt:new Date().toISOString(),
    nodes:[],csvs:[],vms:[],alerts:[transition.alert],health:{score:90,evidenceComplete:true}});
  db.recordAuditEvent({eventType:'fixture-delete',action:'remove',details:{targetId:removable.id}});
  db.recordVaultCleanupFailure({targetId:removable.id,secretRef:'retired-fixture',operation:'retirement'});
  const keys=['alert-observation:','cluster-revision:'].map(prefix=>prefix+removable.id);
  for(const key of keys){
    assert.ok(db.getSetting(key,null));
    db.saveSetting(key+'-other',{sentinel:true});
  }
  db.db.exec("CREATE TEMP TRIGGER retain_removal BEFORE DELETE ON clusters BEGIN SELECT RAISE(ABORT,'rollback removal'); END;");
  try {
    assert.throws(()=>db.deleteCluster(removable.id,{maintenanceActor:'operator'}),/rollback removal/);
    assert.ok(keys.every(key=>db.getSetting(key,null)));
    assert.equal(db.getMaintenanceWindow('mw-delete').endedAt,null);
  } finally {db.db.exec('DROP TRIGGER retain_removal');}
  db.deleteCluster(removable.id,{maintenanceActor:'CONTOSO\\admin'});

  for(const key of keys){
    assert.equal(db.getSetting(key,null),null);
    assert.deepEqual(db.getSetting(key+'-other',null),{sentinel:true});
  }
  assert.ok(db.listAuditEvents().some(row=>row.eventType==='fixture-delete'&&row.details.targetId===removable.id));
  assert.ok(db.vaultCleanupState().failures.some(row=>row.targetId===removable.id));
  const retained=db.getMaintenanceWindow('mw-delete');
  assert.ok(retained);
  assert.equal(retained.clusterName,'HV-DELETE');
  assert.equal(retained.endedBy,'CONTOSO\\admin');
  assert.ok(retained.endedAt);
  assert.ok(db.listSuppressedNotifications().some(item=>item.fingerprint==='delete-evidence-fingerprint'));
});


test('unresolved condition suppressed during maintenance is released exactly once after maintenance ends',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const releaseCluster={
    id:'maintenance-release',
    name:'HV-RELEASE',
    endpoint:'hv-release.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(releaseCluster);
  db.insertMaintenanceWindow({
    id:'mw-release',
    scopeType:'cluster',
    clusterId:releaseCluster.id,
    clusterName:releaseCluster.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Release validation',
    description:''
  },'CONTOSO\\operator');

  const now=new Date().toISOString();
  const alert={
    id:'maintenance-release-alert',
    clusterId:releaseCluster.id,
    clusterName:releaseCluster.name,
    severity:'critical',
    category:'compute',
    resourceKind:'host',
    resource:'NODE01',
    title:'Host CPU critical',
    message:'NODE01 CPU remains high.',
    firstSeenAt:now,
    lastSeenAt:now,
    active:true,
    fingerprint:'maintenance-release-fingerprint'
  };
  db.commitSuccessfulPoll({
    clusterId:releaseCluster.id,
    clusterName:releaseCluster.name,
    collectedAt:now,
    nodes:[{name:'NODE01'}],
    csvs:[],
    vms:[],
    alerts:[alert],
    health:{score:70,evidenceComplete:true}
  });

  assert.equal(db.listDueNotificationEvents().some(item=>item.fingerprint===alert.fingerprint),false);
  db.endMaintenanceWindow('mw-release','CONTOSO\\operator');

  const first=db.reconcileMaintenanceNotificationRecovery();
  assert.equal(first.queued,1);
  const queued=db.listDueNotificationEvents().filter(item=>item.fingerprint===alert.fingerprint);
  assert.equal(queued.length,1);
  assert.equal(queued[0].transition.maintenanceRecovery,true);
  assert.match(queued[0].transition.alert.message,/remains active after maintenance ended/i);

  const suppression=db.listSuppressedNotifications().find(item=>item.fingerprint===alert.fingerprint);
  assert.equal(suppression.releaseAction,'queued');
  assert.ok(suppression.releasedAt);

  const second=db.reconcileMaintenanceNotificationRecovery();
  assert.equal(second.queued,0);
  assert.equal(db.listDueNotificationEvents().filter(item=>item.fingerprint===alert.fingerprint).length,1);

  db.completeNotificationEvent(queued[0].id);
  db.deleteCluster(releaseCluster.id,{maintenanceActor:'CONTOSO\\admin'});
});

test('scheduled maintenance expiration releases one unresolved ACTIVE notification without manual end',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-scheduled-release',
    name:'HV-SCHEDULED-RELEASE',
    endpoint:'hv-scheduled-release.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);

  const baseMs=Date.now();
  const collectedAt=new Date(baseMs).toISOString();
  const scheduledEnd=new Date(baseMs+10000).toISOString();
  db.insertMaintenanceWindow({
    id:'mw-scheduled-release',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(baseMs-60000).toISOString(),
    endsAt:scheduledEnd,
    reason:'Scheduled release validation',
    description:''
  },'CONTOSO\\operator');

  const alert={
    id:'scheduled-release-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'critical',
    category:'compute',
    resourceKind:'host',
    resource:'NODE01',
    title:'Host CPU critical',
    message:'NODE01 CPU remains high.',
    firstSeenAt:collectedAt,
    lastSeenAt:collectedAt,
    active:true,
    fingerprint:'maintenance-scheduled-release-fingerprint'
  };
  db.commitSuccessfulPoll({
    clusterId:c.id,
    clusterName:c.name,
    collectedAt,
    nodes:[{name:'NODE01'}],
    csvs:[],
    vms:[],
    alerts:[alert],
    health:{score:70,evidenceComplete:true}
  });

  assert.equal(db.listDueNotificationEvents().some(item=>item.fingerprint===alert.fingerprint),false);
  const beforeEnd=db.reconcileMaintenanceNotificationRecovery(new Date(baseMs+5000).toISOString());
  assert.equal(beforeEnd.queued,0);

  const afterEnd=db.reconcileMaintenanceNotificationRecovery(new Date(baseMs+20000).toISOString());
  assert.equal(afterEnd.queued,1);
  const queued=db.listDueNotificationEvents().filter(item=>item.fingerprint===alert.fingerprint);
  assert.equal(queued.length,1);
  assert.equal(queued[0].transition.maintenanceRecovery,true);

  const window=db.getMaintenanceWindow('mw-scheduled-release');
  assert.equal(window.endedAt,null);
  assert.equal(window.endedBy,null);

  assert.equal(db.reconcileMaintenanceNotificationRecovery(new Date(baseMs+25000).toISOString()).queued,0);
  db.completeNotificationEvent(queued[0].id);
  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});

test('overlapping maintenance holds recovery until every matching window has ended',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-overlap',
    name:'HV-OVERLAP',
    endpoint:'hv-overlap.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  for(const id of ['mw-overlap-a','mw-overlap-b']){
    db.insertMaintenanceWindow({
      id,
      scopeType:'cluster',
      clusterId:c.id,
      clusterName:c.name,
      resources:[],
      startsAt:new Date(Date.now()-60000).toISOString(),
      endsAt:null,
      reason:id,
      description:''
    },'CONTOSO\\operator');
  }

  const now=new Date().toISOString();
  const alert={
    id:'overlap-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'warning',
    category:'operations',
    resourceKind:'vm',
    resource:'APP01',
    title:'Stale VM checkpoint',
    message:'APP01 checkpoint is stale.',
    firstSeenAt:now,
    lastSeenAt:now,
    active:true,
    fingerprint:'maintenance-overlap-fingerprint'
  };
  db.commitSuccessfulPoll({
    clusterId:c.id,
    clusterName:c.name,
    collectedAt:now,
    nodes:[],
    csvs:[],
    vms:[{name:'APP01'}],
    alerts:[alert],
    health:{score:90,evidenceComplete:true}
  });

  db.endMaintenanceWindow('mw-overlap-a','CONTOSO\\operator');
  assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,0);

  db.endMaintenanceWindow('mw-overlap-b','CONTOSO\\operator');
  assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,1);
  const queued=db.listDueNotificationEvents().find(item=>item.fingerprint===alert.fingerprint);
  assert.ok(queued);
  db.completeNotificationEvent(queued.id);
  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});


test('maintenance recovery can be suppressed again and released after a second window',async()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-reentry',
    name:'HV-REENTRY',
    endpoint:'hv-reentry.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  db.insertMaintenanceWindow({
    id:'mw-reentry-a',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'First window',
    description:''
  },'CONTOSO\\operator');

  const now=new Date().toISOString();
  const alert={
    id:'reentry-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'critical',
    category:'compute',
    resourceKind:'host',
    resource:'NODE01',
    title:'Host CPU critical',
    message:'CPU remains high.',
    firstSeenAt:now,
    lastSeenAt:now,
    active:true,
    fingerprint:'maintenance-reentry-fingerprint'
  };
  db.commitSuccessfulPoll({
    clusterId:c.id,
    clusterName:c.name,
    collectedAt:now,
    nodes:[{name:'NODE01'}],
    csvs:[],
    vms:[],
    alerts:[alert],
    health:{score:70,evidenceComplete:true}
  });

  db.endMaintenanceWindow('mw-reentry-a','CONTOSO\\operator');
  assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,1);

  db.insertMaintenanceWindow({
    id:'mw-reentry-b',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(Date.now()-1000).toISOString(),
    endsAt:null,
    reason:'Second window',
    description:''
  },'CONTOSO\\operator');

  await runtime.drainNotificationOutbox();
  assert.equal(db.listDueNotificationEvents().some(item=>item.fingerprint===alert.fingerprint),false);
  const suppressions=db.listSuppressedNotifications().filter(item=>item.fingerprint===alert.fingerprint);
  assert.equal(suppressions.length,2);
  assert.ok(suppressions.some(item=>item.maintenanceWindowIds.includes('mw-reentry-b')&&item.releasedAt===null));

  db.endMaintenanceWindow('mw-reentry-b','CONTOSO\\operator');
  assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,1);
  const recovery=db.listDueNotificationEvents().find(item=>item.fingerprint===alert.fingerprint);
  assert.ok(recovery);
  assert.equal(recovery.transition.maintenanceRecovery,true);
  db.completeNotificationEvent(recovery.id);
  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});


test('unreleased suppression evidence survives the normal history retention cutoff',()=>{
  const oldAt=new Date(Date.now()-100*86400000).toISOString();
  const transition={
    type:'new',
    alert:makeAlert({
      fingerprint:'maintenance-long-window-fingerprint',
      resource:'APP01',
      resourceKind:'vm',
      category:'operations',
      title:'Long maintenance condition'
    })
  };
  const window={
    id:'mw-long-retention',
    scopeType:'cluster',
    clusterId:cluster.id,
    clusterName:cluster.name,
    resources:[],
    startsAt:new Date(Date.now()-110*86400000).toISOString(),
    endsAt:null,
    reason:'Long maintenance',
    description:''
  };

  assert.equal(db.recordSuppressedNotification(transition,[window],oldAt),1);
  const retained=db.listSuppressedNotifications(500).find(item=>item.fingerprint==='maintenance-long-window-fingerprint');
  assert.ok(retained);
  assert.equal(retained.releasedAt,null);
  assert.equal(retained.suppressedAt,oldAt);
});


test('post-maintenance ACTIVE delivery waits for fresh alert confirmation',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-freshness',
    name:'HV-FRESHNESS',
    endpoint:'hv-freshness.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  db.insertMaintenanceWindow({
    id:'mw-freshness',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(Date.now()-20*60000).toISOString(),
    endsAt:null,
    reason:'Freshness validation',
    description:''
  },'CONTOSO\\operator');

  const staleAt=new Date(Date.now()-10*60000).toISOString();
  const makeFreshnessAlert=lastSeenAt=>({
    id:'freshness-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'critical',
    category:'compute',
    resourceKind:'host',
    resource:'NODE01',
    title:'Host CPU critical',
    message:'NODE01 CPU remains high.',
    firstSeenAt:staleAt,
    lastSeenAt,
    active:true,
    fingerprint:'maintenance-freshness-fingerprint'
  });
  const makeSnapshot=(collectedAt,alert)=>({
    clusterId:c.id,
    clusterName:c.name,
    collectedAt,
    nodes:[{name:'NODE01'}],
    csvs:[],
    vms:[],
    alerts:[alert],
    health:{score:70,evidenceComplete:true}
  });

  db.commitSuccessfulPoll(makeSnapshot(staleAt,makeFreshnessAlert(staleAt)));
  db.endMaintenanceWindow('mw-freshness','CONTOSO\\operator');

  assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,0);
  let suppression=db.listSuppressedNotifications(500).find(item=>item.fingerprint==='maintenance-freshness-fingerprint');
  assert.equal(suppression?.releasedAt,null);

  const freshAt=new Date().toISOString();
  db.commitSuccessfulPoll(makeSnapshot(freshAt,makeFreshnessAlert(freshAt)));
  assert.equal(db.reconcileMaintenanceNotificationRecovery(freshAt).queued,1);

  const queued=db.listDueNotificationEvents().find(item=>item.fingerprint==='maintenance-freshness-fingerprint');
  assert.ok(queued);
  assert.equal(queued.transition.maintenanceRecovery,true);
  db.completeNotificationEvent(queued.id);
  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});


test('a newer resolved transition discards queued ACTIVE maintenance recovery',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-recovery-resolve',
    name:'HV-RECOVERY-RESOLVE',
    endpoint:'hv-recovery-resolve.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  db.insertMaintenanceWindow({
    id:'mw-recovery-resolve',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Recovery resolve test',
    description:''
  },'CONTOSO\\operator');

  const firstSeen=new Date().toISOString();
  const alert={
    id:'recovery-resolve-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'warning',
    category:'operations',
    resourceKind:'vm',
    resource:'APP01',
    title:'Stale VM checkpoint',
    message:'APP01 checkpoint is stale.',
    firstSeenAt:firstSeen,
    lastSeenAt:firstSeen,
    active:true,
    fingerprint:'maintenance-recovery-resolve-fingerprint'
  };

  db.commitSuccessfulPoll({
    clusterId:c.id,
    clusterName:c.name,
    collectedAt:firstSeen,
    nodes:[],
    csvs:[],
    vms:[{name:'APP01'}],
    alerts:[alert],
    health:{score:90,evidenceComplete:true}
  });
  db.endMaintenanceWindow('mw-recovery-resolve','CONTOSO\\operator');
  assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,1);

  const beforeResolve=db.listDueNotificationEvents().filter(item=>item.fingerprint===alert.fingerprint);
  assert.equal(beforeResolve.length,1);
  assert.equal(beforeResolve[0].transition.maintenanceRecovery,true);

  const resolvedAt=new Date().toISOString();
  const transitions=db.commitSuccessfulPoll({
    clusterId:c.id,
    clusterName:c.name,
    collectedAt:resolvedAt,
    nodes:[],
    csvs:[],
    vms:[{name:'APP01',checkpointStatusKnown:true,checkpointCount:0}],
    alerts:[],
    health:{score:100,evidenceComplete:true}
  });
  assert.deepEqual(transitions.map(item=>item.type),['resolved']);

  const afterResolve=db.listDueNotificationEvents().filter(item=>item.fingerprint===alert.fingerprint);
  assert.equal(afterResolve.length,1);
  assert.equal(afterResolve[0].transition.type,'resolved');
  assert.notEqual(afterResolve[0].transition.maintenanceRecovery,true);

  db.completeNotificationEvent(afterResolve[0].id);
  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});


test('fresh failed poll attempts can release suppressed collection alerts after maintenance',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-collection-recovery',
    name:'HV-COLLECTION-RECOVERY',
    endpoint:'hv-collection-recovery.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  db.insertMaintenanceWindow({
    id:'mw-collection-recovery',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Collection recovery test',
    description:''
  },'CONTOSO\\operator');

  const attemptAt=new Date().toISOString();
  const alert={
    id:'collection-recovery-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'critical',
    category:'collection',
    resourceKind:'cluster',
    resource:c.name,
    title:'Cluster poll failed',
    message:'HyperWatch could not complete polling.',
    firstSeenAt:attemptAt,
    lastSeenAt:attemptAt,
    active:true,
    fingerprint:'maintenance-collection-recovery-fingerprint'
  };

  const transitions=db.commitFailedPoll(c.id,attemptAt,'poll failed',alert);
  assert.deepEqual(transitions.map(item=>item.type),['new']);
  assert.equal(db.listDueNotificationEvents().some(item=>item.fingerprint===alert.fingerprint),false);

  db.endMaintenanceWindow('mw-collection-recovery','CONTOSO\\operator');
  const recovery=db.reconcileMaintenanceNotificationRecovery(new Date().toISOString());
  assert.equal(recovery.queued,1);

  const queued=db.listDueNotificationEvents().find(item=>item.fingerprint===alert.fingerprint);
  assert.ok(queued);
  assert.equal(queued.transition.maintenanceRecovery,true);
  assert.equal(queued.transition.alert.category,'collection');

  db.completeNotificationEvent(queued.id);
  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});


test('maintenance recovery waits while SMTP is disabled and resumes after re-enable',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-smtp-disabled',
    name:'HV-SMTP-DISABLED',
    endpoint:'hv-smtp-disabled.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  db.insertMaintenanceWindow({
    id:'mw-smtp-disabled',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'SMTP disabled recovery',
    description:''
  },'CONTOSO\\operator');

  const now=new Date().toISOString();
  const alert={
    id:'smtp-disabled-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'warning',
    category:'operations',
    resourceKind:'vm',
    resource:'APP01',
    title:'Condition remains active',
    message:'Condition remains active.',
    firstSeenAt:now,
    lastSeenAt:now,
    active:true,
    fingerprint:'maintenance-smtp-disabled-fingerprint'
  };
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,collectedAt:now,
    nodes:[],csvs:[],vms:[{name:'APP01'}],alerts:[alert],health:{score:90,evidenceComplete:true}
  });
  db.endMaintenanceWindow('mw-smtp-disabled','CONTOSO\\operator');

  db.saveSetting('smtp',{enabled:false});
  assert.deepEqual(db.reconcileMaintenanceNotificationRecovery(now),{queued:0,released:0});
  let suppression=db.listSuppressedNotifications(500).find(item=>item.fingerprint===alert.fingerprint);
  assert.equal(suppression?.releasedAt,null);

  db.saveSetting('smtp',{enabled:true});
  assert.equal(db.reconcileMaintenanceNotificationRecovery(now).queued,1);
  const queued=db.listDueNotificationEvents(100).find(item=>item.fingerprint===alert.fingerprint);
  assert.ok(queued);
  assert.equal(queued.transition.maintenanceRecovery,true);

  db.completeNotificationEvent(queued.id);
  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});

test('maintenance recovery replaces an older pending state with the current active severity',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-stale-pending',
    name:'HV-STALE-PENDING',
    endpoint:'hv-stale-pending.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);

  const firstSeen=new Date().toISOString();
  const warning={
    id:'stale-pending-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'warning',
    category:'operations',
    resourceKind:'vm',
    resource:'APP01',
    title:'Condition warning',
    message:'Condition is warning.',
    firstSeenAt:firstSeen,
    lastSeenAt:firstSeen,
    active:true,
    fingerprint:'maintenance-stale-pending-fingerprint'
  };
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,collectedAt:firstSeen,
    nodes:[],csvs:[],vms:[{name:'APP01'}],alerts:[warning],health:{score:90,evidenceComplete:true}
  });
  assert.equal(db.listDueNotificationEvents(100).filter(item=>item.fingerprint===warning.fingerprint).length,1);

  db.insertMaintenanceWindow({
    id:'mw-stale-pending',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Escalation suppression',
    description:''
  },'CONTOSO\\operator');

  const criticalAt=new Date().toISOString();
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,collectedAt:criticalAt,
    nodes:[],csvs:[],vms:[{name:'APP01'}],
    alerts:[{...warning,severity:'critical',message:'Condition is critical.',lastSeenAt:criticalAt}],
    health:{score:70,evidenceComplete:true}
  });

  db.endMaintenanceWindow('mw-stale-pending','CONTOSO\\operator');
  assert.equal(db.reconcileMaintenanceNotificationRecovery(criticalAt).queued,1);

  const queued=db.listDueNotificationEvents(100).filter(item=>item.fingerprint===warning.fingerprint);
  assert.equal(queued.length,1);
  assert.equal(queued[0].transition.maintenanceRecovery,true);
  assert.equal(queued[0].transition.alert.severity,'critical');

  db.completeNotificationEvent(queued[0].id);
  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});

test('resolved maintenance state discards an older pending active notification',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-resolved-stale-pending',
    name:'HV-RESOLVED-STALE',
    endpoint:'hv-resolved-stale.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);

  const firstSeen=new Date().toISOString();
  const alert={
    id:'resolved-stale-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'warning',
    category:'operations',
    resourceKind:'vm',
    resource:'APP01',
    title:'Condition warning',
    message:'Condition is warning.',
    firstSeenAt:firstSeen,
    lastSeenAt:firstSeen,
    active:true,
    fingerprint:'maintenance-resolved-stale-fingerprint'
  };
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,collectedAt:firstSeen,
    nodes:[],csvs:[],vms:[{name:'APP01'}],alerts:[alert],health:{score:90,evidenceComplete:true}
  });
  assert.equal(db.listDueNotificationEvents(100).filter(item=>item.fingerprint===alert.fingerprint).length,1);

  db.insertMaintenanceWindow({
    id:'mw-resolved-stale',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Resolution suppression',
    description:''
  },'CONTOSO\\operator');

  const resolvedAt=new Date().toISOString();
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,collectedAt:resolvedAt,observedConditions:[alert.fingerprint],
    nodes:[],csvs:[],vms:[{name:'APP01'}],alerts:[],health:{score:100,evidenceComplete:true}
  });
  db.endMaintenanceWindow('mw-resolved-stale','CONTOSO\\operator');

  const recovery=db.reconcileMaintenanceNotificationRecovery(resolvedAt);
  assert.equal(recovery.queued,0);
  assert.equal(db.listDueNotificationEvents(100).filter(item=>item.fingerprint===alert.fingerprint).length,0);
  const suppression=db.listSuppressedNotifications(500).find(item=>item.fingerprint===alert.fingerprint && item.transitionType==='resolved');
  assert.equal(suppression?.releaseAction,'resolved');
  assert.ok(suppression?.releasedAt);

  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});

test('maintenance recovery preserves corrupt pending mail for diagnostic drain handling',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const c={
    id:'maintenance-corrupt-pending',
    name:'HV-CORRUPT-PENDING',
    endpoint:'hv-corrupt-pending.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);

  const firstSeen=new Date().toISOString();
  const warning={
    id:'corrupt-pending-alert',
    clusterId:c.id,
    clusterName:c.name,
    severity:'warning',
    category:'operations',
    resourceKind:'vm',
    resource:'APP01',
    title:'Condition warning',
    message:'Condition is warning.',
    firstSeenAt:firstSeen,
    lastSeenAt:firstSeen,
    active:true,
    fingerprint:'maintenance-corrupt-pending-fingerprint'
  };
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,collectedAt:firstSeen,
    nodes:[],csvs:[],vms:[{name:'APP01'}],alerts:[warning],health:{score:90,evidenceComplete:true}
  });
  const pending=db.listDueNotificationEvents(100).find(item=>item.fingerprint===warning.fingerprint);
  assert.ok(pending);
  db.db.prepare('UPDATE notification_outbox SET payload_json=? WHERE id=?').run('{bad-json',pending.id);

  db.insertMaintenanceWindow({
    id:'mw-corrupt-pending',
    scopeType:'cluster',
    clusterId:c.id,
    clusterName:c.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Corrupt pending recovery',
    description:''
  },'CONTOSO\\operator');

  const criticalAt=new Date().toISOString();
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,collectedAt:criticalAt,
    nodes:[],csvs:[],vms:[{name:'APP01'}],
    alerts:[{...warning,severity:'critical',message:'Condition is critical.',lastSeenAt:criticalAt}],
    health:{score:70,evidenceComplete:true}
  });
  db.endMaintenanceWindow('mw-corrupt-pending','CONTOSO\\operator');

  assert.equal(db.reconcileMaintenanceNotificationRecovery(criticalAt).queued,1);
  const queued=db.listDueNotificationEvents(100).filter(item=>item.fingerprint===warning.fingerprint);
  assert.equal(queued.length,2);
  assert.ok(queued.some(item=>item.payloadError));
  const recovery=queued.find(item=>item.transition?.maintenanceRecovery===true);
  assert.ok(recovery);
  assert.equal(recovery.transition.alert.severity,'critical');

  db.deleteCluster(c.id,{maintenanceActor:'CONTOSO\\admin'});
});

test('maintenance recovery does not starve an eligible alert behind 500 still-suppressed fingerprints',()=>{
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);

  const blockedCluster={
    id:'maintenance-starvation-blocked',
    name:'HV-STARVATION-BLOCKED',
    endpoint:'hv-starvation-blocked.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  const eligibleCluster={
    id:'maintenance-starvation-eligible',
    name:'HV-STARVATION-ELIGIBLE',
    endpoint:'hv-starvation-eligible.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(blockedCluster);
  db.insertCluster(eligibleCluster);

  const activeWindow=db.insertMaintenanceWindow({
    id:'mw-starvation-blocked',
    scopeType:'cluster',
    clusterId:blockedCluster.id,
    clusterName:blockedCluster.name,
    resources:[],
    startsAt:new Date(Date.now()-60000).toISOString(),
    endsAt:null,
    reason:'Keep first 500 suppressed',
    description:''
  },'CONTOSO\\operator');

  const evidenceWindow={
    id:'mw-starvation-history',
    scopeType:'cluster',
    clusterId:eligibleCluster.id,
    clusterName:eligibleCluster.name,
    resources:[],
    startsAt:new Date(Date.now()-120000).toISOString(),
    endsAt:new Date(Date.now()-60000).toISOString(),
    reason:'Historical maintenance',
    description:''
  };

  const now=new Date().toISOString();
  db.updateClusterSuccess(eligibleCluster.id,now);
  const blockedAlerts=Array.from({length:500},(_,i)=>({
    id:'starvation-blocked-'+i,
    clusterId:blockedCluster.id,
    clusterName:blockedCluster.name,
    severity:'warning',
    category:'operations',
    resourceKind:'vm',
    resource:'APP'+String(i).padStart(3,'0'),
    title:'Blocked maintenance alert '+i,
    message:'still active',
    firstSeenAt:now,
    lastSeenAt:now,
    active:true,
    fingerprint:'starvation-blocked-fingerprint-'+i
  }));
  db.upsertAlerts(blockedAlerts,blockedCluster.id,{resolveMissing:false});
  for(const alert of blockedAlerts){
    db.recordSuppressedNotification({type:'new',alert},[activeWindow],now,null);
  }

  const eligibleAlert={
    id:'starvation-eligible-alert',
    clusterId:eligibleCluster.id,
    clusterName:eligibleCluster.name,
    severity:'critical',
    category:'operations',
    resourceKind:'vm',
    resource:'APP-ELIGIBLE',
    title:'Eligible maintenance alert',
    message:'still active',
    firstSeenAt:now,
    lastSeenAt:now,
    active:true,
    fingerprint:'starvation-eligible-fingerprint'
  };
  db.upsertAlerts([eligibleAlert],eligibleCluster.id,{resolveMissing:false});
  db.recordSuppressedNotification({type:'new',alert:eligibleAlert},[evidenceWindow],now,null);

  const recovery=db.reconcileMaintenanceNotificationRecovery(now);
  assert.equal(recovery.queued,1);
  const queued=db.listDueNotificationEvents(100).find(item=>item.fingerprint===eligibleAlert.fingerprint);
  assert.ok(queued);
  assert.equal(queued.transition.maintenanceRecovery,true);

  db.completeNotificationEvent(queued.id);
  db.endMaintenanceWindow(activeWindow.id,'CONTOSO\\operator');
  db.deleteCluster(blockedCluster.id,{maintenanceActor:'CONTOSO\\admin'});
  db.deleteCluster(eligibleCluster.id,{maintenanceActor:'CONTOSO\\admin'});
});

test('maintenance ACTIVE waits for the same condition through unknown telemetry and failed polls',()=>{
  const id='maintenance-condition-proof';
  db.saveSetting('smtp',{enabled:true});
  db.saveSetting('notification-policy',notificationPolicy);
  db.insertCluster({...cluster,id,name:id,endpoint:id+'.invalid'});
  const start=Date.now()-5000,iso=n=>new Date(start+n).toISOString();
  const fingerprint=id+'|compute|NODE01|Host CPU';
  const cpu=(n,value)=>{
    const at=iso(n);
    const alert={id:fingerprint,fingerprint,clusterId:id,clusterName:id,resourceKind:'host',resource:'NODE01',
      title:'Host CPU critical',category:'compute',severity:'critical',message:'CPU '+value+'%',firstSeenAt:at,lastSeenAt:at,active:true};
    return db.commitSuccessfulPoll({clusterId:id,clusterName:id,collectedAt:at,nodes:[{name:'NODE01',cpuPercent:value}],
      csvs:[],vms:[],alerts:value==null?[]:[alert],health:{score:75,evidenceComplete:true}});
  };
  const suppressed=()=>db.listSuppressedNotifications(1000).find(row=>row.fingerprint===fingerprint);
  const activeMessage=()=>db.listDeliverableNotificationEvents().find(row=>row.fingerprint===fingerprint);
  try {
    db.insertMaintenanceWindow({id,scopeType:'cluster',clusterId:id,startsAt:iso(0),endsAt:null,resources:[],reason:'test'},'operator');
    cpu(100,99);cpu(200,null);db.endMaintenanceWindow(id,'operator');
    assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,0);
    assert.equal(suppressed().releasedAt,null);

    cpu(300,98);
    db.commitFailedPoll(id,iso(350),'Collector unavailable',null);
    assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,0);
    cpu(400,97);
    assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,1);
    const queued=activeMessage();
    assert.ok(queued.transition.maintenanceRecovery);
    cpu(500,null);
    assert.equal(db.prepareNotificationDelivery(queued),null);
    assert.equal(suppressed().releasedAt,null);
    assert.equal(activeMessage(),undefined);

    cpu(600,96);
    assert.equal(db.reconcileMaintenanceNotificationRecovery().queued,1);
    cpu(700,95);
    const current=db.prepareNotificationDelivery(activeMessage());
    assert.match(current.transition.alert.message,/CPU 95%/);
    assert.equal(current.snapshotCollectedAt,iso(700));
  } finally {
    db.deleteCluster(id,{maintenanceActor:'operator'});
  }
});
