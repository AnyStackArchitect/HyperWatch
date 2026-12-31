// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after,before,mock} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

// These scenarios share fixed September samples. Keep only Date deterministic
// so normal retention does not age the fixtures out as the calendar advances.
const fixtureNow=Date.parse('2026-09-28T00:00:00.000Z');
mock.timers.enable({apis:['Date'],now:fixtureNow});

const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-history-lifecycle-'));
process.env.HYPERWATCH_DATA_DIR=temp;

const db=await import('../src/db.mjs');
const history=await import('../src/history.mjs');

const cluster={
  id:'history-lifecycle',
  name:'HV-HISTORY',
  endpoint:'hv-history.local',
  pollIntervalSeconds:60,
  enabled:true,
  collectionProfileId:'primary',
  createdAt:new Date().toISOString(),
  lastError:null
};

before(()=>db.insertCluster(cluster));

after(async()=>{
  try{
    db.db.close();
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }finally{mock.timers.reset();}
});

for(const [name,save] of [['saveSnapshot',db.saveSnapshot],['commitSuccessfulPoll',db.commitSuccessfulPoll]]){
  test(`${name} retains the exact 30-day boundary and prunes older snapshots with the fixture clock`,()=>{
    assert.equal(Date.now(),fixtureNow);
    const id='history-retention-'+name;
    db.insertCluster({...cluster,id,endpoint:id+'.example.test'});
    const at=days=>new Date(fixtureNow-days*86400000).toISOString();
    try{
      for(const days of [31,30,29])save({
        clusterId:id,clusterName:cluster.name,targetType:'cluster',collectedAt:at(days),
        nodes:[],vms:[],csvs:[],alerts:[],health:{score:100,evidenceComplete:true},capacity:{available:false},cau:null
      });
      const retained=db.db.prepare('SELECT collected_at FROM snapshots WHERE cluster_id=? ORDER BY collected_at').all(id);
      assert.deepEqual(retained.map(row=>row.collected_at),[at(30),at(29)]);
      assert.equal(db.getSnapshotAt(id,at(31)),undefined);
      assert.equal(db.getLatestSnapshot(id).collectedAt,at(29));
    }finally{db.deleteCluster(id);}
  });
}

const makeAlert=(severity='warning',message='CSV01 is under pressure.',at=new Date().toISOString())=>({
  id:'history-alert',
  clusterId:cluster.id,
  clusterName:cluster.name,
  severity,
  category:'storage',
  resourceKind:'csv',
  resource:'CSV01',
  title:severity==='critical'?'CSV capacity critical':'CSV capacity warning',
  message,
  firstSeenAt:at,
  lastSeenAt:at,
  active:true,
  fingerprint:cluster.id+'|storage|CSV01|capacity'
});

test('corrupt retained samples are isolated and reported instead of taking down history',()=>{
  const now=Date.now();
  db.saveSnapshot({
    clusterId:cluster.id,clusterName:cluster.name,collectedAt:new Date(now-20*60000).toISOString(),
    health:{score:91,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:30,survivableNodeFailures:2},
    nodes:[],csvs:[],vms:[],alerts:[]
  });
  db.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)').run(
    cluster.id,
    new Date(now-10*60000).toISOString(),
    '{corrupt-json'
  );
  assert.equal(db.getLatestSnapshot(cluster.id),undefined,'a corrupt latest row becomes unavailable instead of throwing');
  const result=history.getClusterHistory(cluster.id,'24h',now);
  assert.equal(result.totalSamples,2);
  assert.equal(result.corruptSamples,1);
  assert.equal(result.sampledPoints,1);
  assert.equal(result.series.healthScore[0].value,91);
});

test('acknowledgement changes workflow state without hiding an active condition',()=>{
  const openedAt='2026-09-27T18:00:00.000Z';
  let transitions=db.upsertAlerts([makeAlert('warning','Warning condition.',openedAt)],cluster.id);
  assert.deepEqual(transitions.map(item=>item.type),['new']);

  let active=db.listActiveAlerts().find(alert=>alert.fingerprint===makeAlert().fingerprint);
  assert.ok(active);
  assert.equal(active.state,'active');
  assert.equal(active.active,true);

  const acknowledgedAt='2026-09-27T18:01:00.000Z';
  const acknowledged=db.acknowledgeAlert(active.fingerprint,'CONTOSO\\operator','Investigating.',acknowledgedAt);
  assert.equal(acknowledged.active,true);
  assert.equal(acknowledged.state,'acknowledged');
  assert.equal(acknowledged.acknowledgedBy,'CONTOSO\\operator');

  const ackEventsBeforeRepeat=db.listAlertEvents({fingerprint:active.fingerprint,limit:50})
    .filter(event=>event.eventType==='acknowledged');
  const repeated=db.acknowledgeAlert(active.fingerprint,'CONTOSO\\second-operator','Repeated acknowledgement.','2026-09-27T18:01:30.000Z');
  assert.equal(repeated.state,'acknowledged');
  assert.equal(repeated.acknowledgedBy,'CONTOSO\\operator');
  const ackEventsAfterRepeat=db.listAlertEvents({fingerprint:active.fingerprint,limit:50})
    .filter(event=>event.eventType==='acknowledged');
  assert.equal(ackEventsAfterRepeat.length,ackEventsBeforeRepeat.length);

  active=db.listActiveAlerts().find(alert=>alert.fingerprint===active.fingerprint);
  assert.ok(active);
  assert.equal(active.state,'acknowledged');
  assert.equal(active.active,true);

  db.addAlertNote(active.fingerprint,'CONTOSO\\operator','Storage team engaged.','2026-09-27T18:02:00.000Z');
  const events=db.listAlertEvents({fingerprint:active.fingerprint,limit:50});
  assert.ok(events.some(event=>event.eventType==='opened'));
  assert.ok(events.some(event=>event.eventType==='acknowledged'&&event.note==='Investigating.'));
  assert.ok(events.some(event=>event.eventType==='note'&&event.note==='Storage team engaged.'));
});

test('unchanged active alerts preserve acknowledgement while escalation resets it',()=>{
  const fingerprint=makeAlert().fingerprint;
  db.upsertAlerts([makeAlert('warning','Still warning.','2026-09-27T18:03:00.000Z')],cluster.id);
  let active=db.listActiveAlerts().find(alert=>alert.fingerprint===fingerprint);
  assert.equal(active.state,'acknowledged');

  const transitions=db.upsertAlerts([makeAlert('critical','Now critical.','2026-09-27T18:04:00.000Z')],cluster.id);
  assert.deepEqual(transitions.map(item=>item.type),['escalated']);
  active=db.listActiveAlerts().find(alert=>alert.fingerprint===fingerprint);
  assert.equal(active.state,'active');
  assert.equal(active.acknowledgedAt,null);
  assert.equal(active.acknowledgedBy,null);
});

test('resolved and reopened alerts retain durable lifecycle evidence',()=>{
  const fingerprint=makeAlert().fingerprint;
  let transitions=db.upsertAlerts([],cluster.id);
  assert.deepEqual(transitions.map(item=>item.type),['resolved']);
  let historyRows=db.listAlertHistory({clusterId:cluster.id,limit:50});
  const resolved=historyRows.find(alert=>alert.fingerprint===fingerprint);
  assert.equal(resolved.state,'resolved');
  assert.equal(resolved.active,false);

  transitions=db.upsertAlerts([makeAlert('critical','Returned.','2026-09-27T18:06:00.000Z')],cluster.id);
  assert.deepEqual(transitions.map(item=>item.type),['new']);
  const active=db.listActiveAlerts().find(alert=>alert.fingerprint===fingerprint);
  assert.equal(active.state,'active');
  assert.equal(active.acknowledgedAt,null);

  const events=db.listAlertEvents({fingerprint,limit:50});
  assert.ok(events.filter(event=>event.eventType==='opened').length>=2);
  assert.ok(events.some(event=>event.eventType==='resolved'));
  assert.ok(events.some(event=>event.eventType==='escalated'));
});

test('operational timeline withholds malformed numeric deltas but retains measured numeric zero',()=>{
 const now=Date.now();
 for(const [i,value] of [false,true,[],[0],[1],{},' ',0,'0'].entries()) {
  const id=`boolean-timeline-${i}`;
  db.saveSnapshot({clusterId:id,collectedAt:new Date(now-60000).toISOString(),nodes:[],vms:[],csvs:[{name:'CSV',usedPercent:80,latencyMs:20}],health:{score:90,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:50,survivableNodeFailures:2}});
  db.saveSnapshot({clusterId:id,collectedAt:new Date(now).toISOString(),nodes:[],vms:[],csvs:[{name:'CSV',usedPercent:value,latencyMs:value}],health:{score:value,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:value,survivableNodeFailures:value}});
  const events=db.listOperationalEvents({clusterId:id,since:new Date(now-120000).toISOString(),limit:100});
  for(const kind of ['csv-capacity','csv-latency','health-score','failure-capacity']) {
   assert.equal(events.some(event=>event.kind===kind),['number','string'].includes(typeof value)&&String(value).trim()!=='',`${kind}: ${value}`);
  }
  if(['number','string'].includes(typeof value)&&String(value).trim()!=='')assert.equal(events.find(event=>event.kind==='csv-capacity').evidence.currentUsedPercent,0);
 }
});

test('snapshot deltas create evidence-based operational events without claiming causality',()=>{
  const firstAt='2026-09-27T18:10:00.000Z';
  const secondAt='2026-09-27T18:12:00.000Z';
  db.saveSnapshot({
    clusterId:cluster.id,clusterName:cluster.name,collectedAt:firstAt,
    nodes:[{name:'NODE01',state:'Up'}],
    vms:[{id:'vm-1',name:'APP01',host:'NODE01'}],
    csvs:[{name:'CSV01',usedPercent:70,latencyMs:2}],
    health:{score:95,evidenceComplete:true},
    capacity:{available:true,currentHeadroomPercent:30,survivableNodeFailures:2},
    cau:{lastRun:{startedAt:'2026-09-20T01:00:00.000Z',endedAt:'2026-09-20T02:00:00.000Z',result:'Succeeded'},buildMismatch:false},
    alerts:[]
  });
  db.saveSnapshot({
    clusterId:cluster.id,clusterName:cluster.name,collectedAt:secondAt,
    nodes:[{name:'NODE01',state:'Paused'}],
    vms:[{id:'vm-1',name:'APP01',host:'NODE02'}],
    csvs:[{name:'CSV01',usedPercent:76,latencyMs:8}],
    health:{score:85,evidenceComplete:true},
    capacity:{available:true,currentHeadroomPercent:20,survivableNodeFailures:1},
    cau:{lastRun:{startedAt:'2026-09-27T01:00:00.000Z',endedAt:'2026-09-27T02:00:00.000Z',result:'Partial'},buildMismatch:true},
    alerts:[]
  });

  const events=db.listOperationalEvents({clusterId:cluster.id,since:'2026-09-27T18:09:00.000Z',limit:100});
  const kinds=new Set(events.map(event=>event.kind));
  for(const kind of ['host-state','vm-move','csv-capacity','csv-latency','health-score','failure-capacity','cau-run','patch-build']){
    assert.ok(kinds.has(kind),'missing '+kind);
  }
  const correlated=events.filter(event=>event.correlation);
  assert.ok(correlated.length>=2);
  assert.ok(correlated.every(event=>event.correlation.causal===false));
  assert.ok(correlated.every(event=>/5-minute observation window/.test(event.correlation.basis)));
});

test('target type changes preserve snapshot history without fabricating cross-model operational deltas',()=>{
  const c={
    id:'history-type-transition',name:'HV-TYPE',endpoint:'hv-type-cluster.local',
    targetType:'cluster',stableIdentity:null,pollIntervalSeconds:60,enabled:true,
    collectionProfileId:'primary',createdAt:'2026-09-27T18:30:00.000Z',lastError:null
  };
  db.insertTarget(c);
  db.saveSnapshot({
    clusterId:c.id,clusterName:c.name,targetType:'cluster',collectedAt:'2026-09-27T18:31:00.000Z',
    nodes:[{name:'NODE01',state:'Up'}],vms:[{id:'vm-1',name:'APP01',host:'NODE01'}],
    csvs:[],health:{score:95,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:30,survivableNodeFailures:1},alerts:[]
  });
  db.updateTargetConfiguration(c.id,{...c,endpoint:'node01.contoso.local',targetType:'standalone',stableIdentity:'11111111-2222-3333-4444-555555555555'});
  db.saveSnapshot({
    clusterId:c.id,clusterName:c.name,targetType:'standalone',collectedAt:'2026-09-27T18:32:00.000Z',
    nodes:[{name:'NODE01',state:'Paused'}],vms:[{id:'vm-1',name:'APP01',host:'OTHER'}],
    csvs:[],health:{score:40,evidenceComplete:true},alerts:[]
  });
  const events=db.listOperationalEvents({clusterId:c.id,since:'2026-09-27T18:30:00.000Z',limit:100});
  assert.deepEqual(events,[],'first snapshot after a target-type change must not diff against the prior model');
  assert.equal(db.getLatestSnapshot(c.id).targetType,'standalone');
});

test('collection failure and recovery produce timeline evidence',()=>{
  const c={
    id:'history-collection',
    name:'HV-COLLECTION',
    endpoint:'hv-collection.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  db.commitFailedPoll(c.id,'2026-09-27T18:20:00.000Z','Access denied.',null);
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,targetType:'cluster',collectedAt:'2026-09-27T18:21:00.000Z',
    nodes:[],vms:[],csvs:[],alerts:[],
    health:{score:100,evidenceComplete:true},capacity:{available:false,reason:'No running VMs'},cau:null
  });
  const events=db.listOperationalEvents({clusterId:c.id,since:'2026-09-27T18:19:00.000Z',limit:50});
  const failed=events.find(event=>event.kind==='collection-failed');
  const recovered=events.find(event=>event.kind==='collection-recovered');
  assert.ok(failed&&/Access denied/.test(failed.detail));
  assert.equal(failed.resourceKind,'cluster');
  assert.ok(recovered);
  assert.equal(recovered.resourceKind,'cluster');
  assert.match(recovered.detail,/cluster poll/i);
  db.deleteCluster(c.id);
});

test('standalone collection failure and recovery stay standalone in operational history',()=>{
  const c={
    id:'history-standalone-collection',
    name:'HV-STANDALONE-COLLECTION',
    endpoint:'hv-standalone-collection.local',
    targetType:'standalone',
    stableIdentity:'66666666-7777-8888-9999-aaaaaaaaaaaa',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertTarget(c);
  db.commitFailedPoll(c.id,'2026-09-27T18:22:00.000Z','WinRM unavailable.',null);
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,targetType:'standalone',stableIdentity:c.stableIdentity,
    collectedAt:'2026-09-27T18:23:00.000Z',
    nodes:[{name:c.name,state:'Up'}],
    vms:[
      {id:'vm-1',name:'APP01',host:c.name},
      {id:'vm-2',name:'APP02',host:c.name}
    ],
    csvs:[],alerts:[],
    health:{score:100,evidenceComplete:true},capacity:null,cau:null
  });
  db.commitSuccessfulPoll({
    clusterId:c.id,clusterName:c.name,targetType:'standalone',stableIdentity:c.stableIdentity,
    collectedAt:'2026-09-27T18:24:00.000Z',
    nodes:[{name:c.name,state:'Paused'}],
    vms:[
      {id:'vm-1',name:'APP01',host:'OTHER-HOST'},
      {id:'vm-2',name:'APP02',host:'OTHER-HOST'}
    ],
    csvs:[],alerts:[{
      id:'history-standalone-host-unavailable',clusterId:c.id,clusterName:c.name,
      category:'compute',resourceKind:'host',resource:c.name,severity:'critical',title:'Standalone host unavailable',
      message:'Host is Paused.',fingerprint:`${c.id}|compute|${c.name}|Standalone host availability`,
      firstSeenAt:'2026-09-27T18:24:00.000Z',lastSeenAt:'2026-09-27T18:24:00.000Z',active:true
    }],
    health:{score:90,evidenceComplete:true},capacity:null,cau:null
  });
  const events=db.listOperationalEvents({clusterId:c.id,since:'2026-09-27T18:21:00.000Z',limit:100});
  const failed=events.find(event=>event.kind==='collection-failed');
  const recovered=events.find(event=>event.kind==='collection-recovered');
  const healthScore=events.find(event=>event.kind==='health-score');
  const relocationBurst=events.find(event=>event.kind==='vm-relocation-burst');
  assert.ok(failed&&/WinRM unavailable/.test(failed.detail));
  assert.equal(failed.resourceKind,'standalone');
  assert.ok(recovered);
  assert.equal(recovered.resourceKind,'standalone');
  assert.match(recovered.detail,/standalone host poll/i);
  assert.doesNotMatch(recovered.detail,/cluster poll/i);
  assert.ok(healthScore);
  assert.equal(healthScore.resourceKind,'standalone');
  assert.ok(relocationBurst);
  assert.equal(relocationBurst.resourceKind,'standalone');
  assert.equal(events.some(event=>event.kind==='failover-correlation'),false,'standalone history must not fabricate a cluster failover correlation');
  const correlated=events.filter(event=>event.correlation);
  assert.ok(correlated.length>0);
  assert.ok(correlated.every(event=>event.correlation.basis==='same-environment rolling 5-minute observation window'));
  assert.ok(correlated.every(event=>!/cluster/i.test(event.correlation.basis)));
  db.deleteCluster(c.id);
});


test('out-of-order snapshots never derive deltas against future telemetry',()=>{
  const c={
    id:'history-out-of-order',
    name:'HV-OUT-OF-ORDER',
    endpoint:'hv-out-of-order.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);

  const snapshot=(at,state,host)=>({
    clusterId:c.id,clusterName:c.name,collectedAt:at,
    nodes:[{name:'NODE01',state}],
    vms:[{id:'vm-1',name:'APP01',host}],
    csvs:[],alerts:[],
    health:{score:100,evidenceComplete:true},
    capacity:{available:true,currentHeadroomPercent:40,survivableNodeFailures:2},
    cau:null
  });

  db.saveSnapshot(snapshot('2026-09-27T20:00:00.000Z','Up','NODE03'));
  db.saveSnapshot(snapshot('2026-09-27T18:10:00.000Z','Up','NODE01'));
  let events=db.listOperationalEvents({clusterId:c.id,since:'2026-09-27T18:00:00.000Z',limit:50});
  assert.equal(events.some(event=>event.occurredAt==='2026-09-27T18:10:00.000Z'),false);

  db.saveSnapshot(snapshot('2026-09-27T18:12:00.000Z','Paused','NODE02'));
  events=db.listOperationalEvents({clusterId:c.id,since:'2026-09-27T18:00:00.000Z',limit:50});
  const atSecond=events.filter(event=>event.occurredAt==='2026-09-27T18:12:00.000Z');
  assert.ok(atSecond.some(event=>event.kind==='host-state'&&/Up -> Paused/.test(event.detail)));
  assert.ok(atSecond.some(event=>event.kind==='vm-move'&&/NODE01 -> NODE02/.test(event.detail)));
  assert.equal(atSecond.some(event=>/NODE03/.test(event.detail)),false);

  db.deleteCluster(c.id);
});


test('alert history range excludes resolved conditions older than the selected window',()=>{
  const c={
    id:'history-range',
    name:'HV-RANGE',
    endpoint:'hv-range.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  const oldFingerprint='history-range|storage|OLDCSV|capacity';
  const oldAlert={
    id:'old-alert',clusterId:c.id,clusterName:c.name,severity:'warning',category:'storage',
    resourceKind:'csv',resource:'OLDCSV',title:'Old resolved alert',message:'Old condition',
    firstSeenAt:'2026-07-01T00:00:00.000Z',lastSeenAt:'2026-07-01T00:05:00.000Z',
    active:true,fingerprint:oldFingerprint
  };
  db.upsertAlerts([oldAlert],c.id,{resolveMissing:false});
  db.db.prepare('UPDATE alerts SET active=0,resolved_at=? WHERE fingerprint=?')
    .run('2026-07-01T00:10:00.000Z',oldFingerprint);

  const currentFingerprint='history-range|compute|NODE01|cpu';
  const currentAlert={
    id:'current-alert',clusterId:c.id,clusterName:c.name,severity:'critical',category:'compute',
    resourceKind:'host',resource:'NODE01',title:'Current alert',message:'Current condition',
    firstSeenAt:'2026-09-27T18:00:00.000Z',lastSeenAt:'2026-09-27T18:05:00.000Z',
    active:true,fingerprint:currentFingerprint
  };
  db.upsertAlerts([currentAlert],c.id,{resolveMissing:false});

  const rows=db.listAlertHistory({clusterId:c.id,since:'2026-09-01T00:00:00.000Z',limit:50});
  assert.equal(rows.some(alert=>alert.fingerprint===oldFingerprint),false);
  assert.equal(rows.some(alert=>alert.fingerprint===currentFingerprint),true);
  db.deleteCluster(c.id);
});

test('rolling five-minute correlation crosses fixed clock bucket boundaries without claiming causality',()=>{
  const c={
    id:'history-correlation-boundary',
    name:'HV-CORRELATION',
    endpoint:'hv-correlation.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  const fingerprint=c.id+'|storage|CSV01|capacity';
  const alert={
    id:'boundary-alert',clusterId:c.id,clusterName:c.name,severity:'warning',category:'storage',
    resourceKind:'csv',resource:'CSV01',title:'Boundary alert',message:'Observed near bucket boundary',
    firstSeenAt:'2026-09-27T18:04:59.000Z',lastSeenAt:'2026-09-27T18:04:59.000Z',
    active:true,fingerprint
  };
  db.upsertAlerts([alert],c.id,{resolveMissing:false});
  db.addAlertNote(fingerprint,'CONTOSO\\operator','Boundary note','2026-09-27T18:05:01.000Z');

  const events=db.listOperationalEvents({clusterId:c.id,since:'2026-09-27T18:04:00.000Z',limit:50})
    .filter(event=>['alert-opened','alert-note'].includes(event.kind));
  assert.equal(events.length,2);
  assert.ok(events.every(event=>event.correlation));
  assert.equal(events[0].correlation.id,events[1].correlation.id);
  assert.ok(events.every(event=>event.correlation.causal===false));
  assert.ok(events.every(event=>/rolling 5-minute observation window/.test(event.correlation.basis)));
  db.deleteCluster(c.id);
});


test('correlation works across clock bucket boundaries without claiming causality',()=>{
  const c={
    id:'history-correlation-boundary',
    name:'HV-CORRELATION',
    endpoint:'hv-correlation.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  const first={
    clusterId:c.id,clusterName:c.name,collectedAt:'2026-09-27T18:04:30.000Z',
    nodes:[{name:'NODE01',state:'Up'}],vms:[],csvs:[],alerts:[],
    health:{score:95,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:35,survivableNodeFailures:2},cau:null
  };
  const second={
    clusterId:c.id,clusterName:c.name,collectedAt:'2026-09-27T18:05:30.000Z',
    nodes:[{name:'NODE01',state:'Paused'}],vms:[],csvs:[],alerts:[],
    health:{score:85,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:25,survivableNodeFailures:1},cau:null
  };
  db.saveSnapshot(first);
  db.saveSnapshot(second);
  const events=db.listOperationalEvents({clusterId:c.id,since:'2026-09-27T18:04:00.000Z',limit:50});
  const atSecond=events.filter(event=>event.occurredAt==='2026-09-27T18:05:30.000Z');
  assert.ok(atSecond.length>=2);
  assert.ok(atSecond.every(event=>event.correlation?.causal===false));
  assert.ok(atSecond.every(event=>/rolling 5-minute observation window/.test(event.correlation?.basis||'')));
  db.deleteCluster(c.id);
});


test('0.8 records relocation bursts and host-transition correlation as explicitly non-causal evidence',()=>{
  const c={
    id:'history-08-relocation',
    name:'HV-08-RELOCATION',
    endpoint:'hv-08-relocation.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  db.saveSnapshot({
    clusterId:c.id,clusterName:c.name,collectedAt:'2026-09-27T21:00:00.000Z',
    nodes:[{name:'NODE01',state:'Up'},{name:'NODE02',state:'Up'}],
    vms:[
      {id:'vm-a',name:'APP-A',host:'NODE01'},
      {id:'vm-b',name:'APP-B',host:'NODE01'}
    ],
    csvs:[],alerts:[],health:{score:100,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:40,survivableNodeFailures:1},cau:null
  });
  db.saveSnapshot({
    clusterId:c.id,clusterName:c.name,collectedAt:'2026-09-27T21:01:00.000Z',
    nodes:[{name:'NODE01',state:'Down'},{name:'NODE02',state:'Up'}],
    vms:[
      {id:'vm-a',name:'APP-A',host:'NODE02'},
      {id:'vm-b',name:'APP-B',host:'NODE02'}
    ],
    csvs:[],alerts:[],health:{score:80,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:20,survivableNodeFailures:0},cau:null
  });

  const events=db.listOperationalEvents({clusterId:c.id,since:'2026-09-27T20:59:00.000Z',limit:100});
  const burst=events.find(event=>event.kind==='vm-relocation-burst');
  const correlation=events.find(event=>event.kind==='failover-correlation');
  assert.ok(burst);
  assert.equal(burst.evidence.moveCount,2);
  assert.equal(burst.evidence.causal,false);
  assert.match(burst.detail,/not asserting why they moved/);
  assert.ok(correlation);
  assert.equal(correlation.evidence.causal,false);
  assert.equal(correlation.evidence.hostTransitions.length,1);
  assert.equal(correlation.evidence.moves.length,2);
  assert.match(correlation.detail,/does not assert causality/);
  db.deleteCluster(c.id);
});
