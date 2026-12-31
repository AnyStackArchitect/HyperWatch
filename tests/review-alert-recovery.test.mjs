// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import os from 'node:os';import path from 'node:path';
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-recovery-review-'));process.env.HYPERWATCH_DATA_DIR=dir;
const store=await import('../src/db.mjs');const {evaluate}=await import('../src/health.mjs');const {defaultThresholdPolicy}=await import('../src/thresholds.mjs');
const {alertRecoveryEvidence}=await import('../src/alert-observation.mjs');
after(()=>{store.db.close();fs.rmSync(dir,{recursive:true,force:true});});
const cluster={id:'review',name:'HV-TEST',endpoint:'hv.local',enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString()};store.insertCluster(cluster);
let clock=Date.now()-10000;
function snapshot(latency,cpu=20,policy=defaultThresholdPolicy()){
 const nodes=[{name:'N1',state:'Up',cpuPercent:cpu,memoryTotalBytes:100,memoryFreeBytes:50,rebootStatusKnown:true,pendingReboot:false}];
 const csvs=[{name:'CSV',latencyMs:latency,performanceComplete:latency!==null,sizeBytes:100,freeBytes:50,usedPercent:50,redirected:false}];
 const s={clusterId:cluster.id,clusterName:cluster.name,collectedAt:new Date(clock+=1000).toISOString(),nodes,csvs,vms:[],capacity:{available:true,scenarios:[]}};
 Object.assign(s,evaluate({...s,thresholdPolicy:policy}));return s;
}

test('malformed scalar CPU cannot resolve a persisted critical alert as healthy zero',()=>{
 const now=Date.now();
 for(const [i,value] of [false,true,[],[0],[1],{},' '].entries()) {
  const id=`scalar-recovery-${i}`;
  store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds:60,createdAt:new Date(now-60000).toISOString()});
  const make=(offset,cpu)=>{
   const s={clusterId:id,clusterName:id,collectedAt:new Date(now+offset).toISOString(),nodes:[{name:'N1',state:'Up',cpuPercent:cpu,memoryTotalBytes:100,memoryFreeBytes:50}],csvs:[],vms:[],capacity:{available:true,scenarios:[]}};
   return Object.assign(s,evaluate(s));
  };
  store.commitSuccessfulPoll(make(0,99));
  const changes=store.commitSuccessfulPoll(make(1000,value));
  assert.equal(changes.some(change=>change.type==='resolved'&&change.alert.title==='Host CPU critical'),false);
  assert.equal(store.listActiveAlerts().find(alert=>alert.clusterId===id&&alert.title==='Host CPU critical').observationState,'unverified');
  const healthy=store.commitSuccessfulPoll(make(2000,'0'));
  assert.ok(healthy.some(change=>change.type==='resolved'&&change.alert.title==='Host CPU critical'));
 }
});

test('numeric-string capacity recovery uses numeric bounds rather than lexical ordering',()=>{
 const alert={clusterId:'bounds',category:'storage',resourceKind:'csv',resource:'CSV',fingerprint:'bounds|storage|CSV|CSV capacity'};
 const make=(size,free)=>({csvs:[{name:'CSV',sizeBytes:size,freeBytes:free,usedPercent:50}]});
 assert.equal(alertRecoveryEvidence(alert,make('100','50'),defaultThresholdPolicy()).close,true);
 assert.equal(alertRecoveryEvidence(alert,make('3','20'),defaultThresholdPolicy()).close,false);
});

test('persisted host memory alerts reject impossible string bounds and recover on valid numeric strings',()=>{
 const now=Date.now();
 for(const [i,total,free,expected] of [[0,'3','20',false],[1,'100','50',true],[2,3,20,false],[3,100,50,true]]) {
  const id=`memory-string-bounds-${i}`;
  store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds:60,createdAt:new Date(now-60000).toISOString()});
  const make=(offset,memoryTotalBytes,memoryFreeBytes)=>{
   const s={clusterId:id,clusterName:id,collectedAt:new Date(now+offset).toISOString(),nodes:[{name:'N1',state:'Up',cpuPercent:20,memoryTotalBytes,memoryFreeBytes}],csvs:[],vms:[],capacity:{available:true,scenarios:[]}};
   return Object.assign(s,evaluate(s));
  };
  const opened=store.commitSuccessfulPoll(make(0,100,1));
  assert.ok(opened.some(change=>change.alert.title==='Host memory critical'));
  const changes=store.commitSuccessfulPoll(make(1000,total,free));
  assert.equal(changes.some(change=>change.type==='resolved'&&change.alert.title==='Host memory critical'),expected);
  const retained=store.listActiveAlerts().find(alert=>alert.clusterId===id&&alert.title==='Host memory critical');
  assert.equal(Boolean(retained),!expected);
  if(retained)assert.equal(retained.observationState,'unverified');
  store.deleteCluster(id);
 }
});

test('persisted checkpoint alerts recover on numeric/string zero with unknown age, never malformed counts',()=>{
 const now=Date.now();
 for(const [i,count] of [false,true,[],[0],[1],{},' ',0,'0'].entries()) {
  const id=`checkpoint-zero-${i}`;
  store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds:60,createdAt:new Date(now-60000).toISOString()});
  const make=(offset,checkpointCount,oldestCheckpointAgeDays)=>{
   const s={clusterId:id,clusterName:id,collectedAt:new Date(now+offset).toISOString(),nodes:[],csvs:[],vms:[{id:'vm',name:'VM',checkpointStatusKnown:true,checkpointCount,oldestCheckpointAgeDays}],vmInventory:{complete:true,identityVerified:true,expectedCount:1,collectedCount:1,expectedIds:['vm'],observedIds:['vm']},capacity:{available:true,scenarios:[]}};
   return Object.assign(s,evaluate(s));
  };
  const opened=store.commitSuccessfulPoll(make(0,1,10));
  assert.ok(opened.some(change=>change.alert.title==='Stale VM checkpoint'));
  const changes=store.commitSuccessfulPoll(make(1000,count,null));
  assert.equal(changes.some(change=>change.type==='resolved'&&change.alert.title==='Stale VM checkpoint'),count===0||count==='0');
  store.deleteCluster(id);
 }
});

test('persisted incomplete-host telemetry clears only after all native required fields are proven',()=>{
 const now=Date.now();
 const base={name:'N1',state:'Up',cpuPercent:20,logicalProcessorCount:8,memoryTotalBytes:100,memoryFreeBytes:50,networkBytesPerSec:1,rebootStatusKnown:true,pendingReboot:false};
 const cases=[
  [{memoryTotalBytes:0,memoryFreeBytes:0},false],
  [{memoryTotalBytes:3,memoryFreeBytes:20},false],
  [{logicalProcessorCount:0},false],
  [{logicalProcessorCount:null},false],
  [{logicalProcessorCount:true},false],
  [{logicalProcessorCount:[]},false],
  [{logicalProcessorCount:1.5},false],
  [{pendingReboot:null},false],
  [{networkBytesPerSec:[]},false],
  [{},true],
  [{cpuPercent:'20',logicalProcessorCount:'8',memoryTotalBytes:'100',memoryFreeBytes:'50',networkBytesPerSec:'0'},true],
  [{cpuPercent:0,networkBytesPerSec:0},true],
  [{memoryFreeBytes:0},true]
 ];
 for(const [i,[fields,expected]] of cases.entries()) {
  const id=`complete-host-telemetry-${i}`;
  store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds:60,createdAt:new Date(now-60000).toISOString()});
  const make=(offset,node,signals)=>{
   const s={clusterId:id,clusterName:id,collectedAt:new Date(now+offset).toISOString(),nodes:[node],csvs:[],vms:[],capacity:{available:true,scenarios:[]},signals};
   return Object.assign(s,evaluate(s));
  };
  const signal={severity:'warning',category:'collection',resourceKind:'host',resource:'N1',title:'Host telemetry incomplete',message:'Fixture missing native telemetry'};
  store.commitSuccessfulPoll(make(0,{...base,memoryTotalBytes:null,memoryFreeBytes:null},[signal]));
  const changes=store.commitSuccessfulPoll(make(1000,{...base,...fields},[]));
  assert.equal(changes.some(change=>change.type==='resolved'&&change.alert.title==='Host telemetry incomplete'),expected,JSON.stringify(fields));
  const retained=store.listActiveAlerts().find(alert=>alert.clusterId===id&&alert.title==='Host telemetry incomplete');
  assert.equal(Boolean(retained),!expected);
  if(retained)assert.equal(retained.observationState,'unverified');
  store.deleteCluster(id);
 }
});
test('HW-02 missing latency is not recovery; independently observed CPU may resolve',()=>{
 store.commitSuccessfulPoll(snapshot(30,99));assert.equal(store.listActiveAlerts().length,2);
 const lost=store.commitSuccessfulPoll(snapshot(null));
 assert.equal(lost.filter(x=>x.type==='resolved').length,1);
 const retained=store.listActiveAlerts();assert.equal(retained.length,1);assert.match(retained[0].title,/latency/);assert.equal(retained[0].observationState,'unverified');
 assert.equal(store.listAlertEvents({fingerprint:retained[0].fingerprint}).some(x=>x.eventType==='resolved'),false);
 assert.ok(store.getLatestSnapshot(cluster.id).health.score<=92);
 assert.ok(store.getLatestSnapshot(cluster.id).alerts.some(x=>x.fingerprint===retained[0].fingerprint));
 const recovered=store.commitSuccessfulPoll(snapshot(1));assert.equal(recovered.filter(x=>x.type==='resolved').length,1);assert.equal(store.listActiveAlerts().length,0);
});
test('HW-02 disabling a condition is recorded as policy closure, never healthy recovery',()=>{
 const critical=store.commitSuccessfulPoll(snapshot(30))[0].alert;
 const policy=defaultThresholdPolicy();policy.families.global.csvLatency=false;store.saveSetting('thresholds',policy);
 const changes=store.commitSuccessfulPoll(snapshot(1,20,policy));
 assert.deepEqual(changes.map(x=>x.type),['policy-disabled']);
 assert.equal(store.listActiveAlerts().length,0);
 const history=store.listAlertHistory({clusterId:cluster.id}).find(x=>x.fingerprint===critical.fingerprint);
 assert.equal(history.state,'policy-disabled');assert.equal(history.resolvedAt,null);
 assert.equal(store.listAlertEvents({fingerprint:critical.fingerprint}).at(0).eventType,'policy-disabled');
 store.saveSetting('thresholds',defaultThresholdPolicy());store.commitSuccessfulPoll(snapshot(1));
});
test('HW-02 missing VM observations retain identity until authoritative removal, not a reused name',()=>{
 const stale={id:'old-id',name:'APP',host:'N1',state:'Running',checkpointStatusKnown:true,checkpointCount:1,oldestCheckpointAgeDays:15};
 const collect=(vms,complete)=>{const s={...snapshot(1),vms,vmInventory:{complete,identityVerified:complete,expectedIds:vms.map(vm=>vm.id)}};Object.assign(s,evaluate(s));return store.commitSuccessfulPoll(s);};
 const opened=collect([stale],true).find(x=>x.alert.resource==='APP');assert.ok(opened);
 collect([],false);assert.equal(store.listActiveAlerts().find(a=>a.fingerprint===opened.alert.fingerprint).observationState,'unverified');
 const changes=collect([{...stale,id:'new-id',checkpointCount:0}],true);
 const closed=changes.find(x=>x.alert.fingerprint===opened.alert.fingerprint);
 assert.ok(closed);assert.equal(closed.type,'resource-removed');assert.equal(closed.alert.resolvedAt,null);
});

test('HW-02 policy disablement still closes a missing VM condition without claiming recovery',()=>{
 const id='vm-policy-closure',now=Date.now();
 store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds:60,createdAt:new Date(now-60000).toISOString()});
 const original={id:'vm-id',name:'POLICY-VM',host:'N1',state:'Off',checkpointStatusKnown:true,checkpointCount:1,oldestCheckpointAgeDays:10};
 const make=(offset,vms,policy)=>{
  const s={clusterId:id,clusterName:id,collectedAt:new Date(now+offset).toISOString(),nodes:[],csvs:[],vms,
   vmInventory:{complete:false,identityVerified:false,expectedIds:[original.id]},capacity:{available:false,reason:'fixture'}};
  return Object.assign(s,evaluate({...s,thresholdPolicy:policy}));
 };
 const policy=defaultThresholdPolicy();store.saveSetting('thresholds',policy);
 store.commitSuccessfulPoll(make(0,[original],policy));store.commitSuccessfulPoll(make(1000,[],policy));
 policy.families.global.staleCheckpoints=false;store.saveSetting('thresholds',policy);
 const changes=store.commitSuccessfulPoll(make(2000,[],policy));
 assert.equal(changes.filter(x=>x.type==='policy-disabled').length,1);
 assert.equal(changes.some(x=>x.type==='resolved'),false);
 store.saveSetting('thresholds',defaultThresholdPolicy());
});


test('HW-02 same-name VM replacement starts a fresh alert occurrence instead of inheriting the prior VM state',()=>{
 const id='vm-same-name-replacement',base=Date.now()+60000;
 store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds:60,createdAt:new Date(base-60000).toISOString()});
 const policy=defaultThresholdPolicy();
 const make=(offset,vmId)=>{
  const vm={id:vmId,name:'REUSED-VM',host:'N1',state:'Running',checkpointStatusKnown:true,checkpointCount:1,oldestCheckpointAgeDays:15};
  const collectedAt=new Date(base+offset).toISOString();
  const s={clusterId:id,clusterName:id,collectedAt,nodes:[],csvs:[],vms:[vm],
   vmInventory:{complete:true,identityVerified:true,expectedCount:1,collectedCount:1,expectedIds:[vmId],observedIds:[vmId]},
   capacity:{available:false,scenarios:[]}};
  Object.assign(s,evaluate({...s,thresholdPolicy:policy}));
  for(const alert of s.alerts){alert.firstSeenAt=collectedAt;alert.lastSeenAt=collectedAt;}
  return s;
 };
 const first=make(0,'old-stable-id');
 const firstChanges=store.commitSuccessfulPoll(first);
 const opened=firstChanges.find(change=>change.type==='new'&&change.alert.resource==='REUSED-VM');
 assert.ok(opened);
 store.acknowledgeAlert(opened.alert.fingerprint,'operator','acknowledged old VM occurrence');

 const replacement=make(1000,'new-stable-id');
 const changes=store.commitSuccessfulPoll(replacement);
 const vmChanges=changes.filter(change=>change.alert?.fingerprint===opened.alert.fingerprint);
 assert.deepEqual(vmChanges.map(change=>change.type),['resource-removed','new']);

 const active=store.listActiveAlerts().filter(alert=>alert.clusterId===id&&alert.fingerprint===opened.alert.fingerprint);
 assert.equal(active.length,1);
 assert.equal(active[0].firstSeenAt,replacement.collectedAt);
 assert.equal(active[0].acknowledgedAt,null);
 assert.equal(active[0].acknowledgedBy,null);

 const eventTypes=store.listAlertEvents({fingerprint:opened.alert.fingerprint}).map(event=>event.eventType);
 assert.ok(eventTypes.includes('resource-removed'));
 assert.equal(eventTypes.filter(type=>type==='opened').length,2);
});

test('CAU collection warnings need successful CAU evidence and follow the collection family',()=>{
  const id='cau-collection-recovery';
  store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString()});
  const policy=defaultThresholdPolicy();
  let at=Date.now()-10000;
  const poll=cau=>{
    const s={clusterId:id,clusterName:id,collectedAt:new Date(at+=100).toISOString(),nodes:[],csvs:[],vms:[],
      capacity:{available:true,scenarios:[]},cau};
    Object.assign(s,evaluate({...s,thresholdPolicy:policy}));
    return store.commitSuccessfulPoll(s).filter(t=>t.alert.category==='collection');
  };
  const failed={available:false,collectionError:'CAU query failed'};
  const healthy={available:true,collectionError:null,configured:false};
  const keys=['CAU status collection failed','CAU telemetry unavailable'];
  try {
    assert.deepEqual(poll(failed).map(t=>t.alert.title).sort(),keys);
    policy.families.global.cau=false;
    store.saveSetting('thresholds',policy);
    assert.deepEqual(poll(null),[]);
    const remaining=store.listActiveAlerts().filter(a=>a.clusterId===id && a.category==='collection');
    assert.deepEqual(remaining.map(a=>a.title).sort(),keys);
    assert.ok(remaining.every(a=>a.observationState==='unverified'));
    assert.deepEqual(poll(healthy).map(t=>t.type),['resolved','resolved']);
    poll(failed);
    policy.families.global.cau=true;
    policy.families.global.collection=false;
    store.saveSetting('thresholds',policy);
    assert.deepEqual(poll(failed).map(t=>t.type),['policy-disabled','policy-disabled']);
  } finally {
    store.saveSetting('thresholds',defaultThresholdPolicy());
    store.deleteCluster(id);
  }
});

test('non-recovery closure survives notes, retention and legacy restarts and does not cross occurrences',async()=>{
  const fixture=fs.mkdtempSync(path.join(os.tmpdir(),'hw-terminal-'));
  const saved=process.env.HYPERWATCH_DATA_DIR;
  process.env.HYPERWATCH_DATA_DIR=fixture;
  let db;
  try {
    db=await import('../src/db.mjs?terminal-before');
    const firstSeenAt=new Date(Date.now()-60000).toISOString();
    const make=key=>({id:key,fingerprint:key,clusterId:key,clusterName:key,category:'compute',
      resource:'N1',title:'CPU',severity:'critical',message:'Condition observed',active:true,firstSeenAt,lastSeenAt:firstSeenAt});
    const close=(key,state)=>db.upsertAlerts([],key,{recoveryEvidence:()=>({close:true,state,reason:'fixture '+state})});
    const read=key=>db.listAlertHistory({clusterId:key})[0];
    for (const [key,cause] of [['ordinary','policy-disabled'],['legacy','resource-removed'],['renamed','resource-renamed'],['uncertain','policy-disabled']]) {
      db.upsertAlerts([make(key)],key);
      close(key,cause);
      db.addAlertNote(key,'operator','Inspected the condition');
      assert.equal(read(key).state,cause);
      assert.equal(read(key).observationState,cause);
      assert.equal(db.acknowledgeAlert(key,'operator').state,cause);
      assert.equal(read(key).resolvedAt,null);
    }

    // Model old schema-9 rows with a retained terminal event and later notes.
    db.db.prepare('DELETE FROM settings WHERE key IN (?,?)').run('alert-terminal:legacy','alert-terminal:uncertain');
    db.db.prepare("UPDATE alert_events SET metadata_json=NULL WHERE fingerprint='legacy'").run();
    // A later occurrence opened. Its terminal evidence is missing, so the old cause cannot be reused.
    const later=new Date().toISOString();
    db.upsertAlerts([{...make('uncertain'),firstSeenAt:later,lastSeenAt:later}],'uncertain');
    db.db.prepare("UPDATE alerts SET active=0,resolved_at=NULL WHERE fingerprint='uncertain'").run();
    db.addAlertNote('uncertain','operator','Checking past evidence');
    db.db.close();db=null;
    db=await import('../src/db.mjs?terminal-after');
    assert.equal(read('legacy').state,'resource-removed');
    assert.equal(read('uncertain').state,'closed');
    assert.equal(read('uncertain').observationState,'closed');
    // A normal retention sweep discards all the old timeline events.
    const future=new Date(Date.now()+92*86400000).toISOString();
    db.addAlertNote('ordinary','operator','Reviewed after retention',future);
    assert.equal(db.listAlertEvents({fingerprint:'legacy'}).length,0);
    assert.equal(read('legacy').state,'resource-removed');
    assert.equal(read('ordinary').state,'policy-disabled');
    assert.equal(read('renamed').state,'resource-renamed');

    db.upsertAlerts([{...make('ordinary'),firstSeenAt:later,lastSeenAt:later}],'ordinary');
    assert.equal(read('ordinary').state,'active');
    assert.equal(read('ordinary').observationState,'observed');
    db.upsertAlerts([],'ordinary');
    db.addAlertNote('ordinary','operator','Verified the new recovery');
    assert.equal(read('ordinary').state,'resolved');
    assert.equal(read('ordinary').observationState,'resolved');
    assert.ok(read('ordinary').resolvedAt);
  } finally {
    db?.db.close();
    process.env.HYPERWATCH_DATA_DIR=saved;
    fs.rmSync(fixture,{recursive:true,force:true});
  }
});

test('failed-poll policy closures suppress mail for their occurrence and retain true recovery',()=>{
  const oldSmtp=store.getSetting('smtp',{}), oldPolicy=store.getSetting('thresholds',defaultThresholdPolicy());
  try {
    store.saveSetting('smtp',{enabled:true,to:'operator@example.invalid'});
    for(const [targetType,enabled,cause] of [['cluster',false,'policy-disabled'],['standalone',true,'policy-threshold']]){
      const id=targetType+'-closure-outbox', policy=defaultThresholdPolicy();
      const title=targetType==='cluster'?'Cluster poll failed':'Standalone host poll failed';
      const fingerprint=[id,'collection',id,title].join('|');
      const iso=n=>new Date(Date.now()-5000+n*100).toISOString();
      const failure=n=>{
        const at=iso(n);
        return store.commitFailedPoll(id,at,'poll failed',{id:fingerprint,clusterId:id,clusterName:id,
          title,resource:id,category:'collection',severity:'critical',message:'poll failed',firstSeenAt:at,lastSeenAt:at,
          active:true,fingerprint});
      };
      const success=n=>store.commitSuccessfulPoll({clusterId:id,clusterName:id,targetType,collectedAt:iso(n),
        nodes:[],vms:[],csvs:[],alerts:[],health:{score:100}});
      store.insertTarget({id,name:id,endpoint:id+'.invalid',targetType,pollIntervalSeconds:60,enabled:true,createdAt:iso(0)});
      store.saveSetting('thresholds',policy);
      failure(1);success(2);
      const reopened=failure(3)[0].alert;
      policy.families.global.collection=enabled;
      if(enabled) policy.clusters[id]={collectionFailureWarningCount:8,collectionFailureCriticalCount:9};
      store.saveSetting('thresholds',policy);
      const closure=store.commitFailedPoll(id,iso(4),'poll still failed',()=>null,{resolveFingerprint:fingerprint});
      assert.deepEqual(closure.map(t=>t.type),[cause]);
      assert.equal(closure[0].alert.resolvedAt,null);
      assert.equal(store.getTarget(id).lastError,'poll still failed');
      const waiting=store.listDueNotificationEvents().filter(item=>item.fingerprint===fingerprint);
      assert.deepEqual(waiting.map(item=>item.transition.type),['new','resolved']);
      assert.ok(waiting.every(item=>item.transition.alert.firstSeenAt!==reopened.firstSeenAt));
      success(5);
      assert.equal(store.listAlertEvents({fingerprint}).filter(event=>event.eventType==='resolved').length,1);
      assert.equal(store.listOperationalEvents({clusterId:id}).filter(event=>event.kind==='collection-recovered').length,2);
      store.deleteCluster(id);
      assert.equal(store.getSetting('alert-terminal:'+fingerprint,null),null);
    }
  } finally {
    store.saveSetting('smtp',oldSmtp);
    store.saveSetting('thresholds',oldPolicy);
  }
});
