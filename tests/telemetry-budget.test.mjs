// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-telemetry-budget-'));
process.env.HYPERWATCH_DATA_DIR=temp;
process.env.HYPERWATCH_SNAPSHOT_BUDGET_MIB='64';
const MIB=1024*1024,DAY=86400000,MINUTE=60000;
const store=await import('../src/db.mjs');
const budget=await import('../src/telemetry-budget.mjs');
const {db}=store;

after(async()=>{db.close();await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});});

const target=id=>({id,name:id,endpoint:id+'.example.test',pollIntervalSeconds:30,enabled:true,
  collectionProfileId:'primary',createdAt:new Date().toISOString(),lastError:null});
const snapshot=(id,at,extra={})=>({clusterId:id,clusterName:id,targetType:'cluster',collectedAt:new Date(at).toISOString(),
  nodes:[],vms:[],csvs:[],alerts:[],health:{score:100},capacity:{available:false},cau:null,...extra});
const stored=id=>db.prepare('SELECT COUNT(*) AS rows,COALESCE(SUM(octet_length(payload_json)),0) AS bytes FROM snapshots WHERE cluster_id=?').get(id);
const alert=(id,name,extra={})=>{
  const at=new Date().toISOString();
  return {id:id+name,clusterId:id,clusterName:id,severity:'warning',category:'vm',resourceKind:'vm',resource:name,
    title:'VM checkpoint age',message:name,firstSeenAt:at,lastSeenAt:at,active:true,fingerprint:`${id}|vm|${name}|checkpoint`,...extra};
};

test('repeated near-maximum snapshots stay within the environment budget and keep other environments',()=>{
  store.insertCluster(target('noisy'));store.insertCluster(target('quiet'));
  const now=Date.now();
  store.commitSuccessfulPoll(snapshot('quiet',now-2*DAY));
  const filler='x'.repeat(15*MIB);
  for(let i=0;i<12;i++){
    store.commitSuccessfulPoll(snapshot('noisy',now-(12-i)*30000,{filler}));
    assert.ok(stored('noisy').bytes<=budget.SNAPSHOT_BUDGET_BYTES);
  }
  assert.equal(store.getLatestSnapshot('noisy').collectedAt,new Date(now-30000).toISOString());
  assert.equal(stored('quiet').rows,1);
  const events=db.prepare("SELECT * FROM operational_events WHERE cluster_id='noisy' AND kind='history-reduced'").all();
  assert.ok(events.length>=1&&events.length<=2);
});

test('a budget reduction removes extra samples before it removes coverage',()=>{
  const now=Date.parse('2026-12-20T12:00:00.000Z');
  const rows=[];
  for(let at=now-10*DAY;at<=now;at+=MINUTE)rows.push({id:rows.length,collected_at:new Date(at).toISOString(),bytes:1});
  const order=budget.snapshotEvictionOrder(rows,now);
  assert.equal(order.length,rows.length-1);
  assert.ok(!order.some(row=>row.id===rows.at(-1).id),'the newest sample is never evicted');
  const buckets=(list,from,to,seconds)=>new Set(list.map(row=>Date.parse(row.collected_at)).filter(at=>now-at>from&&now-at<=to).map(at=>Math.floor(at/1000/seconds)));
  const firstCoverageLoss=order.findIndex((row,i)=>i>0&&row.collected_at<order[i-1].collected_at);
  const removed=new Set(order.slice(0,firstCoverageLoss).map(row=>row.id));
  const kept=rows.filter(row=>!removed.has(row.id));
  assert.deepEqual(buckets(kept,7*DAY,10*DAY,3600),buckets(rows,7*DAY,10*DAY,3600));
  assert.deepEqual(buckets(kept,DAY,7*DAY,300),buckets(rows,DAY,7*DAY,300));
  assert.equal(kept.filter(row=>now-Date.parse(row.collected_at)<=DAY).length,1441);
  assert.ok(kept.length<rows.length/3);
});

test('an existing oversized history converges in bounded passes',()=>{
  const id='legacy',now=Date.now(),insert=db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)');
  for(let i=0;i<400;i++)insert.run(id,new Date(now-(400-i)*MINUTE).toISOString(),'y'.repeat(1000));
  const options={now,budgetBytes:100000,passBytes:50000};
  let previous=400000,passes=0;
  for(;;){
    const result=budget.enforceSnapshotBudget(db,id,0,options);result.commit();
    assert.equal(result.totalBytes,stored(id).bytes);
    assert.ok(previous-result.totalBytes<=51000);
    if(!result.evicted)break;
    previous=result.totalBytes;passes++;
  }
  assert.ok(passes>1);
  assert.ok(stored(id).bytes<=100000);
});

test('an environment that is not polled is reduced to the limit after a start and keeps its current state',async()=>{
  const {reduceStoredHistories,setCollectionPause,clearCollectionPause}=await import('../src/runtime.mjs');
  const insert=db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)'),now=Date.now();
  // Everything is older than the 30 days that polls keep, as after the restore of an old backup.
  const fill=(id,enabled,samples,filler)=>{
    store.insertCluster({...target(id),enabled});
    for(let i=samples;i>0;i--)insert.run(id,new Date(now-40*DAY-i*MINUTE).toISOString(),JSON.stringify(snapshot(id,now-40*DAY-i*MINUTE,{sample:i,filler})));
  };
  const big='z'.repeat(8*MIB);fill('paused',false,50,big);fill('unreachable',true,20,big);fill('small',false,5,'z');
  // The clock was set back once: the current state is not the sample with the latest time.
  const current=db.prepare("SELECT collected_at FROM snapshots WHERE cluster_id='paused' ORDER BY id LIMIT 1 OFFSET 3").get().collected_at;
  db.prepare("UPDATE clusters SET last_success_at=? WHERE id='paused'").run(current);
  const state=store.getLatestSnapshot('paused').collectedAt,newest=db.prepare("SELECT MAX(collected_at) AS at FROM snapshots WHERE cluster_id='paused'").get().at;
  const rests=[],totals=[stored('paused').bytes];
  setCollectionPause('test');
  await reduceStoredHistories(async delay=>{
    rests.push(delay);if(delay===10000)clearCollectionPause('test');else totals.push(stored('paused').bytes);
  });
  assert.equal(rests[0],10000,'the history was reduced during a pause');
  assert.ok(rests.includes(1000),'nothing else got a turn between two passes');
  assert.ok(totals.every((bytes,i)=>!i||totals[i-1]-bytes<=(256+9)*MIB),'one pass removed too much at once');
  for(const id of ['paused','unreachable'])assert.ok(stored(id).bytes<=budget.SNAPSHOT_BUDGET_BYTES && stored(id).rows>1,id);
  assert.equal(stored('small').rows,5,'history below the limit was removed');
  assert.equal(store.getLatestSnapshot('paused').collectedAt,state);
  assert.equal(db.prepare("SELECT COUNT(*) AS rows FROM snapshots WHERE cluster_id='paused' AND collected_at=?").get(newest).rows,1);
  assert.equal(db.prepare("SELECT COUNT(*) AS rows FROM operational_events WHERE cluster_id='paused' AND kind='history-reduced'").get().rows,1);
  const rows=stored('paused').rows;await reduceStoredHistories(async()=>{});assert.equal(stored('paused').rows,rows,'a second start removed more');
});

test('no setting raises the limit of an environment above 2 GiB',async()=>{
  const previous=process.env.HYPERWATCH_SNAPSHOT_BUDGET_MIB,limit=async value=>{
    if(value===undefined)delete process.env.HYPERWATCH_SNAPSHOT_BUDGET_MIB;else process.env.HYPERWATCH_SNAPSHOT_BUDGET_MIB=value;
    return (await import('../src/telemetry-budget.mjs?limit='+encodeURIComponent(String(value)))).SNAPSHOT_BUDGET_BYTES/MIB;
  };
  try{
    for(const value of [undefined,'','2048','2048.4','2049','4096','1048576','1e308','Infinity','NaN','-5','0','0x10000','text'])assert.equal(await limit(value),2048,String(value));
    for(const [value,expected] of [['1','64'],['64','64'],['1024','1024'],['2047','2047']])assert.equal(await limit(value),Number(expected));
  }finally{process.env.HYPERWATCH_SNAPSHOT_BUDGET_MIB=previous;}
});

test('oversized polls are rejected without replacing the last good snapshot',()=>{
  const id='limits',now=Date.now();
  store.insertCluster(target(id));
  store.commitSuccessfulPoll(snapshot(id,now-MINUTE));
  const good=store.getLatestSnapshot(id).collectedAt;
  const limited={code:'HYPERWATCH_TELEMETRY_LIMIT'};
  assert.throws(()=>store.commitSuccessfulPoll(snapshot(id,now,{filler:'x'.repeat(25*MIB)})),limited);
  assert.throws(()=>store.commitSuccessfulPoll(snapshot(id,now,{alerts:Array(budget.MAX_ACTIVE_ALERTS+1).fill(alert(id,'vm'))})),limited);
  assert.throws(()=>store.commitSuccessfulPoll(snapshot(id,now,{alerts:[alert(id,'v'.repeat(3000))]})),limited);
  assert.equal(store.getLatestSnapshot(id).collectedAt,good);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM alerts WHERE cluster_id=?').get(id).n,0);
  store.commitSuccessfulPoll(snapshot(id,now,{alerts:[alert(id,'vm1',{message:'m'.repeat(20000)})]}));
  assert.equal(db.prepare('SELECT length(message) AS n FROM alerts WHERE cluster_id=?').get(id).n,8000);
});

test('closed alerts and held notifications are bounded per environment',()=>{
  const id='churn';
  store.insertCluster(target(id));
  store.upsertAlerts(Array.from({length:30},(_,i)=>alert(id,'vm'+i)),id);
  store.upsertAlerts([alert(id,'vm0')],id);
  const queue=db.prepare("INSERT INTO notification_outbox(event_key,cluster_id,fingerprint,transition_type,payload_json,created_at,next_attempt_at) VALUES(?,?,?,'resolved','{}','x','x')");
  for(let i=1;i<30;i++)queue.run('q'+i,id,`${id}|vm|vm${i}|checkpoint`);
  assert.equal(budget.pruneClosedAlerts(db,id,5),0,'alerts with queued email are kept');
  db.prepare('DELETE FROM notification_outbox').run();
  assert.equal(budget.pruneClosedAlerts(db,id,5),24);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM alerts WHERE cluster_id=? AND active=1').get(id).n,1);
  const hold=db.prepare("INSERT INTO suppressed_notifications(event_key,cluster_id,fingerprint,transition_type,payload_json,suppressed_at,maintenance_window_ids_json,released_at) VALUES(?,?,'f','new','{}','x','[]',?)");
  for(let i=0;i<10;i++)hold.run('h'+i,id,null);
  hold.run('released',id,'x');hold.run('other','quiet',null);
  assert.equal(budget.pruneHeldNotifications(db,id,4),6);
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM suppressed_notifications').get().n,6);
});

test('queued emails are bounded per environment',()=>{
  const id='mail',now=new Date().toISOString();
  store.insertCluster(target(id));
  store.saveSetting('smtp',{enabled:true,host:'smtp.example.test',port:25,from:'a@example.test',to:'b@example.test'});
  db.exec('BEGIN');
  const queue=db.prepare("INSERT INTO notification_outbox(event_key,cluster_id,fingerprint,transition_type,payload_json,created_at,next_attempt_at) VALUES(?,?,'f','new','{}',?,?)");
  for(let i=0;i<budget.MAX_PENDING_NOTIFICATIONS-1;i++)queue.run('mail'+i,id,now,now);
  db.exec('COMMIT');
  const critical=name=>alert(id,name,{severity:'critical',category:'storage'});
  store.commitSuccessfulPoll(snapshot(id,Date.now(),{alerts:[critical('a'),critical('b'),critical('c')]}));
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM notification_outbox WHERE cluster_id=?').get(id).n,budget.MAX_PENDING_NOTIFICATIONS);
});
