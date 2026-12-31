// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Alerts that rest on a trend must also end with it: a volume that stopped
// growing, and a virtual machine that stopped moving.
import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-trend-recovery-'));
process.env.HYPERWATCH_DATA_DIR=dir;
const store=await import('../src/db.mjs');
const {evaluate}=await import('../src/health.mjs');
const {readTrendHistory}=await import('../src/trend-query.mjs');
const {computeTrendEnrichment}=await import('../src/trend-calculations.mjs');
after(()=>{store.db.close();fs.rmSync(dir,{recursive:true,force:true});});

const hour=3600000,GiB=1024**3,start=Date.now();
const target=(id,pollIntervalSeconds)=>store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds,createdAt:new Date(start).toISOString()});
const active=(id,title)=>store.listActiveAlerts().find(alert=>alert.clusterId===id&&alert.title===title);

// A volume of 10 TiB, polled every six hours. `used` gives its content by day.
const volume=(id,used)=>{
  target(id,3600);
  const history=[];
  return day=>{
    const now=start+day*24*hour;
    const row={name:'CSV',sizeBytes:10240*GiB,freeBytes:(10240-used(day))*GiB,redirected:false};
    history.push({collectedAt:new Date(now).toISOString(),csvs:[{...row}]});
    computeTrendEnrichment({csvHistory:history.filter(item=>now-Date.parse(item.collectedAt)<=7*24*hour),moveHistory:[]},[row],[],now);
    const snapshot={clusterId:id,clusterName:id,collectedAt:new Date(now).toISOString(),nodes:[],vms:[],csvs:[row],capacity:{available:true,scenarios:[]}};
    Object.assign(snapshot,evaluate(snapshot));
    return {row,changes:store.commitSuccessfulPoll(snapshot)};
  };
};
const days=(from,to)=>Array.from({length:(to-from)*4},(_,i)=>from+i/4);

test('a projected exhaustion ends when the volume has stopped growing',()=>{
  const poll=volume('import',day=>4000+1000*Math.min(day,4));
  for(const day of days(0,4))poll(day);
  assert.equal(active('import','CSV projected exhaustion').severity,'critical');
  let ended=null;
  for(const day of days(4,20)){
    const {row,changes}=poll(day);
    if(ended===null&&changes.some(change=>change.type==='resolved'&&change.alert.title==='CSV projected exhaustion'))ended={day,row};
  }
  assert.ok(ended,'the alert was still active 16 days after the last growth');
  assert.equal(ended.row.projectedFullDays,null);
  assert.equal(active('import','CSV projected exhaustion'),undefined);
});

test('a projected exhaustion stays while the volume may still fill up, and without enough history',()=>{
  // Too uneven for a projection from day 4 on, but still 150 GiB more each day.
  const poll=volume('uneven',day=>4000+750*Math.min(day,4)+(day<4?0:150*(day-4)+300*[0,5,2,4,1,3][(day*4)%6]));
  for(const day of days(0,4))poll(day);
  assert.ok(active('uneven','CSV projected exhaustion'));
  const seen=days(4,14).map(day=>poll(day).row.forecastConfidence);
  assert.ok(seen.includes('low'),seen.join(','));
  assert.ok(active('uneven','CSV projected exhaustion'));

  const short=volume('unreadable',day=>4000+1000*day);
  for(const day of days(0,4))short(day);
  const row={name:'CSV',sizeBytes:10240*GiB,freeBytes:2240*GiB,redirected:false};
  computeTrendEnrichment({csvHistory:[],moveHistory:[],historyReadFailures:1},[row],[],start);
  const snapshot={clusterId:'unreadable',clusterName:'unreadable',collectedAt:new Date(start+4*24*hour).toISOString(),nodes:[],vms:[],csvs:[row],capacity:{available:true,scenarios:[]}};
  store.commitSuccessfulPoll(Object.assign(snapshot,evaluate(snapshot)));
  assert.equal(active('unreadable','CSV projected exhaustion').observationState,'unverified');
});

// One day of polls. With `padding` their size is that of a cluster with about 150 machines,
// so that HyperWatch reads only some of them.
const machine=(host,extra={})=>({id:'11111111-2222-4333-8444-555555555555',name:'APP',host,checkpointStatusKnown:true,checkpointCount:0,...extra});
const inventory={complete:true,identityVerified:true,expectedCount:1,collectedCount:1,expectedIds:[machine('A').id],observedIds:[machine('A').id]};
const record=(id,hostAt,{padding=120000,skip=()=>false,absent=()=>false}={})=>{
  target(id,300);
  const insert=store.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)');
  store.db.exec('BEGIN');
  for(let i=0;i<288;i++){
    if(skip(i))continue;
    insert.run(id,new Date(start-(288-i)*300000).toISOString(),JSON.stringify({vms:absent(i)?[]:[machine(hostAt(i))],note:'x'.repeat(padding)}));
  }
  store.db.exec('COMMIT');
};
const observe=(id,host='A')=>computeTrendEnrichment(readTrendHistory(store.db,id,start),[],[machine(host)],start).vms[0];
const moves='Frequent VM host moves';
const settle=(id,vm)=>{
  const make=(offset,row)=>{
    const snapshot={clusterId:id,clusterName:id,collectedAt:new Date(start+offset).toISOString(),nodes:[],csvs:[],vms:[row],vmInventory:inventory,capacity:{available:true,scenarios:[]}};
    return Object.assign(snapshot,evaluate(snapshot));
  };
  store.commitSuccessfulPoll(make(1000,machine('A',{recentHostMoves24h:6,hostMoveObservationHours:24,hostMoveObservationGaps:true})));
  assert.ok(active(id,moves));
  store.commitSuccessfulPoll(make(2000,vm));
  return active(id,moves)?.observationState??'ended';
};

test('frequent moves end after a quiet day on a cluster that is read in samples',()=>{
  record('large',()=>'A');
  const history=readTrendHistory(store.db,'large',start);
  assert.equal(history.moveHistoryLimited,true);
  assert.ok(history.moveHistory.length<288);
  const vm=observe('large');
  assert.doesNotMatch(evaluate({clusterId:'x',clusterName:'x',nodes:[],csvs:[],vms:[{...vm,recentHostMoves24h:6}]}).alerts[0].message,/gaps/);
  assert.equal(vm.recentHostMoves24h,0);
  assert.equal(vm.hostMoveObservationGaps,true,'the samples do not show every move');
  assert.equal(settle('large',vm),'ended');
});

test('frequent moves do not end on samples that still show moves, a pause, or a missing machine',()=>{
  // Every poll reads other samples, so a count just below the limit can rise again.
  record('moving',i=>i>=100&&i<200?'B':'A');
  assert.equal(observe('moving').recentHostMoves24h,2);
  assert.equal(settle('moving',observe('moving')),'unverified');
  record('paused',()=>'A',{skip:i=>i>=100&&i<130});
  assert.equal(settle('paused',observe('paused')),'unverified');
  record('stopped',()=>'A',{skip:i=>i>=270});
  assert.equal(settle('stopped',observe('stopped')),'unverified');
  record('missing',()=>'A',{absent:i=>i>=100&&i<130});
  assert.equal(settle('missing',observe('missing')),'unverified');
  record('small',i=>i>=100&&i<200?'B':'A',{padding:0});
  assert.equal(observe('small').hostMoveObservationGaps,false);
  assert.equal(settle('small',observe('small')),'ended','every poll was read, so the count is exact');
});
