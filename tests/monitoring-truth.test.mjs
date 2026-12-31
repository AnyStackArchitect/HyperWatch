// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-capacity-recovery-'));
process.env.HYPERWATCH_DATA_DIR=dir;
const store=await import('../src/db.mjs');
const {capacityModel,evaluate}=await import('../src/health.mjs');
const {readTrendHistory}=await import('../src/trend-query.mjs');
const {computeTrendEnrichment}=await import('../src/trend-calculations.mjs');
const {normalizeMaintenanceWindow}=await import('../src/maintenance.mjs');
const {announcedWindowIds,dueMaintenanceNotices,markNoticeSent}=await import('../src/maintenance-notices.mjs');
after(()=>{store.db.close();fs.rmSync(dir,{recursive:true,force:true});});

const GiB=1024**3,day=86400000,now=Math.floor(Date.now()/60000)*60000;
const iso=offset=>new Date(now+offset).toISOString();
const target=(id,pollIntervalSeconds=60)=>store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds,createdAt:iso(-2*day)});
const vm={id:'vm1',name:'APP',state:'Running',host:'A',memoryAssignedBytes:50*GiB,memoryStartupBytes:50*GiB};
const host=(name,over={})=>({name,state:'Up',logicalProcessorCount:8,cpuPercent:20,memoryTotalBytes:200*GiB,memoryFreeBytes:100*GiB,...over});
function poll(id,offset,nodes,vms=[vm],extra={}){
  const snapshot={clusterId:id,clusterName:id,collectedAt:iso(offset),targetType:'cluster',nodes,vms,csvs:[],capacity:capacityModel(nodes,vms),...extra};
  Object.assign(snapshot,evaluate(snapshot));
  const changes=store.commitSuccessfulPoll(snapshot);
  return {snapshot,closed:title=>changes.find(change=>!['new','escalated'].includes(change.type)&&change.alert.title===title)?.type};
}
const active=id=>store.listActiveAlerts().filter(alert=>alert.clusterId===id).map(alert=>alert.title);
const combined='N+1 capacity unavailable',memory='N+1 memory capacity unavailable',cpu='N+1 CPU capacity unavailable';

test('losing a node never resolves the N+1 alert, and real headroom does',()=>{
  target('loss');
  poll('loss',-60000,[host('A',{cpuPercent:55}),host('B',{cpuPercent:55})]);
  assert.ok(active('loss').includes(combined));
  const lost=poll('loss',-40000,[host('A',{cpuPercent:55}),host('B',{state:'Down',cpuPercent:null})]);
  assert.equal(lost.snapshot.capacity.survivableNodeFailures,0);
  assert.equal(lost.closed(combined),undefined);assert.ok(active('loss').includes(combined));
  const back=poll('loss',-20000,[host('A'),host('B')]);
  assert.equal(back.closed(combined),'resolved');assert.equal(active('loss').includes(combined),false);
});

test('a cluster reduced to one configured node closes the alert as no longer applicable',()=>{
  target('evicted');
  poll('evicted',-60000,[host('A',{cpuPercent:55}),host('B',{cpuPercent:55})]);
  assert.equal(poll('evicted',-40000,[host('A')]).closed(combined),undefined,'an unproven inventory is not an eviction');
  assert.equal(poll('evicted',-20000,[host('A')],[vm],{nodeInventory:{complete:true}}).closed(combined),'resource-removed');
});

test('a memory shortfall that becomes a combined alert is replaced, not reported healthy',()=>{
  target('memory');
  const big={...vm,memoryAssignedBytes:125*GiB,memoryStartupBytes:125*GiB},vms=[big,{...big,id:'vm2',name:'DB',host:'B'}];
  const nodes=percent=>[host('A',{memoryFreeBytes:75*GiB}),host('B',{memoryFreeBytes:75*GiB,cpuPercent:percent})];
  poll('memory',-60000,nodes(null),vms);
  assert.ok(active('memory').includes(memory));
  assert.equal(poll('memory',-40000,nodes(20),vms).closed(memory),'condition-replaced');
  assert.ok(active('memory').includes(combined));assert.equal(active('memory').includes(memory),false);
});

test('a known CPU shortfall alerts while the memory model is unavailable',()=>{
  target('cpu');
  const unknown=[{...vm,memoryStartupBytes:null}];
  const first=poll('cpu',-60000,[host('A',{cpuPercent:55}),host('B',{cpuPercent:55})],unknown);
  assert.equal(first.snapshot.capacity.available,false);
  assert.equal(first.snapshot.alerts.find(alert=>alert.title===cpu).severity,'critical');
  assert.equal(poll('cpu',-40000,[host('A'),host('B')],unknown).closed(cpu),'resolved');
});

const enrich=(id,history=readTrendHistory(store.db,id,now))=>computeTrendEnrichment(history,[],[{...vm}],now).vms[0];
const record=(id,seconds,vmsAt)=>{
  target(id,seconds);
  const insert=store.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)');
  store.db.exec('BEGIN');
  for(let i=0;i<day/(seconds*1000);i++)insert.run(id,iso(-day+i*seconds*1000),JSON.stringify({vms:vmsAt(i)}));
  store.db.exec('COMMIT');
};
test('a VM missing from the newest retained poll leaves an observation gap',()=>{
  record('hourly',3600,()=>[vm]);record('trailing',3600,i=>i===23?[]:[vm]);
  assert.equal(enrich('hourly').hostMoveObservationGaps,false);
  assert.equal(enrich('trailing').hostMoveObservationGaps,true);
});
test('a full day of 30-second polls is read without sampling, so every move counts',()=>{
  record('fast',30,i=>[{...vm,host:i===1000||i===2000?'B':'A'}]);
  const history=readTrendHistory(store.db,'fast',now);
  assert.equal(history.moveHistory.length,2880);assert.equal(history.moveHistoryLimited,false);
  const result=enrich('fast',history);
  assert.equal(result.recentHostMoves24h,4);assert.equal(result.hostMoveObservationGaps,false);
});

test('an open window is not announced as ended after 200 newer windows, and its real end is',()=>{
  const at=minute=>new Date(Date.UTC(2026,0,1,0,minute)).toISOString();
  const add=(id,startsAt,endsAt=null)=>store.insertMaintenanceWindow({id,...normalizeMaintenanceWindow({scopeType:'global',startsAt,endsAt,reason:'test'})},'operator',startsAt);
  const due=(time,state)=>dueMaintenanceNotices(store.listMaintenanceWindowsForNotices(announcedWindowIds(state),time),state,time);
  add('open',at(0));
  const [started]=due(at(1),{});assert.equal(started.kind,'started');
  const state=markNoticeSent({},started,at(1));
  for(let i=1;i<=200;i++)add('closed-'+i,at(i*2),at(i*2+1));
  assert.deepEqual(due(at(402),state).filter(notice=>notice.window.id==='open'),[]);
  store.endMaintenanceWindow('open','operator',at(403));
  assert.deepEqual(due(at(404),state).filter(notice=>notice.window.id==='open').map(notice=>notice.kind),['ended']);
});
