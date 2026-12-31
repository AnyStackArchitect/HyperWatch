// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// A server can start with a clock that is hours ahead, which time
// synchronization then corrects. Monitoring has to go on right away.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-clock-set-back-'));
process.env.HYPERWATCH_DATA_DIR=path.join(dir,'data');
process.env.HYPERWATCH_COLLECTOR_MODE='mock';
const store=await import('../src/db.mjs');
const {getRuntimeStatus,pollOne,runCollectorSweep}=await import('../src/runtime.mjs');
const {dueMaintenanceNotices,markNoticeFailed}=await import('../src/maintenance-notices.mjs');
test.after(()=>{store.db.close();fs.rmSync(dir,{recursive:true,force:true});});

const start=Date.parse('2026-10-21T12:00:00.000Z'),minute=60000,hour=60*minute;
const iso=at=>new Date(at).toISOString();
const add=id=>store.insertCluster({id,name:id,endpoint:id+'.invalid',pollIntervalSeconds:60,enabled:true,createdAt:iso(start)});

test('polling goes on and the new state is shown after the clock was set back',async t=>{
  t.mock.timers.enable({apis:['Date'],now:start+5*hour});
  add('ahead');t.after(()=>store.deleteCluster('ahead'));
  const sweep=async at=>{t.mock.timers.setTime(at);await runCollectorSweep();return getRuntimeStatus().collectorSweep.status;};
  const shown=()=>[store.getCluster('ahead').lastSuccessfulPollAt,store.getLatestSnapshot('ahead').collectedAt];
  assert.equal(await sweep(start+5*hour),'succeeded');assert.deepEqual(shown(),Array(2).fill(iso(start+5*hour)));
  assert.equal(await sweep(start),'succeeded');assert.deepEqual(shown(),Array(2).fill(iso(start)));
  // The interval counts from the first attempt after the correction.
  assert.equal(await sweep(start+59000),'skipped');
  assert.equal(await sweep(start+minute),'succeeded');assert.deepEqual(shown(),Array(2).fill(iso(start+minute)));
  t.mock.timers.setTime(start+90000);await pollOne(store.getCluster('ahead'));assert.deepEqual(shown(),Array(2).fill(iso(start+90000)));
});

test('a new sample is compared with the last one collected, not with an older one of a similar time',t=>{
  t.mock.timers.enable({apis:['Date'],now:start});
  add('moves');t.after(()=>store.deleteCluster('moves'));
  const poll=(at,host)=>{t.mock.timers.setTime(at);store.commitSuccessfulPoll({clusterId:'moves',clusterName:'moves',targetType:'cluster',collectedAt:iso(at),
    nodes:[],csvs:[],vms:[{id:'vm-1',name:'VM1',host}],alerts:[],health:{score:100,status:'healthy',evidenceComplete:true}});};
  const moves=()=>store.listOperationalEvents({clusterId:'moves',kind:'vm-move'}).length;
  poll(start,'HOST1');poll(start+30*minute,'HOST2');assert.equal(moves(),1);
  // Set back by 25 minutes. The VM is still on HOST2.
  for(let n=5;n<10;n++)poll(start+n*minute,'HOST2');
  assert.equal(moves(),1);assert.equal(store.getLatestSnapshot('moves').collectedAt,iso(start+9*minute));
  // An alert email reads its details from the current sample too.
  store.commitFailedPoll('moves',iso(start+10*minute),'Host unreachable',()=>null);
  assert.equal(store.getLatestSnapshot('moves').collectedAt,iso(start+9*minute));
});

test('an email or notice that waits for its next attempt is not held for hours',()=>{
  const alert={id:'a',clusterId:'mail',clusterName:'mail',severity:'warning',category:'storage',resource:'CSV1',title:'Low space',message:'Low space.',
    firstSeenAt:iso(start),lastSeenAt:iso(start),active:true,fingerprint:'mail|storage|CSV1|Low space'};
  assert.equal(store.queueNotificationEvents([{type:'new',alert}]),1);
  const [item]=store.listDueNotificationEvents(),due=at=>store.listDeliverableNotificationEvents(iso(at)).length;
  store.failNotificationEvent(item.id,'Relay unreachable',iso(start+15*minute),iso(start));
  assert.equal(due(start),0);assert.equal(due(start+14*minute),0);assert.equal(due(start+15*minute),1);
  store.failNotificationEvent(item.id,'Relay unreachable',iso(start+5*hour+15000),iso(start+5*hour));
  assert.equal(due(start),1);store.completeNotificationEvent(item.id);

  const window={id:'w',scopeType:'global',startsAt:iso(start-hour),endsAt:null,reason:'Patching'};
  const failed=at=>markNoticeFailed({},{kind:'started',window},new Error('Relay unreachable'),iso(at),15000);
  assert.equal(dueMaintenanceNotices([window],failed(start),iso(start)).length,0);
  assert.equal(dueMaintenanceNotices([window],failed(start),iso(start+15000)).length,1);
  assert.equal(dueMaintenanceNotices([window],failed(start+5*hour),iso(start)).length,1);
});
