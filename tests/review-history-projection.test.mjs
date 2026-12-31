// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-history-projection-'));
process.env.HYPERWATCH_DATA_DIR=dir;
const store=await import('../src/db.mjs');
const history=await import('../src/history.mjs');
after(()=>{store.db.close();fs.rmSync(dir,{recursive:true,force:true});});

test('SQLite operator history rejects malformed numeric telemetry and preserves genuine zero',async()=>{
 const now=Date.now();
 for(const [i,value] of [false,true,[],[0],[1],{},' ',0,'0'].entries()) {
  const id=`boolean-history-${i}`,at=new Date(now-60000).toISOString();
  store.saveSnapshot({clusterId:id,collectedAt:at,health:{score:90,evidenceComplete:true},capacity:{available:false},
   nodes:[{name:'N1',cpuPercent:value,memoryTotalBytes:100,memoryFreeBytes:value}],
   csvs:[{name:'CSV',usedPercent:value,latencyMs:value,readIops:value,writeIops:0}],vms:[]});
  const out=await history.getClusterHistoryAsync(id,'24h',now);
  const expected=['number','string'].includes(typeof value)&&String(value).trim()!==''?0:null;
  assert.equal(out.hosts[0].points[0].cpuPercent,expected);
  assert.equal(out.hosts[0].points[0].freeMemoryPercent,expected);
  assert.equal(out.csvs[0].points[0].usedPercent,expected);
  assert.equal(out.csvs[0].points[0].latencyMs,expected);
  assert.equal(out.csvs[0].points[0].readIops,expected);
 }
});

test('HW-07 operator history projects only telemetry, not irrelevant VM inventories',()=>{
 const at=new Date().toISOString();
 const snapshot={clusterId:'projection',clusterName:'Projection',collectedAt:at,
  health:{score:91,evidenceComplete:true},capacity:{available:false,memoryAvailable:true,currentMemoryHeadroomPercent:45},
  nodes:[{name:'N1',cpuPercent:null,memoryTotalBytes:100,memoryFreeBytes:45}],
  csvs:[],cau:{available:false},vms:Array.from({length:3000},(_,i)=>({id:'vm-'+i,host:'N1',unneeded:'z'.repeat(100)}))};
 store.saveSnapshot(snapshot);
 const out=store.getSampledSnapshotHistory('projection',new Date(Date.now()-60000).toISOString());
 assert.equal(out.snapshots.length,1);
 assert.equal(Object.hasOwn(out.snapshots[0],'vms'),false,'unused historical VM inventory must not be hydrated in JS');
 assert.equal(out.snapshots[0].capacity.available,false,'projection must retain real booleans');
 assert.equal(out.snapshots[0].nodes[0].cpuPercent,null);
 assert.ok(Buffer.byteLength(JSON.stringify(out.snapshots))<3000);
});

test('HW-07 asynchronous operator history preserves values and bounds sampled work',async()=>{
 const now=Date.now(),id='async-history';
 const insert=store.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)');
 store.db.exec('BEGIN');
 for(let i=0;i<700;i++){
  const at=new Date(now-(700-i)*60000).toISOString();
  insert.run(id,at,JSON.stringify({clusterId:id,collectedAt:at,health:{score:88,evidenceComplete:true},capacity:{available:false},nodes:[],csvs:[],vms:[]}));
 }
 store.db.exec('COMMIT');
 assert.equal(typeof history.getClusterHistoryAsync,'function','the actual HTTP route needs an off-event-loop history reader');
 let ticks=0;const timer=setInterval(()=>ticks++,1);
 let out;
 try{out=await history.getClusterHistoryAsync(id,'24h',now);}finally{clearInterval(timer);}
 assert.ok(out.sampledPoints>0&&out.sampledPoints<=512);
 assert.ok(ticks>0);
 assert.ok(out.series.healthScore.every(point=>point.value===88));
 assert.ok(out.series.survivableNodeFailures.every(point=>point.value===null));
});
