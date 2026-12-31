// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only


import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-history-'));
process.env.HYPERWATCH_DATA_DIR=temp;

const db=await import('../src/db.mjs');
const history=await import('../src/history.mjs');

after(async()=>{
  db.db.close();
  await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
});

test('history ranges are bounded to the supported operator windows',()=>{
  assert.equal(history.normalizeHistoryRange('24h').bucketSeconds,300);
  assert.equal(history.normalizeHistoryRange('7d').bucketSeconds,1800);
  assert.equal(history.normalizeHistoryRange('30d').bucketSeconds,7200);
  assert.throws(()=>history.normalizeHistoryRange('365d'),/24h, 7d, or 30d/);
});

test('historical telemetry preserves unknown values instead of converting them to zero',()=>{
  const clusterId='history-unknown';
  const now=Date.now();
  db.saveSnapshot({
    clusterId,clusterName:'HIST',collectedAt:new Date(now-660000).toISOString(),
    health:{score:92,evidenceComplete:true},
    capacity:{available:true,currentHeadroomPercent:31.5,survivableNodeFailures:2},
    nodes:[{name:'NODE01',cpuPercent:null,memoryFreeBytes:null,memoryTotalBytes:100}],
    csvs:[{name:'CSV01',usedPercent:null,latencyMs:null,readIops:null,writeIops:null,projectedFullDays:null}],
    vms:[],cau:{available:true,configured:true,lastRun:{result:'Succeeded'}}
  });
  db.saveSnapshot({
    clusterId,clusterName:'HIST',collectedAt:new Date(now-60000).toISOString(),
    health:{score:88,evidenceComplete:true},
    capacity:{available:false,currentHeadroomPercent:0,survivableNodeFailures:0},
    nodes:[{name:'NODE01',cpuPercent:55,memoryFreeBytes:25,memoryTotalBytes:100}],
    csvs:[{name:'CSV01',usedPercent:80,latencyMs:7,readIops:100,writeIops:50,projectedFullDays:12}],
    vms:[],cau:{available:true,configured:true,lastRun:{result:'Succeeded'}}
  });
  const out=history.getClusterHistory(clusterId,'24h',now);
  assert.equal(out.sampledPoints,2);
  assert.equal(out.hosts[0].points[0].cpuPercent,null);
  assert.equal(out.hosts[0].points[0].freeMemoryPercent,null);
  assert.equal(out.csvs[0].points[0].usedPercent,null);
  assert.equal(out.series.headroomPercent[1].value,null);
  assert.equal(out.series.survivableNodeFailures[1].value,null);
  assert.equal(out.hosts[0].points[1].freeMemoryPercent,25);
});

test('history projection carries CSV latency and IOPS plus health and headroom',()=>{
  const snapshots=[
    {
      clusterId:'projection',collectedAt:'2026-09-27T10:00:00.000Z',
      health:{score:90,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:25.4,survivableNodeFailures:1},
      nodes:[{name:'N1',cpuPercent:20,memoryFreeBytes:60,memoryTotalBytes:100}],
      csvs:[{name:'CSV-A',usedPercent:70,latencyMs:3.2,readIops:1000,writeIops:500,projectedFullDays:40}],
      cau:{available:true,configured:true,lastRun:{result:'Succeeded',endedAt:'2026-09-27T09:00:00.000Z'}},
      vms:[]
    },
    {
      clusterId:'projection',collectedAt:'2026-09-27T10:05:00.000Z',
      health:{score:85,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:20.1,survivableNodeFailures:1},
      nodes:[{name:'N1',cpuPercent:35,memoryFreeBytes:50,memoryTotalBytes:100}],
      csvs:[{name:'CSV-A',usedPercent:72,latencyMs:4.1,readIops:1200,writeIops:600,projectedFullDays:35}],
      cau:{available:true,configured:true,lastRun:{result:'Succeeded',endedAt:'2026-09-27T09:00:00.000Z'}},
      vms:[]
    }
  ];
  const out=history.buildHistoryFromSnapshots(snapshots,{range:'24h'});
  assert.deepEqual(out.series.healthScore.map(point=>point.value),[90,85]);
  assert.deepEqual(out.series.headroomPercent.map(point=>point.value),[25.4,20.1]);
  assert.deepEqual(out.csvs[0].points.map(point=>point.latencyMs),[3.2,4.1]);
  assert.deepEqual(out.csvs[0].points.map(point=>point.readIops),[1000,1200]);
  assert.deepEqual(out.csvs[0].points.map(point=>point.totalIops),[1500,1800]);
  assert.equal(out.cau.at(-1).result,'Succeeded');
});


test('same-bucket out-of-order inserts select the latest observation time',()=>{
  const c={
    id:'history-sampling-order',
    name:'HV-SAMPLING',
    endpoint:'hv-sampling.local',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  const later='2026-09-27T18:04:00.000Z';
  const earlier='2026-09-27T18:01:00.000Z';
  db.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)').run(
    c.id,later,JSON.stringify({clusterId:c.id,clusterName:c.name,collectedAt:later,health:{score:88,evidenceComplete:true},capacity:{available:false},nodes:[],csvs:[],vms:[]})
  );
  db.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)').run(
    c.id,earlier,JSON.stringify({clusterId:c.id,clusterName:c.name,collectedAt:earlier,health:{score:44,evidenceComplete:true},capacity:{available:false},nodes:[],csvs:[],vms:[]})
  );
  const sampled=db.getSampledSnapshotHistory(c.id,'2026-09-27T18:00:00.000Z',300);
  assert.equal(sampled.snapshots.length,1);
  assert.equal(sampled.snapshots[0].collectedAt,later);
  assert.equal(sampled.snapshots[0].health.score,88);
  db.deleteCluster(c.id);
});


test('0.8 history carries CPU headroom placement spread and CSV provenance without inventing missing values',()=>{
  const snapshots=[
    {
      clusterId:'hist-08',collectedAt:'2026-09-27T10:00:00.000Z',
      health:{score:93,evidenceComplete:true},
      capacity:{available:true,memoryAvailable:true,cpuAvailable:true,currentHeadroomPercent:40,currentMemoryHeadroomPercent:40,currentCpuHeadroomPercent:55,survivableNodeFailures:2},
      placement:{available:true,modeledMemoryUtilizationSpreadPercent:22.5,vmCountSpread:3},
      nodes:[{name:'N1',cpuPercent:30,memoryFreeBytes:60,memoryTotalBytes:100}],
      csvs:[{name:'CSV01',usedPercent:70,latencyMs:3,readIops:100,writeIops:50,projectedFullDays:30,forecastConfidence:'medium',performanceCoveragePercent:75}],
      vms:[]
    },
    {
      clusterId:'hist-08',collectedAt:'2026-09-27T10:05:00.000Z',
      health:{score:91,evidenceComplete:true},
      capacity:{available:false,memoryAvailable:true,cpuAvailable:false,currentHeadroomPercent:35,currentMemoryHeadroomPercent:35,currentCpuHeadroomPercent:null,survivableNodeFailures:null},
      placement:{available:false,reason:'inventory incomplete'},
      nodes:[{name:'N1',cpuPercent:null,memoryFreeBytes:55,memoryTotalBytes:100}],
      csvs:[{name:'CSV01',usedPercent:71,latencyMs:null,readIops:null,writeIops:null,projectedFullDays:null,forecastConfidence:'low',performanceCoveragePercent:50}],
      vms:[]
    }
  ];
  const out=history.buildHistoryFromSnapshots(snapshots,{range:'24h'});
  assert.deepEqual(out.series.memoryHeadroomPercent.map(point=>point.value),[40,35]);
  assert.deepEqual(out.series.cpuHeadroomPercent.map(point=>point.value),[55,null]);
  assert.deepEqual(out.series.survivableNodeFailures.map(point=>point.value),[2,null]);
  assert.deepEqual(out.series.placementMemorySpreadPercent.map(point=>point.value),[22.5,null]);
  assert.deepEqual(out.series.placementVmCountSpread.map(point=>point.value),[3,null]);
  assert.equal(out.csvs[0].points[0].forecastConfidence,'medium');
  assert.equal(out.csvs[0].points[0].performanceCoveragePercent,75);
  assert.equal(out.csvs[0].points[1].forecastConfidence,'low');
});


test('Step 2 history preserves target-model transitions without blending health score models',()=>{
  const clusterId='history-target-transition';
  const now=Date.now();
  const standaloneAt=new Date(now-10*60*1000).toISOString();
  const clusterAt=new Date(now-60*1000).toISOString();
  db.saveSnapshot({
    clusterId,clusterName:'HV-TRANSITION',targetType:'standalone',collectedAt:standaloneAt,
    health:{score:92,evidenceComplete:true,model:'standalone'},nodes:[{name:'HV01',cpuPercent:20,memoryFreeBytes:80,memoryTotalBytes:100}],
    csvs:[],vms:[],alerts:[]
  });
  db.saveSnapshot({
    clusterId,clusterName:'HV-TRANSITION',targetType:'cluster',collectedAt:clusterAt,
    health:{score:78,evidenceComplete:true},capacity:{available:true,currentHeadroomPercent:25,survivableNodeFailures:1},
    nodes:[{name:'HV01',cpuPercent:30,memoryFreeBytes:70,memoryTotalBytes:100}],csvs:[],vms:[],alerts:[]
  });

  const out=history.getClusterHistory(clusterId,'24h',now);
  assert.deepEqual(out.targetTypes,['standalone','cluster']);
  assert.deepEqual(out.series.healthScore.map(point=>[point.value,point.targetType]),[
    [92,'standalone'],
    [78,'cluster']
  ]);
  assert.deepEqual(out.targetTypeTransitions,[{at:clusterAt,from:'standalone',to:'cluster'}]);
  assert.deepEqual(out.hosts[0].points.map(point=>point.targetType),['standalone','cluster']);
});
