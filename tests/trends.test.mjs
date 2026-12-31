// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-trends-'));
process.env.HYPERWATCH_DATA_DIR=temp;

const db=await import('../src/db.mjs');
const {enrichTrends,robustCapacityForecast}=await import('../src/trends.mjs');

after(async()=>{
  db.db.close();
  await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
});

test('CSV trend math excludes history rows with unknown capacity',()=>{
  const clusterId='trend-null-history';
  const now=Date.now();
  const snapshots=[
    {offset:-3*3600000,freeBytes:800},
    {offset:-2*3600000,freeBytes:null},
    {offset:-1*3600000,freeBytes:700}
  ];
  for(const item of snapshots){
    db.saveSnapshot({
      clusterId,
      collectedAt:new Date(now+item.offset).toISOString(),
      csvs:[{name:'CSV01',sizeBytes:1000,freeBytes:item.freeBytes}],
      vms:[]
    });
  }
  const csvs=[{name:'CSV01',sizeBytes:1000,freeBytes:600}];
  enrichTrends(clusterId,csvs,[]);
  assert.equal(csvs[0].growthBytesPerDay,null);
  assert.equal(csvs[0].projectedFullDays,null);
});

test('current unknown free space never becomes zero-day projected exhaustion',()=>{
  const clusterId='trend-null-current';
  const now=Date.now();
  for(const [hours,freeBytes] of [[-3,900],[-2,800],[-1,700]]){
    db.saveSnapshot({
      clusterId,
      collectedAt:new Date(now+hours*3600000).toISOString(),
      csvs:[{name:'CSV02',sizeBytes:1000,freeBytes}],
      vms:[]
    });
  }
  const csvs=[{name:'CSV02',sizeBytes:1000,freeBytes:null}];
  enrichTrends(clusterId,csvs,[]);
  assert.ok(csvs[0].growthBytesPerDay>0);
  assert.equal(csvs[0].projectedFullDays,null);
});


test('VM host casing changes are not counted as migrations',()=>{
  const clusterId='trend-host-case';
  const now=Date.now();
  for(const [hours,host] of [[-2,'HVNODE01'],[-1,'hvnode01']]){
    db.saveSnapshot({
      clusterId,
      collectedAt:new Date(now+hours*3600000).toISOString(),
      csvs:[],
      vms:[{id:'vm-case',host}]
    });
  }
  const vms=[{id:'vm-case',host:'HvNode01'}];
  enrichTrends(clusterId,[],vms);
  assert.equal(vms[0].recentHostMoves24h,0);
});


test('corrupt historical snapshot JSON does not take down current trend enrichment',()=>{
  const clusterId='trend-corrupt-history';
  db.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)').run(
    clusterId,
    new Date(Date.now()-3600000).toISOString(),
    '{not-valid-json'
  );
  const csvs=[{name:'CSV03',sizeBytes:1000,freeBytes:500}];
  const status=enrichTrends(clusterId,csvs,[]);
  assert.ok(status.historyReadFailures>=1);
  assert.equal(csvs[0].growthBytesPerDay,null);
  assert.equal(csvs[0].projectedFullDays,null);
});


test('0.8 robust capacity forecast produces a high-confidence known-answer slope',()=>{
  const points=Array.from({length:9},(_,index)=>({t:index*0.5,y:100+index*5}));
  const forecast=robustCapacityForecast(points);
  assert.equal(forecast.confidence,'high');
  assert.equal(forecast.sampleCount,9);
  assert.equal(forecast.observationDays,4);
  assert.equal(forecast.growthBytesPerDay,10);
  assert.equal(forecast.positiveSlopeShare,1);
});

test('0.8 capacity forecast refuses exhaustion projection evidence when history is too sparse',()=>{
  const forecast=robustCapacityForecast([
    {t:0,y:100},{t:0.25,y:110},{t:0.5,y:120},{t:0.75,y:130}
  ]);
  assert.equal(forecast.confidence,'insufficient');
  assert.equal(forecast.growthBytesPerDay,null);
  assert.match(forecast.reason,/5 valid samples at distinct observation times/);
});

test('0.8 capacity forecast classifies directionally noisy growth as low confidence',()=>{
  const forecast=robustCapacityForecast([
    {t:0,y:100},
    {t:0.5,y:160},
    {t:1,y:90},
    {t:1.5,y:170},
    {t:2,y:80},
    {t:2.5,y:175},
    {t:3,y:75},
    {t:3.5,y:180}
  ]);
  assert.equal(forecast.confidence,'low');
  assert.ok(forecast.positiveSlopeShare<0.65 || forecast.growthBytesPerDay===0);
});

test('0.8 enrichTrends withholds projected exhaustion when forecast confidence is insufficient',()=>{
  const clusterId='trend-08-confidence';
  const now=Date.now();
  for(const [hours,freeBytes] of [[-18,900],[-12,850],[-6,800]]){
    db.saveSnapshot({
      clusterId,
      collectedAt:new Date(now+hours*3600000).toISOString(),
      csvs:[{name:'CSV08',sizeBytes:1000,freeBytes}],
      vms:[]
    });
  }
  const csvs=[{name:'CSV08',sizeBytes:1000,freeBytes:750}];
  enrichTrends(clusterId,csvs,[]);
  assert.ok(csvs[0].growthBytesPerDay>0);
  assert.equal(csvs[0].forecastConfidence,'insufficient');
  assert.equal(csvs[0].projectedFullDays,null);
});


test('0.8 capacity forecast does not inflate confidence with duplicate timestamps',()=>{
  const forecast=robustCapacityForecast([
    {t:0,y:100},{t:0,y:101},{t:0,y:102},
    {t:2,y:120},{t:2,y:121},{t:2,y:122},
    {t:4,y:140},{t:4,y:141}
  ]);
  assert.equal(forecast.confidence,'insufficient');
  assert.equal(forecast.sampleCount,8);
  assert.equal(forecast.distinctObservationCount,3);
  assert.equal(forecast.growthBytesPerDay,null);
  assert.match(forecast.reason,/distinct observation times/);
});
