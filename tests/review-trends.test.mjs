// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-trend-review-'));
process.env.HYPERWATCH_DATA_DIR=dir;
const store=await import('../src/db.mjs');
const trends=await import('../src/trends.mjs');
after(()=>{store.db.close();fs.rmSync(dir,{recursive:true,force:true});});

test('SQLite and async CSV forecasts reject malformed capacity while preserving measured zero and strings',async()=>{
 const now=Date.now();
 for(const field of ['sizeBytes','freeBytes'])for(const value of [false,true,[],[0],[1],{},' ']) {
  const id=`trend-boolean-${field}-${value}`;
  for(let i=0;i<8;i++)store.saveSnapshot({clusterId:id,collectedAt:new Date(now-(8-i)*12*3600000).toISOString(),
   csvs:[{name:'CSV',sizeBytes:1000,freeBytes:900-i*10,[field]:value}],vms:[]});
  const current=[{name:'CSV',sizeBytes:1000,freeBytes:500}];
  await trends.enrichTrendsAsync(id,current,[]);
  assert.equal(current[0].forecastSampleCount,0);
  assert.equal(current[0].forecastConfidence,'insufficient');
  assert.equal(current[0].projectedFullDays,null);
 }
 const id='trend-current-boolean';
 for(let i=0;i<8;i++)store.saveSnapshot({clusterId:id,collectedAt:new Date(now-(8-i)*12*3600000).toISOString(),
  csvs:[{name:'CSV',sizeBytes:'1000',freeBytes:String(900-i*10)}],vms:[]});
 for(const field of ['sizeBytes','freeBytes'])for(const value of [false,true,[],[0],[1],{},' ']) {
  const current=[{name:'CSV',sizeBytes:1000,freeBytes:500,[field]:value}];
  await trends.enrichTrendsAsync(id,current,[]);
  assert.equal(current[0].forecastConfidence,'high');
  assert.equal(current[0].projectedFullDays,null);
 }
 for(const value of [0,'0']) {
  const current=[{name:'CSV',sizeBytes:'1000',freeBytes:value}];
  await trends.enrichTrendsAsync(id,current,[]);
  assert.equal(current[0].projectedFullDays,0,'real zero free space remains exhausted');
 }
 for(const value of [false,true,null,'']) {
  assert.equal(trends.robustCapacityForecast(Array.from({length:8},(_,i)=>({t:i,y:value}))).sampleCount,0);
  assert.equal(trends.robustCapacityForecast(Array.from({length:8},(_,i)=>({t:value,y:i}))).sampleCount,0);
 }
});
test('HW-13 a new stable VM ID does not inherit the cluster observation window',()=>{
 const now=Date.now();
 store.saveSnapshot({clusterId:'coverage',collectedAt:new Date(now-86340000).toISOString(),csvs:[],vms:[{id:'old',host:'N1'}]});
 store.saveSnapshot({clusterId:'coverage',collectedAt:new Date(now-3600000).toISOString(),csvs:[],vms:[{id:'old',host:'N1'},{id:'new',host:'N1'}]});
 const vms=[{id:'new',host:'N2'},{id:'reused-name-new-id',host:'N1'}];
 trends.enrichTrends('coverage',[],vms);
 assert.ok(vms[0].hostMoveObservationHours<1.01);
 assert.equal(vms[1].hostMoveObservationHours,0);
 assert.equal(vms[0].recentHostMoves24h,1);
});
test('HW-07 bounded robust estimation discloses sampling and retains a known linear slope',()=>{
 const points=Array.from({length:2016},(_,i)=>({t:i/288,y:100+10*i/288}));
 const result=trends.robustCapacityForecast(points);
 assert.ok(result.sampleCount<=129);
 assert.equal(result.inputSampleCount,2016);
 assert.equal(result.sampled,true);
 assert.ok(Math.abs(result.growthBytesPerDay-10)<1e-9);
 assert.equal(result.confidence,'high');
});
test('HW-07 production history worker computes known answers while the event loop progresses',async()=>{
 const now=Date.now();
 store.db.exec('BEGIN');
 const insert=store.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)');
 for(let i=0;i<2016;i++){
  const at=new Date(now-(2016-i)*300000).toISOString();
  const snapshot={clusterId:'worker',collectedAt:at,csvs:[{name:'CSV',sizeBytes:10000,freeBytes:8000-i/288*10}],vms:[]};
  insert.run('worker',at,JSON.stringify(snapshot));
 }
 store.db.exec('COMMIT');
 const csvs=[{name:'CSV',sizeBytes:10000,freeBytes:7900}];
 let ticks=0;const timer=setInterval(()=>ticks++,1);
 const result=await trends.enrichTrendsAsync('worker',csvs,[]);clearInterval(timer);
 assert.equal(result.historyReadFailures,0);assert.ok(ticks>0);
 assert.ok(Math.abs(csvs[0].forecastGrowthBytesPerDay-10)<1e-5);
 assert.ok(csvs[0].forecastSampleCount<=129);assert.equal(csvs[0].forecastSampling.sampled,true);
});


test('HW-07 unreadable CSV history withholds exhaustion forecasts instead of alerting from partial evidence',async()=>{
 const {computeTrendEnrichment}=await import('../src/trend-calculations.mjs');
 const {evaluate}=await import('../src/health.mjs');
 const now=Date.now();
 const csvHistory=Array.from({length:8},(_,i)=>({
  collectedAt:new Date(now-(7-i)*12*3600000).toISOString(),
  csvs:[{name:'CSV-PARTIAL',sizeBytes:10000,freeBytes:9000-i*50}]
 }));
 const csvs=[{name:'CSV-PARTIAL',sizeBytes:10000,freeBytes:50,usedPercent:99.5,latencyMs:1,redirected:false}];
 const result=computeTrendEnrichment({
  csvHistory,moveHistory:[],historyReadFailures:1,historyLimited:false,
  csvHistoryLimited:false,csvHistoryReadFailures:1,moveHistoryLimited:false,moveHistoryReadFailures:0
 },csvs,[],now);
 assert.equal(result.historyReadFailures,1);
 assert.equal(csvs[0].forecastConfidence,'insufficient');
 assert.equal(csvs[0].growthBytesPerDay,null);
 assert.equal(csvs[0].forecastGrowthBytesPerDay,null);
 assert.equal(csvs[0].projectedFullDays,null);
 assert.equal(csvs[0].forecastSampling.incompleteHistory,true);
 assert.match(csvs[0].forecastReason,/could not be read/);
 const evaluated=evaluate({
  clusterId:'partial-history',clusterName:'Partial history',nodes:[],csvs,vms:[],
  capacity:{available:false,scenarios:[]},signals:[]
 });
 assert.equal(evaluated.alerts.some(alert=>alert.title==='CSV projected exhaustion'),false);
});

test('HW-13 thinning unrelated CSV history must not invent VM observation gaps',async()=>{
 const {computeTrendEnrichment}=await import('../src/trend-calculations.mjs');
 const now=Date.now();
 const moveHistory=[120000,60000].map(age=>({collectedAt:new Date(now-age).toISOString(),vms:[{id:'vm-coverage',host:'N1'}]}));
 const result=computeTrendEnrichment({csvHistory:[],moveHistory,historyLimited:true,csvHistoryLimited:true,moveHistoryLimited:false,moveHistoryReadFailures:0},[],[{id:'vm-coverage',host:'N1'}],now);
 assert.equal(result.vms[0].hostMoveObservationGaps,false);
 assert.equal(result.vms[0].recentHostMoves24h,0);
});

test('HW-13 a configured five-minute polling cadence is not itself a history gap',async()=>{
 const now=Date.now(),id='cadence';
 store.insertCluster({id,name:id,endpoint:'cadence.invalid',enabled:true,pollIntervalSeconds:300,createdAt:new Date(now).toISOString()});
 for(const age of [900000,600000,300000])store.saveSnapshot({clusterId:id,collectedAt:new Date(now-age).toISOString(),csvs:[],vms:[{id:'cadence-vm',host:'N1'}]});
 const vms=[{id:'cadence-vm',host:'N1'}];
 await trends.enrichTrendsAsync(id,[],vms);
 assert.equal(vms[0].hostMoveObservationGaps,false);
 assert.equal(vms[0].hostMoveSampleCount,4);
});

test('HW-07 public history projection excludes large unrelated VM inventories',()=>{
 const at=new Date().toISOString();
 store.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)').run('projection',at,JSON.stringify({clusterId:'projection',collectedAt:at,health:{score:85},nodes:[],csvs:[],vms:Array.from({length:1000},(_,i)=>({id:String(i),large:'x'.repeat(1024)}))}));
 const result=store.getSampledSnapshotHistory('projection',new Date(Date.now()-60000).toISOString());
 assert.equal(result.snapshots.length,1);assert.equal(result.snapshots[0].health.score,85);assert.equal(Object.hasOwn(result.snapshots[0],'vms'),false);assert.ok(JSON.stringify(result).length<1024);
});

test('HW-13 capped CSV history must not invent gaps in continuous per-VM observations',async()=>{
 const {readTrendHistory}=await import('../src/trend-query.mjs');
 const {computeTrendEnrichment}=await import('../src/trend-calculations.mjs');
 const now=Date.now(),id='independent-coverage';
 store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds:60,createdAt:new Date(now).toISOString()});
 const insert=store.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)');
 store.db.exec('BEGIN');
 for(let i=0;i<1440;i++){
  const at=new Date(now-(1440-i)*60000).toISOString();
  insert.run(id,at,JSON.stringify({collectedAt:at,csvs:[{name:'CSV',sizeBytes:10000,freeBytes:8000-i}],vms:[{id:'VM',host:'N1'}]}));
 }
 store.db.exec('COMMIT');
 const history=readTrendHistory(store.db,id,now),vms=[{id:'VM',host:'N1'}];
 computeTrendEnrichment(history,[],vms,now);
 assert.equal(history.csvHistoryLimited,true);
 assert.equal(history.moveHistoryLimited,false);
 assert.equal(vms[0].hostMoveObservationGaps,false);
 assert.equal(vms[0].hostMoveObservationHours,24);
});

test('HW-13 configured polling cadence does not hide missing VM samples',async()=>{
 const {computeTrendEnrichment}=await import('../src/trend-calculations.mjs');
 const now=Date.now();
 const moveHistory=Array.from({length:25},(_,i)=>({collectedAt:new Date(now-(25-i)*3600000).toISOString(),vms:[{id:'VM',host:'N1'}]})).slice(1);
 const history={csvHistory:[],moveHistory,pollIntervalSeconds:3600};
 const vms=[{id:'VM',host:'N1'}];computeTrendEnrichment(history,[],vms,now);
 assert.equal(vms[0].hostMoveObservationGaps,false,'continuous hourly polls are not sensor gaps');
 moveHistory[10]={...moveHistory[10],vms:[]};computeTrendEnrichment(history,[],vms,now);
 assert.equal(vms[0].hostMoveObservationGaps,true,'an absent VM in a successful poll is a gap');
 const fresh=[{id:'new-id',host:'N1'}];computeTrendEnrichment(history,[],fresh,now);
 assert.equal(fresh[0].hostMoveObservationHours,0);
});

test('HW-13 movement warning describes a sampled lower bound and any gaps',async()=>{
 const {evaluate}=await import('../src/health.mjs');
 const result=evaluate({clusterId:'movement',clusterName:'Movement',nodes:[],csvs:[],vms:[{id:'VM',name:'APP',state:'Off',recentHostMoves24h:5,hostMoveObservationHours:24,hostMoveObservationGaps:true}],capacity:{available:false}});
 const warning=result.alerts.find(x=>x.title==='Frequent VM host moves');
 assert.ok(warning);assert.match(warning.message,/at least 5/);assert.match(warning.message,/gaps/);
});
