// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Reproducible local performance evidence. The server, HTTP routes, collector
// orchestration, history workers and SQLite are real. The Hyper-V child output
// is a disposable fixture, not PowerShell/Hyper-V/domain acceptance.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {spawn, execFileSync} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';

const root=fileURLToPath(new URL('../..',import.meta.url));
let days=7,output;
const args=process.argv.slice(2),seen=new Set();
for(let i=0;i<args.length;i+=2){
 const flag=args[i],value=args[i+1];
 if(seen.has(flag)||!['--days','--output'].includes(flag)||!value||value.startsWith('--')||(flag==='--days'&&!['7','30'].includes(value))){
  console.error('Usage: node tests/benchmarks/review-history.mjs [--days 7|30] [--output directory]');process.exit(1);
 }
 seen.add(flag);if(flag==='--days')days=Number(value);else output=path.resolve(value);
}
if(process.platform==='win32')throw new Error('This POSIX collector-fixture launcher is not Windows collection evidence. Run the Windows collector fixtures separately.');
output??=path.join(os.tmpdir(),'hw-history-benchmark-'+Date.now());
fs.mkdirSync(output,{recursive:true});
const identity=()=>({commit:execFileSync('git',['rev-parse','HEAD'],{cwd:root,encoding:'utf8'}).trim(),tree:execFileSync('git',['rev-parse','HEAD^{tree}'],{cwd:root,encoding:'utf8'}).trim(),dirty:Boolean(execFileSync('git',['status','--porcelain'],{cwd:root,encoding:'utf8'}).trim())});
const temp=fs.mkdtempSync(path.join(os.tmpdir(),'hw-history-benchmark-'));
const data=path.join(temp,'data');
process.env.HYPERWATCH_DATA_DIR=data;
const store=await import('../../src/db.mjs');
const {capacityModel}=await import('../../src/health.mjs');
const samples=days*288,vmCount=1024,csvCount=24,hostCount=16,GiB=1024**3;
const at=Date.now(),clusterId='benchmark';
store.insertCluster({id:clusterId,name:'Benchmark',endpoint:'benchmark.invalid',pollIntervalSeconds:300,enabled:false,createdAt:new Date(at).toISOString()});
const cluster=store.getCluster(clusterId);
const nodes=Array.from({length:hostCount},(_,i)=>({name:'N'+i,state:'Up',logicalProcessorCount:64,cpuPercent:25,memoryTotalBytes:128*GiB,memoryFreeBytes:64*GiB,rebootStatusKnown:true,pendingReboot:false}));
const vms=Array.from({length:vmCount},(_,i)=>({id:'00000000-0000-4000-8000-'+String(i).padStart(12,'0'),name:'VM'+i,host:'N'+(i%hostCount),state:'Running',cpuPercent:10,memoryAssignedBytes:GiB,memoryStartupBytes:GiB,checkpointCount:0,checkpointStatusKnown:true,storageStatusKnown:true,guestNetworkStatusKnown:true,ipAddresses:[]}));
const raw={nodes,vms,csvs:[],signals:[],cau:null,vmInventory:{complete:true,identityVerified:true,expectedCount:vmCount,collectedCount:vmCount,expectedIds:vms.map(vm=>vm.id),observedIds:vms.map(vm=>vm.id)},nodeInventory:{complete:true},csvInventory:{complete:true}};
const capacity=capacityModel(nodes,vms,{vmInventoryComplete:true,vmInventoryExpectedCount:vmCount});
let app,appError,closed=false,logs='',serverPeakRss=0;
const report={kind:'real HTTP/SQLite/worker/poll orchestration; fixture collector process',...identity(),platform:process.platform,node:process.version,
 input:{samples,days,vmCount,csvCount,hostCount},verdict:'FAIL',notProven:['Real PowerShell collection','Hyper-V counter correctness','Windows/IIS/AD','General production latency SLA']};
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const auth={'x-hyperwatch-proxy-secret':'benchmark-proxy-0123456789abcdef0123456789','x-hyperwatch-user':'TEST\\bench','x-hyperwatch-groups':'BenchAdmins'};
try {
 const insert=store.db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)');
 const seedStarted=performance.now();
 store.db.exec('BEGIN');
 for(let i=0;i<samples;i++){
  const csvs=Array.from({length:csvCount},(_,j)=>({name:'CSV'+j,sizeBytes:2*1024*GiB,freeBytes:(1500+j)*GiB-i/288*10*1024**2,usedPercent:25,latencyMs:2,performanceComplete:true,readIops:100,writeIops:50,redirected:false}));
  const snapshot={...raw,csvs,clusterId,clusterName:cluster.name,collectedAt:new Date(at-(samples-i)*300000).toISOString(),health:{score:91},capacity,collection:{endpoint:cluster.endpoint,configurationRevision:cluster.configurationRevision,mode:'powershell'}};
  insert.run(clusterId,snapshot.collectedAt,JSON.stringify(snapshot));
  if(i===samples-1)raw.csvs=csvs;
 }
 store.db.exec('COMMIT');
 store.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
 report.seedMs=performance.now()-seedStarted;
 report.databaseBytes=fs.statSync(path.join(data,'hyperwatch.db')).size;
 store.db.close();closed=true;
 const rawFile=path.join(temp,'collector.json');fs.writeFileSync(rawFile,JSON.stringify(raw));
 const fixture=path.join(temp,'collector-fixture');
 const quote=value=>"'"+value.replaceAll("'","'\\''")+"'";
 fs.writeFileSync(fixture,'#!/bin/sh\nexec cat '+quote(rawFile)+'\n',{mode:0o700});
 const probe=http.createServer();probe.listen(0,'127.0.0.1');await once(probe,'listening');const port=probe.address().port;await new Promise(resolve=>probe.close(resolve));
 const base='http://127.0.0.1:'+port;
 app=spawn(process.execPath,['src/bootstrap.mjs'],{cwd:root,env:{...process.env,PORT:String(port),HYPERWATCH_BIND:'127.0.0.1',HYPERWATCH_DATA_DIR:data,HYPERWATCH_SEED_DEMO:'false',HYPERWATCH_COLLECTOR_MODE:'powershell',HYPERWATCH_POWERSHELL:fixture,HYPERWATCH_AUTH_MODE:'windows-proxy',HYPERWATCH_GROUP_SOURCE:'proxy',HYPERWATCH_AUTH_TEST_MODE:'true',HYPERWATCH_PROXY_SECRET:auth['x-hyperwatch-proxy-secret'],HYPERWATCH_AD_ADMIN_GROUPS:'BenchAdmins',HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE:'true',NODE_ENV:'test'},stdio:['ignore','pipe','pipe']});
 app.on('error',error=>{appError=error;});
 app.stdout.on('data',data=>{logs=(logs+data).slice(-12000);});app.stderr.on('data',data=>{logs=(logs+data).slice(-12000);});
 const request=async(route,method='GET',timeoutMs=20000)=>{
  const start=performance.now();
  const response=await fetch(base+route,{method,headers:{...auth,'content-type':'application/json'},signal:AbortSignal.timeout(timeoutMs)});
  const text=await response.text();
  if(!response.ok)throw new Error(route+': '+response.status+' '+text.slice(0,500));
  return{ms:performance.now()-start,bytes:Buffer.byteLength(text),data:JSON.parse(text)};
 };
 // Startup includes a full database integrity check; keep it separate from HTTP work.
 const startupStart=performance.now();let ready=false;
 while(performance.now()-startupStart<30000){if(appError||app.exitCode!=null||app.signalCode!=null)throw new Error('Server exited: '+(appError?.message||logs));try{await request('/api/health','GET',1000);ready=true;break;}catch{await pause(100);}}
 report.startupMs=performance.now()-startupStart;
 assert.equal(ready,true,'server readiness');
 assert.ok(report.startupMs<30000,'startup exceeded its separate fixed review allowance');
 const healthTimes=[];let finished=false;
 let healthError;
 const healthLoop=(async()=>{while(!finished){const result=await request('/api/health');healthTimes.push(result.ms);try{const status=fs.readFileSync('/proc/'+app.pid+'/status','utf8');serverPeakRss=Math.max(serverPeakRss,Number(status.match(/^VmRSS:\s+(\d+)/m)?.[1]||0)*1024);}catch{}await pause(15);}})().catch(error=>{healthError=error;});
 let historyResult,pollResult;
 try {
  [historyResult,pollResult]=await Promise.all([request('/api/history?clusterId='+clusterId+'&range='+days+'d'),request('/api/clusters/'+clusterId+'/refresh','POST')]);
 } finally {finished=true;await healthLoop;}
 if(healthError)throw healthError;
 assert.ok(historyResult.data.sampledPoints>0&&historyResult.data.sampledPoints<=512);
 assert.equal(historyResult.data.csvs.length,csvCount);
 assert.equal(pollResult.data.vms.length,vmCount);
 assert.equal(pollResult.data.vmInventory.identityVerified,true);
 assert.equal(pollResult.data.trendStatus.historyReadFailures,0);
 assert.ok(pollResult.data.csvs.every(csv=>csv.forecastSampleCount<=129));
 for(const csv of pollResult.data.csvs)assert.ok(Math.abs(csv.forecastGrowthBytesPerDay-10*1024**2)<10,'known linear slope for '+csv.name);
 assert.ok(healthTimes.length>1,'HTTP health requests must progress while historical work is pending');
 assert.ok(Math.max(...healthTimes)<2000,'Fixture responsiveness budget exceeded; inspect timings rather than changing the budget');
 const sorted=[...healthTimes].sort((a,b)=>a-b);
 report.measurements={historyMs:historyResult.ms,historyResponseBytes:historyResult.bytes,sampledPoints:historyResult.data.sampledPoints,historyLimited:historyResult.data.historyLimited,pollMs:pollResult.ms,pollVmCount:pollResult.data.vms.length,forecastSampleCount:pollResult.data.csvs[0].forecastSampleCount,healthRequests:healthTimes.length,healthMaxMs:Math.max(...healthTimes),healthP95Ms:sorted[Math.floor((sorted.length-1)*0.95)],serverPeakRssBytes:serverPeakRss};
 report.candidateUnchanged=JSON.stringify(identity())===JSON.stringify({commit:report.commit,tree:report.tree,dirty:report.dirty});
 assert.ok(report.candidateUnchanged,'candidate identity changed during execution');
 report.verdict='PASS';
} catch(error){report.error=String(error.stack||error);process.exitCode=1;}
finally {
 if(app?.pid&&app.exitCode===null&&app.signalCode===null){const exited=once(app,'exit');app.kill('SIGTERM');await Promise.race([exited,pause(3000)]);if(app.exitCode===null&&app.signalCode===null)app.kill('SIGKILL');await exited;}
 if(!closed)try{store.db.close();}catch{}
 fs.writeFileSync(path.join(output,'app.log'),logs);
 fs.writeFileSync(path.join(output,'results.json'),JSON.stringify(report,null,2));
 fs.rmSync(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
 console.log(JSON.stringify(report,null,2));
}
