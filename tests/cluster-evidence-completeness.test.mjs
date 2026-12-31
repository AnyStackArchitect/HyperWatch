// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {buildClusterSnapshot} from '../src/collector.mjs';
import {evaluate,evaluateStandalone,healthFromAlerts,provenHealth} from '../src/health.mjs';
import {buildHistoryFromSnapshots} from '../src/history-calculations.mjs';
import {parseStoredSnapshot} from '../src/snapshot-validation.mjs';
import {renderAlertEmail} from '../src/email.mjs';
import {historySparkline} from '../public/history-ui.js';
import {mockSnapshot} from '../src/mock.mjs';
import {ALERT_FAMILY_SCHEMA,normalizeThresholdPolicy} from '../src/thresholds.mjs';

const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-cluster-evidence-'));
process.env.HYPERWATCH_DATA_DIR=dir;
const store=await import('../src/db.mjs');
after(()=>{store.db.close();fs.rmSync(dir,{recursive:true,force:true});});

const id='evidence-cluster',cluster={id,name:id,endpoint:'cluster.invalid',configurationRevision:'1'};
store.insertTarget({id,name:id,endpoint:'cluster.invalid',targetType:'cluster',enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString()});
const alertsOn=normalizeThresholdPolicy({}),
  alertsOff=normalizeThresholdPolicy({families:{clusters:{[id]:{collection:false}}}}),
  everythingOff=normalizeThresholdPolicy({families:{clusters:{[id]:Object.fromEntries(ALERT_FAMILY_SCHEMA.map(family=>[family.key,false]))}}});

const node=name=>({name,state:'Up',cpuPercent:10,logicalProcessorCount:16,memoryTotalBytes:1000,memoryFreeBytes:900,networkBytesPerSec:0,pendingReboot:false});
// What the collector prints for a cluster that answered every question.
const complete=()=>({
  clusterIdentity:'11111111-2222-3333-4444-555555555555',clusterCanonicalName:id,
  nodes:[node('N1'),node('N2'),node('N3')],
  csvs:[{name:'CSV1',usedPercent:20,redirected:false,readIops:1,writeIops:1,latencyMs:1,performanceAvailable:true,performanceComplete:true}],
  vms:[{id:'vm-1',name:'APP',host:'N1',state:'Running',memoryAssignedBytes:10,memoryStartupBytes:10,checkpointCount:0,checkpointStatusKnown:true,
    vhdBytes:0,storageStatusKnown:true,guestNetworkStatusKnown:true}],
  vmInventory:{complete:true,identityVerified:true,expectedIds:['vm-1'],observedIds:['vm-1'],expectedCount:1,collectedCount:1},
  quorum:{type:'Majority',resource:'',healthy:true},
  cau:{available:true,configured:false,buildComparable:true,buildMismatch:false,collectionError:null},signals:[]
});
let clock=Date.now()-3600000;
const build=async(policy,change=()=>{})=>{
  const raw=complete();change(raw);
  const snapshot=await buildClusterSnapshot(cluster,policy,raw,{includeHistory:false});
  snapshot.collectedAt=new Date(clock+=1000).toISOString();
  return snapshot;
};
const hostSignal=raw=>raw.signals.push({severity:'warning',category:'collection',resource:'N1',title:'Host telemetry incomplete',message:'CPU'});

const app=fs.readFileSync(new URL('../public/app.js',import.meta.url),'utf8');
const cut=(from,to)=>app.slice(app.indexOf(from),app.indexOf(to));
const dashboard=snapshot=>{
  const row=new Function('state','freshness','esc','maintenanceForCluster','registeredVmCount',
    cut('const healthNumber =','const registeredVmCount')+cut('function clusterRow(','function alertRow(')+';return clusterRow;')(
    {alerts:snapshot.alerts},()=>({state:'current',label:'now'}),String,()=>[],()=>0)({id,name:id,targetType:'cluster',snapshot});
  const panel=new Function(cut('const healthNumber =','const registeredVmCount')+cut('function healthScore(','function capacity(')+';return healthScore;')()(snapshot);
  return {status:row.match(/cluster-status-label status-(\w+)/)[1],score:row.match(/<small>Health<\/small><strong>([^<]*)/)[1],unknown:/Required collection evidence is incomplete/.test(panel)};
};
const HEALTHY={status:'ok',score:'100',unknown:false},UNKNOWN={status:'unknown',score:'—',unknown:true};

test('complete cluster evidence is healthy with collection alerts on or off',async()=>{
  for(const policy of [alertsOn,alertsOff,everythingOff]){
    store.commitSuccessfulPoll(await build(policy));
    const stored=store.getLatestSnapshot(id);
    assert.equal(stored.health.evidenceComplete,true);assert.equal(stored.health.score,100);
    assert.deepEqual(dashboard(stored),HEALTHY);
  }
});

test('every gap makes cluster health unknown, whatever the alert policy says',async()=>{
  const gaps={
    'a collector signal':hostSignal,
    'a signal without a category':raw=>raw.signals.push({severity:'warning',title:'Partial'}),
    'host CPU':raw=>{raw.nodes[0].cpuPercent=null;},
    'host processors':raw=>{raw.nodes[0].logicalProcessorCount=null;},
    'host memory':raw=>{raw.nodes[0].memoryFreeBytes=null;},
    'reboot state':raw=>{raw.nodes[0].pendingReboot=null;},
    'a paused host':raw=>{raw.nodes[2]={...raw.nodes[2],state:'Paused',cpuPercent:null};},
    'no hosts':raw=>{raw.nodes=[];},
    'volume capacity':raw=>{raw.csvs[0].usedPercent=null;},
    'volume redirection':raw=>{raw.csvs[0].redirected=null;},
    'volume performance':raw=>{raw.csvs[0].performanceComplete=false;},
    'the VM inventory':raw=>{raw.vmInventory.complete=false;},
    'no VM inventory statement':raw=>{delete raw.vmInventory;},
    'checkpoints':raw=>{Object.assign(raw.vms[0],{checkpointStatusKnown:false,checkpointCount:null});},
    'virtual disks':raw=>{Object.assign(raw.vms[0],{storageStatusKnown:false,vhdBytes:null});},
    'guest network':raw=>{raw.vms[0].guestNetworkStatusKnown=false;},
    'quorum':raw=>{raw.quorum={type:'Unknown',resource:'',healthy:false};},
    'no quorum':raw=>{raw.quorum=null;},
    'update status':raw=>{raw.cau.collectionError='CAU role query failed';},
    'update tools':raw=>{raw.cau.available=false;},
    'no update status':raw=>{raw.cau=null;},
    'whether updates are configured':raw=>{delete raw.cau.configured;},
    'whether updates are enabled':raw=>{Object.assign(raw.cau,{configured:true,enabled:null,reportHistoryKnown:true});},
    'update history':raw=>{Object.assign(raw.cau,{configured:true,enabled:true,reportHistoryKnown:false});},
    'host builds':raw=>{raw.cau.buildComparable=false;},
    'a host in no known state':raw=>{raw.nodes[2].state='Unknown';},
    'a host that is joining':raw=>{raw.nodes[2].state='Joining';},
    'VM state':raw=>{raw.vms[0].state='';},
    'VM memory':raw=>{raw.vms[0].memoryAssignedBytes=null;},
    'zero VM memory':raw=>{raw.vms[0].memoryAssignedBytes=0;},
    'VM startup memory':raw=>{raw.vms[0].memoryStartupBytes=null;},
    'checkpoint age':raw=>{Object.assign(raw.vms[0],{checkpointCount:1,oldestCheckpointAgeDays:null});},
    'no checkpoint statement':raw=>{delete raw.vms[0].checkpointStatusKnown;},
    'no storage statement':raw=>{delete raw.vms[0].storageStatusKnown;},
    'no guest network statement':raw=>{delete raw.vms[0].guestNetworkStatusKnown;}
  };
  for(const [name,change] of Object.entries(gaps))for(const policy of [alertsOn,alertsOff,everythingOff]){
    const {health,alerts}=await build(policy,change);
    assert.equal(health.evidenceComplete,false,name);assert.equal(health.score,null,name);
    if(policy!==alertsOn)assert.equal(alerts.some(alert=>alert.category==='collection'),false,name+' must stay silent');
  }
});

test('an incomplete poll is stored, shown and projected as unknown until a complete one arrives',async()=>{
  store.commitSuccessfulPoll(await build(alertsOff));
  store.commitSuccessfulPoll(await build(alertsOff,hostSignal));
  const partial=store.getLatestSnapshot(id);
  assert.equal(partial.alerts.length,0);assert.equal(partial.health.score,null);
  assert.deepEqual(dashboard(partial),UNKNOWN);
  store.commitSuccessfulPoll(await build(alertsOff));
  assert.deepEqual(dashboard(store.getLatestSnapshot(id)),HEALTHY);
  const samples=store.getSampledSnapshotsSince(id,new Date(clock-2500).toISOString(),1);
  assert.deepEqual(buildHistoryFromSnapshots(samples).series.healthScore.map(point=>point.value),[100,null,100]);
});

test('a gap with collection alerts on keeps its alert and has no score',async()=>{
  store.commitSuccessfulPoll(await build(alertsOn,hostSignal));
  const stored=store.getLatestSnapshot(id);
  assert.equal(stored.alerts.some(alert=>alert.title==='Host telemetry incomplete'),true);
  assert.deepEqual(dashboard(stored),UNKNOWN);
  store.commitSuccessfulPoll(await build(alertsOn));
});

test('a node that is down is a critical finding, not missing evidence',async()=>{
  const {health,alerts}=await build(alertsOff,raw=>{raw.nodes[2]={name:'N3',state:'Down',cpuPercent:null,memoryTotalBytes:null,memoryFreeBytes:null,pendingReboot:null};});
  assert.equal(health.evidenceComplete,true);assert.equal(health.score<100,true);
  assert.equal(alerts.some(alert=>alert.title==='Cluster node not up'&&alert.severity==='critical'),true);
});

// Reading repairs the value, so this looks at the row itself.
const storedScore=()=>JSON.parse(store.db.prepare('SELECT payload_json FROM snapshots ORDER BY id DESC LIMIT 1').get().payload_json).health.score;

test('health that does not state complete evidence is never a score',async()=>{
  for(const evidenceComplete of [undefined,null,false,0,1,'true',{}]){
    const snapshot=await build(alertsOff);snapshot.health={...snapshot.health,evidenceComplete};
    store.commitSuccessfulPoll(snapshot);assert.equal(storedScore(),null);
    assert.equal(store.getLatestSnapshot(id).health.score,null);assert.equal(store.getLatestSnapshot(id).health.evidenceComplete,false);
    assert.equal(healthFromAlerts([],'cluster',{evidenceComplete}).score,null);
    assert.equal(healthFromAlerts([],'standalone',{evidenceComplete}).score,null);
  }
  for(const targetType of ['cluster','standalone'])assert.equal(healthFromAlerts([],targetType).score,null);
  for(const health of [undefined,null,[],'100'])assert.deepEqual([provenHealth(health).score,provenHealth(health).evidenceComplete],[null,false]);
  assert.equal(evaluate({clusterId:id,clusterName:id,nodes:[node('N1')],csvs:[],vms:[],capacity:null}).health.score,null);
  // A sample an older version stored, read as current, as history and as a change.
  const legacy={clusterId:id,clusterName:id,collectedAt:new Date(clock+=1000).toISOString(),nodes:[],csvs:[],vms:[],alerts:[],health:{score:100,storage:30}};
  assert.equal(parseStoredSnapshot(JSON.stringify(legacy)).health.score,null);
  assert.equal(buildHistoryFromSnapshots([legacy]).series.healthScore[0].value,null);
  assert.deepEqual(dashboard(legacy),UNKNOWN);
  store.saveSnapshot(legacy);
  assert.equal(storedScore(),null);
});

test('a first poll without evidence is stored without a score',async()=>{
  const first='evidence-first';
  store.insertTarget({id:first,name:first,endpoint:'first.invalid',targetType:'cluster',enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString()});
  const snapshot=await buildClusterSnapshot({...cluster,id:first,name:first,endpoint:'first.invalid'},alertsOff,complete(),{includeHistory:false});
  snapshot.health={...snapshot.health,score:100,evidenceComplete:undefined};
  store.commitSuccessfulPoll(snapshot);assert.equal(storedScore(),null);
});

test('the collector reads partially online groups and skips empty disk slots',{skip:process.platform!=='win32'},()=>{
  const collector=fs.readFileSync(new URL('../collector/Get-HyperWatchSnapshot.ps1',import.meta.url),'utf8');
  const part=(from,to)=>{const start=collector.indexOf(from),end=collector.indexOf(to,start);assert.ok(start>=0&&end>start);return collector.slice(start,end);};
  const groups=part('$groupState = @{}','$nodeConnections = @{}'),disks=part('$vhdBytes = $null','if ($vhdComplete)')+'}catch{throw}';
  const output=JSON.parse(execFileSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',`$ErrorActionPreference='Stop'
$signals=@();$clusterGroups=@([pscustomobject]@{Name='G';State='PartialOnline'});$clusterResources=@([pscustomobject]@{Name='R';State='Offline';OwnerGroup=[pscustomobject]@{Name='G'}})
${groups}
$storageFailures=0;$csvMounts=@();$vm=$null;$connection=[pscustomobject]@{CimSession=$null}
function Get-VMHardDiskDrive{[pscustomobject]@{DiskNumber=$null;Path=''};[pscustomobject]@{DiskNumber=3;Path='Disk 3'};[pscustomobject]@{DiskNumber=$null;Path='C:\\a.vhdx'}}
function Get-HyperWatchVhd{param($CimSession,$VM,$Path)if($Path -ne 'C:\\a.vhdx'){throw 'no file'};[pscustomobject]@{FileSize=7}}
${disks}
[pscustomobject]@{titles=@($signals|ForEach-Object{$_.title});failures=$storageFailures;bytes=$vhdTotal}|ConvertTo-Json -Compress`],{encoding:'utf8'}));
  assert.deepEqual(output,{titles:['Cluster group partially online','Cluster resource not online'],failures:0,bytes:7});
});

test('history says when host builds could not be compared',()=>{
  const row=cau=>buildHistoryFromSnapshots([{clusterId:id,collectedAt:new Date().toISOString(),nodes:[],csvs:[],vms:[],alerts:[],cau:{lastRun:{},...cau}}]).cau.at(-1)?.buildMismatch;
  assert.deepEqual([row({buildComparable:false,buildMismatch:false}),row({buildComparable:true,buildMismatch:false}),row({buildComparable:true,buildMismatch:true})],[null,false,true]);
});

test('turning off a standalone alert family does not hide its missing evidence',()=>{
  const host={name:'HV01',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:60,pendingReboot:false},vm={id:'1',name:'APP',checkpointStatusKnown:true,checkpointCount:0,storageStatusKnown:true};
  const run=(nodes,vms)=>evaluateStandalone({targetId:id,targetName:id,nodes,vms,thresholdPolicy:everythingOff});
  assert.equal(run([host],[vm]).health.score,100);
  for(const [nodes,vms] of [[[{...host,cpuPercent:null}],[vm]],[[{...host,memoryFreeBytes:null}],[vm]],[[{...host,pendingReboot:null}],[vm]],
    [[host],[{...vm,checkpointStatusKnown:false}]],[[host],[{...vm,storageStatusKnown:false}]],[[],[]]]){
    const {health,alerts}=run(nodes,vms);
    assert.equal(health.score,null);assert.equal(health.evidenceComplete,false);assert.equal(alerts.length,0);
  }
});

test('stopped VMs, configured updates and missing history do not hide a known state',async()=>{
  for(const change of [
    raw=>{Object.assign(raw.vms[0],{state:'Off',memoryAssignedBytes:0});},
    raw=>{Object.assign(raw.cau,{configured:true,enabled:true,reportHistoryKnown:true});},
    raw=>{raw.signals.push({severity:'warning',category:'collection',historyOnly:true,resource:id,title:'Historical trend data unavailable',message:'x'});}
  ])assert.equal((await build(alertsOff,change)).health.evidenceComplete,true);
  // The collector's own history signal, for a stored sample that cannot be read.
  store.commitSuccessfulPoll(await build(alertsOn));
  store.db.prepare('UPDATE snapshots SET payload_json=? WHERE id=(SELECT MAX(id) FROM snapshots)').run('{');
  const snapshot=await buildClusterSnapshot(cluster,alertsOn,complete(),{includeHistory:true});
  assert.equal(snapshot.alerts.some(alert=>alert.title==='Historical trend data unavailable'),true);
  assert.equal(snapshot.health.evidenceComplete,true);
});

test('unknown group and resource states are reported by the collector and clear once known',async()=>{
  const collector=fs.readFileSync(new URL('../collector/Get-HyperWatchSnapshot.ps1',import.meta.url),'utf8');
  const block=collector.slice(collector.indexOf('$unknownStates ='),collector.indexOf('$groupState = @{}'));
  const collect=(groups,resources)=>JSON.parse(execFileSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',
    `$signals=@();$clusterCanonicalName='${id}';$clusterGroups=@('${groups.join("','")}'|%{[pscustomobject]@{Name='G';State=$_}});$clusterResources=@('${resources.join("','")}'|%{[pscustomobject]@{Name='R';State=$_}});${block};ConvertTo-Json -Compress @($signals)`],{encoding:'utf8'})||'[]');
  if(process.platform==='win32'){
    assert.deepEqual(collect(['Online'],['Online','Offline']),[]);
    for(const [groups,resources] of [[['Unknown'],['Online']],[['Online'],['Unknown']],[['Online'],['']]])
      assert.deepEqual(collect(groups,resources).map(signal=>[signal.category,signal.title]),[['collection','Cluster state incomplete']]);
  }
  const signal={severity:'warning',category:'collection',resource:id,title:'Cluster state incomplete',message:'x'},
    state=value=>({groups:[{name:'G',state:'Online'}],resources:[{name:'R',state:value}]}),
    open=()=>store.listActiveAlerts().some(alert=>alert.title===signal.title);
  const partial=await build(alertsOn,raw=>{raw.signals.push(signal);raw.clusterStateEvidence=state('Unknown');});
  assert.equal(partial.health.score,null);store.commitSuccessfulPoll(partial);assert.equal(open(),true);
  store.commitSuccessfulPoll(await build(alertsOn));assert.equal(open(),true);
  store.commitSuccessfulPoll(await build(alertsOn,raw=>{raw.clusterStateEvidence=state('Online');}));assert.equal(open(),false);
});

test('demo clusters have complete evidence',()=>{
  for(let index=0;index<4;index++)assert.equal(mockSnapshot({...cluster,id:'demo-'+index},alertsOn).health.evidenceComplete,true);
});

test('host build changes are recorded across a node that restarts',async()=>{
  const builds=(buildComparable,buildMismatch)=>build(alertsOff,raw=>{Object.assign(raw.cau,{buildComparable,buildMismatch});});
  for(const state of [[true,false],[false,false],[true,true],[false,false],[true,false]])store.commitSuccessfulPoll(await builds(...state));
  assert.deepEqual(store.db.prepare("SELECT detail FROM operational_events WHERE kind='patch-build' ORDER BY id DESC LIMIT 4").all().map(row=>row.detail).reverse(),
    ['Host builds cannot be compared now.','A host build mismatch is now observed.','Host builds cannot be compared now.','Observed host builds are now consistent.']);
});

test('email and the event history state an unknown score',async()=>{
  store.commitSuccessfulPoll(await build(alertsOff));
  const partial=await build(alertsOn,hostSignal);store.commitSuccessfulPoll(partial);
  store.commitSuccessfulPoll(await build(alertsOff));
  const details=store.db.prepare("SELECT detail FROM operational_events WHERE kind='health-score' ORDER BY id DESC LIMIT 2").all().map(row=>row.detail);
  assert.match(details[0],/^Unknown -> \d+$/);assert.match(details[1],/^\d+ -> Unknown$/);
  const alert=partial.alerts.find(item=>item.category==='collection'),render=(title,snapshot)=>renderAlertEmail({transition:{type:'opened',alert:{...alert,title}},snapshot}).text;
  // Even a number left beside incomplete evidence is not printed.
  assert.match(render(alert.title,{...partial,health:{...partial.health,score:100}}),/Health score: Unknown/);
  assert.match(render(alert.title,partial),/Current context/);
  assert.match(render('Cluster poll failed',partial),/Last successful poll/);
});

test('history draws no line and shows no old value across unknown samples',()=>{
  const lines=values=>[...historySparkline(values.map(value=>({value}))).matchAll(/points="([^"]*)"/g)].map(match=>match[1].split(' ').length);
  assert.deepEqual(lines([100,100,100]),[3]);
  assert.deepEqual(lines([100,90,null,80,70]),[2,2]);
  assert.deepEqual(lines([100,null,null,100]),[2,2]);
  const source=fs.readFileSync(new URL('../public/history-ui.js',import.meta.url),'utf8').replaceAll('export ','').replace(/^import .*$/m,'');
  const overview=new Function(source.slice(0,source.indexOf('function csvHistory('))+';return historyOverview;')();
  const page=overview({series:{healthScore:[{value:100},{value:100},{value:null}],survivableNodeFailures:[{value:2},{value:2},{value:null}]}},String);
  for(const title of ['Health Score','Failure capacity'])assert.match(page,new RegExp(`<span>${title}</span><strong>—</strong>`));
});
