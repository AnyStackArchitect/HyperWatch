// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {evaluateStandalone} from '../src/health.mjs';
import {buildStandaloneTestResult, buildClusterTestResult, collectStandalone, normalizeStandaloneRaw} from '../src/collector.mjs';
import {usableSnapshot} from '../src/snapshot-validation.mjs';
import {defaultThresholdPolicy,normalizeThresholdPolicy} from '../src/thresholds.mjs';
import {clusterToStandaloneIdentityProven, standaloneToClusterIdentityProven} from '../src/target-transition.mjs';

const target={id:'s1',name:'HV01',endpoint:'hv01.contoso.local',targetType:'standalone',stableIdentity:'host-1',configurationRevision:'r1'};
const routesSource=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');

test('standalone collectors require canonical nonzero firmware UUIDs',()=>{
  const snapshot=fs.readFileSync(new URL('../collector/Get-HyperWatchStandaloneSnapshot.Remote.ps1',import.meta.url),'utf8');
  const diagnostic=fs.readFileSync(new URL('../collector/Test-HyperWatchStandaloneAccess.Remote.ps1',import.meta.url),'utf8');
  const snapshotWrapper=fs.readFileSync(new URL('../collector/Get-HyperWatchStandaloneSnapshot.ps1',import.meta.url),'utf8');
  const diagnosticWrapper=fs.readFileSync(new URL('../collector/Test-HyperWatchStandaloneAccess.ps1',import.meta.url),'utf8');
  assert.match(snapshot,/\[guid\]::TryParseExact\(\$uuid,'D',\[ref\]\$parsed\)/);
  assert.match(snapshot,/\$parsed-ne\[guid\]::Empty/);
  assert.match(snapshot,/\$parsed\.ToString\('D'\)\.ToLowerInvariant\(\)/);
  assert.match(snapshot,/Host stable identity invalid/);
  assert.equal((snapshot.match(/\$stableIdentity=\$null/g)||[]).length,1,'standalone snapshot body must not be duplicated');
  assert.match(diagnostic,/\[guid\]::TryParseExact\(\$uuid,'D',\[ref\]\$parsed\)/);
  assert.match(diagnostic,/\$parsed-eq\[guid\]::Empty/);
  assert.match(diagnostic,/\$parsed\.ToString\('D'\)\.ToLowerInvariant\(\)/);
  assert.match(diagnostic,/Stable host UUID is unavailable or malformed/);
  assert.equal((diagnostic.match(/\$null=Run-Check 'hyperv'/g)||[]).length,1,'standalone diagnostic body must not be duplicated');
  assert.equal((snapshotWrapper.match(/Get-HyperWatchStandaloneSnapshot\.Remote\.ps1/g)||[]).length,1,'snapshot wrapper must invoke exactly one remote payload');
  assert.equal((diagnosticWrapper.match(/Test-HyperWatchStandaloneAccess\.Remote\.ps1/g)||[]).length,1,'diagnostic wrapper must invoke exactly one remote payload');
});

test('standalone health does not create quorum CSV CAU or N+ penalties',()=>{
  const out=evaluateStandalone({
    targetId:'s1',targetName:'HV01',
    nodes:[{name:'HV01',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50,pendingReboot:false}],
    vms:[],signals:[],thresholdPolicy:defaultThresholdPolicy()
  });
  assert.equal(out.health.model,'standalone');
  assert.equal(out.health.score,100);
  assert.equal(out.health.resiliency,null);
  assert.equal(out.alerts.some(a=>/quorum|CSV|CAU|N\+/i.test(a.title+' '+a.message)),false);
});

test('standalone unknown telemetry remains explicit and is not scored healthy',()=>{
  const out=evaluateStandalone({
    targetId:'s1',targetName:'HV01',
    nodes:[{name:'HV01',state:'Up',cpuPercent:null,memoryTotalBytes:null,memoryFreeBytes:null,pendingReboot:null}],
    vms:[{id:'vm1',name:'APP01',checkpointStatusKnown:false,storageStatusKnown:false}],
    signals:[],thresholdPolicy:defaultThresholdPolicy()
  });
  assert.equal(out.health.evidenceComplete,false);
  assert.equal(out.health.score,null);
  assert.ok(out.alerts.some(a=>a.title==='Host CPU telemetry unknown'));
  assert.ok(out.alerts.some(a=>a.title==='Host memory telemetry unknown'));
  assert.ok(out.alerts.some(a=>a.title==='Pending reboot state unknown'));
  assert.ok(out.alerts.some(a=>a.title==='VM checkpoint telemetry unknown'));
  assert.ok(out.alerts.some(a=>a.title==='VM storage telemetry unknown'));
});

test('collection alert suppression cannot convert missing standalone evidence into healthy state',()=>{
  const thresholdPolicy=normalizeThresholdPolicy({families:{clusters:{s1:{collection:false}}}});
  const partial=evaluateStandalone({
    targetId:'s1',targetName:'HV01',thresholdPolicy,
    nodes:[{name:'HV01',state:'Up',cpuPercent:null,memoryTotalBytes:100,memoryFreeBytes:50,pendingReboot:false}],
    vms:[],signals:[{severity:'warning',category:' COLLECTION ',resource:'HV01',title:'Host network telemetry unavailable',message:'counter failed'}]
  });
  assert.equal(partial.alerts.some(alert=>alert.category==='collection'),false);
  assert.equal(partial.health.evidenceComplete,false);
  assert.equal(partial.health.score,null);

  const complete=evaluateStandalone({
    targetId:'s1',targetName:'HV01',thresholdPolicy,
    nodes:[{name:'HV01',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50,pendingReboot:false}],
    vms:[],signals:[]
  });
  assert.equal(complete.health.evidenceComplete,true);
  assert.equal(complete.health.score,100);
});

test('standalone mutations require the full diagnostics plus collection proof before commit',()=>{
  assert.match(routesSource,/proof=authentication\.authenticationMode==='stored'[\s\S]{0,220}\? await testStoredTarget\([\s\S]{0,180}: await testTarget\('standalone',endpoint\)/);
  assert.match(routesSource,/Standalone Hyper-V host must pass diagnostics, collection, and stable-identity consistency before it can be added/);
  assert.match(routesSource,/proof=await testTarget\('standalone',next\.endpoint\)/);
  assert.match(routesSource,/Standalone endpoint change must pass diagnostics, collection, and match the environment stable identity/);
  assert.match(routesSource,/existing\.targetType==='cluster' && targetType==='standalone'[\s\S]*?\[clusterProof,standaloneProof\]=await Promise\.all\(\[[\s\S]*?testCluster\(existing\.endpoint\)[\s\S]*?testTarget\('standalone',endpoint\)/);
  assert.doesNotMatch(routesSource,/existing\.targetType==='cluster' && targetType==='standalone'[\s\S]{0,220}diagnoseStandaloneAccess\(endpoint\)/);
});

test('slow standalone mutations re-read target state before committing',()=>{
  assert.match(routesSource,/const currentAfterProof=getCluster\(existing\.id\)/);
  assert.match(routesSource,/Hyper-V environment identity changed while standalone validation was in progress/);
  assert.match(routesSource,/const currentNext=normalizeClusterConnection\(body,currentAfterProof\)/);
  assert.match(routesSource,/Hyper-V environment identity changed while transition validation was in progress/);
  assert.match(routesSource,/normalizeClusterConnection\(\{\.\.\.currentAfterProof,\.\.\.body,endpoint\},currentAfterProof\)/);
});

test('Step 2 shared target APIs do not report standalone environments as clusters',()=>{
  assert.match(routesSource,/normalizeClusterConnection[\s\S]{0,260}Valid Hyper-V endpoint required/);
  assert.doesNotMatch(routesSource,/normalizeClusterConnection[\s\S]{0,260}Valid cluster endpoint required/);
  assert.match(routesSource,/url\.pathname === '\/api\/history'[\s\S]{0,260}Hyper-V environment not found/);
  assert.match(routesSource,/url\.pathname === '\/api\/timeline'[\s\S]{0,260}Hyper-V environment not found/);
  assert.match(routesSource,/url\.pathname === '\/api\/alerts\/history'[\s\S]{0,900}if \(clusterId && !getCluster\(clusterId\)\) throw new HttpError\(404, 'Hyper-V environment not found'\)/);
  assert.match(routesSource,/Maintenance environment not found/);
  assert.match(routesSource,/Current environment inventory is required before new resource maintenance can be configured/);
  assert.match(routesSource,/resource not found in current environment inventory/);
  assert.match(routesSource,/rdpTargetMatch[\s\S]{0,500}Hyper-V environment not found[\s\S]{0,250}VM not found in current environment inventory/);
  assert.match(routesSource,/rdpLaunchMatch[\s\S]{0,500}Hyper-V environment not found[\s\S]{0,250}VM not found in current environment inventory/);
});

test('Step 2 standalone-only SMTP preview selects a standalone sample',()=>{
  assert.match(routesSource,/\/api\/settings\/smtp\/preview[\s\S]{0,900}monitoringCapabilities\(\)/);
  assert.match(routesSource,/installedCapabilities\.includes\('standalone'\) && !installedCapabilities\.includes\('cluster'\)/);
  assert.match(routesSource,/sampleAlert\(previewTargetType\)/);
});

test('Step 2 standalone-only styled SMTP test uses standalone environment semantics',()=>{
  assert.match(routesSource,/\/api\/settings\/smtp\/test[\s\S]{0,1000}const testTargetType=installedCapabilities\.includes\('standalone'\) && !installedCapabilities\.includes\('cluster'\)/);
  assert.match(routesSource,/clusterName: 'HyperWatch',[\s\S]{0,120}targetType:testTargetType/);
});

test('identity-bound standalone mutations are serialized across slow proofs',()=>{
  assert.match(routesSource,/if \(identityCollectionBlocked\(\) \|\| collectionOperationsInFlight > 0\) \{/);
  assert.match(routesSource,/collectionOperationsInFlight\+\+/);
  assert.match(routesSource,/collectionOperationsInFlight--/);
});

test('committed target transitions do not report mutation failure when only the immediate poll fails',()=>{
  assert.match(routesSource,/The transition itself is already committed/);
  assert.match(routesSource,/post-commit poll failure[\s\S]{0,180}must not turn a successful[\s\S]{0,80}mutation into a misleading 5xx response/);
  assert.doesNotMatch(routesSource,/Environment transition was committed but the first poll failed/);
});

test('standalone test result fails closed on collection warning, missing diagnostic success, or identity mismatch',()=>{
  const diagnostics={ok:true,stableIdentity:'host-guid',checks:[]};
  const missing=buildStandaloneTestResult({endpoint:'hv01',snapshot:null,diagnostics,collectionError:new Error('offline')});
  assert.equal(missing.ok,false);
  assert.equal(missing.stableIdentity,'host-guid');
  const partial=buildStandaloneTestResult({
    endpoint:'hv01',diagnostics,
    snapshot:{nodes:[{}],vms:[],vmInventory:{complete:true,expectedCount:0},stableIdentity:'host-guid',alerts:[{category:'collection',severity:'warning',title:'Unknown',resource:'HV01'}]}
  });
  assert.equal(partial.ok,false);

  const cleanSnapshot={nodes:[{}],vms:[],vmInventory:{complete:true,expectedCount:0},stableIdentity:'host-guid',alerts:[]};
  assert.equal(buildStandaloneTestResult({endpoint:'hv01',snapshot:cleanSnapshot,diagnostics:{stableIdentity:'host-guid',checks:[]}}).ok,false);
  assert.equal(buildStandaloneTestResult({endpoint:'hv01',snapshot:cleanSnapshot,diagnostics:{ok:true,stableIdentity:'other-host',checks:[]}}).ok,false);
  assert.equal(buildStandaloneTestResult({endpoint:'hv01',snapshot:cleanSnapshot,diagnostics}).ok,true);
});

test('mock standalone collector returns standalone semantics without cluster-only payloads',async()=>{
  const old=process.env.HYPERWATCH_COLLECTOR_MODE;
  process.env.HYPERWATCH_COLLECTOR_MODE='mock';
  try {
    const snapshot=await collectStandalone(target,defaultThresholdPolicy());
    assert.equal(snapshot.targetType,'standalone');
    assert.equal(snapshot.clusterId,target.id);
    assert.deepEqual(snapshot.csvs,[]);
    assert.equal(Object.hasOwn(snapshot,'quorum'),false);
    assert.equal(Object.hasOwn(snapshot,'cau'),false);
    assert.equal(Object.hasOwn(snapshot,'capacity'),false);
    assert.equal(snapshot.health.model,'standalone');
    assert.ok(snapshot.stableIdentity);
  } finally {
    if(old==null)delete process.env.HYPERWATCH_COLLECTOR_MODE; else process.env.HYPERWATCH_COLLECTOR_MODE=old;
  }
});


test('cluster to standalone transition proves the selected host is a current cluster member',()=>{
  const clusterProof={ok:true,hostStableIdentities:['11111111-2222-3333-4444-555555555555','aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee']};
  assert.equal(clusterToStandaloneIdentityProven(clusterProof,{ok:true,stableIdentity:'AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'}),true);
  assert.equal(clusterToStandaloneIdentityProven(clusterProof,{ok:true,stableIdentity:'ffffffff-1111-2222-3333-444444444444'}),false);
  assert.equal(clusterToStandaloneIdentityProven({...clusterProof,ok:false},{ok:true,stableIdentity:'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'}),false);
  assert.equal(clusterToStandaloneIdentityProven(clusterProof,{ok:false,stableIdentity:'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'}),false);
  assert.match(routesSource,/existing\.targetType==='standalone' && !anchor/);
  assert.doesNotMatch(routesSource,/if \(!anchor\) throw new HttpError\(409,'Environment transition cannot be proven/);
  assert.match(routesSource,/testCluster\(existing\.endpoint\)/);
  assert.match(routesSource,/testTarget\('standalone',endpoint\)/);
  assert.match(routesSource,/transitionStableIdentity=String\(standaloneProof\.stableIdentity \|\| ''\)\.trim\(\)/);
  assert.match(routesSource,/Cluster endpoint changed while transition membership validation was in progress/);
});

test('standalone to cluster transition still requires the original host UUID in cluster membership',()=>{
  const proof={ok:true,hostStableIdentities:['host-a','host-b']};
  assert.equal(standaloneToClusterIdentityProven('HOST-B',proof),true);
  assert.equal(standaloneToClusterIdentityProven('host-c',proof),false);
});

test('cluster access proof exposes stable member identities for safe standalone transition',()=>{
  const clusterIdentity='11111111-1111-4111-8111-111111111111';
  const result=buildClusterTestResult({
    endpoint:'hvcluster.test.local',
    diagnostics:{ok:true,clusterIdentity,checks:[]},
    snapshot:{
      clusterIdentity,
      nodes:[
        {name:'hv01',stableIdentity:'11111111-2222-3333-4444-555555555555'},
        {name:'hv02',stableIdentity:null}
      ],
      csvs:[],vms:[],alerts:[],vmInventory:{complete:true,expectedCount:0}
    }
  });
  assert.equal(result.ok,true);
  assert.deepEqual(result.hostStableIdentities,['11111111-2222-3333-4444-555555555555']);

  const missingDiagnosticSuccess=buildClusterTestResult({
    endpoint:'hvcluster.test.local',
    diagnostics:{clusterIdentity,checks:[]},
    snapshot:{
      clusterIdentity,
      nodes:[{name:'hv01',stableIdentity:'11111111-2222-3333-4444-555555555555'}],
      csvs:[],vms:[],alerts:[],vmInventory:{complete:true,expectedCount:0}
    }
  });
  assert.equal(missingDiagnosticSuccess.ok,false);
});

const hostAnswer=()=>({
  stableIdentity:'11111111-2222-3333-4444-555555555555',
  nodes:[{name:'HV01',state:'Up',cpuPercent:12.5,memoryTotalBytes:100,memoryFreeBytes:60,networkBytesPerSec:0,uptimeSeconds:50,logicalProcessorCount:8,vmCount:1,pendingReboot:false}],
  vms:[{id:'vm-1',name:'APP',host:'HV01',state:'Running',cpuPercent:0,memoryAssignedBytes:10,memoryStartupBytes:10,memoryDemandBytes:0,uptimeSeconds:40,
    checkpointCount:0,checkpointStatusKnown:true,oldestCheckpointAgeDays:null,vhdBytes:0,storageStatusKnown:true,guestNetworkStatusKnown:true,ipAddresses:[]}],
  storage:[{vmId:'vm-1',vmName:'APP',path:'D:\\APP.vhdx',fileSizeBytes:0,sizeBytes:30,capacityKnown:true}],
  signals:[],
  vmInventory:{complete:true,expectedCount:1,collectedCount:1,identityVerified:true,expectedIds:['vm-1'],observedIds:['vm-1']}
});
const received=answer=>normalizeStandaloneRaw(JSON.parse(JSON.stringify(answer)),target,defaultThresholdPolicy(),'powershell');

test('a standalone host answer with valid numbers is stored as it came',()=>{
  const plain=received(hostAnswer());
  for(const key of ['nodes','vms','storage'])assert.deepEqual(plain[key],hostAnswer()[key],key);
  assert.deepEqual(plain.alerts,[]);
  assert.equal(plain.health.score,100);

  // Unavailable values stay unavailable without a new alert. A checkpoint can be younger than the clock.
  const partial=hostAnswer();
  Object.assign(partial.nodes[0],{logicalProcessorCount:null,uptimeSeconds:null});
  Object.assign(partial.vms[0],{memoryDemandBytes:null,checkpointCount:2,oldestCheckpointAgeDays:-0.01});
  const stored=received(partial);
  for(const key of ['nodes','vms','storage'])assert.deepEqual(stored[key],partial[key],key);
  assert.deepEqual(stored.alerts,[]);
  assert.equal(stored.health.score,100);
});

test('a number of a standalone host that cannot be right becomes unknown, never healthy',()=>{
  const markup='<img src=x>',wrong=[markup,'5','',true,{},[1],-1];
  const cases=[
    ['nodes','cpuPercent',wrong,'Host CPU telemetry unknown'],
    ['nodes','memoryTotalBytes',wrong,'Host memory telemetry unknown'],
    ['nodes','memoryFreeBytes',wrong,'Host memory telemetry unknown'],
    ['nodes','networkBytesPerSec',wrong,'Host network telemetry unavailable'],
    ['nodes','uptimeSeconds',wrong,null],
    ['nodes','logicalProcessorCount',[...wrong,1.5],null],
    ['nodes','vmCount',[...wrong,1.5],null],
    ['vms','cpuPercent',wrong,null],
    ['vms','memoryAssignedBytes',wrong,null],
    ['vms','memoryStartupBytes',wrong,null],
    ['vms','memoryDemandBytes',wrong,null],
    ['vms','uptimeSeconds',wrong,null],
    ['vms','checkpointCount',[...wrong,1.5],'VM checkpoint telemetry unknown'],
    ['vms','oldestCheckpointAgeDays',wrong.slice(0,-1),'VM checkpoint telemetry unknown'],
    ['vms','vhdBytes',wrong,'VM storage telemetry unknown'],
    ['storage','fileSizeBytes',wrong,'VM storage telemetry unknown'],
    ['storage','sizeBytes',wrong,'VM storage telemetry unknown']
  ];
  for(const [list,field,values,title] of cases)for(const value of values){
    const answer=hostAnswer(),label=list+'.'+field+' '+JSON.stringify(value);
    answer[list][0][field]=value;
    const snapshot=received(answer);
    assert.equal(snapshot[list][0][field],null,label);
    assert.equal(usableSnapshot(snapshot),true,label);
    assert.deepEqual(snapshot.alerts.map(alert=>[alert.title,alert.category]),title?[[title,'collection']]:[],label);
    // Without a title the value is only shown, as unknown, and never was a part of the health score.
    assert.equal(snapshot.health.score,title?null:100,label);
    assert.doesNotMatch(JSON.stringify(snapshot),/<img/,label);
  }
  // Turning the collection alerts off does not make the answer look healthy.
  const quiet=hostAnswer();quiet.vms[0].checkpointCount=markup;
  const policy=normalizeThresholdPolicy({families:{clusters:{[target.id]:{collection:false}}}});
  const snapshot=normalizeStandaloneRaw(quiet,target,policy,'powershell');
  assert.deepEqual(snapshot.alerts,[]);
  assert.equal(snapshot.health.score,null);
});
