// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {buildClusterTestResult, diagnoseClusterAccess, normalizeSignalResourceKinds, normalizeVmInventoryMetadata} from '../src/collector.mjs';
import {mockClusterIdentity,mockSnapshot} from '../src/mock.mjs';

test('VM count evidence rejects present invalid values without losing legitimate zero/string compatibility',()=>{
 for(const [size,invalid] of [[0,false],[1,true],[0,[]],[0,' '],[0,'bad'],[0,-1],[0,0.5]]) {
  const ids=Array.from({length:size},(_,i)=>`vm-${i}`);
  const metadata={complete:true,expectedCount:size,collectedCount:size,identityVerified:true,expectedIds:ids,observedIds:ids};
  for(const field of ['expectedCount','collectedCount','detailedCount']) {
   const input=field==='detailedCount'?metadata:{...metadata,[field]:invalid};
   const out=normalizeVmInventoryMetadata(input,field==='detailedCount'?invalid:size,ids);
   assert.equal(out.complete,false,`${field}=${JSON.stringify(invalid)}`);
   assert.equal(out.identityVerified,false);
  }
 }
 for(const value of [0,'0',1,'1']) {
  const ids=Number(value)?['vm-0']:[];
  const metadata={complete:true,expectedCount:value,collectedCount:value,identityVerified:true,expectedIds:ids,observedIds:ids};
  assert.equal(normalizeVmInventoryMetadata(metadata,value,ids).complete,true);
  delete metadata.collectedCount;
  assert.equal(normalizeVmInventoryMetadata(metadata,value,ids).complete,true,'missing legacy reported count remains supported');
 }
});

test('VM inventory metadata fails closed when metadata is missing',()=>{
  assert.deepEqual(
    normalizeVmInventoryMetadata(null,3),
    {complete:false,expectedCount:null,collectedCount:3}
  );
});

test('VM inventory metadata fails closed when expected and collected counts disagree',()=>{
  assert.deepEqual(
    normalizeVmInventoryMetadata({complete:true,expectedCount:5,collectedCount:5},3),
    {complete:false,expectedCount:5,collectedCount:3}
  );
});

test('VM inventory metadata accepts a complete matching inventory',()=>{
  assert.deepEqual(
    normalizeVmInventoryMetadata({complete:true,expectedCount:3,collectedCount:3},3),
    {complete:true,expectedCount:3,collectedCount:3}
  );
});

test('VM inventory metadata fails closed when reported collected count contradicts payload',()=>{
  assert.deepEqual(
    normalizeVmInventoryMetadata({complete:true,expectedCount:3,collectedCount:2},3),
    {complete:false,expectedCount:3,collectedCount:3}
  );
});


test('collection signal resource kinds follow discovered inventory without guessing ambiguous names',()=>{
  const signals=normalizeSignalResourceKinds([
    {category:'collection',resource:'NODE01',title:'Host telemetry incomplete'},
    {category:'collection',resource:'CSV01',title:'CSV capacity unavailable'},
    {category:'collection',resource:'APP01',title:'VM detail unavailable'},
    {category:'collection',resource:'HV-CLUSTER',title:'Cluster collection issue'},
    {category:'collection',resource:'SHARED',title:'Ambiguous inventory name'},
    {category:'cluster',resource:'APP01',title:'Cluster group failed'},
    {category:'collection',resource:'SHARED',resourceKind:'host',title:'Explicit host signal'}
  ],{
    clusterName:'HV-CLUSTER',
    nodes:[{name:'NODE01'},{name:'SHARED'}],
    csvs:[{name:'CSV01'}],
    vms:[{name:'APP01'},{name:'SHARED'}]
  });

  assert.deepEqual(signals.map(signal=>signal.resourceKind),[
    'host','csv','vm','cluster','cluster','cluster','host'
  ]);
});


test('cluster permission test preserves failed diagnostics when snapshot collection is unavailable',()=>{
  const diagnostics={
    ok:false,
    cluster:'hv-missing.local',
    identity:'CONTOSO\\svc-hyperwatch$',
    checkedAt:'2026-09-27T17:00:00.000Z',
    checks:[
      {id:'cluster',label:'Failover Cluster state',status:'failed',detail:'Get-Cluster is not available.'},
      {id:'cau',label:'Cluster-Aware Updating',status:'notApplicable',detail:'CAU cmdlets are not installed.'}
    ]
  };
  const result=buildClusterTestResult({
    endpoint:'hv-missing.local',
    diagnostics,
    collectionError:new Error('FailoverClusters module is not installed')
  });
  assert.equal(result.ok,false);
  assert.equal(result.nodes,null);
  assert.equal(result.csvs,null);
  assert.equal(result.vms,null);
  assert.equal(result.registeredVms,null);
  assert.equal(result.vmInventoryComplete,false);
  assert.match(result.collectionError,/FailoverClusters module is not installed/);
  assert.equal(result.collectionAlerts[0].title,'Cluster discovery unavailable');
  assert.deepEqual(result.diagnostics,diagnostics);
});

test('cluster permission test keeps healthy discovery counts when both discovery and diagnostics succeed',()=>{
  const diagnostics={
    ok:true,
    clusterIdentity:'11111111-1111-1111-1111-111111111111',
    clusterCanonicalName:'HV-CLUSTER',
    checks:[{id:'cluster',status:'ok'}]
  };
  const result=buildClusterTestResult({
    endpoint:'hv-good.local',
    diagnostics,
    snapshot:{
      clusterIdentity:'11111111-1111-1111-1111-111111111111',
      clusterCanonicalName:'HV-CLUSTER',
      nodes:[{name:'HV01'}],
      csvs:[{name:'CSV01'}],
      vms:[{name:'APP01'}],
      vmInventory:{complete:true,expectedCount:1},
      alerts:[]
    }
  });
  assert.equal(result.ok,true);
  assert.equal(result.nodes,1);
  assert.equal(result.csvs,1);
  assert.equal(result.vms,1);
  assert.equal(result.registeredVms,1);
  assert.equal(result.vmInventoryComplete,true);
  assert.equal(result.clusterIdentity,'11111111-1111-1111-1111-111111111111');
  assert.equal(result.diagnosticClusterIdentity,'11111111-1111-1111-1111-111111111111');
  assert.equal(result.snapshotClusterIdentity,'11111111-1111-1111-1111-111111111111');
  assert.equal(result.clusterIdentityConsistent,true);
  assert.equal(result.clusterCanonicalName,'HV-CLUSTER');
  assert.equal(result.collectionError,null);
  assert.deepEqual(result.collectionAlerts,[]);
});


test('cluster permission proof fails closed when diagnostics and snapshot see different clusters',()=>{
  const result=buildClusterTestResult({
    endpoint:'hv-flip.local',
    diagnostics:{
      ok:true,
      clusterIdentity:'11111111-1111-1111-1111-111111111111',
      clusterCanonicalName:'CLUSTER-A',
      checks:[{id:'cluster',status:'ok'}]
    },
    snapshot:{
      clusterIdentity:'22222222-2222-2222-2222-222222222222',
      clusterCanonicalName:'CLUSTER-B',
      nodes:[{name:'HV01'}],
      csvs:[],
      vms:[],
      vmInventory:{complete:true,expectedCount:0},
      alerts:[]
    }
  });
  assert.equal(result.ok,false);
  assert.equal(result.clusterIdentity,'');
  assert.equal(result.diagnosticClusterIdentity,'11111111-1111-1111-1111-111111111111');
  assert.equal(result.snapshotClusterIdentity,'22222222-2222-2222-2222-222222222222');
  assert.equal(result.clusterIdentityConsistent,false);
});


test('cluster diagnostics pin follow-up checks to the canonical cluster name',async()=>{
  const source=await readFile(new URL('../collector/Test-HyperWatchClusterAccess.ps1',import.meta.url),'utf8');
  assert.match(source,/\$script:clusterCanonicalName = \[string\]\$clusterObject\.Name/);
  assert.match(source,/Get-ClusterNode -Cluster \$script:clusterCanonicalName/);
  assert.match(source,/Get-ClusterGroup -Cluster \$script:clusterCanonicalName/);
  assert.match(source,/Get-ClusterResource -Cluster \$script:clusterCanonicalName/);
  assert.match(source,/Get-ClusterSharedVolume -Cluster \$script:clusterCanonicalName/);
  assert.match(source,/Get-ClusterSharedVolumeState -Cluster \$script:clusterCanonicalName/);
  assert.match(source,/if \(\$clusterOk -and \$clusterCanonicalName\)[\s\S]{0,220}\$Cluster = \$clusterCanonicalName/);
  assert.match(source,/clusterIdentityContinuity/);
  assert.match(source,/Get-Cluster -Name \$clusterCanonicalName -ErrorAction Stop/);
  assert.match(source,/Failover Cluster identity changed during diagnostics/);
});



test('mock cluster snapshot returns a valid quorum and unified cluster identity',()=>{
  const previous=process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY;
  process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY='11111111-1111-4111-8111-111111111111';
  try{
    const snapshot=mockSnapshot({id:'mock-cluster-id',name:'MOCK-CLUSTER'},{});
    assert.equal(snapshot.targetType,'cluster');
    assert.equal(snapshot.clusterIdentity,'11111111-1111-4111-8111-111111111111');
    assert.equal(snapshot.quorum.type,'NodeAndFileShareMajority');
    assert.equal(snapshot.quorum.resource,'\\\\witness\\quorum');
    assert.equal(snapshot.quorum.healthy,true);
  }finally{
    if(previous==null) delete process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY;
    else process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY=previous;
  }
});


test('mock permission diagnostics mirror node identity and remote host-state collection surfaces',async()=>{
  const previous=process.env.HYPERWATCH_COLLECTOR_MODE;
  process.env.HYPERWATCH_COLLECTOR_MODE='mock';
  try{
    const diagnostics=await diagnoseClusterAccess('hv-mock.local');
    assert.equal(diagnostics.ok,true);
    assert.equal(diagnostics.clusterIdentity,mockClusterIdentity('hv-mock.local'));
    const ids=diagnostics.checks.map(check=>check.id);
    assert.ok(ids.includes('nodeIdentity'));
    assert.equal(
      diagnostics.checks.find(check=>check.id==='nodeIdentity')?.label,
      'Cluster node AD identities'
    );
    assert.ok(ids.includes('remoteHostState'));
    assert.equal(
      diagnostics.checks.find(check=>check.id==='remoteHostState')?.label,
      'Remote host build / reboot state'
    );
  }finally{
    if(previous==null) delete process.env.HYPERWATCH_COLLECTOR_MODE;
    else process.env.HYPERWATCH_COLLECTOR_MODE=previous;
  }
});


test('cluster collector source remains single-copy after stable identity instrumentation',async()=>{
  const source=await readFile(new URL('../collector/Get-HyperWatchSnapshot.ps1',import.meta.url),'utf8');
  assert.equal((source.match(/\$nodes = foreach/g)||[]).length,1);
  assert.equal((source.match(/ConvertTo-Json -Depth 10 -Compress/g)||[]).length,1);
  assert.equal((source.match(/stableIdentity = \$stableIdentity/g)||[]).length,1);
  assert.match(source,/Win32_ComputerSystemProduct/);
  assert.match(source,/\$clusterObject = Get-Cluster -Name \$Cluster -ErrorAction Stop/);
  assert.match(source,/\$clusterIdentity = \(\[guid\]\$clusterObject\.Id\)\.ToString\('D'\)\.ToLowerInvariant\(\)/);
  assert.match(source,/\$Cluster = \$clusterCanonicalName/);
  assert.match(source,/\$clusterReproof = Get-Cluster -Name \$clusterCanonicalName -ErrorAction Stop/);
  assert.match(source,/\$clusterIdentityReproof = \(\[guid\]\$clusterReproof\.Id\)\.ToString\('D'\)\.ToLowerInvariant\(\)/);
  assert.match(source,/Failover Cluster identity changed during snapshot collection/);
  assert.match(source,/clusterIdentity = \$clusterIdentity/);
  assert.ok(source.trimEnd().endsWith('} | ConvertTo-Json -Depth 10 -Compress'));
});
