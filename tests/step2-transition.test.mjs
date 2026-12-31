// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import {clusterEndpointIdentityProven, clusterToStandaloneIdentityProven, standaloneToClusterIdentityProven} from '../src/target-transition.mjs';

test('standalone to cluster transition requires the existing stable host identity among proven members',()=>{
  assert.equal(standaloneToClusterIdentityProven('HOST-ABC',{ok:true,hostStableIdentities:['host-xyz','host-abc']}),true);
  assert.equal(standaloneToClusterIdentityProven('HOST-ABC',{ok:true,hostStableIdentities:['host-xyz']}),false);
  assert.equal(standaloneToClusterIdentityProven('HOST-ABC',{ok:false,hostStableIdentities:['host-abc']}),false);
  assert.equal(standaloneToClusterIdentityProven('',{ok:true,hostStableIdentities:['host-abc']}),false);
});

test('cluster to standalone transition requires a fully proven current cluster member',()=>{
  const clusterProof={ok:true,hostStableIdentities:['host-xyz','host-abc']};
  assert.equal(clusterToStandaloneIdentityProven(clusterProof,{ok:true,stableIdentity:'HOST-ABC'}),true);
  assert.equal(clusterToStandaloneIdentityProven(clusterProof,{ok:true,stableIdentity:'host-other'}),false);
  assert.equal(clusterToStandaloneIdentityProven({...clusterProof,ok:false},{ok:true,stableIdentity:'host-abc'}),false);
  assert.equal(clusterToStandaloneIdentityProven(clusterProof,{ok:false,stableIdentity:'host-abc'}),false);
  assert.equal(clusterToStandaloneIdentityProven({ok:true,hostStableIdentities:[]},{ok:true,stableIdentity:'host-abc'}),false);
});

test('standalone route mutations require full diagnostics plus collection proof',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(routes,/proof=authentication\.authenticationMode==='stored'[\s\S]{0,220}\? await testStoredTarget\([\s\S]{0,180}: await testTarget\('standalone',endpoint\)/);
  assert.match(routes,/proof=await testTarget\('standalone',next\.endpoint\)/);
  assert.match(routes,/\[clusterProof,standaloneProof\]=await Promise\.all\(\[[\s\S]*?testCluster\(existing\.endpoint\)[\s\S]*?testTarget\('standalone',endpoint\)/);
  assert.match(routes,/requirePersistedClusterIdentity\([\s\S]{0,220}existing\.id,[\s\S]{0,120}clusterProof/);
  assert.match(routes,/configured cluster endpoint no longer matches the last proven failover-cluster identity/);
  assert.match(routes,/proof\.ok !== true \|\| !proof\.stableIdentity/);
  assert.match(routes,/getTargetByStableIdentity\(stableIdentity\)/);
  assert.match(routes,/standalone Hyper-V host is already configured under another endpoint/);
});

test('durable cluster identity guard rejects any conflicting observed cluster proof surface',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(routes,/const getDurableClusterIdentity = id =>/);
  assert.match(routes,/target\?\.targetType==='cluster'[\s\S]{0,180}String\(target\.stableIdentity \|\| ''\)/);
  assert.match(routes,/getPersistedClusterProof\(id\)\?\.clusterIdentity/);
  assert.match(routes,/const requirePersistedClusterIdentity = \(id, proof, message\) =>/);
  assert.match(routes,/const durableIdentity=getDurableClusterIdentity\(id\)/);
  assert.match(routes,/proof\?\.diagnosticClusterIdentity/);
  assert.match(routes,/proof\?\.snapshotClusterIdentity/);
  assert.match(routes,/observedClusterIdentities\.some\(value=>value!==durableIdentity\)/);
  assert.match(routes,/throw new HttpError\(409, message\)/);
  assert.match(routes,/const clusterDiagnosticsMayPersist = \(id, proof\) =>/);
  assert.match(routes,/proof\?\.diagnosticClusterIdentity \|\| proof\?\.diagnostics\?\.clusterIdentity/);
  assert.match(routes,/if \(!durableIdentity\) \{[\s\S]{0,360}proof\?\.clusterIdentityConsistent === true[\s\S]{0,260}diagnosticClusterIdentity===String\(proof\?\.clusterIdentity \|\| ''\)/);
  assert.match(routes,/diagnosticClusterIdentity===durableIdentity/);
});


test('cluster endpoint edits prefer exact failover-cluster identity and use persisted proof before old endpoint',()=>{
  const current={ok:true,clusterIdentity:'11111111-1111-1111-1111-111111111111',hostStableIdentities:['host-a']};
  assert.equal(clusterEndpointIdentityProven(current,{ok:true,clusterIdentity:'11111111-1111-1111-1111-111111111111',hostStableIdentities:['host-z']}),true);
  assert.equal(clusterEndpointIdentityProven(current,{ok:true,clusterIdentity:'22222222-2222-2222-2222-222222222222',hostStableIdentities:['host-a']}),false);
  assert.equal(clusterEndpointIdentityProven({...current,ok:false},{ok:true,clusterIdentity:current.clusterIdentity}),false);

  const missingGuid={ok:true,hostStableIdentities:['host-a','host-b']};
  assert.equal(clusterEndpointIdentityProven(missingGuid,{ok:true,hostStableIdentities:['HOST-B','host-c']}),false);
  assert.equal(clusterEndpointIdentityProven(current,{ok:true,clusterIdentity:'',hostStableIdentities:['host-a']}),false);

  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(routes,/const clusterProofFromSnapshot = snapshot =>/);
  assert.match(routes,/const clusterIdentity=String\(snapshot\.clusterIdentity \|\| ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(routes,/const getPersistedClusterProof = id => \{[\s\S]*?try \{ return clusterProofFromSnapshot\(getLatestSnapshot\(id\)\); \}[\s\S]*?catch \{ return null; \}/);
  assert.match(routes,/let currentProof=getPersistedClusterProof\(existing\.id\),candidateProof/);
  assert.match(routes,/candidateProof=await testCluster\(next\.endpoint\)/);
  assert.match(routes,/if \(!currentProof\) currentProof=await testCluster\(existing\.endpoint\)/);
  assert.match(routes,/clusterEndpointIdentityProven\(currentProof,candidateProof\)/);
  assert.match(routes,/Cluster endpoint change refused: the current and candidate endpoints were not proven to represent the same cluster membership/);
  assert.match(routes,/Cluster environment changed while endpoint validation was in progress/);
  assert.match(routes,/const currentDurableIdentity=String\(currentAfterProof\.stableIdentity \|\| ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(routes,/const provenClusterIdentity=String\(candidateProof\?\.clusterIdentity \|\| ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(routes,/Cluster identity changed while endpoint validation was in progress/);
});

test('cluster collectors emit a durable failover-cluster identity',()=>{
  const snapshotScript=fs.readFileSync(new URL('../collector/Get-HyperWatchSnapshot.ps1',import.meta.url),'utf8');
  const diagnosticScript=fs.readFileSync(new URL('../collector/Test-HyperWatchClusterAccess.ps1',import.meta.url),'utf8');
  const collector=fs.readFileSync(new URL('../src/collector.mjs',import.meta.url),'utf8');
  const mock=fs.readFileSync(new URL('../src/mock.mjs',import.meta.url),'utf8');
  assert.match(snapshotScript,/\$clusterObject = Get-Cluster -Name \$Cluster -ErrorAction Stop/);
  assert.match(snapshotScript,/\$clusterIdentity = \(\[guid\]\$clusterObject\.Id\)\.ToString\('D'\)\.ToLowerInvariant\(\)/);
  assert.match(snapshotScript,/clusterIdentity = \$clusterIdentity/);
  assert.equal((snapshotScript.match(/\$clusterReproof = Get-Cluster -Name \$clusterCanonicalName -ErrorAction Stop/g)||[]).length,1,'snapshot collector must perform exactly one final cluster-identity reproof');
  assert.match(diagnosticScript,/\$script:clusterIdentity = \(\[guid\]\$clusterObject\.Id\)\.ToString\('D'\)\.ToLowerInvariant\(\)/);
  assert.match(diagnosticScript,/clusterIdentity = \$clusterIdentity/);
  assert.match(collector,/const diagnosticClusterIdentity=String\(diagnostics\?\.clusterIdentity \|\| ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(collector,/const snapshotClusterIdentity=String\(snapshot\?\.clusterIdentity \|\| ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(collector,/clusterIdentity:clusterIdentityConsistent \? diagnosticClusterIdentity : ''/);
  assert.match(collector,/diagnosticClusterIdentity,/);
  assert.match(collector,/snapshotClusterIdentity,/);
  assert.match(collector,/targetType:'cluster'/);
  assert.match(mock,/targetType:'cluster',clusterIdentity(?:,|:)/);
});


test('legacy cluster endpoint edits cannot bypass durable Step 2 identity proof',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(routes,/if \(clusterMatch && req\.method === 'PUT'\) \{[\s\S]*?if \(endpointChanged\) \{[\s\S]*?withIdentityBoundCollectionOperation/);
  assert.match(routes,/if \(clusterMatch && req\.method === 'PUT'\) \{[\s\S]*?let currentProof=getPersistedClusterProof\(existing\.id\),candidateProof[\s\S]*?candidateProof=await testCluster\(next\.endpoint\)[\s\S]*?if \(!currentProof\) currentProof=await testCluster\(existing\.endpoint\)/);
  assert.match(routes,/requirePersistedClusterIdentity\([\s\S]{0,160}existing\.id,[\s\S]{0,120}currentProof/);
  assert.match(routes,/requirePersistedClusterIdentity\([\s\S]{0,160}existing\.id,[\s\S]{0,120}candidateProof/);
  assert.match(routes,/current endpoint no longer matches the durable failover-cluster identity/);
  assert.match(routes,/candidate endpoint does not match the durable failover-cluster identity/);
  assert.match(routes,/if \(clusterMatch && req\.method === 'PUT'\) \{[\s\S]*?clusterEndpointIdentityProven\(currentProof,candidateProof\)/);
  assert.match(routes,/Cluster endpoint changed while endpoint validation was in progress/);
  assert.match(routes,/const currentDurableIdentity=String\(currentAfterProof\.stableIdentity \|\| ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(routes,/const provenClusterIdentity=String\(candidateProof\?\.clusterIdentity \|\| ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(routes,/Cluster identity changed while endpoint validation was in progress/);
  assert.match(routes,/const committedStableIdentity=currentDurableIdentity \|\| provenClusterIdentity/);
  assert.match(routes,/const identityDuplicate=getClusterByPersistedIdentity\(committedStableIdentity\)/);
  assert.match(routes,/updateClusterConfiguration\(existing\.id,\{\.\.\.currentNext,targetType:'cluster',stableIdentity:committedStableIdentity\}\)/);
  assert.match(routes,/mapTargetUniquenessConflict\(error,\{endpoint:currentNext\.endpoint,stableIdentity:committedStableIdentity,currentId:existing\.id\}\)/);
  assert.match(routes,/const currentDuplicate=getClusterByEndpoint\(currentNext\.endpoint\)/);
});


test('target uniqueness races map database winners to 409 conflicts',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(routes,/const mapTargetUniquenessConflict = \(error,\{endpoint='',stableIdentity='',currentId='' \}=\{\}\) =>/);
  assert.match(routes,/getTargetByEndpoint\(endpoint\)/);
  assert.match(routes,/getTargetByStableIdentity\(stableIdentity\)/);
  assert.match(routes,/return new HttpError\(409,'That Hyper-V endpoint is already configured'\)/);
  assert.match(routes,/return new HttpError\(409,'That Hyper-V environment stable identity is already configured under another endpoint\.'\)/);
  assert.match(routes,/catch\(error\)\{ throw mapTargetUniquenessConflict\(error,\{endpoint,stableIdentity\}\); \}/);
  assert.match(routes,/catch\(error\)\{ throw mapTargetUniquenessConflict\(error,\{endpoint:next\.endpoint,stableIdentity,currentId:existing\.id\}\); \}/);
  assert.match(routes,/catch\(error\)\{ throw mapTargetUniquenessConflict\(error,\{endpoint:next\.endpoint,stableIdentity:transitionStableIdentity,currentId:existing\.id\}\); \}/);
});

test('identity-bound target validation holds its lease through full proof and configuration commit',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(routes,/const withIdentityBoundCollectionOperation = async \(message, action\) =>/);
  assert.match(routes,/identityCollectionBlocked\(\) \|\| collectionOperationsInFlight > 0/);
  assert.match(routes,/Standalone Hyper-V validation cannot start[\s\S]*?testTarget\('standalone',endpoint\)[\s\S]*?insertTarget\(target\)[\s\S]*?pollOne\(target\)/);
  assert.match(routes,/testTarget\('standalone',next\.endpoint\)[\s\S]*?currentAfterProof=getCluster\(existing\.id\)[\s\S]*?updateTargetConfiguration\(existing\.id/);
  assert.match(routes,/Environment transition validation cannot start[\s\S]*?currentAfterProof=getCluster\(existing\.id\)[\s\S]*?updateTargetConfiguration\(existing\.id/);
});

test('cluster transition proof remains in scope for post-proof durable identity revalidation',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  const start=routes.indexOf("const targetTransition=url.pathname.match");
  const end=routes.indexOf("const targetRefresh=url.pathname.match",start);
  assert.ok(start>=0 && end>start,'target transition route must be present');
  const block=routes.slice(start,end);
  const outerDeclaration=block.indexOf('let clusterProof=null');
  const branch=block.indexOf("existing.targetType==='cluster' && targetType==='standalone'");
  const assignment=block.indexOf('[clusterProof,standaloneProof]=await Promise.all',branch);
  const revalidation=block.indexOf("clusterProof?.clusterIdentity",assignment);
  assert.ok(outerDeclaration>=0 && outerDeclaration<branch && assignment>branch && revalidation>assignment,
    'cluster proof must be declared in the transition callback scope before branch assignment and later revalidation');
  assert.doesNotMatch(block,/existing\.targetType==='cluster' && targetType==='standalone'[\s\S]{0,100}let clusterProof/);
});


test('endpoint identity proofs refuse to overwrite concurrent configuration edits',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');

  const standaloneStart=routes.indexOf("if (existing.targetType==='standalone' && endpointChanged)");
  const modernClusterStart=routes.indexOf("if (existing.targetType==='cluster' && endpointChanged)",standaloneStart);
  const deleteStart=routes.indexOf("if (targetMatch && req.method === 'DELETE')",modernClusterStart);
  assert.ok(standaloneStart>=0 && modernClusterStart>standaloneStart && deleteStart>modernClusterStart);
  const standaloneBlock=routes.slice(standaloneStart,modernClusterStart);
  const modernClusterBlock=routes.slice(modernClusterStart,deleteStart);
  assert.match(standaloneBlock,/currentAfterProof\.configurationRevision!==existing\.configurationRevision[\s\S]{0,180}configuration changed while standalone validation was in progress/);
  assert.match(modernClusterBlock,/currentAfterProof\.configurationRevision!==existing\.configurationRevision[\s\S]{0,180}configuration changed while cluster endpoint validation was in progress/);

  const legacyStart=routes.indexOf("if (clusterMatch && req.method === 'PUT')");
  const legacyEnd=routes.indexOf("if (clusterMatch && req.method === 'DELETE')",legacyStart);
  assert.ok(legacyStart>=0 && legacyEnd>legacyStart);
  const legacyBlock=routes.slice(legacyStart,legacyEnd);
  assert.match(legacyBlock,/currentAfterProof\.configurationRevision!==existing\.configurationRevision[\s\S]{0,180}Cluster configuration changed while endpoint validation was in progress/);
});


test('target transition refuses to overwrite a concurrent configuration edit',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  const start=routes.indexOf("const targetTransition=url.pathname.match");
  const end=routes.indexOf("const targetRefresh=url.pathname.match",start);
  assert.ok(start>=0 && end>start,'target transition route must be present');
  const block=routes.slice(start,end);
  const rereadIndex=block.indexOf('const currentAfterProof=getCluster(existing.id)');
  const revisionIndex=block.indexOf('currentAfterProof.configurationRevision!==existing.configurationRevision');
  const updateIndex=block.indexOf('updateTargetConfiguration(existing.id');
  assert.ok(rereadIndex>=0 && revisionIndex>rereadIndex && updateIndex>revisionIndex,
    'transition must re-read and reject a changed configuration revision before committing stale request fields');
  assert.match(block,/Hyper-V environment configuration changed while transition validation was in progress/);
});


test('target transition returns explicit null when the post-commit snapshot is unavailable',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  const start=routes.indexOf("const targetTransition=url.pathname.match");
  const end=routes.indexOf("const targetRefresh=url.pathname.match",start);
  assert.ok(start>=0 && end>start,'target transition route must be present');
  const block=routes.slice(start,end);
  assert.match(block,/try \{ snapshot=await pollOne\(getCluster\(existing\.id\)\); \}/);
  assert.match(block,/snapshot:snapshotWithRemoteAccess\(existing\.id,snapshot,req\.hyperwatchUser\?\.role\) \|\| null/);
});


test('modern cluster endpoint edits persist a newly proven durable GUID',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  const start=routes.indexOf("if (existing.targetType==='cluster' && endpointChanged)");
  const end=routes.indexOf("if (targetMatch && req.method === 'DELETE')",start);
  assert.ok(start>=0 && end>start,'modern cluster endpoint edit block must be present');
  const block=routes.slice(start,end);
  assert.match(block,/const committedStableIdentity=currentDurableIdentity \|\| provenClusterIdentity/);
  assert.match(block,/getClusterByPersistedIdentity\(committedStableIdentity\)/);
  assert.match(block,/stableIdentity:committedStableIdentity/);
  assert.match(block,/mapTargetUniquenessConflict\(error,\{endpoint:currentNext\.endpoint,stableIdentity:committedStableIdentity,currentId:existing\.id\}\)/);
});

test('cluster transition revalidates a durable GUID established while proof was running',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(routes,/if \(existing\.targetType==='cluster'\) \{[\s\S]{0,320}currentDurableIdentity[\s\S]{0,220}clusterProof\?\.clusterIdentity/);
  assert.match(routes,/Cluster identity changed while transition membership validation was in progress/);
});


test('both cluster creation surfaces prove identity before insert and pin the first committed poll',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  const runtime=fs.readFileSync(new URL('../src/runtime.mjs',import.meta.url),'utf8');

  const targetCreateIndex=routes.indexOf("if (req.method === 'POST' && url.pathname === '/api/targets')");
  const targetProofIndex=routes.indexOf('proof=await testCluster(endpoint)',targetCreateIndex);
  const targetInsertIndex=routes.indexOf('insertTarget(target)',targetProofIndex);
  assert.ok(targetCreateIndex>=0 && targetProofIndex>targetCreateIndex && targetInsertIndex>targetProofIndex,'target cluster proof must complete before target insertion');
  assert.match(routes,/pollOne\(target,\{expectedClusterIdentity:proof\.clusterIdentity\}\)/);
  assert.match(routes,/deleteCluster\(target\.id\)/);

  const legacyCreateIndex=routes.indexOf("if (req.method === 'POST' && url.pathname === '/api/clusters')");
  const legacyProofIndex=routes.indexOf('proof=await testCluster(endpoint)',legacyCreateIndex);
  const legacyInsertIndex=routes.indexOf('insertCluster(cluster)',legacyProofIndex);
  assert.ok(legacyCreateIndex>=0 && legacyProofIndex>legacyCreateIndex && legacyInsertIndex>legacyProofIndex,'legacy cluster proof must complete before cluster insertion');
  const legacySlice=routes.slice(legacyCreateIndex,routes.indexOf("const clusterMatch",legacyCreateIndex));
  assert.match(legacySlice,/withIdentityBoundCollectionOperation/);
  assert.match(legacySlice,/pollOne\(cluster,\{expectedClusterIdentity:proof\.clusterIdentity\}\)/);
  assert.match(legacySlice,/deleteCluster\(cluster\.id\)/);

  assert.match(routes,/proof\?\.ok !== true[\s\S]{0,180}proof\?\.clusterIdentityConsistent !== true[\s\S]{0,180}!String\(proof\?\.clusterIdentity \|\| ''\)\.trim\(\)/);
  assert.match(routes,/const getClusterByPersistedIdentity = clusterIdentity =>/);
  assert.match(routes,/cluster\.targetType==='cluster'[\s\S]{0,160}cluster\.stableIdentity/);
  assert.match(routes,/proof\?\.clusterIdentity===normalized|proof\.clusterIdentity===normalized/);
  assert.match(routes,/That failover cluster is already configured under another endpoint/);
  assert.match(routes,/const stableIdentity=String\(proof\.clusterIdentity\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(routes,/targetType:'cluster',[\s\S]{0,80}stableIdentity/);
  assert.match(routes,/HYPERWATCH_CLUSTER_IDENTITY_MISMATCH[\s\S]{0,180}HYPERWATCH_CLUSTER_IDENTITY_UNPROVEN/);
  assert.match(runtime,/runPoll\(cluster,\{expectedClusterIdentity='',signal\}=\{\}\)/);
  assert.match(runtime,/const durableTargetIdentity=String\(cluster\.stableIdentity \|\| ''\)/);
  assert.match(runtime,/const requiredClusterIdentity=String\([\s\S]{0,180}durableTargetIdentity \|\| persistedSnapshotIdentity \|\| expectedClusterIdentity/);
});


test('target permission tests hold a single-target mutation lease and revalidate before diagnostics write-back',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(routes,/const targetTest=url\.pathname\.match\([\s\S]*?if \(targetTest && req\.method === 'POST'\) \{[\s\S]*?identityCollectionBlocked\(\) \|\| collectionOperationsInFlight > 0[\s\S]*?Target permissions cannot be tested while environment mutation or collection identity transition is in progress/);
  assert.match(routes,/const targetTest=url\.pathname\.match\([\s\S]*?if \(testedType==='cluster'\) \{[\s\S]*?requirePersistedClusterIdentity\([\s\S]*?target\.id,[\s\S]*?result/);
  assert.match(routes,/const testMatch = url\.pathname\.match\([\s\S]*?if \(testMatch && req\.method === 'POST'\) \{[\s\S]*?identityCollectionBlocked\(\) \|\| collectionOperationsInFlight > 0[\s\S]*?Cluster permissions cannot be tested while environment mutation or collection identity transition is in progress/);
  assert.match(routes,/const testMatch = url\.pathname\.match\([\s\S]*?requirePersistedClusterIdentity\([\s\S]*?cluster\.id,[\s\S]*?result/);
  assert.match(routes,/current\.targetType===testedType[\s\S]{0,260}testedType!=='cluster' \|\| clusterDiagnosticsMayPersist\(target\.id,result\)/);
  assert.match(routes,/current\.endpoint\.localeCompare\(testedEndpoint, undefined, \{sensitivity:'accent'\}\) === 0[\s\S]{0,220}clusterDiagnosticsMayPersist\(cluster\.id,result\)/);
  assert.match(routes,/if \(error instanceof HttpError\) throw error;[\s\S]{0,180}Hyper-V environment access test failed/);
  assert.match(routes,/if \(error instanceof HttpError\) throw error;[\s\S]{0,180}Cluster access test failed/);
  assert.match(routes,/A permission test is already running for this Hyper-V environment/);
  assert.match(routes,/Hyper-V environment cannot be changed while a permission test is in progress/);
  assert.match(routes,/Hyper-V environment cannot be deleted while a permission test is in progress/);
  assert.match(routes,/cannot transition while collection, permission testing, or identity mutation is in progress/);
  assert.match(routes,/const testedType=target\.targetType;[\s\S]{0,180}const testedEndpoint=target\.endpoint;/);
  assert.match(routes,/const current=getCluster\(target\.id\);[\s\S]{0,320}current\.targetType===testedType[\s\S]{0,220}current\.endpoint\.localeCompare\(testedEndpoint/);
  assert.match(routes,/if \(clusterTestsInFlight\.has\(cluster\.id\)\) \{[\s\S]{0,140}Cluster cannot be deleted while a permission test is in progress/);
});


test('durable cluster identity cannot be overridden by a caller hint',()=>{
  const runtime=fs.readFileSync(new URL('../src/runtime.mjs',import.meta.url),'utf8');
  const durableIndex=runtime.indexOf('durableTargetIdentity || persistedSnapshotIdentity || expectedClusterIdentity');
  assert.ok(durableIndex>=0,'durable target and snapshot identity must outrank a caller-supplied first-poll hint');
});


test('cluster polling refuses telemetry from a different failover-cluster identity',()=>{
  const runtime=fs.readFileSync(new URL('../src/runtime.mjs',import.meta.url),'utf8');
  assert.match(runtime,/const observedClusterIdentity=String\(snapshot\?\.clusterIdentity \|\| ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(runtime,/Cluster identity was not returned for \$\{cluster\.name\}; refusing to commit unbound cluster telemetry/);
  assert.match(runtime,/HYPERWATCH_CLUSTER_IDENTITY_UNPROVEN/);
  assert.match(runtime,/const previousSnapshot=getLatestSnapshot\(cluster\.id\)/);
  assert.match(runtime,/const persistedSnapshotIdentity=previousType==='cluster'/);
  assert.match(runtime,/const durableTargetIdentity=String\(cluster\.stableIdentity \|\| ''\)/);
  assert.match(runtime,/const requiredClusterIdentity=String\([\s\S]{0,180}durableTargetIdentity \|\| persistedSnapshotIdentity \|\| expectedClusterIdentity/);
  assert.match(runtime,/if \(!durableTargetIdentity\) \{[\s\S]{0,180}ensureTargetStableIdentity\(cluster\.id,observedClusterIdentity\)/);
  assert.match(runtime,/observedClusterIdentity!==requiredClusterIdentity/);
  assert.match(runtime,/HYPERWATCH_CLUSTER_IDENTITY_MISMATCH/);
  assert.match(runtime,/Cluster identity mismatch for \$\{cluster\.name\}; refusing to merge telemetry from a different failover cluster/);
  const collectIndex=runtime.indexOf('const snapshot = await collectTarget(cluster, loadThresholdPolicy())');
  const commitIndex=runtime.indexOf('const transitions = commitSuccessfulPoll(snapshot)');
  const guardIndex=runtime.indexOf('observedClusterIdentity!==requiredClusterIdentity');
  assert.ok(collectIndex>=0 && guardIndex>collectIndex && commitIndex>guardIndex,'cluster identity continuity must be proven before snapshot commit');
});


test('current snapshot consumers reject prior target type or durable environment identity',()=>{
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(routes,/function snapshotMatchesCurrentTargetIdentity\(cluster,snapshot\)/);
  assert.match(routes,/const snapshotType=String\(snapshot\.targetType \|\| 'cluster'\)\.toLowerCase\(\)/);
  assert.match(routes,/const currentType=String\(cluster\.targetType \|\| 'cluster'\)\.toLowerCase\(\)/);
  assert.match(routes,/if \(snapshotType!==currentType\) return false/);
  assert.match(routes,/const durableIdentity=String\(cluster\.stableIdentity \|\| ''\)\.trim\(\)\.toLowerCase\(\)/);
  assert.match(routes,/currentType==='cluster' \? snapshot\.clusterIdentity : snapshot\.stableIdentity/);
  assert.match(routes,/return Boolean\(snapshotIdentity && snapshotIdentity===durableIdentity\)/);
  assert.match(routes,/if \(cluster && !snapshotMatchesCurrentTargetIdentity\(cluster,snapshot\)\) return undefined/);
  assert.match(routes,/const latestSnapshot = getLatestSnapshot\(cluster\.id\)/);
  assert.match(routes,/snapshotMatchesCurrentTargetIdentity\(cluster,latestSnapshot\) \? latestSnapshot : null/);
});

for(const clock of ['2026-10-02T01:00:00.000Z','2041-01-01T01:00:00.000Z']){
test(`target type transition preserves environment ID and historical snapshots in the shared database (clock ${clock})`,async(t)=>{
  const fixtureNow=Date.parse(clock);
  t.mock.timers.enable({apis:['Date'],now:fixtureNow});
  const at=minutes=>new Date(fixtureNow+minutes*60_000).toISOString();
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'hyperwatch-step2-transition-'));
  const prior=process.env.HYPERWATCH_DATA_DIR;
  process.env.HYPERWATCH_DATA_DIR=root;
  const db=await import('../src/db.mjs?transition='+crypto.randomUUID());
  try{
    db.insertTarget({
      id:'environment-1',
      name:'HV01',
      endpoint:'hv01.contoso.local',
      targetType:'standalone',
      stableIdentity:'host-abc',
      pollIntervalSeconds:60,
      enabled:true,
      collectionProfileId:'primary',
      createdAt:at(-10)
    });
    db.saveSnapshot({
      clusterId:'environment-1',
      clusterName:'HV01',
      targetType:'standalone',
      collectedAt:at(-9),
      nodes:[],vms:[],csvs:[],signals:[],alerts:[],
      vmInventory:{complete:true,identityVerified:true,expectedCount:0,collectedCount:0}
    });
    assert.equal(db.getLatestSnapshot('environment-1')?.collectedAt,at(-9),'fixture snapshot was absent before the target transition');
    db.updateClusterSuccess('environment-1',at(-8));
    db.updateClusterFailure('environment-1',at(-7),'Prior-model collection failed');
    db.saveClusterDiagnostics('environment-1',{ok:false,checkedAt:at(-7)},at(-7));

    db.upsertAlerts([{
      id:'prior-model-alert',
      clusterId:'environment-1',
      clusterName:'HV01',
      severity:'warning',
      category:'compute',
      resourceKind:'host',
      resource:'HV01',
      title:'Standalone model alert',
      message:'Must close when the environment model changes.',
      firstSeenAt:at(-9),
      lastSeenAt:at(-9),
      fingerprint:'prior-model-alert'
    }],'environment-1');

    db.updateTargetConfiguration('environment-1',{
      name:'CLUSTER01',
      endpoint:'cluster01.contoso.local',
      pollIntervalSeconds:60,
      enabled:true,
      collectionProfileId:'primary',
      targetType:'cluster',
      stableIdentity:'11111111-1111-1111-1111-111111111111'
    });

    const current=db.getTarget('environment-1');
    assert.equal(current.id,'environment-1');
    assert.equal(current.targetType,'cluster');
    assert.equal(current.stableIdentity,'11111111-1111-1111-1111-111111111111');
    assert.equal(current.lastError,null,'prior-model collection error survived target-type transition');
    assert.equal(current.consecutiveFailures,0,'prior-model failure streak survived target-type transition');
    assert.equal(current.lastAttemptAt,null,'prior-model attempt timestamp survived target-type transition');
    assert.equal(current.lastSuccessfulPollAt,null,'prior-model success timestamp survived target-type transition');
    assert.equal(current.lastPollAt,null,'prior-model poll timestamp survived target-type transition');
    assert.equal(current.lastDiagnosticsAt,null,'prior-model diagnostics timestamp survived target-type transition');
    assert.equal(current.lastDiagnostics,null,'prior-model diagnostics survived target-type transition');
    assert.equal(db.listTargets().filter(row=>row.stableIdentity?.toLowerCase()==='11111111-1111-1111-1111-111111111111').length,1);

    const historical=db.getLatestSnapshot('environment-1');
    assert.equal(historical.clusterId,'environment-1');
    assert.equal(historical.targetType,'standalone');
    assert.equal(historical.collectedAt,at(-9));

    assert.equal(db.listActiveAlerts().filter(alert=>alert.clusterId==='environment-1').length,0,'prior-model active alerts survived the target-type transition');
    const closed=db.listAlertHistory({clusterId:'environment-1',limit:20}).find(alert=>alert.fingerprint==='prior-model-alert');
    assert.ok(closed,'prior-model alert history was erased during target-type transition');
    assert.equal(closed.state,'resource-removed');
  }finally{
    try{db.db.close();}catch{}
    if(prior===undefined) delete process.env.HYPERWATCH_DATA_DIR; else process.env.HYPERWATCH_DATA_DIR=prior;
    fs.rmSync(root,{recursive:true,force:true});
  }
});
}

test('target deletion rolls back when threshold persistence fails and commits policy cleanup atomically',async()=>{
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'hyperwatch-step2-delete-'));
  const prior=process.env.HYPERWATCH_DATA_DIR;
  process.env.HYPERWATCH_DATA_DIR=root;
  const db=await import('../src/db.mjs?delete-atomic='+crypto.randomUUID());
  const makeTarget=id=>db.insertTarget({
    id,
    name:id,
    endpoint:id+'.contoso.local',
    targetType:'cluster',
    stableIdentity:null,
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:'2026-10-03T00:00:00.000Z'
  });
  try{
    makeTarget('delete-rollback');
    assert.throws(
      ()=>db.deleteCluster('delete-rollback',{thresholdPolicy:{invalid:1n}}),
      /BigInt|serialize|JSON/i
    );
    assert.ok(db.getTarget('delete-rollback'),'target deletion did not roll back after threshold persistence failed');

    db.deleteCluster('delete-rollback',{thresholdPolicy:{sentinel:'clean'}});
    assert.equal(db.getTarget('delete-rollback'),undefined);
    assert.deepEqual(db.getSetting('thresholds',null),{sentinel:'clean'});
  }finally{
    try{db.db.close();}catch{}
    if(prior===undefined) delete process.env.HYPERWATCH_DATA_DIR; else process.env.HYPERWATCH_DATA_DIR=prior;
    fs.rmSync(root,{recursive:true,force:true});
  }
});

