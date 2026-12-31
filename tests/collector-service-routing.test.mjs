// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {registerHooks} from 'node:module';
import os from 'node:os';
import path from 'node:path';
import {normalizeCollectorWorkerTarget,executeCollectorWorkerRequest} from '../src/collector-service-worker.mjs';

const runtime=await readFile('src/runtime.mjs','utf8');
const routes=await readFile('src/routes.mjs','utf8');
const client=await readFile('src/collector-service-client.mjs','utf8');
const launcher=await readFile('scripts/Start-HyperWatchCollector.ps1','utf8');
assert.match(launcher,/Import-Module.*HyperWatch\.CollectorWorker\.psm1/);
const service=launcher+await readFile('scripts/HyperWatch.CollectorWorker.psm1','utf8');
const collector=await readFile('src/collector.mjs','utf8');
const asyncTrends=await readFile('src/trends-async.mjs','utf8');

test('Collector execution path does not import Core database ownership',()=>{
  assert.match(collector,/from '.\/trends-async\.mjs'/);
  assert.doesNotMatch(collector,/from '.\/trends\.mjs'/);
  assert.doesNotMatch(asyncTrends,/from '.\/db\.mjs'/);
  assert.doesNotMatch(asyncTrends,/acquireRuntimeLease/);
});

test('production Core collection routes through Collector IPC instead of importing collector.mjs directly',()=>{
  assert.match(runtime,/collector-service-client\.mjs/);
  assert.doesNotMatch(runtime,/from '.\/collector\.mjs'/);
  assert.match(routes,/collector-service-client\.mjs/);
  assert.doesNotMatch(routes,/from '.\/collector\.mjs'/);
  assert.match(client,/callHyperWatchService\(\s*'collector',\s*'CollectTarget'/s);
  assert.match(client,/callHyperWatchService\(\s*'collector',\s*'TestTarget'/s);
});

test('Collector service allowlists only explicit collection and vault operations and launches the fixed package worker',()=>{
  assert.match(service,/AllowedOperations @\('Status','CollectTarget','TestTarget','TestStoredTarget','TestConfiguredTarget','StoreCredential','DeleteCredential','VaultStatus'\)/);
  assert.match(service,/src\\collector-service-worker\.mjs/);
  assert.match(service,/runtime\\node\\node\.exe/);
  assert.match(service,/ValidateSet\('CollectTarget','TestTarget','TestStoredTarget','TestConfiguredTarget','StoreCredential','DeleteCredential','VaultStatus'\)/);
  assert.doesNotMatch(service,/Invoke-Expression|ScriptBlock::Create/);
});

test('Collector worker accepts stored standalone metadata only by secret reference, never plaintext password',()=>{
  const normalized=normalizeCollectorWorkerTarget({
    id:'a',name:'A',endpoint:'hv01.contoso.local',targetType:'standalone',
    authenticationMode:'stored',credentialUsername:'CONTOSO\\svc-hv',credentialSecretRef:'secret-1',
    collectionProfileId:'primary',configurationRevision:'x'
  });
  assert.equal(normalized.authenticationMode,'stored');
  assert.equal(normalized.credentialSecretRef,'secret-1');
  assert.equal(Object.hasOwn(normalized,'password'),false);
  assert.throws(()=>normalizeCollectorWorkerTarget({
    id:'a',name:'A',endpoint:'hv01.contoso.local',targetType:'standalone',
    authenticationMode:'stored',credentialUsername:'CONTOSO\\svc-hv',
    collectionProfileId:'primary',configurationRevision:'x'
  }),/credential secret reference/i);
});

test('Collector worker validates target and test operation shapes before collector execution',async()=>{
  assert.throws(()=>normalizeCollectorWorkerTarget({}),/endpoint|ID|name/i);
  await assert.rejects(()=>executeCollectorWorkerRequest('Nope',{}),/operation is not allowed/);
  await assert.rejects(()=>executeCollectorWorkerRequest('TestTarget',{targetType:'cluster',endpoint:'bad endpoint'}),/endpoint is invalid/);
});

export async function clusterWorkerCall(service,operation,payload){
  assert.equal(service,'collector');
  const coreData=process.env.HYPERWATCH_DATA_DIR;
  process.env.HYPERWATCH_DATA_DIR=path.join(coreData,'collector-cannot-open-core-data');
  try{return {result:await clusterHistoryWorker.executeCollectorWorkerRequest(operation,payload)};}
  finally{process.env.HYPERWATCH_DATA_DIR=coreData;}
}

let clusterHistoryWorker,clusterFixtureExec;
export const clusterFixtureExecFile=(...args)=>clusterFixtureExec(...args);
test('Cluster connection probes and Collector IPC leave Trend History enrichment to Core',async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),'hw-cluster-history-owner-'));
  const original={mode:process.env.HYPERWATCH_COLLECTOR_MODE,data:process.env.HYPERWATCH_DATA_DIR};
  const identity='41548d96-d4de-423e-87ae-b7ec50bf50cd';
  const telemetry={
    clusterIdentity:identity,clusterCanonicalName:'cluster1',nodes:[],csvs:[],vms:[],signals:[],
    vmInventory:{complete:true,identityVerified:true,expectedCount:0,collectedCount:0,expectedIds:[],observedIds:[]}
  };
  const diagnostic={ok:true,clusterIdentity:identity,clusterCanonicalName:'cluster1',checks:[]};
  clusterFixtureExec=t.mock.fn((_exe,args,_options,done)=>{
    const data=args.some(arg=>arg.endsWith('Test-HyperWatchClusterAccess.ps1'))?diagnostic:telemetry;
    done(null,{stdout:JSON.stringify(data)});
  });
  const collector=new URL('../src/collector.mjs?cluster-history-owner-test',import.meta.url);
  const shim='data:text/javascript,'+encodeURIComponent(
    'export {clusterWorkerCall as callHyperWatchService} from '+JSON.stringify(import.meta.url)
  );
  const fakePowerShell='data:text/javascript,'+encodeURIComponent(
    'export {clusterFixtureExecFile as execFile} from '+JSON.stringify(import.meta.url)+'; export {spawn} from "node:child_process";'
  );
  const hook=registerHooks({resolve(specifier,context,next){
    if(specifier==='node:child_process'&&context.parentURL===collector.href)return {url:fakePowerShell,shortCircuit:true};
    if(specifier==='./collector.mjs')return {url:collector.href,shortCircuit:true};
    if(specifier==='./service-ipc.mjs')return {url:shim,shortCircuit:true};
    return next(specifier,context);
  }});
  let store;
  try{
    process.env.HYPERWATCH_COLLECTOR_MODE='powershell';
    process.env.HYPERWATCH_DATA_DIR=root;
    clusterHistoryWorker=await import('../src/collector-service-worker.mjs?cluster-history-owner-test');
    const client=await import('../src/collector-service-client.mjs?cluster-history-owner-test');
    const proof=await client.testCluster('cluster1.example.test');
    assert.equal(proof.ok,true,JSON.stringify(proof));
    assert.equal(proof.clusterIdentity,identity);
    assert.deepEqual(proof.collectionAlerts,[]);
    store=await import('../src/db.mjs');
    const target={id:identity,name:'Test Cluster',endpoint:'cluster1.example.test',targetType:'cluster',configurationRevision:'one'};
    const result=await client.collectTarget(target,{});
    assert.equal(result.clusterIdentity,identity);
    assert.equal(result.collection.mode,'powershell');
    assert.equal(result.trendStatus.historyReadFailures,0);
    assert.equal(clusterFixtureExec.mock.callCount(),3);
  }finally{
    hook.deregister();
    store?.db.close();
    for(const [key,val] of [['HYPERWATCH_COLLECTOR_MODE',original.mode],['HYPERWATCH_DATA_DIR',original.data]]){
      if(val===undefined)delete process.env[key];else process.env[key]=val;
    }
    await rm(root,{recursive:true,force:true});
  }
});
