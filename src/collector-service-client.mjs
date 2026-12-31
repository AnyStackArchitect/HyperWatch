// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import {callHyperWatchService} from './service-ipc.mjs';

const collectorTimeoutMs=Math.max(30000,Math.min(600000,Number(process.env.HYPERWATCH_COLLECTOR_TIMEOUT_MS)||90000));
const serviceTimeoutMs=Math.min(660000,collectorTimeoutMs+15000);

const collectorMode=()=>process.env.HYPERWATCH_COLLECTOR_MODE || (process.platform==='win32'?'powershell':'mock');
async function directCollector(){return await import('./collector.mjs');}

function normalizeTarget(target){
  if(!target||typeof target!=='object'||Array.isArray(target))throw new Error('Collector target is invalid.');
  const authenticationMode=String(target.authenticationMode||'integrated').trim().toLowerCase();
  if(!['integrated','stored'].includes(authenticationMode))throw new Error('Collector authentication mode is invalid.');
  if(authenticationMode==='stored'){
    if(String(target.targetType||'').toLowerCase()!=='standalone')throw new Error('Stored credentials are supported only for standalone Hyper-V targets.');
    if(!target.credentialSecretRef||!target.credentialUsername)throw new Error('Stored target is missing its bound credential metadata.');
  }
  return target;
}

function collectionJob(target){
  const normalized=normalizeTarget(target);
  return {
    jobId:crypto.randomUUID(),
    targetId:String(normalized.id||''),
    targetType:String(normalized.targetType||'cluster'),
    endpoint:String(normalized.endpoint||''),
    configurationRevision:String(normalized.configurationRevision||''),
    authenticationMode:String(normalized.authenticationMode||'integrated'),
    secretRef:normalized.credentialSecretRef||null,
    deadline:new Date(Date.now()+collectorTimeoutMs+5000).toISOString()
  };
}

export async function collectTarget(target,thresholdPolicy){
  const mode=collectorMode();
  if(mode==='mock'){
    const direct=await directCollector();
    return await direct.collectTarget(target,thresholdPolicy);
  }
  if(mode!=='powershell')throw new Error(`Unsupported collector mode: ${mode}`);
  const normalized=normalizeTarget(target);
  const response=await callHyperWatchService(
    'collector','CollectTarget',
    {job:collectionJob(normalized),target:normalized,thresholdPolicy},
    {timeoutMs:serviceTimeoutMs,requestLimitBytes:1024*1024}
  );
  if(normalized.targetType==='cluster'){
    // The Collector identity has no access to Core's protected history database.
    const {buildClusterSnapshot}=await directCollector();
    return await buildClusterSnapshot(normalized,thresholdPolicy,response.result);
  }
  return response.result;
}

export async function testTarget(targetType,endpoint){
  const mode=collectorMode();
  if(mode==='mock'){
    const direct=await directCollector();
    return await direct.testTarget(targetType,endpoint);
  }
  if(mode!=='powershell')throw new Error(`Unsupported collector mode: ${mode}`);
  const response=await callHyperWatchService('collector','TestTarget',{targetType,endpoint},{timeoutMs:serviceTimeoutMs,requestLimitBytes:64*1024});
  return response.result;
}

export async function testConfiguredTarget(target){
  const mode=collectorMode();
  if(mode==='mock'){
    const direct=await directCollector();
    return await direct.testTarget(target.targetType,target.endpoint);
  }
  const normalized=normalizeTarget(target);
  const response=await callHyperWatchService(
    'collector','TestConfiguredTarget',
    {job:collectionJob(normalized),target:normalized},
    {timeoutMs:serviceTimeoutMs,requestLimitBytes:256*1024}
  );
  return response.result;
}

export async function testStoredTarget({endpoint,username,password},{trust=null}={}){
  const run=async()=>{const response=await callHyperWatchService(
    'collector','TestStoredTarget',{targetType:'standalone',endpoint,username,password},
    {timeoutMs:serviceTimeoutMs,requestLimitBytes:64*1024}
  );
  return response.result;
  };
  return trust?await trust.prove(run):await run();
}

export async function storeTargetCredential({targetId,endpoint,username,password,secretRef,deadline=new Date(Date.now()+15000).toISOString()}){
  const response=await callHyperWatchService(
    'collector','StoreCredential',{targetId,endpoint,username,password,secretRef,deadline},
    {timeoutMs:15000,requestLimitBytes:64*1024}
  );
  return response.result;
}

export async function deleteTargetCredential({secretRef,targetId,endpoint,username}){
  const response=await callHyperWatchService(
    'collector','DeleteCredential',{secretRef,targetId,endpoint,username},
    {timeoutMs:15000,requestLimitBytes:64*1024}
  );
  return response.result;
}

export async function getCollectorVaultStatus(){
  const response=await callHyperWatchService('collector','VaultStatus',{}, {timeoutMs:5000,requestLimitBytes:4096});
  return response.result;
}

export async function testCluster(endpoint){return await testTarget('cluster',endpoint);}
