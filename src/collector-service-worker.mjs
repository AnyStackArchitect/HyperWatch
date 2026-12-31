// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {pathToFileURL} from 'node:url';
import {collectClusterTelemetry,collectTarget,testTarget} from './collector.mjs';
import {createCollectorVault} from './collector-vault.mjs';
import {validEndpoint} from './http-utils.mjs';

const maxInputBytes=1024*1024;
const vault=createCollectorVault();

function safeString(value,label,max=255,{required=true}={}){
  const text=String(value??'').trim();
  if((required&&!text)||text.length>max||/[\r\n\0]/.test(text))throw new Error(`${label} is invalid.`);
  return text;
}
function safePassword(value){
  const text=String(value||'');
  if(!text||text.length>4096||/[\r\n\0]/.test(text))throw new Error('Stored credential password is invalid.');
  return text;
}
function safeUsername(value){return safeString(value,'Stored credential username',256);}

export function normalizeCollectorWorkerTarget(value){
  if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('Collector target must be an object.');
  const targetType=String(value.targetType||'cluster').trim().toLowerCase();
  if(!['cluster','standalone'].includes(targetType))throw new Error('Collector target type is invalid.');
  const endpoint=safeString(value.endpoint,'Collector endpoint');
  if(!validEndpoint(endpoint))throw new Error('Collector endpoint is invalid.');
  const authenticationMode=String(value.authenticationMode||'integrated').trim().toLowerCase();
  if(!['integrated','stored'].includes(authenticationMode))throw new Error('Collector authentication mode is invalid.');
  if(targetType==='cluster'&&authenticationMode!=='integrated')throw new Error('Failover Cluster targets require integrated authentication.');
  const credentialUsername=authenticationMode==='stored'?safeUsername(value.credentialUsername):null;
  const credentialSecretRef=authenticationMode==='stored'?safeString(value.credentialSecretRef,'Collector credential secret reference',128):null;
  return {
    id:safeString(value.id,'Collector target ID',128),
    name:safeString(value.name,'Collector target name',256),
    endpoint,targetType,
    stableIdentity:value.stableIdentity==null?null:safeString(value.stableIdentity,'Collector stable identity',512,{required:false})||null,
    pollIntervalSeconds:Number.isFinite(Number(value.pollIntervalSeconds))?Number(value.pollIntervalSeconds):60,
    enabled:value.enabled!==false,
    collectionProfileId:safeString(value.collectionProfileId||'primary','Collector profile ID',128),
    createdAt:safeString(value.createdAt||new Date().toISOString(),'Collector target creation time',128),
    configurationRevision:safeString(value.configurationRevision||'worker','Collector configuration revision',128),
    authenticationMode,credentialUsername,credentialSecretRef
  };
}

function validateJob(job,target){
  if(!job||typeof job!=='object'||Array.isArray(job))throw new Error('Collector job is invalid.');
  const jobId=safeString(job.jobId,'Collector job ID',64);
  if(!/^[0-9a-f-]{36}$/i.test(jobId))throw new Error('Collector job ID is invalid.');
  for(const [key,actual] of [
    ['targetId',target.id],['targetType',target.targetType],['endpoint',target.endpoint],
    ['configurationRevision',target.configurationRevision],['authenticationMode',target.authenticationMode]
  ]){
    if(String(job[key]??'')!==String(actual??''))throw new Error(`Collector job ${key} does not match target state.`);
  }
  if(String(job.secretRef||'')!==String(target.credentialSecretRef||''))throw new Error('Collector job secret reference does not match target state.');
  const deadline=Date.parse(String(job.deadline||''));
  if(!Number.isFinite(deadline)||deadline<Date.now()-1000)throw new Error('Collector job deadline is invalid or expired.');
  return jobId;
}

export async function executeCollectorWorkerRequest(operation,payload){
  if(!payload||typeof payload!=='object'||Array.isArray(payload))throw new Error('Collector worker payload must be an object.');
  if(operation==='CollectTarget'){
    const target=normalizeCollectorWorkerTarget(payload.target);
    validateJob(payload.job,target);
    const thresholdPolicy=payload.thresholdPolicy;
    if(!thresholdPolicy||typeof thresholdPolicy!=='object'||Array.isArray(thresholdPolicy))throw new Error('Collector threshold policy must be an object.');
    if(target.targetType==='cluster')return await collectClusterTelemetry(target,thresholdPolicy);
    if(target.authenticationMode==='stored'){
      let credential=vault.read({
        secretRef:target.credentialSecretRef,targetId:target.id,endpoint:target.endpoint,username:target.credentialUsername
      });
      try{
        return await collectTarget(target,thresholdPolicy,{credential:{username:credential.username,password:credential.password}});
      }finally{
        credential.password='';
        credential=null;
      }
    }
    return await collectTarget(target,thresholdPolicy);
  }
  if(operation==='TestTarget'){
    const targetType=String(payload.targetType||'').trim().toLowerCase();
    if(!['cluster','standalone'].includes(targetType))throw new Error('Collector test target type is invalid.');
    const endpoint=safeString(payload.endpoint,'Collector test endpoint');
    if(!validEndpoint(endpoint))throw new Error('Collector test endpoint is invalid.');
    return await testTarget(targetType,endpoint);
  }
  if(operation==='TestConfiguredTarget'){
    const target=normalizeCollectorWorkerTarget(payload.target);
    validateJob(payload.job,target);
    if(target.authenticationMode==='stored'){
      let credential=vault.read({
        secretRef:target.credentialSecretRef,targetId:target.id,endpoint:target.endpoint,username:target.credentialUsername
      });
      try{return await testTarget(target.targetType,target.endpoint,{credential:{username:credential.username,password:credential.password}});}
      finally{credential.password='';credential=null;}
    }
    return await testTarget(target.targetType,target.endpoint);
  }
  if(operation==='TestStoredTarget'){
    if(String(payload.targetType||'').trim().toLowerCase()!=='standalone')throw new Error('Stored credentials are supported only for standalone targets.');
    const endpoint=safeString(payload.endpoint,'Collector test endpoint');
    if(!validEndpoint(endpoint))throw new Error('Collector test endpoint is invalid.');
    let credential={username:safeUsername(payload.username),password:safePassword(payload.password)};
    try{return await testTarget('standalone',endpoint,{credential});}
    finally{credential.password='';credential=null;}
  }
  if(operation==='StoreCredential'){
    if(!Number.isFinite(Date.parse(payload.deadline)) || Date.parse(payload.deadline)<=Date.now())throw new Error('Credential store deadline is invalid or expired.');
    let password=safePassword(payload.password);
    try{
      return vault.create({
        ...(payload.secretRef===undefined?{}:{secretRef:safeString(payload.secretRef,'Vault secret reference',128)}),
        targetId:safeString(payload.targetId,'Vault target ID',128),
        endpoint:safeString(payload.endpoint,'Vault endpoint',255),
        username:safeUsername(payload.username),
        password
      });
    }finally{password='';}
  }
  if(operation==='DeleteCredential'){
    return vault.remove({
      secretRef:safeString(payload.secretRef,'Vault secret reference',128),
      targetId:safeString(payload.targetId,'Vault target ID',128),
      endpoint:safeString(payload.endpoint,'Vault endpoint',255),
      username:safeUsername(payload.username)
    });
  }
  if(operation==='VaultStatus')return vault.status();
  throw new Error('Collector worker operation is not allowed.');
}

async function readStdin(){
  const chunks=[];let bytes=0;
  for await(const chunk of process.stdin){
    const buffer=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);bytes+=buffer.length;
    if(bytes>maxInputBytes)throw new Error('Collector worker request is too large.');chunks.push(buffer);
  }
  const text=Buffer.concat(chunks,bytes).toString('utf8').trim();
  if(!text)throw new Error('Collector worker request is empty.');
  try{return JSON.parse(text);}catch{throw new Error('Collector worker request is not valid JSON.');}
}
async function main(){
  const operation=String(process.argv[2]||'').trim();
  const payload=await readStdin();
  const result=await executeCollectorWorkerRequest(operation,payload);
  process.stdout.write(JSON.stringify(result));
}
const entry=process.argv[1]?pathToFileURL(process.argv[1]).href:'';
if(import.meta.url===entry){
  main().catch(error=>{
    process.stderr.write(String(error?.message||error||'Collector worker failed.').replace(/[\r\n\0]+/g,' ').slice(0,4000));
    process.exitCode=1;
  });
}
