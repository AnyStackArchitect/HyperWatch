// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const packageJson=JSON.parse(fs.readFileSync(path.join(root,'package.json'),'utf8'));

export const HYPERWATCH_IPC_PROTOCOL_VERSION=1;
export const HYPERWATCH_IPC_PACKAGE_VERSION=String(packageJson.version || '');
export const HYPERWATCH_IPC_SERVICES=Object.freeze({
  collector:Object.freeze({
    pipeName:'HyperWatchCollector',
    responseLimitBytes:24*1024*1024,
    operations:new Set(['Status','CollectTarget','TestTarget','TestStoredTarget','TestConfiguredTarget','StoreCredential','DeleteCredential','VaultStatus'])
  }),
  helper:Object.freeze({
    pipeName:'HyperWatchHostHelper',
    responseLimitBytes:256*1024,
    operations:new Set(['Status','GatewayStatus','GatewayInstalledAdmission','GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeRemovalOpen','GatewayRuntimeRemove','GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeInspect','GatewayRuntimeDescribe','GatewayRuntimeClose','GatewayRuntimeRecover','GatewayRuntimeReconcile','GatewayTransportIssue','GatewayTransportValidate','CollectorIdentityStatus','ValidateCollectorIdentity','ApplyCollectorIdentity','RestartCollector','TrustedHostStatus','AddTrustedHost','RemoveTrustedHost','AccessGroupStatus','ResolveAccessPrincipal','AddAccessMember','RemoveAccessMember','CreateBackup','OperationStatus'])
  })
});

const safeError=value=>String(value || 'HyperWatch service request failed.')
  .replace(/[\r\n\0]+/g,' ')
  .slice(0,1000);

const validatePayload=payload=>{
  if(payload==null)return {};
  if(typeof payload!=='object'||Array.isArray(payload))throw new Error('HyperWatch IPC payload must be an object.');
  return payload;
};
const mutationOperations=new Set(['StoreCredential','DeleteCredential','ApplyCollectorIdentity','RestartCollector','AddTrustedHost','RemoveTrustedHost','AddAccessMember','RemoveAccessMember','CreateBackup',
  'GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeRemovalOpen','GatewayRuntimeRemove','GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeClose','GatewayRuntimeRecover','GatewayRuntimeReconcile','GatewayTransportIssue']);
export const isHyperWatchMutation=operation=>mutationOperations.has(operation);
// The service refuses a request that asks for more time than its operation may
// take. Node reads the system clock once a minute and counts on by itself, so it
// is some milliseconds ahead while Windows slows its clock to correct it, and a
// request arrives within two or three. Asking for a little less keeps a request
// for the full time from being refused, which would end every remote desktop.
const clockDifferenceMilliseconds=100;
const ipcTimeout=()=>Object.assign(new Error('HyperWatch IPC request timed out.'),{code:'HW_IPC_TIMEOUT'});

// Host Helper serves one named-pipe instance. Queue before connecting so a
// newer validation cannot repeatedly beat a pending caller to that instance.
// The request keeps its original deadline while waiting, including retries.
// Browser RDP session checks end every session when they fail, so they have a
// queue of their own: no number of other requests can fill it, and while both
// kinds wait they take turns.
const helperQueues={gateway:new Set(),other:new Set()};
let helperBusy=false;
function releaseHelperPipe(finished){
  const waiting=(finished==='gateway'?['other','gateway']:['gateway','other']).map(name=>helperQueues[name]).find(queue=>queue.size);
  if(waiting){
    const next=waiting.values().next().value;
    waiting.delete(next);
    next();
  }else{
    helperBusy=false;
  }
}

function acquireHelperPipe(operation,deadline){
  const kind=operation.startsWith('Gateway')?'gateway':'other',queue=helperQueues[kind];
  const release=()=>releaseHelperPipe(kind);
  const remaining=deadline-performance.now();
  if(remaining<=0)throw ipcTimeout();
  if(!helperBusy){
    helperBusy=true;
    return release;
  }
  if(queue.size>=64)throw new Error('HyperWatch Host Helper request queue is full.');
  return new Promise((resolve,reject)=>{
    const next=()=>{
      clearTimeout(timer);
      resolve(release);
    };
    const timer=setTimeout(()=>{
      queue.delete(next);
      reject(ipcTimeout());
    },remaining);
    queue.add(next);
  });
}

function inspectIpcTrustFile(name){
  const trustRoot=path.join(process.env.ProgramData||'C:\\ProgramData','HyperWatch-ServiceIpc');
  const file=path.join(trustRoot,name);
  let current=file;
  while(current!==path.dirname(current)){
    if(fs.lstatSync(current).isSymbolicLink())throw new Error('IPC trust path must not be redirected.');
    current=path.dirname(current);
  }
  return {file,stat:fs.lstatSync(file)};
}
function loadAuthenticationKey(service){
  const {file,stat}=inspectIpcTrustFile(service+'.key');
  if(!stat.isFile()||stat.nlink!==1||stat.size!==32)throw new Error('IPC trust key must be a single-link 32-byte regular file.');
  return fs.readFileSync(file);
}
const endpointUnavailable=cause=>Object.assign(new Error('HyperWatch IPC endpoint publication is unavailable.'),{
  code:'HW_IPC_ENDPOINT_UNAVAILABLE',cause
});
function loadPublishedPipeName(endpoint){
  let inspected;
  try{inspected=inspectIpcTrustFile(endpoint.pipeName+'.endpoint');}
  catch(error){
    if(['ENOENT','EBUSY'].includes(error?.code))throw endpointUnavailable(error);
    throw error;
  }
  const {file,stat}=inspected;
  if(!stat.isFile()||stat.nlink!==1)throw new Error('IPC endpoint publication must be a single-link regular file.');
  if(stat.size!==endpoint.pipeName.length+65)throw endpointUnavailable();
  let published;
  try{published=fs.readFileSync(file,'utf8');}
  catch(error){
    if(['ENOENT','EBUSY'].includes(error?.code))throw endpointUnavailable(error);
    throw error;
  }
  const prefix=endpoint.pipeName+'.';
  if(!published.startsWith(prefix)||!/^[0-9a-f]{64}$/.test(published.slice(prefix.length)))throw endpointUnavailable();
  return published;
}

// Private Core loader with a fixed credential purpose/path. No signer or
// caller-selected filename is exposed by the retained lifetime adapter.
export function loadGatewayHelperAuthenticationKey(){return loadAuthenticationKey('helper');}

export async function callHyperWatchService(service,operation,payload={},{
  timeoutMs=5000,
  connect=null,
  requestLimitBytes=256*1024,
  authenticationKey=null
}={}){
  const definition=HYPERWATCH_IPC_SERVICES[service];
  if(!definition)throw new Error('Unknown HyperWatch IPC service.');
  if(!definition.operations.has(operation))throw new Error(`Unsupported ${service} IPC operation: ${operation}`);
  if(!Number.isInteger(timeoutMs)||timeoutMs<100||timeoutMs>660000)throw new Error('HyperWatch IPC timeout is invalid.');
  if(!Number.isInteger(requestLimitBytes)||requestLimitBytes<1024||requestLimitBytes>1024*1024)throw new Error('HyperWatch IPC request limit is invalid.');

  const deadline=performance.now()+timeoutMs;
  const requestId=crypto.randomUUID();
  const request={
    protocolVersion:HYPERWATCH_IPC_PROTOCOL_VERSION,
    packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,
    requestId,
    operation,
    deadline:new Date(Date.now()+timeoutMs-Math.min(clockDifferenceMilliseconds,Math.floor(timeoutMs/10))).toISOString(),
    payload:validatePayload(payload)
  };
  const requestBytes=Buffer.from(JSON.stringify(request)+'\n','utf8');
  if(requestBytes.length>requestLimitBytes)throw new Error('HyperWatch IPC request is too large.');
  const endpoint=service==='collector'&&['Status','VaultStatus'].includes(operation)
    ? {...definition,pipeName:'HyperWatchCollectorControl'} : definition;
  // Reload on every pre-request attempt so a server can rotate away from a
  // stale endpoint without ever replaying an authenticated operation.
  const connector=connect || (candidate=>net.createConnection('\\\\.\\pipe\\'+loadPublishedPipeName(candidate)));
  const release=service==='helper'?await acquireHelperPipe(operation,deadline):null;
  let key;
  try{
    key=authenticationKey?Buffer.from(authenticationKey):loadAuthenticationKey(service);
    if(key.length!==32)throw new Error('HyperWatch IPC authentication key is invalid.');
    for(;;){
      const remaining=deadline-performance.now();
      if(remaining<=0)throw ipcTimeout();
      let socket;
      try{socket=connector(endpoint);}
      catch(error){
        if(connect||error?.code!=='HW_IPC_ENDPOINT_UNAVAILABLE')throw error;
        const delay=Math.min(50,deadline-performance.now());
        if(delay<=0)throw ipcTimeout();
        await new Promise(resolve=>setTimeout(resolve,delay));
        continue;
      }
      if(!socket||typeof socket.on!=='function'||typeof socket.write!=='function'||typeof socket.destroy!=='function'){
        throw new Error('HyperWatch IPC connector returned an invalid stream.');
      }

      try{return await new Promise((resolve,reject)=>{
        let settled=false;
        let requestStarted=false;
        let authenticated=false,definitiveResponse=false;
        const nonce=crypto.randomBytes(32).toString('hex');
        let bytes=0;
        let chunks=[];
        let block=null,blockUsed=0,lineBytes=0;
        const append=buffer=>{
          let offset=0;
          lineBytes+=buffer.length;
          while(offset<buffer.length){
            if(!block)block=Buffer.allocUnsafe(Math.min(64*1024,definition.responseLimitBytes-lineBytes+buffer.length));
            const length=Math.min(block.length-blockUsed,buffer.length-offset);
            buffer.copy(block,blockUsed,offset,offset+length);
            offset+=length;blockUsed+=length;
            if(blockUsed===block.length){chunks.push(block);block=null;blockUsed=0;}
          }
        };
        const finish=(error,value)=>{
          if(settled)return;
          if(!error && performance.now()>=deadline)error=ipcTimeout();
          if(error && requestStarted && mutationOperations.has(operation) && !definitiveResponse){
            error.code='HYPERWATCH_IPC_OUTCOME_INDETERMINATE';
          }
          settled=true;
          clearTimeout(timer);
          socket.removeAllListeners('connect');
          socket.removeAllListeners('data');
          // Keep an error sink through destroy: a pending pipe write can fail
          // after a timeout or a response has already settled the request.
          socket.removeAllListeners('end');
          socket.removeAllListeners('close');
          try{socket.destroy();}catch{}
          if(error)reject(error);else resolve(value);
        };
        const timer=setTimeout(()=>finish(ipcTimeout()),remaining);

        socket.on('error',error=>{
          const failure=new Error('HyperWatch IPC connection failed: '+safeError(error?.message));
          // A single-instance Windows pipe briefly disappears while its server
          // closes/recreates it. Retry only before any request may have been sent.
          // Never replay a mutation after write, or retry permission failures.
          failure.retryableConnection=!requestStarted && ['ENOENT','EBUSY'].includes(error?.code);
          finish(failure);
        });
        socket.on('data',chunk=>{
          if(settled)return;
          const buffer=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);
          bytes+=buffer.length;
          if(bytes>(authenticated?definition.responseLimitBytes:4096)){
            finish(new Error('HyperWatch IPC response is too large.'));
            return;
          }
          const newline=buffer.indexOf(10);
          append(newline<0?buffer:buffer.subarray(0,newline));
          if(newline<0)return;
          const trailing=buffer.subarray(newline+1).toString('utf8');
          if(trailing.trim()){
            finish(new Error('HyperWatch IPC response contained unexpected trailing data.'));
            return;
          }
          if(blockUsed)chunks.push(block.subarray(0,blockUsed));
          const line=Buffer.concat(chunks,lineBytes).toString('utf8').replace(/\r$/,'');
          block=null;blockUsed=0;
          chunks=[];
          let response;
          try{response=JSON.parse(line);}catch{
            finish(new Error('HyperWatch IPC response was not valid JSON.'));
            return;
          }
          if(!authenticated){
            const expected=crypto.createHmac('sha256',key).update(`HyperWatch-ServiceIpc-auth-v1|${service}|${HYPERWATCH_IPC_PACKAGE_VERSION}|${nonce}`).digest();
            const proof=typeof response?.proof==='string'?Buffer.from(response.proof,'base64'):Buffer.alloc(0);
            if(response?.kind!=='server-auth' || response.nonce!==nonce || proof.length!==expected.length || !crypto.timingSafeEqual(proof,expected)){
              finish(new Error('HyperWatch IPC server authentication failed.'));return;
            }
            authenticated=true;bytes=0;lineBytes=0;
            sendRequest();return;
          }
          if(!response||typeof response!=='object'||Array.isArray(response)){
            finish(new Error('HyperWatch IPC response has an invalid shape.'));
            return;
          }
          if(response.protocolVersion!==HYPERWATCH_IPC_PROTOCOL_VERSION||
             response.packageVersion!==HYPERWATCH_IPC_PACKAGE_VERSION||
             response.requestId!==requestId){
            finish(new Error('HyperWatch IPC response identity/version mismatch.'));
            return;
          }
          if(typeof response.ok!=='boolean'){
            finish(new Error('HyperWatch IPC response lacks a definitive outcome.'));return;
          }
          if(response.ok!==true){
            definitiveResponse=response.outcomeIndeterminate!==true;
            finish(new Error(safeError(response.error)));
            return;
          }
          definitiveResponse=true;
          finish(null,response);
        });
        socket.on('end',()=>{if(!settled)finish(new Error('HyperWatch IPC service closed before returning a complete response.'));});
        socket.on('close',()=>{if(!settled)finish(new Error('HyperWatch IPC service closed before returning a complete response.'));});

        const sendRequest=()=>{
          if(settled)return;
          if(performance.now()>=deadline){finish(ipcTimeout());return;}
          requestStarted=true;
          try{socket.write(requestBytes);}catch(error){finish(new Error('HyperWatch IPC request write failed: '+safeError(error?.message)));}
        };
        const send=()=>{
          if(settled)return;
          if(performance.now()>=deadline){finish(ipcTimeout());return;}
          try{socket.write(JSON.stringify({kind:'server-auth',service,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,nonce})+'\n');}
          catch{finish(new Error('HyperWatch IPC authentication challenge could not be sent.'));}
        };
        if(socket.connecting)socket.once('connect',send);else send();
      });}catch(error){
        if(!error.retryableConnection)throw error;
        const delay=Math.min(50,deadline-performance.now());
        if(delay<=0)throw ipcTimeout();
        await new Promise(resolve=>setTimeout(resolve,delay));
      }
    }
  }finally{
    key?.fill(0);
    release?.();
  }
}
