// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import http from 'node:http';
import {withLocalGatewayTls} from './gateway-local-tls.mjs';

const fail=()=>Object.assign(new Error('GW_LOCAL_HTTP_REJECTED'),{code:'GW_LOCAL_HTTP_REJECTED'});
const hex=value=>typeof value==='string' && value.length===64 && /^[0-9a-f]{64}$/.test(value);
const token=value=>typeof value==='string' && value.length>=1 && value.length<=4096 && /^[A-Za-z0-9_-]+$/.test(value);
const username=value=>typeof value==='string' && value.length>=1 && value.length<=256 && !/[\x00-\x1f\x7f]/.test(value) && value.trim()===value;

// Dormant, private Core composition only. Callers must retain session/native
// authority separately. No arbitrary endpoint, headers, redirect, proxy, shared
// agent, browser token or public route is accepted here.
async function exchange(grant,authorize,method,pathname,body,decode,deps,owned,remainingMilliseconds=5000,originalFence) {
  if(!grant || !hex(grant.webCertificateSha256) || !hex(grant.webAdmission) || typeof authorize!=='function')throw fail();
  const admission=grant.webAdmission;
  return withLocalGatewayTls({webCertificateSha256:grant.webCertificateSha256,authorize,remainingMilliseconds,originalFence},(socket,fence)=>new Promise((resolve,reject)=>{
    let settled=false;
    const rejectOnce=()=>{if(!settled){settled=true;reject(fail());}};
    // Exactly one request receives this already pinned socket. Keeping that
    // socket alive until the TLS primitive's final authorization prevents the
    // HTTP agent's normal disposal from bypassing the final connection fence.
    const agent=new http.Agent({keepAlive:true,maxSockets:1,maxFreeSockets:1});
    agent.createConnection=()=>socket;
    owned.agent=agent;
    try {
      fence();
      owned.attempt();
      const request=http.request({host:'127.0.0.1',port:8080,method,path:pathname,agent,
        maxHeaderSize:16384,headers:{'X-HyperWatch-Gateway-Admission':admission,
          Connection:'keep-alive',...(body?{'Content-Type':'application/x-www-form-urlencoded','Content-Length':Buffer.byteLength(body)}:{})}},response=>{
        owned.response=response;
        const chunks=[];let bytes=0;
        response.on('error',rejectOnce);response.on('aborted',rejectOnce);
        response.on('data',chunk=>{
          if(settled)return;
          try {fence();bytes+=chunk.length;if(bytes>65536)throw fail();chunks.push(chunk);}
          catch {rejectOnce();}
        });
        response.once('end',()=>{
          if(settled)return;
          try {fence();if(!response.complete)throw fail();const result=decode(response,Buffer.concat(chunks,bytes));fence();settled=true;resolve(result);}
          catch {rejectOnce();}
        });
      });
      owned.request=request;
      request.once('error',rejectOnce);
      fence();request.end(body);
    } catch {rejectOnce();}
  }),{...deps,afterClose:()=>{
    // The TLS primitive calls this only after confirming its exact socket is
    // destroyed, inside the same original deadline. Failed close retains these
    // exact resources through the owner's close-only recovery capability.
    if(owned.response){owned.response.destroy();owned.response=null;}
    if(owned.request){owned.request.destroy();owned.request=null;}
    if(owned.agent){owned.agent.destroy();owned.agent=null;}
  }});
}

async function admitLocalGateway(grant,expectedUsername,authorize,deps,owned,retain,remainingMilliseconds,originalFence) {
  const encrypted=grant?.encryptedToken;
  if(typeof encrypted!=='string' || encrypted.length<64 || encrypted.length>16384 || encrypted.length%4!==0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encrypted) || Buffer.from(encrypted,'base64').toString('base64')!==encrypted)throw fail();
  const body=new URLSearchParams({data:encrypted}).toString();
  return exchange(grant,authorize,'POST','/guacamole/api/tokens',body,(response,raw)=>{
    if(response.statusCode!==200 || !/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(response.headers['content-type']??''))throw fail();
    const text=new TextDecoder('utf-8',{fatal:true}).decode(raw);const result=JSON.parse(text);
    if(result && token(result.authToken))retain(result.authToken);
    if(!result || Array.isArray(result) || !token(result.authToken) || result.dataSource!=='json' || !username(result.username) || result.username!==expectedUsername)throw fail();
    // This result stays private to Core's future owned session registry.
    return Object.freeze({authToken:result.authToken,username:result.username,dataSource:'json'});
  },deps,owned,remainingMilliseconds,originalFence);
}

// Signing out ends a session whose connection to the VM is closed already. It gets
// much more time than signing in, because a sign-out that fails ends every session.
export const signOutMilliseconds=45000;
async function revokeLocalGateway(grant,authorize,authToken,deps,owned) {
  if(!token(authToken))throw fail();
  return exchange(grant,authorize,'DELETE','/guacamole/api/tokens/'+authToken,null,(response,raw)=>{
    if(![200,204].includes(response.statusCode) || raw.length!==0)throw fail();return true;
  },deps,owned,signOutMilliseconds);
}

// Single process-owned issuance. A caller must retain this object before issue.
// An uncertain POST/DELETE is never retried or converted to readiness. Native
// verified worker-stop composition is still required to resolve held states.
export function createLocalGatewayTransport(grant,{expectedUsername,authorize,authorizeCleanup},deps) {
  if(!grant || !hex(grant.webCertificateSha256) || !hex(grant.webAdmission) || !username(expectedUsername) || typeof authorize!=='function' || typeof authorizeCleanup!=='function')throw fail();
  const fixed=Object.freeze({webCertificateSha256:grant.webCertificateSha256,webAdmission:grant.webAdmission,encryptedToken:grant.encryptedToken});
  let state='NEW',knownToken=null,closeOnly=null,attempted=false,busy=false;
  const owned={agent:null,request:null,response:null,attempt:()=>{attempted=true;}};
  const remember=error=>{if(typeof error?.recoverCleanup==='function')closeOnly=error.recoverCleanup;};
  return Object.freeze({
    get state(){return state;},
    get requiresWorkerStop(){return state==='ISSUE_UNCONFIRMED' || state==='REVOCATION_UNCONFIRMED';},
    async issue(remainingMilliseconds=5000,originalFence){
      if(state!=='NEW')throw fail();state='ISSUING';
      try {
        const result=await admitLocalGateway(fixed,expectedUsername,authorize,deps,owned,value=>{knownToken=value;},remainingMilliseconds,originalFence);
        state='ACTIVE';return result;
      } catch(error){remember(error);state=attempted || closeOnly?'ISSUE_UNCONFIRMED':'FAILED_BEFORE_ISSUE';throw error;}
    },
    async revoke(){
      if(state!=='ACTIVE' || !knownToken)throw fail();state='REVOKING';attempted=false;
      try {await revokeLocalGateway(fixed,authorizeCleanup,knownToken,deps,owned);knownToken=null;state='REVOKED';}
      // Without a DELETE the token is still valid, and the caller may try again.
      catch(error){remember(error);state=attempted || closeOnly?'REVOCATION_UNCONFIRMED':'ACTIVE';throw error;}
    },
    recoverManagedCleanup(){
      if(busy)throw fail();busy=true;
      try {if(closeOnly){closeOnly();closeOnly=null;}}
      finally {busy=false;}
      // This proves managed cleanup only. It never clears an uncertain issue
      // or revocation, destroys the held token, authorizes another POST, or
      // asserts an independently verified native worker stop.
    },
  });
}
