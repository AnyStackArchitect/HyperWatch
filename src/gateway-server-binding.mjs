// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';
import {accessPolicy,roleAtLeast} from './auth.mjs';
import {json} from './http-utils.mjs';
import {isGatewayInstalledAdmission,consumeGatewayInstalledAdmission} from './gateway-installed-admission.mjs';
import {createGatewayCoreOwner} from './gateway-core-owner.mjs';
import {managedGatewayUpgradeMilliseconds} from './gateway-tunnel-boundary.mjs';

const denied=()=>Object.assign(new Error('GW_SERVER_BINDING_REJECTED'),{code:'GW_SERVER_BINDING_REJECTED'});
const managed=req=>typeof req?.url==='string' && req.url.startsWith('/api/managed-rdp/');
// Stopping the gateway takes several seconds on a busy server. The service gives
// Core 30 seconds to exit (CoreStopExitMilliseconds in HyperWatch.ServiceHost.cs).
export const gatewayStopMilliseconds=25000;
const installedBindings=new WeakSet();
export const isInstalledGatewayServerBinding=value=>value!==null && typeof value==='object' && installedBindings.has(value);

// Startup failure still owns the attempted native opening. Settle its real
// cleanup before returning the failure to bootstrap; otherwise process exit
// can strand the exact helper owner until a later recovery client appears.
export async function startGatewayServerBinding(binding){
  try{await binding.start();}
  catch(startError){
    try{await binding.stop();}
    catch(closeError){throw new AggregateError([startError,closeError],'GW_GATEWAY_STARTUP_CLEANUP_UNCONFIRMED');}
    throw startError;
  }
}

// Private server composition. Production selection requires a one-use local
// receipt from actual installed inspection. Serialized metadata and request or
// environment flags cannot create it. Tests may inject an inert private owner;
// that seam is not native authority or installed qualification evidence.
export function createGatewayServerBinding({owner=null,admission=null,currentState=null,recordSession=null,now=()=>performance.now()}={}){
  let installed=false;
  if(admission?.admitted===true){
    if(owner!==null || !isGatewayInstalledAdmission(admission) || currentState===null ||
       Object.keys(currentState).length!==3 || ['getCluster','getLatestSnapshot','getSetting'].some(key=>typeof currentState[key]!=='function') || !consumeGatewayInstalledAdmission(admission))throw denied();
    owner=createGatewayCoreOwner({build:admission.build,approvedOrigin:admission.approvedOrigin,startupOperation:admission.startupOperation,...currentState,recordSession,now});
    installed=true;
  }else if(admission!==null && (admission.admitted!==false || !['UNAVAILABLE','BLOCKED'].includes(admission.state) || owner!==null))throw denied();
  if(typeof now!=='function' || (owner!==null && ['start','stop','observeAuthenticated','handleHttp','handleUpgrade'].some(key=>typeof owner[key]!=='function')))throw denied();
  let reachedRunning=false,state=owner===null?'UNAVAILABLE':'NEW',startup=null,stopping=null,ownerStop=null,last=-1,drainWork=null;
  const sockets=new Set(),pending=new Set();
  const clock=()=>{const at=now();if(!Number.isFinite(at) || at<0 || at<last || at>Number.MAX_SAFE_INTEGER-managedGatewayUpgradeMilliseconds)throw denied();last=at;return at;};
  const retain=work=>{pending.add(work);work.then(()=>pending.delete(work),()=>pending.delete(work));return work;};
  const beginOwnerStop=()=>{
    if(owner===null || ownerStop)return ownerStop;
    let resolve,reject;const attempt=new Promise((yes,no)=>{resolve=yes;reject=no;});ownerStop=attempt;
    attempt.catch(()=>{if(ownerStop===attempt)ownerStop=null;});
    try{Promise.resolve(owner.stop()).then(resolve,reject);}catch{reject(denied());}return attempt;
  };
  // Ingress rejected before transfer stays owned by the HTTP server. No new
  // auth, timer or private work is admitted. Global shutdown also awaits the
  // real server.close callback; binding closure is not server socket closure.
  const rejectIngress=socket=>{try{socket.destroy();}catch{}return Promise.reject(denied());};
  const close=entry=>{try{entry.socket.destroy();}catch{};}; // close event, not destroy(), proves closure
  const rejectSocket=(entry,status=403)=>{
    if(entry.rejected)return;entry.rejected=true;
    try{if(!entry.delegated && !entry.socket.destroyed && entry.socket.writable)entry.socket.end(`HTTP/1.1 ${status} ${status===503?'Service Unavailable':status===401?'Unauthorized':'Forbidden'}\r\nConnection: close\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n`);}catch{}
    close(entry);
  };
  const bounded=async(work,deadline,onFailure=()=>{})=>{
    let timer,result,failed=false;
    try{
      const left=deadline-clock();if(left<=0)throw denied();
      result=await Promise.race([work,new Promise((resolve,reject)=>{timer=setTimeout(()=>reject(denied()),left);})]);
      if(clock()>=deadline)throw denied();
    }catch{failed=true;onFailure();}
    finally{try{clearTimeout(timer);}catch{failed=true;onFailure();}}
    // Timer disposal itself is fallible work in the same original budget.
    try{if(failed || clock()>=deadline)throw denied();}catch{onFailure();throw denied();}
    return result;
  };
  const binding=Object.freeze({
    get state(){return state;},get pendingCount(){return pending.size;},get retainedSocketCount(){return sockets.size;},
    get installedRuntimeAvailable(){return installed && state==='RUNNING' && owner?.state==='RUNNING' && owner?.sessionState!=='HOLD';},
    // HW-41: an installed gateway that was serving and then latched HOLD stays
    // fail-closed until Core restarts and re-proves helper custody.
    get recoveryRequired(){return installed && reachedRunning && (state==='HOLD' || owner?.state==='HOLD' || owner?.sessionState==='HOLD');},
    start(){
      if(!['UNAVAILABLE','NEW','STARTING','RUNNING','MAINTENANCE'].includes(state))return Promise.reject(denied());
      if(startup)return startup;if(owner===null)return startup=Promise.resolve();
      state='STARTING';startup=retain(Promise.resolve().then(async()=>{if(state!=='STARTING')throw denied();await owner.start();if(state!=='STARTING')throw denied();state=owner.state==='REMOVED'?'MAINTENANCE':'RUNNING';if(state==='RUNNING')reachedRunning=true;}).catch(()=>{if(state!=='STOPPING')state='HOLD';throw denied();}));return startup;
    },
    observeAuthenticated(req){
      // The server calls this for every successful actual authentication,
      // including a Reader proof before generic authorization can reject it.
      if(owner===null && state==='UNAVAILABLE')return;
      if(state!=='RUNNING')return;
      try{owner.observeAuthenticated(req);}catch{state='HOLD';beginOwnerStop();throw denied();}
    },
    async handleHttp(req,res){
      if(!managed(req))return false;
      if(state!=='RUNNING'){json(res,503,{error:'Managed remote access is unavailable.'});return true;}
      return owner.handleHttp(req,res);
    },
    handleUpgrade(req,socket,head,authenticate){
      if(!socket || typeof socket.on!=='function' || typeof socket.once!=='function' || typeof socket.off!=='function' || typeof socket.destroy!=='function')return Promise.reject(denied());
      if(!['UNAVAILABLE','RUNNING'].includes(state))return rejectIngress(socket);
      // At most 64 admitted sockets, and unknown closure keeps its slot charged.
      // Any signed-in user can send upgrade requests, so one too many is only
      // refused. It must not end the sessions of others.
      if(sockets.size>=64)return rejectIngress(socket);
      const entry={socket,rejected:false,finished:false,closed:false};sockets.add(entry);
      const release=()=>{if(entry.closed && entry.finished)sockets.delete(entry);};
      const error=()=>{entry.rejected=true;close(entry);};
      socket.on('error',error);socket.once('close',()=>{entry.closed=true;socket.off('error',error);release();});
      let deadline,authenticationDeadline,clockFailed=false;
      try{const started=clock();deadline=started+managedGatewayUpgradeMilliseconds;authenticationDeadline=started+5000;}catch{clockFailed=true;}
      if(clockFailed){rejectSocket(entry);entry.finished=true;release();return Promise.reject(denied());}
      const originalBudget=Object.freeze({deadline,assertAdmitted:()=>{
        if(state!=='RUNNING' || entry.closed || entry.rejected || socket.destroyed)throw denied();
      }});
      const work=retain(Promise.resolve().then(async()=>{
        if(!managed(req) || typeof authenticate!=='function' || !Buffer.isBuffer(head) || head.length>4096 || !['UNAVAILABLE','RUNNING'].includes(state) || entry.closed || entry.rejected || socket.destroyed)throw denied();
        const result=await authenticate(req);
        if(clock()>=authenticationDeadline || entry.closed || entry.rejected || socket.destroyed)throw denied();
        if(result?.ok!==true){rejectSocket(entry,[401,403,503].includes(result?.status)?result.status:403);return;}
        // authenticate is the actual server's shared IIS adapter; it records
        // this request's new principal/time and calls observeAuthenticated.
        if(!roleAtLeast(req.hyperwatchUser?.role,accessPolicy(req.method,new URL(req.url,'http://localhost').pathname).requiredRole))throw denied();
        if(state!=='RUNNING'){rejectSocket(entry,503);return;}
        if(clock()>=deadline || state!=='RUNNING' || entry.closed || entry.rejected || socket.destroyed)throw denied();
        entry.delegated=true;
        if(await owner.handleUpgrade(req,socket,head,originalBudget)!==true)throw denied();
        if(clock()>=deadline || state!=='RUNNING' || entry.closed || entry.rejected || socket.destroyed)throw denied();
        return true;
      }).catch(()=>{rejectSocket(entry);throw denied();}).finally(()=>{entry.finished=true;release();}));
      return bounded(work,deadline,()=>{entry.rejected=true;close(entry);}).then(accepted=>{
        if(clock()>=deadline || (accepted===true && (state!=='RUNNING' || entry.closed || entry.rejected || socket.destroyed)))throw denied();
        return accepted===true;
      }).catch(()=>{rejectSocket(entry);throw denied();});
    },
    stop(){
      if(state==='CLOSED')return Promise.resolve();if(stopping)return stopping;
      state='STOPPING';let resolve,reject;const result=new Promise((yes,no)=>{resolve=yes;reject=no;});stopping=result;
      // The original budget begins before owner.stop or any socket close.
      let deadline,clockFailed=false;try{deadline=clock()+gatewayStopMilliseconds;}catch{clockFailed=true;}
      const stopAttempt=beginOwnerStop();
      for(const entry of sockets){entry.rejected=true;close(entry);}
      if(clockFailed){state='HOLD';stopping=null;reject(denied());return result;}
      // A timed-out wrapper does not create another underlying drain on
      // retry. Keep the same pending startup/owner/upgrade obligations rooted.
      if(!drainWork){
        const completion=retain(Promise.resolve().then(async()=>{
          if(startup)try{await startup;}catch{}
          if(stopAttempt)await stopAttempt;
          const work=[...pending].filter(value=>value!==completion);await Promise.allSettled(work);
          if(sockets.size!==0 || pending.size!==1)throw denied();
        }));
        drainWork=completion;
        const settled=()=>{if(drainWork===completion)drainWork=null;};completion.then(settled,settled);
      }
      const completion=drainWork;
      const fail=()=>{state='HOLD';stopping=null;reject(denied());};
      bounded(completion,deadline).then(()=>{
        try{if(clock()>=deadline || state!=='STOPPING' || sockets.size!==0 || pending.size!==0)throw denied();}
        catch{fail();return;}
        // Only pure owned metadata separates the final fence and publication.
        state='CLOSED';stopping=null;resolve();
      },fail);return result;
    },
  });
  if(installed)installedBindings.add(binding);
  return binding;
}
