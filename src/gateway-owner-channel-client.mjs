// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';
import {callHyperWatchService,HYPERWATCH_IPC_PROTOCOL_VERSION,HYPERWATCH_IPC_PACKAGE_VERSION} from './service-ipc.mjs';
import {createGatewayCoreLifetimeChannel} from './gateway-core-lifetime-channel.mjs';
import {captureGatewayOwnerIdentity,captureGatewayOwnerReply} from './gateway-owner-identity.mjs';
import {createGatewayOwnerRecovery} from './gateway-owner-recovery.mjs';
import {recordGatewayTransportFailure} from './gateway-transport-evidence.mjs';

const retained=new Set();
const rejected=()=>Object.assign(new Error('GW_OWNER_CHANNEL_CLIENT_REJECTED'),{code:'GW_OWNER_CHANNEL_CLIENT_REJECTED'});
const hex=(value,length)=>typeof value==='string' && value.length===length && /^[0-9a-f]+$/.test(value);
const exact=(value,names)=>{
  if(value===null || typeof value!=='object' || ![Object.prototype,null].includes(Object.getPrototypeOf(value)))return false;
  const fields=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(fields);
  return keys.length===names.length && keys.every(key=>typeof key==='string' && names.includes(key) && fields[key].enumerable && Object.hasOwn(fields[key],'value'));
};
// A grant request or a check that runs out of time ends every session, because its
// outcome is unknown then. On a server without a free processor either can take many
// seconds, so both may take this long. Late answers pause the sessions meanwhile.
// The Host Helper allows the same (GatewayHostRequestBudget.TransportMilliseconds).
export const gatewayRequestMilliseconds=30000;
const maximum=operation=>['GatewayTransportIssue','GatewayTransportValidate'].includes(operation)?gatewayRequestMilliseconds:['GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeRemovalOpen','GatewayRuntimeRemove','GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeClose','GatewayRuntimeRecover'].includes(operation)?660000:5000;
const forwardOperations=new Set(['GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeRemove','GatewayRuntimeInspect','GatewayTransportIssue','GatewayTransportValidate']);

// Private source-bound composition. Construction is inert; the first explicit
// Open/Install starts the retained channel BEFORE concurrently submitting IPC.
// Neither a local ACK nor an owner-shaped response alone publishes live state.
export function createGatewayOwnerChannelClient(source,{
  call=callHyperWatchService,lifetime=createGatewayCoreLifetimeChannel,now=()=>performance.now(),onLoss=()=>{},
}={}){
  if(!exact(source,['sourceCommit','sourceTree']) || !hex(source.sourceCommit,40) || !hex(source.sourceTree,40) ||
     [call,lifetime,now,onLoss].some(value=>typeof value!=='function'))throw rejected();
  const fixed=Object.freeze({...source}),pending=new Set();
  let state='NEW',channel=null,owner=null,core=null,last=-1,dead=false,cleanupBusy=false,notificationFailed=false,recoveryTarget,recovery=null,openingSubmitted=false,paired=false;
  const held={};
  const clock=()=>{const value=now();if(!Number.isFinite(value) || value<0 || value<last || value>Number.MAX_SAFE_INTEGER-660000)throw rejected();last=value;return value;};
  const budget=(milliseconds,cap,parent=Infinity)=>{
    const began=clock();if(!Number.isInteger(milliseconds) || milliseconds<100 || milliseconds>cap || (parent!==Infinity && (!Number.isFinite(parent) || parent<0)))throw rejected();let failed=false;
    const deadline=Math.min(began+milliseconds,parent);
    return {deadline,fail(){failed=true;},left(){
      if(failed)throw rejected();try{const left=Math.floor(deadline-clock());if(left<1)throw rejected();return left;}catch{failed=true;throw rejected();}
    }};
  };
  const release=()=>{if(state==='CLOSED' && pending.size===0)retained.delete(held);};
  const track=work=>{
    pending.add(work);work.then(()=>{pending.delete(work);release();},()=>{pending.delete(work);release();});return work;
  };
  const loss=()=>{
    const first=!dead;dead=true;if(state!=='RECOVERING' && state!=='CLOSED')state='HOLD';
    if(first){try{const work=onLoss();if(work!==undefined){notificationFailed=true;track(Promise.resolve(work));}}catch{notificationFailed=true;}}
  };
  const deny=()=>{loss();try{channel?.deny();}catch{notificationFailed=true;}};
  const wait=async(work,age)=>{
    let timer;
    try{
      const value=await Promise.race([work,new Promise((yes,no)=>{timer=setTimeout(()=>{age.fail();no(rejected());},age.left());})]);
      clearTimeout(timer);timer=null;age.left();return value;
    }catch{age.fail();throw rejected();}finally{clearTimeout(timer);}
  };
  const wire=async(operation,payload,age)=>{
    let stage='owner-ipc-capacity';
    try{
    if(pending.size>=64)throw rejected();age.left();
    // The original clock's irreversible failure latch also fences this queued
    // callback if timer setup or an earlier sampled clock fails before it runs.
    const work=track(Promise.resolve().then(()=>call('helper',operation,payload,{timeoutMs:age.left()})));
    stage='owner-ipc-call';
    const response=await wait(work,age);
    stage='owner-ipc-reply';
    const short=exact(response,['ok','result']),full=exact(response,['protocolVersion','packageVersion','requestId','ok','result']);
    if((!short && !full) || response.ok!==true || (full && (response.protocolVersion!==HYPERWATCH_IPC_PROTOCOL_VERSION ||
       response.packageVersion!==HYPERWATCH_IPC_PACKAGE_VERSION || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(response.requestId))))throw rejected();
    age.left();return response;
    }catch{recordGatewayTransportFailure(stage);throw rejected();}
  };
  const assertLive=()=>{
    try{
      if(dead || state!=='LIVE' || !channel || !owner)throw rejected();channel.assertLive();
      if(dead || channel.coreNonce!==owner.coreNonce || channel.helperEpoch!==owner.helperEpoch)throw rejected();
    }catch{recordGatewayTransportFailure('owner-channel-live');deny();throw rejected();}
  };
  const open=async(operation,payload,age)=>{
    if(state!=='NEW' || retained.size>=64)throw rejected();
    const expected=operation==='GatewayRuntimeInstall'?['sourceCommit','sourceTree','manifestSha256']:['sourceCommit','sourceTree'];
      if(!exact(payload,expected) || payload.sourceCommit!==fixed.sourceCommit || payload.sourceTree!==fixed.sourceTree ||
         (operation==='GatewayRuntimeInstall' && !hex(payload.manifestSha256,64)))throw rejected();
    retained.add(held);state='OPENING';
    try{
      // Same monotonic clock and immutable absolute parent deadline. The
      // callback reads metadata only; dependencies sample their own clock last
      // and enforce BOTH their own maximum and this original caller deadline.
      channel=lifetime(fixed,{onLoss:loss,now,originalStartupDeadline:()=>paired?Infinity:age.deadline});
      if(!channel || ['start','assertLive','deny','close'].some(name=>typeof channel[name]!=='function'))throw rejected();
      if(dead)throw rejected();age.left();
      const starting=track(Promise.resolve(channel.start()));core=channel.coreNonce;
      if(dead || !hex(core,64))throw rejected();age.left();
      openingSubmitted=true;const responseWork=wire(operation,Object.freeze({...payload,coreNonce:core}),age);
      const [response]=await wait(Promise.all([responseWork,starting]),age);
      const raw=response.result;
      if(!exact(raw,['owner','result']))throw rejected();
      const selected=captureGatewayOwnerIdentity(raw.owner,fixed.sourceCommit,fixed.sourceTree);
      // Read actual authenticated channel identity after BOTH results settle.
      channel.assertLive();
      if(dead || selected.coreNonce!==core || channel.coreNonce!==core || selected.helperEpoch!==channel.helperEpoch ||
         !exact(raw.result,['retained']) || raw.result.retained!==true)throw rejected();
      age.left();if(dead || state!=='OPENING')throw rejected();paired=true;owner=selected;state='LIVE';return {...response,result:raw.result};
    }catch{deny();throw rejected();}
  };
  const recover=async age=>{
    if(state==='CLOSED'){age.left();return {ok:true,result:{closed:true}};}
    if(state==='NEW' || cleanupBusy)throw rejected();cleanupBusy=true;state='RECOVERING';deny();
    try{
      if(!channel || (openingSubmitted && !hex(core,64)))throw rejected();
      await wait(track(Promise.resolve().then(()=>channel.close())),age);
      // No cleanup/Describe can run around an unresolved original opening or
      // forwarding call. Timeouts retain its actual work for a later retry.
      await wait(Promise.allSettled([...pending]),age);
      if(recovery?.pendingCount)throw rejected();
      if(openingSubmitted){
        recovery=createGatewayOwnerRecovery(fixed,{call,now,originalDeadline:()=>age.deadline});
        if(recoveryTarget===undefined)recoveryTarget=owner??await recovery.describe(core,Math.min(5000,age.left()));
        const target=recoveryTarget;age.left();
        if(target===null)await recovery.reconcile(null,age.left());else await recovery.recover(target,age.left());
      }
      if(notificationFailed || pending.size!==0 || recovery?.pendingCount)throw rejected();age.left();
      state='CLOSED';release();return {ok:true,result:{closed:true}};
    }catch{state='HOLD';throw rejected();}finally{cleanupBusy=false;}
  };
  const api=Object.freeze({
    get state(){return state;},get pendingCount(){return pending.size+(recovery?.pendingCount??0);},assertLive,deny,
    async call(service,operation,payload,options){
      try{
        const age=budget(options?.timeoutMs,maximum(operation),options?.originalDeadline??Infinity);
        if(service!=='helper')throw rejected();
        if(operation==='GatewayRuntimeOpen' || operation==='GatewayRuntimeInstall' || operation==='GatewayRuntimeRemovalOpen')return await open(operation,payload,age);
        if(operation==='GatewayRuntimeRecover'){
          if(!exact(payload,[]))throw rejected();return await recover(age);
        }
        if(!forwardOperations.has(operation) || payload===null || typeof payload!=='object' || Object.hasOwn(payload,'owner'))throw rejected();
        assertLive();const wanted=owner;
        const response=await wire(operation,Object.freeze({...payload,owner:wanted}),age);
        let result;try{result=captureGatewayOwnerReply(response.result,wanted).result;}catch{recordGatewayTransportFailure('owner-identity-reply');throw rejected();}
        assertLive();age.left();if(dead || state!=='LIVE')throw rejected();return {...response,result};
      }catch{if(state!=='NEW' && state!=='CLOSED')deny();throw rejected();}
    },
  });
  held.owner=api;return api;
}
