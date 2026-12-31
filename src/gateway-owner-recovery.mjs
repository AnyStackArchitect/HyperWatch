// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';
import {callHyperWatchService,HYPERWATCH_IPC_PROTOCOL_VERSION,HYPERWATCH_IPC_PACKAGE_VERSION} from './service-ipc.mjs';
import {captureGatewayOwnerReply,captureGatewayReconcileTarget} from './gateway-owner-identity.mjs';
const rejected=()=>Object.assign(new Error('GW_OWNER_RECOVERY_REJECTED'),{code:'GW_OWNER_RECOVERY_REJECTED'});
const hex=(value,size)=>typeof value==='string' && value.length===size && /^[0-9a-f]+$/.test(value);
const exact=(value,names)=>{
  if(value===null || typeof value!=='object' || ![Object.prototype,null].includes(Object.getPrototypeOf(value)))return false;
  const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors);
  return keys.length===names.length && keys.every(key=>typeof key==='string' && names.includes(key) && descriptors[key].enumerable && Object.hasOwn(descriptors[key],'value'));
};
// Private exact-target cleanup IPC only. Describe is observation, not health,
// stopped proof or adoption. No remembered request ID selects a current owner;
// every cleanup sends the caller's immutable snapshot, including explicit null.
// Construction is inert. Installed composition remains separately gated.
export function createGatewayOwnerRecovery(source,{call=callHyperWatchService,now=()=>performance.now(),originalDeadline=()=>Infinity}={}){
  if(!exact(source,['sourceCommit','sourceTree']) || !hex(source.sourceCommit,40) || !hex(source.sourceTree,40) || typeof call!=='function' || typeof now!=='function' || typeof originalDeadline!=='function')throw rejected();
  const fixed=Object.freeze({...source}),pending=new Set();let last=-1;
  const clock=()=>{const value=now();if(!Number.isFinite(value) || value<0 || value<last)throw rejected();last=value;return value;};
  const invoke=async(operation,payload,milliseconds,maximum,began)=>{
    let timer,failed=false;try{
      if(!Number.isInteger(milliseconds) || milliseconds<100 || milliseconds>maximum || pending.size>=64)throw rejected();
      const left=()=>{if(failed)throw rejected();try{
        const parent=originalDeadline();if(parent!==Infinity && (!Number.isFinite(parent) || parent<0))throw rejected();
        const current=clock(),remaining=Math.floor(Math.min(milliseconds-(current-began),parent-current));
        if(remaining<1)throw rejected();return remaining;
      }catch{failed=true;throw rejected();}};
      const held={operation,payload,response:null};pending.add(held);
      // Root before executing even a synchronous/reentrant injected caller.
      const work=Promise.resolve().then(()=>call('helper',operation,payload,{timeoutMs:left()})).then(response=>{held.response=response;return response;});
      work.then(()=>pending.delete(held),()=>pending.delete(held));
      const response=await Promise.race([work,new Promise((resolve,fail)=>{timer=setTimeout(()=>{failed=true;fail(rejected());},left());})]);
      clearTimeout(timer);timer=null;left();
      const short=exact(response,['ok','result']),full=exact(response,['protocolVersion','packageVersion','requestId','ok','result']);
      if((!short && !full) || response.ok!==true)throw rejected();
      if(full && (response.protocolVersion!==HYPERWATCH_IPC_PROTOCOL_VERSION || response.packageVersion!==HYPERWATCH_IPC_PACKAGE_VERSION || typeof response.requestId!=='string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(response.requestId)))throw rejected();
      return {value:response.result,left};
    }catch{failed=true;throw rejected();}finally{clearTimeout(timer);}
  };
  const cleanup=async(operation,expected,milliseconds)=>{
    try{
      const began=clock(),target=captureGatewayReconcileTarget(expected,fixed.sourceCommit,fixed.sourceTree);
      if(target===null && operation!=='GatewayRuntimeReconcile')throw rejected();
      const response=await invoke(operation,Object.freeze({...fixed,owner:target}),milliseconds,660000,began),raw=response.value;
      if(!exact(raw,['owner','result']))throw rejected();
      if(target===null){if(raw.owner!==null)throw rejected();}
      else captureGatewayOwnerReply(raw,target);
      if(!exact(raw.result,['closed']) || raw.result.closed!==true)throw rejected();
      const result=Object.freeze({owner:target,result:Object.freeze({closed:true})});response.left();return result;
    }catch{throw rejected();}
  };
  return Object.freeze({
    get pendingCount(){return pending.size;},
    async describe(coreNonce=null,milliseconds=5000){
      try{
        const began=clock();if(coreNonce!==null && !hex(coreNonce,64))throw rejected();
        const response=await invoke('GatewayRuntimeDescribe',Object.freeze({...fixed,coreNonce}),milliseconds,5000,began),raw=response.value;
        if(!exact(raw,['owner']))throw rejected();
        const owner=captureGatewayReconcileTarget(raw.owner,fixed.sourceCommit,fixed.sourceTree);
        if(owner!==null && coreNonce!==null && owner.coreNonce!==coreNonce)throw rejected();
        response.left();return owner;
      }catch{throw rejected();}
    },
    reconcile(expected,milliseconds=660000){return cleanup('GatewayRuntimeReconcile',expected,milliseconds);},
    recover(expected,milliseconds=660000){return cleanup('GatewayRuntimeRecover',expected,milliseconds);},
    close(expected,milliseconds=660000){return cleanup('GatewayRuntimeClose',expected,milliseconds);},
  });
}
