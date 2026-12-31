// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';

const rejected=()=>Object.assign(new Error('GW_CORE_LIFETIME_PEER_REJECTED'),{code:'GW_CORE_LIFETIME_PEER_REJECTED'});
const hex=(value,length)=>typeof value==='string' && value.length===length && /^[0-9a-f]+$/.test(value);

// Private, inert wire primitive. The future retained, server-authenticated Core
// channel supplies this binding; caller fields or a healthy parser alone cannot
// establish native/installation authority. No IPC, timer or platform effect.
export function createGatewayCoreLifetimePeer(binding={}, {now=()=>performance.now()}={}){
  if(!binding || typeof binding!=='object' || Array.isArray(binding) || Object.keys(binding).length!==4 || Object.keys(binding).some(key=>!['sourceCommit','sourceTree','coreNonce','helperEpoch'].includes(key)))throw rejected();
  const {sourceCommit,sourceTree,coreNonce,helperEpoch}=binding;
  if(!hex(sourceCommit,40) || !hex(sourceTree,40) || !hex(coreNonce,64) || !hex(helperEpoch,64) || typeof now!=='function')throw rejected();
  const prefix=`HWGCL1|1.3.7|9|${sourceCommit}|${sourceTree}|${coreNonce}|${helperEpoch}|`;
  let dead=false,lastClock=-1,lastSequence=-1,lastNonce=null,deadline=null,pending=null;
  const revoke=()=>{const first=!dead;dead=true;return first;};
  const clock=()=>{
    if(dead)throw rejected();const current=now();
    if(dead || !Number.isFinite(current) || current<0 || current<lastClock || current>Number.MAX_SAFE_INTEGER-10000 || (deadline!==null && current>=deadline))throw rejected();
    lastClock=current;return current;
  };
  const guard=action=>{try{return action();}catch{revoke();throw rejected();}};
  return Object.freeze({
    get revoked(){return dead;},
    revoke,
    challenge(frame){return guard(()=>{
      const received=clock();
      if(pending || !Buffer.isBuffer(frame) || frame.length===0 || frame.length>512)throw rejected();
      const text=frame.toString('ascii');
      if(!Buffer.from(text,'ascii').equals(frame) || !text.startsWith(prefix))throw rejected();
      const parts=text.slice(prefix.length).split('|');
      if(parts.length!==3 || !hex(parts[0],64) || parts[0]===lastNonce || !/^(0|[1-9][0-9]{0,15})$/.test(parts[1]) || parts[2]!=='CHALLENGE')throw rejected();
      const sequence=Number(parts[1]);
      if(!Number.isSafeInteger(sequence) || sequence>=Number.MAX_SAFE_INTEGER || sequence!==lastSequence+1)throw rejected();
      const bytes=Buffer.from(`${prefix}${parts[0]}|${sequence}|ACK`,'ascii');
      // The first answer belongs to the start. Later ones may take what is left of
      // the lease, two seconds after the last one that counts.
      pending=Object.freeze({sequence,nonce:parts[0],received,ackDeadline:deadline===null?received+5000:Math.min(deadline,received+8000)});
      if(clock()>=pending.ackDeadline)throw rejected();return bytes;
    });},
    confirmAckSent(){return guard(()=>{
      const current=clock();if(!pending || current>=pending.ackDeadline)throw rejected();
      // Local ACK completion is protocol progress, not proof that the helper
      // accepted it. Actual native fences must still check its retained epoch.
      if(clock()>=pending.ackDeadline)throw rejected();
      lastSequence=pending.sequence;lastNonce=pending.nonce;deadline=pending.received+10000;pending=null;
    });},
    assertLive(){return guard(()=>{clock();if(lastSequence<0)throw rejected();clock();});},
  });
}
