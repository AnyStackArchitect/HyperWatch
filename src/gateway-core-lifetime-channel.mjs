// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import net from 'node:net';
import {performance} from 'node:perf_hooks';
import {loadGatewayHelperAuthenticationKey} from './service-ipc.mjs';
import {createGatewayCoreLifetimePeer} from './gateway-core-lifetime-peer.mjs';

const rejected=()=>Object.assign(new Error('GW_CORE_LIFETIME_CHANNEL_REJECTED'),{code:'GW_CORE_LIFETIME_CHANNEL_REJECTED'});
const hex=(value,length)=>typeof value==='string' && value.length===length && /^[0-9a-f]+$/.test(value);
const purpose='HyperWatch-Gateway-CoreLifetime-auth-v1';
const pipe='\\\\.\\pipe\\HyperWatchGatewayCoreLifetime';

// Private/inert adapter. Its eventual owner starts connection work BEFORE the
// concurrent Open/Install RPC that creates the server, and awaits BOTH results.
// This socket's local ACK completion never replaces actual native epoch proof.
// Not registered in production; no endpoint/key/source/clock comes from HTTP.
export function createGatewayCoreLifetimeChannel(build,{
  connect=()=>net.createConnection(pipe),loadKey=loadGatewayHelperAuthenticationKey,
  nonce=()=>crypto.randomBytes(32).toString('hex'),now=()=>performance.now(),
  schedule=setTimeout,cancel=clearTimeout,onLoss=()=>{},
  originalStartupDeadline=()=>Infinity,
}={}){
  if(!build || typeof build!=='object' || Array.isArray(build) || Object.keys(build).length!==2 ||
    !Object.keys(build).every(key=>['sourceCommit','sourceTree'].includes(key)) || !hex(build.sourceCommit,40) || !hex(build.sourceTree,40) ||
    [connect,loadKey,nonce,now,schedule,cancel,onLoss,originalStartupDeadline].some(value=>typeof value!=='function'))throw rejected();
  build=Object.freeze({...build});
  let state='NEW',coreNonce=null,helperEpoch=null,key=null,peer=null,socket=null,observedClose=false,destroyed=false;
  let last=-1,started=null,live=false,publishingStart=false,dead=false,lossFailed=false,startWork=null,resolveStart,rejectStart;
  let watchTimer=null,retryTimer=null,closeTimer=null,closeWork=null,resolveClose,rejectClose;
  let closeDeadline=null,registrations=0,lossPending=0,notifyingLoss=false,finishing=false;
  let input=Buffer.alloc(0),write=null,helloSent=false,retryRequested=false,preparing=false,creatingSocket=false;
  const owner={};
  const time=()=>{
    const current=now();if(!Number.isFinite(current) || current<0 || current<last || current>Number.MAX_SAFE_INTEGER-10000)throw rejected();
    last=current;return current;
  };
  const check=()=>{
    if(dead)throw rejected();const parent=originalStartupDeadline();
    if(parent!==Infinity && (!Number.isFinite(parent) || parent<0))throw rejected();const current=time();
    if(current>=parent)throw rejected();
    if(dead || ((!live || publishingStart) && current-started>=5000) || (write && current>=write.deadline))throw rejected();
    if(live)peer.assertLive();if(dead)throw rejected();
    const finalParent=originalStartupDeadline();if(finalParent!==Infinity && (!Number.isFinite(finalParent) || finalParent<0))throw rejected();
    const final=time();if(dead || final>=finalParent || ((!live || publishingStart) && final-started>=5000) || (write && final>=write.deadline))throw rejected();return final;
  };
  const wipe=()=>{if(key){key.fill(0);key=null;}};
  // Root registration before invoking an injected scheduler: it may reenter any
  // owner method before returning its actual handle. Cancellation has custody too.
  const cancelTimer=slot=>{
    if(!slot)return;slot.cancelled=true;
    if(slot.registering || slot.finished)return;
    slot.finished=true;registrations++;
    try{cancel(slot.handle);}catch{lossFailed=true;}finally{registrations--;}
  };
  const timer=(callback,delay,assign)=>{
    const slot={registering:true,cancelled:false,finished:false,handle:null};
    assign(slot);registrations++;
    try{slot.handle=schedule(()=>{
      if(slot.cancelled || slot.finished)return;
      slot.finished=true;assign(null);callback();
    },delay);}catch{lossFailed=true;slot.finished=true;assign(null);throw rejected();}
    finally{slot.registering=false;registrations--;if(slot.cancelled)cancelTimer(slot);finishClose();}
    return slot;
  };
  const cancelWork=()=>{
    const watch=watchTimer,retry=retryTimer;watchTimer=retryTimer=null;
    cancelTimer(watch);cancelTimer(retry);
  };
  const finishClose=()=>{
    if(!closeWork || !dead || finishing || preparing || creatingSocket || registrations || notifyingLoss || lossPending || (!observedClose && socket) || write)return;
    finishing=true;
    try{
      let expired=false;
      try{expired=time()>=closeDeadline;}catch{lossFailed=true;}
      const held=closeTimer;closeTimer=null;cancelTimer(held);
      // A cancellation callback may run arbitrary code or consume the remaining
      // original budget. Timer delivery order is never deadline evidence.
      try{expired=expired || time()>=closeDeadline;}catch{lossFailed=true;}
      const yes=resolveClose,no=rejectClose;closeWork=null;resolveClose=rejectClose=null;
      if(lossFailed || expired){state='HOLD';no(rejected());}else{state='CLOSED';yes();}
    }finally{finishing=false;}
  };
  const destroy=()=>{
    if(socket && !observedClose && !destroyed){destroyed=true;try{socket.destroy();}catch{lossFailed=true;}}
    finishClose();
  };
  const deny=()=>{
    const first=!dead;if(first)notifyingLoss=true;dead=true;if(state!=='CLOSING' && state!=='CLOSED' && state!=='HOLD')state='DEAD';
    peer?.revoke();wipe();cancelWork();
    if(first){
      rejectStart?.(rejected());
      // Irreversible denial precedes every callback, destroy or cleanup wait.
      notifyingLoss=true;
      try{
        const result=onLoss();
        // Denial is a synchronous void contract. Unexpected asynchronous work
        // remains owned and consumed, and permanently prevents CLEAN cleanup.
        if(result!==undefined){
          lossFailed=true;lossPending++;
          Promise.resolve(result).then(()=>{lossPending--;finishClose();},()=>{lossPending--;finishClose();}).catch(()=>{lossFailed=true;});
        }
      }catch{lossFailed=true;}finally{notifyingLoss=false;}
    }
    destroy();
  };
  const fail=()=>{deny();};
  const watch=()=>{
    try{check();timer(watch,100,value=>{watchTimer=value;});}catch{fail();}
  };
  const guarded=action=>{try{action();}catch{fail();}};
  const send=(bytes,kind,completed)=>{
    const current=check();if(write || !socket || observedClose)throw rejected();
    const entry={bytes,kind,deadline:live?current+8000:Math.min(started,current)+5000};write=entry;check();
    // A throwing/unknown write keeps this exact entry until a real callback.
    // Socket close alone cannot fabricate pending write completion.
    socket.write(bytes,error=>{
      if(write!==entry)return;
      let publish=false;
      try{if(error || dead)throw rejected();check();publish=completed()===true;check();}
      catch{fail();}
      finally{if(write===entry)write=null;finishClose();}
      if(!dead)guarded(()=>{check();if(publish){publishingStart=false;resolveStart(owner);}drain();});
    });
  };
  const receive=frame=>{
    check();
    if(state==='AUTHENTICATING'){
      const text=frame.toString('ascii'),parts=text.split('|');
      if(!Buffer.from(text,'ascii').equals(frame) || parts.length!==3 || parts[0]!=='HWGCLAUTH1' || !hex(parts[1],64) ||
        !/^[A-Za-z0-9+/]{43}=$/.test(parts[2]))throw rejected();
      const actual=Buffer.from(parts[2],'base64');
      const expected=crypto.createHmac('sha256',key).update(`${purpose}|1.3.7|9|${build.sourceCommit}|${build.sourceTree}|${coreNonce}|${parts[1]}`).digest();
      if(actual.toString('base64')!==parts[2] || actual.length!==expected.length || !crypto.timingSafeEqual(actual,expected))throw rejected();
      helperEpoch=parts[1];wipe();peer=createGatewayCoreLifetimePeer({...build,coreNonce,helperEpoch},{now});check();state='WAITING';return;
    }
    if(!peer || !['WAITING','RUNNING'].includes(state))throw rejected();
    const reply=peer.challenge(frame);check();
    send(Buffer.concat([reply,Buffer.from('\n')]),'ack',()=>{
      check();peer.confirmAckSent();check();
      if(!live){publishingStart=true;live=true;state='RUNNING';peer.assertLive();check();return true;}
    });
  };
  const drain=()=>{
    while(!dead && !write){
      check();const newline=input.indexOf(10);if(newline<0){if(input.length>512)throw rejected();return;}
      if(newline===0 || newline>512)throw rejected();
      const frame=input.subarray(0,newline);input=input.subarray(newline+1);
      if(frame.includes(13))throw rejected();receive(frame);
    }
    if(input.length>(write?.kind==='hello'?1026:513))throw rejected();
  };
  const connectNow=()=>{
    check();if(socket && !observedClose)throw rejected();
    creatingSocket=true;
    try{socket=connect();observedClose=false;destroyed=false;retryRequested=false;input=Buffer.alloc(0);}
    catch{lossFailed=true;throw rejected();} // An unreturned allocation cannot be proven closed.
    finally{creatingSocket=false;}
    const owned=socket;
    if(!owned || ['on','once','write','destroy'].some(method=>typeof owned[method]!=='function'))throw rejected();
    owned.on('error',error=>{
      if(owned!==socket || dead)return;
      if(!helloSent && state==='CONNECTING' && ['ENOENT','EBUSY'].includes(error?.code)){retryRequested=true;destroy();}
      else fail();
    });
    owned.on('end',()=>{if(owned===socket && !dead)fail();});
    owned.on('close',()=>{
      if(owned!==socket)return;observedClose=true;
      if(dead){finishClose();return;}
      if(retryRequested && !helloSent){
        guarded(()=>{check();socket=null;timer(()=>guarded(connectNow),50,value=>{retryTimer=value;});});
      }else fail();
    });
    owned.on('data',chunk=>guarded(()=>{
      if(owned!==socket || dead)return;check();if(!Buffer.isBuffer(chunk) || input.length+chunk.length>1026)throw rejected();
      input=Buffer.concat([input,chunk]);drain();
    }));
    const hello=()=>guarded(()=>{
      if(owned!==socket || dead || helloSent)return;check();helloSent=true;state='AUTHENTICATING';
      send(Buffer.from(`HWGCLAUTH1|1.3.7|9|${build.sourceCommit}|${build.sourceTree}|${coreNonce}\n`,'ascii'),'hello',()=>{});
    });
    check();if(owned.connecting)owned.once('connect',hello);else queueMicrotask(hello);
  };
  Object.defineProperties(owner,{
    state:{get:()=>state},coreNonce:{get:()=>coreNonce},helperEpoch:{get:()=>helperEpoch},
    start:{value:()=>{
      if(dead || ['CLOSING','CLOSED','HOLD'].includes(state))return Promise.reject(rejected());
      if(startWork){try{if(live)check();return startWork;}catch{fail();return Promise.reject(rejected());}}
      startWork=new Promise((yes,no)=>{resolveStart=yes;rejectStart=no;});startWork.catch(()=>{});
      preparing=true;
      try{guarded(()=>{
        started=time();coreNonce=nonce();if(!hex(coreNonce,64))throw rejected();check();
        const raw=loadKey();try{if(!Buffer.isBuffer(raw) || raw.length!==32)throw rejected();key=Buffer.from(raw);}finally{if(Buffer.isBuffer(raw))raw.fill(0);}
        state='CONNECTING';check();timer(watch,100,value=>{watchTimer=value;});check();connectNow();
      });}finally{preparing=false;if(dead){wipe();destroy();}finishClose();}
      return startWork;
    }},
    assertLive:{value:()=>{try{check();if(!live || state!=='RUNNING')throw rejected();}catch{fail();throw rejected();}}},
    deny:{value:deny},
    close:{value:()=>{
      if(state==='CLOSED')return Promise.resolve();if(closeWork)return closeWork;
      const result=new Promise((yes,no)=>{resolveClose=yes;rejectClose=no;});closeWork=result;state='CLOSING';
      try{closeDeadline=time()+5000;timer(()=>{if(closeWork===result){const no=rejectClose;state='HOLD';closeWork=null;resolveClose=rejectClose=null;no(rejected());}},5000,value=>{closeTimer=value;});}
      catch{lossFailed=true;deny();if(closeWork===result){const no=rejectClose;state='HOLD';closeWork=null;resolveClose=rejectClose=null;no(rejected());}return result;}
      deny();finishClose();return result;
    }},
  });
  return Object.freeze(owner);
}
