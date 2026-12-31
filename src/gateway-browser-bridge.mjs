// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {createHash} from 'node:crypto';
import {expiryTimer,silenceMilliseconds} from './gateway-browser-proof.mjs';
import {recordGatewayTransportFailure} from './gateway-transport-evidence.mjs';

const deny=()=>Object.assign(new Error('GW_BROWSER_BRIDGE_REJECTED'),{code:'GW_BROWSER_BRIDGE_REJECTED'});
const uuid=value=>typeof value==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const exact=(value,keys)=>value && typeof value==='object' && !Array.isArray(value) && Object.keys(value).length===keys.length && Object.keys(value).every(key=>keys.includes(key));
const digest=value=>createHash('sha256').update(value).digest('hex');

// One private Core bridge per registry session. Its upstream is always the
// existing pinned/native-owned WebSocket, including when the browser uses HTTP
// fallback. Neither upstream tokens nor its tunnel UUID cross to a browser.
// Import/construction performs no socket operation; registry custody precedes
// any later explicit connect. HTTP authentication/routing remains separate.
export function createGatewayBrowserBridge({registry,request,sessionId}){
  if(!registry || ['ownTunnel','createUpstream','authorize'].some(key=>typeof registry[key]!=='function') || !uuid(sessionId))throw deny();
  let state='NEW',upstream=null,browser=null,lease=null,opening=null,closing=null,closeWork=null,last=-1,first=true,prefix='',denied=false;
  let bytes=0,nextRead=1,lastAck=0,batch=null,readPending=null,readers=0,writers=0,nextWrite=1,writePending=null,lastWrite=null;
  const messages=[],waiters=new Set(),producers=new Set();
  // The clock of the session stands still while it is paused.
  const clock=()=>{const current=lease.clock();if(!Number.isFinite(current) || current<0 || current<last)throw deny();last=current;return current;};
  const live=()=>{if(!['CONNECTING','HTTP','WEBSOCKET'].includes(state))throw deny();lease.assertLive();};
  const budget=(milliseconds=5000,originalFence=()=>5000,maximum=5000)=>{
    if(!Number.isFinite(milliseconds) || milliseconds<100 || milliseconds>maximum || typeof originalFence!=='function')throw deny();
    const start=clock();let expired=false;
    const left=()=>{const own=milliseconds-(clock()-start),outer=originalFence();if(expired || own<100 || !Number.isFinite(outer) || outer<100 || outer>maximum)throw deny();return Math.min(own,outer);};
    left.expire=()=>{expired=true;};return left;
  };
  const wake=()=>{for(const waiter of waiters)waiter();waiters.clear();};
  const fail=stage=>{
    if(state==='CLOSED' || denied)return;denied=true;state='HOLD';
    // The first teardown names its fixed cause (HW-22); the legs it closes
    // below cannot report a reason of their own after this latch.
    if(stage)recordGatewayTransportFailure(stage);
    for(const producer of producers)producer.fail(deny());producers.clear();wake();
    try{browser?.deny();}catch{}
    try{upstream?.deny();}catch{}
  };
  const fault=stage=>{fail(stage);lease?.revoke(stage?null:undefined);};
  const close=()=>{
    if(state==='CLOSED')return Promise.resolve();if(closing)return closing;fail();
    if(!closeWork){
      closeWork=(async()=>{
        try{await opening;}catch{}
        // Attempt both exact legs even when one close fails. Keep the actual
        // attempt rooted across a timeout; retries cannot duplicate its effects.
        let failed=false;for(const owner of [browser,upstream])if(owner)try{await owner.close();}catch{failed=true;}
        if(failed)throw deny();messages.length=0;bytes=0;batch=null;prefix='';lastWrite=null;state='CLOSED';
      })();closeWork.catch(()=>{closeWork=null;state='HOLD';});
    }
    let timer;closing=Promise.race([closeWork,new Promise((_,reject)=>{timer=setTimeout(()=>reject(deny()),5000);})])
      .catch(()=>{if(state!=='CLOSED')state='HOLD';throw deny();}).finally(()=>{clearTimeout(timer);closing=null;});return closing;
  };
  const instruction=text=>{
    if(!first)return text;prefix+=text;
    if(prefix.length<43){if(!/^0?(?:\.(?:,(?:3(?:6(?:\.[0-9a-f-]*)?)?)?)?)?$/.test(prefix))throw deny();return '';}
    if(!/^0\.,36\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12};/.test(prefix))throw deny();
    const output='0.,36.'+sessionId+';'+prefix.slice(43);prefix='';first=false;return output;
  };
  const receive=async(text,fence)=>{
    live();fence();const output=instruction(text);if(!output)return;
    if(state==='WEBSOCKET'){
      await browser.send(output,()=>{live();fence();});live();fence();return;
    }
    const size=Buffer.byteLength(output);if(size>65536+43)throw deny();
    if(bytes+size>262144){
      if(producers.size>=4)throw deny();
      await new Promise((resolve,reject)=>{
        const producer={resolve,fail:reject},cancel=expiryTimer(budget(silenceMilliseconds,()=>silenceMilliseconds,silenceMilliseconds),()=>{producers.delete(producer);reject(deny());});
        producers.add(producer);
        producer.resolve=()=>{cancel();resolve();};producer.fail=error=>{cancel();reject(error);};
      });
      live();fence();
      // Startup may have drained the buffer and committed WebSocket mode while
      // this producer was waiting. It must forward on that leg, never append
      // an unreachable HTTP batch after the transition.
      if(state==='WEBSOCKET'){await browser.send(output,()=>{live();fence();});live();fence();return;}
      if(bytes+size>262144)throw deny();
    }
    live();fence();messages.push(output);bytes+=size;wake();
  };
  const resource=Object.freeze({deny:fail,close});
  lease=registry.ownTunnel(request,sessionId,resource);
  try{upstream=registry.createUpstream(request,sessionId,{onMessage:receive,onFailure:fault});}
  catch{fault();throw deny();}
  const authorize=async(context,left)=>{live();await within(registry.authorize(context,sessionId,left()),left);live();left();};
  const within=async(work,left)=>{
    let cancel=()=>{},result;
    try{result=await Promise.race([work,new Promise((_,reject)=>{cancel=expiryTimer(left,()=>{left.expire();reject(deny());});})]);}
    finally{cancel();}
    live();left();return result;
  };
  // The page asks again after this. The session itself goes on.
  const busy=()=>Object.assign(deny(),{busy:true});
  const output=(value,left)=>{
    // The HTTP adapter must call this after serialization, immediately before
    // writing response bytes. It is private and never serializes to JSON.
    Object.defineProperty(value,'assertOutput',{value:()=>{live();left();}});live();left();return Object.freeze(value);
  };
  const connect=(context,mode,ownedBrowser,remainingMilliseconds=5000,originalFence=()=>5000)=>{
    if(state!=='NEW')return Promise.reject(deny());
    if(mode==='WEBSOCKET' && (!ownedBrowser || ['send','deny','close'].some(key=>typeof ownedBrowser[key]!=='function')))return Promise.reject(deny());
    let left;try{left=budget(remainingMilliseconds,originalFence);}catch{return Promise.reject(deny());}
    state='CONNECTING';browser=ownedBrowser??null;
    opening=(async()=>{
      await authorize(context,left);await upstream.connect(left(),left);live();left();
      if(mode==='WEBSOCKET'){
        // No HTTP consumer has observed these buffered bytes yet.
        for(const message of messages){await browser.send(message,()=>{live();left();});live();left();}
        messages.length=0;bytes=0;
      }
      live();left();state=mode;
      if(mode==='WEBSOCKET'){for(const producer of producers)producer.resolve();producers.clear();}
      live();left();
    })().catch(()=>{fault('bridge-connect');throw deny();});return opening;
  };
  return Object.freeze({
    get state(){return state;},
    get bufferedBytes(){return bytes;},
    connectHttp(context,remainingMilliseconds=5000,originalFence=()=>5000){return connect(context,'HTTP',null,remainingMilliseconds,originalFence);},
    connectWebSocket(context,ownedBrowser,remainingMilliseconds=5000,originalFence=()=>5000){return connect(context,'WEBSOCKET',ownedBrowser,remainingMilliseconds,originalFence);},
    async read(context,value,remainingMilliseconds=5000,originalFence=()=>5000){
      if(state!=='HTTP' || !exact(value,['ack']) || !Number.isSafeInteger(value.ack) || value.ack<0)throw deny();
      if(readers>=2)throw busy();
      const ack=value.ack,left=budget(remainingMilliseconds,originalFence);readers++;
      try{
        await authorize(context,left);
        if(readPending && readPending.ack!==ack)throw deny();
        if(!readPending){
          if(batch){
            if(ack===batch.sequence){lastAck=batch.sequence;bytes-=batch.bytes;batch=null;for(const producer of producers)producer.resolve();producers.clear();}
            else if(ack!==lastAck)throw deny();
          }else if(ack!==lastAck)throw deny();
          const pending={ack,promise:null};readPending=pending;
          // This belongs to the session and not to the request that started it, which may
          // run out of time. The next request gets the result then.
          pending.promise=Promise.resolve().then(async()=>{
            try{
              if(!batch && messages.length===0){
                await new Promise(resolve=>{
                  let timer;const finish=()=>{clearTimeout(timer);waiters.delete(finish);resolve();};
                  waiters.add(finish);timer=setTimeout(finish,1000);
                });live();
              }
              if(!batch){
                if(nextRead>1000000)throw deny();
                const data=Object.freeze(messages.splice(0));batch=Object.freeze({sequence:nextRead++,messages:data,bytes:data.reduce((sum,item)=>sum+Buffer.byteLength(item),0)});
              }
              return batch;
            }catch{fault('bridge-http-read');throw deny();}
            finally{if(readPending===pending)readPending=null;}
          });
        }
        const result=await within(readPending.promise,left);
        await authorize(context,left);
        try{lease.assertFresh();}catch{live();throw busy();}
        return output({sequence:result.sequence,messages:result.messages},left);
      }finally{readers--;}
    },
    async write(context,value,remainingMilliseconds=5000,originalFence=()=>5000){
      if(state!=='HTTP' || !exact(value,['sequence','data']) || !Number.isSafeInteger(value.sequence) || value.sequence<1 || value.sequence>1000000 ||
         typeof value.data!=='string' || !value.data.isWellFormed() || Buffer.byteLength(value.data)>65536)throw deny();
      if(writers>=4)throw busy();
      const sequence=value.sequence,data=value.data,hash=digest(data),left=budget(remainingMilliseconds,originalFence);writers++;
      try{
        // Every retry establishes its own current authority before it may
        // observe a pending or cached result. The single effect is shared.
        await authorize(context,left);let work;
        if(writePending){
          if(sequence!==writePending.sequence || hash!==writePending.hash)throw deny();work=writePending.promise;
        }else if(lastWrite && sequence===lastWrite.sequence){
          if(hash!==lastWrite.hash)throw deny();work=Promise.resolve(sequence);
        }else{
          if(sequence!==nextWrite)throw deny();const pending={sequence,hash,promise:null};writePending=pending;
          pending.promise=Promise.resolve().then(async()=>{
            try{
              live();const own=budget();await upstream.send(data,own(),own);live();
              lastWrite=Object.freeze({sequence,hash});nextWrite++;writePending=null;return sequence;
            }catch{fault('bridge-http-write');throw deny();}
          });work=pending.promise;
        }
        const accepted=await within(work,left);await authorize(context,left);return output({accepted},left);
      }finally{writers--;}
    },
    async sendWebSocket(data,remainingMilliseconds=5000,originalFence=()=>5000){
      if(state!=='WEBSOCKET' || typeof data!=='string' || !data.isWellFormed() || Buffer.byteLength(data)>65536)throw deny();
      const left=budget(remainingMilliseconds,originalFence);try{live();await within(lease.authorize(left()),left);live();left();await upstream.send(data,left(),left);live();left();}
      catch{fault('bridge-send');throw deny();}
    },
    assertLive:live,
    assertFresh(){live();lease.assertFresh();},
    clock:()=>lease.clock(),
    pausedMilliseconds:()=>lease.pausedMilliseconds(),
    async authorizeWebSocket(remainingMilliseconds=5000,originalFence=()=>5000){
      const left=budget(remainingMilliseconds,originalFence);live();await within(lease.authorize(left()),left);live();left();
    },
    deny:fault,close,
  });
}
