// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';
import {WebSocket,WebSocketServer} from './vendor/ws/wrapper.mjs';
import {expiryTimer,silenceMilliseconds} from './gateway-browser-proof.mjs';
import {withoutPresses} from './gateway-instructions.mjs';
import {recordGatewayTransportFailure} from './gateway-transport-evidence.mjs';
const closeStage=(side,code)=>[1000,1001,1005,1006,1008,1009,1011].includes(code)?`${side}-closed-${code}`:`${side}-closed-other`;

const rejected=()=>Object.assign(new Error('GW_BROWSER_WEBSOCKET_REJECTED'),{code:'GW_BROWSER_WEBSOCKET_REJECTED'});

// Private owned browser leg. Core must authenticate the actual upgrade request,
// root this owner in its session bridge, then explicitly accept. No listener,
// upstream connection or HTTP101 is created by constructing this object.
// While the session is paused authorize waits, now stands still, pausedMilliseconds
// grows and assertFresh refuses to let data pass.
export function createGatewayBrowserWebSocket({request,socket,head,authorize,assertForward,assertFresh,pausedMilliseconds,onMessage,onFailure,now=()=>performance.now()}){
  if(!request || !socket || ['write','destroy','on','pause'].some(key=>typeof socket[key]!=='function') || !Buffer.isBuffer(head) || head.length>65536 ||
     [authorize,assertForward,assertFresh,pausedMilliseconds,onMessage,onFailure,now].some(value=>typeof value!=='function'))throw rejected();
  const single=name=>{
    if(!Array.isArray(request.rawHeaders) || request.rawHeaders.length%2!==0)throw rejected();
    const values=[];for(let index=0;index<request.rawHeaders.length;index+=2){
      if(typeof request.rawHeaders[index]!=='string' || typeof request.rawHeaders[index+1]!=='string')throw rejected();
      if(request.rawHeaders[index].toLowerCase()===name)values.push(request.rawHeaders[index+1]);
    }
    if(values.length>1)throw rejected();return values[0];
  };
  const headers=Object.fromEntries(['upgrade','connection','sec-websocket-key','sec-websocket-version','sec-websocket-protocol'].map(name=>[name,single(name)]));
  const key=headers['sec-websocket-key'];
  if(request.method!=='GET' || !/^websocket$/i.test(headers.upgrade??'') || !/^upgrade$/i.test(headers.connection??'') ||
     headers['sec-websocket-version']!=='13' || headers['sec-websocket-protocol']!=='guacamole' || typeof key!=='string' ||
     Buffer.from(key,'base64').length!==16 || Buffer.from(key,'base64').toString('base64')!==key ||
     (single('sec-websocket-extensions')!==undefined && (single('sec-websocket-extensions').length>2048 || !/^[\x20-\x7e]*$/.test(single('sec-websocket-extensions')))) || single('transfer-encoding')!==undefined || ![undefined,'0'].includes(single('content-length')))throw rejected();
  const upgradeRequest={method:'GET',url:request.url,headers};
  let state='NEW',accepted=false,websocket=null,server=null,opening=null,closing=null,closeWork=null,last=-1,permit=null,handshake=null,notified=false;
  let tail=Promise.resolve(),queued=0,queuedBytes=0,bufferedBytes=0,pendingText=null;const buffered=[],early=[],inflight=new Set(),notifications=new Set(),producers=new Set();let earlyBytes=0,producerBytes=0;
  const clock=()=>{const current=now();if(!Number.isFinite(current) || current<0 || current<last)throw rejected();last=current;return current;};
  const budget=(milliseconds=5000,outer=()=>5000,maximum=5000)=>{
    if(!Number.isFinite(milliseconds) || milliseconds<100 || milliseconds>maximum || typeof outer!=='function')throw rejected();
    const start=clock();let expired=false;
    const left=()=>{if(expired)throw rejected();const own=milliseconds-(clock()-start),remaining=outer();if(own<100 || !Number.isFinite(remaining) || remaining<100 || remaining>maximum)throw rejected();return Math.min(own,remaining);};
    left.expire=()=>{expired=true;};return left;
  };
  const ownedClose=()=>{
    let failed=false;
    for(const action of [()=>{if(websocket && websocket.readyState!==WebSocket.CLOSED)websocket.terminate();},()=>{if(!socket.destroyed)socket.destroy();}])try{action();}catch{failed=true;}
    return !failed && socket.destroyed;
  };
  const deny=stage=>{
    if(state==='CLOSED' || notified)return;notified=true;state='HOLD';
    recordGatewayTransportFailure(stage);
    for(const producer of producers)producer.fail();producers.clear();producerBytes=0;ownedClose();
    try{const pending=Promise.resolve(onFailure());notifications.add(pending);const remove=()=>notifications.delete(pending);pending.then(remove,remove);}catch{}
  };
  const live=(draining=false)=>{if((state!=='OPEN' && !(draining && state==='DRAINING')) || socket.destroyed || websocket?.readyState!==WebSocket.OPEN)throw rejected();assertForward();};
  const within=async(work,left)=>{
    let cancel=()=>{},result;try{result=await Promise.race([work,new Promise((_,fail)=>{cancel=expiryTimer(left,()=>{left.expire();fail(rejected());});})]);}
    finally{cancel();}left();return result;
  };
  const writing=(fence,action,draining=false)=>{
    if(permit)throw rejected();permit=()=>{live(draining);assertFresh();fence();};
    try{permit();return action();}finally{permit=null;}
  };
  // Guard BEFORE handleUpgrade. Its first write precedes both setSocket(head)
  // and the callback. Record acceptance before attempting that write; a lost
  // or throwing HTTP101 is never permission for HTTP fallback/adoption.
  const originalWrite=socket.write;
  socket.write=function(...args){
    try{
      if(state==='ACCEPTING' && handshake){
        const bytes=Buffer.isBuffer(args[0])?args[0]:Buffer.from(args[0]);
        if(!bytes.toString('ascii').startsWith('HTTP/1.1 101 Switching Protocols\r\n'))throw rejected();
        assertForward();handshake();handshake=null;accepted=true;
      }else{if(!permit)throw rejected();permit();}
      return Reflect.apply(originalWrite,socket,args);
    }catch{deny('browser-write');const callback=args.at(-1);if(typeof callback==='function')queueMicrotask(()=>callback(rejected()));return false;}
  };
  socket.on('error',()=>deny('browser-socket-error'));socket.once('close',()=>{if(state!=='CLOSED')deny('browser-socket-closed');});socket.pause();
  const enqueue=(bytes,action,originalLeft=null,batch=null)=>{
    if(queued>=4 || queuedBytes+bytes>262144){deny('browser-input-capacity');return Promise.reject(rejected());}
    let left;try{live();left=originalLeft??budget();left();}catch{deny('browser-input-budget');return Promise.reject(rejected());}
    queued++;queuedBytes+=bytes;
    let phase='queued';
    const work=tail.then(async()=>{try{
      if(batch){batch.started=true;if(pendingText===batch)pendingText=null;}
      live();left();phase='authorizing';await within(authorize(left()),left);live();left();phase='forwarding';return await action(left);
    }catch{deny('browser-input-forward');throw rejected();}});
    inflight.add(work);const remove=()=>inflight.delete(work);work.then(remove,remove);
    const pending=within(work,left).catch(()=>{deny(phase==='queued'?'browser-input-queued-deadline':phase==='authorizing'?'browser-input-authorize-deadline':'browser-input-forward-deadline');throw rejected();});
    tail=pending.catch(()=>{}).finally(()=>{
      queued--;queuedBytes-=batch?batch.bytes:bytes;if(batch)batch.text='';
      if(state==='OPEN' && queued===0)try{websocket.resume();}catch{deny('browser-resume');}
    });return pending;
  };
  const promote=()=>{
    while(producers.size){
      const producer=producers.values().next().value;
      if(buffered.length>=4 || bufferedBytes+producer.size>262144)return;
      clearTimeout(producer.timer);
      try{assertForward();producer.left();}
      catch{deny('browser-output-promote');throw rejected();}
      producers.delete(producer);producerBytes-=producer.size;
      buffered.push({text:producer.text,fence:producer.fence});bufferedBytes+=producer.size;producer.resolve();
    }
  };
  const sendNow=async(text,fence,draining=false)=>{
    live(draining);fence();const bytes=Buffer.from(text);if(bytes.length>65579)throw rejected();
    for(let offset=0;offset<bytes.length;){
      let end=Math.min(offset+65536,bytes.length);while(end<bytes.length && (bytes[end]&0xc0)===0x80)end--;
      // A browser on a busy computer takes the display in late. Whatever waits
      // for it passes only while the session is still confirmed.
      const data=bytes.subarray(offset,end),left=budget(silenceMilliseconds,()=>{fence();return silenceMilliseconds;},silenceMilliseconds);
      await within(authorize(Math.min(5000,left())),left);
      live(draining);if(websocket.bufferedAmount+data.length>262144)throw rejected();left();
      const work=new Promise((resolve,fail)=>{
        try{writing(left,()=>websocket.send(data,{binary:false,compress:false},error=>{if(error)fail(rejected());else resolve();}),draining);}catch{fail(rejected());}
      });
      inflight.add(work);const remove=()=>inflight.delete(work);work.then(remove,remove);await within(work,left);live(draining);left();offset=end;
    }
  };
  const dispatch=item=>{
    // Guacamole is an ordered text stream. Adjacent inputs which have not
    // begun their native check may share one bounded forwarding operation.
    // Keep the first input's deadline, four pending operations/256KiB, and
    // at most twelve frames/64KiB per batch. Never join across a ping or into
    // an operation whose authorization has already started.
    if(item.kind==='text' && pendingText && !pendingText.started && pendingText.count<12 && pendingText.bytes+item.data.length<=65536){
      try{
        live();item.left();pendingText.left();if(queuedBytes+item.data.length>262144)throw rejected();
        pendingText.text+=item.text;pendingText.bytes+=item.data.length;pendingText.count++;queuedBytes+=item.data.length;return;
      }catch{deny('browser-input-capacity');return;}
    }
    const batch=item.kind==='text'?{text:item.text,bytes:item.data.length,count:1,started:false,left:item.left,paused:item.paused}:null;
    pendingText=batch;
    const pending=enqueue(item.data.length,async left=>{
      if(batch){
        // Keys and clicks from before or during a pause would reach the guest late.
        const text=pausedMilliseconds()>batch.paused?withoutPresses(batch.text):batch.text;
        if(text)await onMessage(text,left);live();left();
      }
      else{writing(left,()=>websocket.pong(item.data));live();left();}
    },item.left,batch);
    pending.catch(()=>{});
  };
  const input=(kind,data,binary=false)=>{
    try{
      if(binary || !Buffer.isBuffer(data) || data.length>(kind==='text'?65536:125))throw rejected();
      const item={kind,data:Buffer.from(data),text:kind==='text'?new TextDecoder('utf-8',{fatal:true}).decode(data):null,left:budget(),paused:pausedMilliseconds()};
      websocket.pause();
      if(state!=='OPEN'){
        if(!accepted || !['ACCEPTING','UPGRADED','DRAINING'].includes(state) || early.length>=4 || earlyBytes+data.length>262144)throw rejected();
        early.push(item);earlyBytes+=data.length;return;
      }
      dispatch(item);
    }catch{deny('browser-input-format');}
  };
  class OwnedWebSocket extends WebSocket{
    constructor(...args){
      super(...args);websocket=this;
      this.on('error',()=>deny('browser-ws-error'));this.once('close',code=>deny(closeStage('browser',code)));
      this.on('message',(data,binary)=>input('text',data,binary));
      this.on('ping',data=>input('ping',data));
    }
  }
  return Object.freeze({
    get state(){return state;},get accepted(){return accepted;},
    deny,
    async send(text,fence){
      if(typeof text!=='string' || !text.isWellFormed() || Buffer.byteLength(text)>65579 || typeof fence!=='function')throw rejected();
      if(['NEW','ACCEPTING','UPGRADED','DRAINING'].includes(state)){
        const size=Buffer.byteLength(text);
        if(producers.size || buffered.length>=4 || bufferedBytes+size>262144){
          if(producers.size>=4 || producerBytes+size>262144)throw rejected();
          await new Promise((resolve,reject)=>{
            const producer={text,fence,size,resolve,timer:null,left:budget(5000,()=>{fence();return 5000;}),
              fail(){clearTimeout(producer.timer);producers.delete(producer);producerBytes-=size;reject(rejected());}};
            producers.add(producer);producerBytes+=size;producer.timer=setTimeout(()=>deny('browser-output-wait'),5000);promote();
          });return;
        }
        assertForward();fence();buffered.push({text,fence});bufferedBytes+=size;return;
      }
      try{await sendNow(text,fence);}catch{deny('browser-output');throw rejected();}
    },
    accept(remainingMilliseconds=5000,originalFence=()=>5000){
      if(state!=='NEW')return Promise.reject(rejected());let left;
      try{left=budget(remainingMilliseconds,originalFence);assertForward();}catch{deny('browser-open');return Promise.reject(rejected());}
      state='ACCEPTING';
      opening=(async()=>{
        await within(authorize(left()),left);assertForward();left();
        handshake=left;
        server=new WebSocketServer({noServer:true,clientTracking:false,WebSocket:OwnedWebSocket,autoPong:false,perMessageDeflate:false,
          allowSynchronousEvents:false,skipUTF8Validation:false,maxPayload:65536,maxFragments:64,maxBufferedChunks:64,closeTimeout:1000,
          handleProtocols:protocols=>protocols.size===1 && protocols.has('guacamole')?'guacamole':false});
        server.on('error',()=>deny('browser-open'));
        server.handleUpgrade(upgradeRequest,socket,head,actual=>{
          if(actual!==websocket || state!=='ACCEPTING' || !accepted || handshake!==null)throw rejected();state='UPGRADED';
        });
        if(state!=='UPGRADED' || socket.destroyed)throw rejected();assertForward();left();
        await within(authorize(left()),left);assertForward();left();
        if(state!=='UPGRADED' || socket.destroyed)throw rejected();state='DRAINING';
        // Concurrent downstream sends join the same bounded FIFO until every
        // earlier item, including the initial UUID, has crossed its own fence.
        promote();while(buffered.length){
          const item=buffered[0];await sendNow(item.text,()=>{item.fence();left();},true);
          buffered.shift();bufferedBytes-=Buffer.byteLength(item.text);
          // Reserve freed space for oldest pending producers BEFORE resolving
          // them; a new sender cannot overtake a larger producer still waiting.
          promote();
        }
        live(true);left();state='OPEN';
        const retained=early.splice(0);earlyBytes=0;for(const item of retained)dispatch(item);
        live();left();if(queued===0)websocket.resume();live();left();
      })().catch(()=>{deny('browser-open');throw rejected();});return opening;
    },
    close(){
      if(state==='CLOSED')return Promise.resolve();if(closing)return closing;deny('browser-close-requested');
      if(!closeWork){closeWork=(async()=>{try{await opening;}catch{}if(!ownedClose())throw rejected();await tail;await Promise.allSettled([...inflight]);buffered.length=0;bufferedBytes=0;early.length=0;earlyBytes=0;pendingText=null;state='CLOSED';})();closeWork.catch(()=>{closeWork=null;state='HOLD';});}
      let timer;closing=Promise.race([closeWork,new Promise((_,fail)=>{timer=setTimeout(()=>fail(rejected()),5000);})]).finally(()=>{clearTimeout(timer);closing=null;});return closing;
    },
  });
}
