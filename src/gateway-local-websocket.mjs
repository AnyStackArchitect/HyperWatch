// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import tls from 'node:tls';
import http from 'node:http';
import crypto from 'node:crypto';
import {performance} from 'node:perf_hooks';
import WebSocket from './vendor/ws/wrapper.mjs';
import {expiryTimer,silenceMilliseconds} from './gateway-browser-proof.mjs';
import {instructions} from './gateway-instructions.mjs';
import {recordGatewayTransportFailure} from './gateway-transport-evidence.mjs';
const closeStage=(side,code)=>[1000,1001,1005,1006,1008,1009,1011].includes(code)?`${side}-closed-${code}`:`${side}-closed-other`;

const reject=()=>Object.assign(new Error('GW_LOCAL_WEBSOCKET_REJECTED'),{code:'GW_LOCAL_WEBSOCKET_REJECTED'});
const hex=value=>typeof value==='string' && /^[0-9a-f]{64}$/.test(value);
const token=value=>typeof value==='string' && value.length>=1 && value.length<=4096 && /^[A-Za-z0-9_-]+$/.test(value);
const title=value=>typeof value==='string' && value.length>=1 && value.length<=180 && value.isWellFormed() && !/\p{Cc}/u.test(value);

// Tomcat's Whole<String> endpoint has an 8KiB default text buffer. Each
// message also needs complete Guacamole instructions: delimiters inside a
// length-prefixed element must never become message boundaries.
const upstreamMessages=text=>{
  if(Buffer.byteLength(text)<=8192)return [text];
  const messages=[];let group='',bytes=0;
  for(const {text:instruction} of instructions(text)){
    const size=Buffer.byteLength(instruction);if(size>8192)throw reject();
    if(bytes+size>8192){messages.push(group);group='';bytes=0;}
    group+=instruction;bytes+=size;
  }
  if(group)messages.push(group);return messages;
};
// guacd ends a session when it receives nothing for 15 seconds. The browser can be
// silent for longer, so Core sends this much more often whenever nothing else was sent.
const keepAliveMilliseconds=4000,keepAlive='3.nop;';

// Private owned upstream only. Core must retain this object BEFORE connect(),
// bind authorize to the actual retained native grant/current policy, and bind
// assertForward to its synchronous session revocation latch. authorize waits while
// the session is paused, now stands still meanwhile, and assertFresh refuses to let
// data pass then. No caller URL, headers, proxy, redirect, browser token or native
// context is accepted.
export function createLocalGatewayWebSocket(grant,{authToken,connectionId,authorize,assertForward,assertFresh,onMessage,onFailure},
  {connect=tls.connect,now=()=>performance.now()}={}){
  if(!hex(grant?.webCertificateSha256) || !hex(grant?.webAdmission) || !token(authToken) || !title(connectionId) ||
     [authorize,assertForward,assertFresh,onMessage,onFailure,connect,now].some(value=>typeof value!=='function'))throw reject();
  const pin=Buffer.from(grant.webCertificateSha256,'hex'),admission=grant.webAdmission;
  const query=new URLSearchParams({token:authToken,GUAC_ID:connectionId,GUAC_TYPE:'c',GUAC_DATA_SOURCE:'json',GUAC_WIDTH:'1024',GUAC_HEIGHT:'768',GUAC_DPI:'96'});
  let state='NEW',socket=null,websocket=null,request=null,agent=null,opening=null,closing=null,closeWork=null,last=-1,denyAttempted=false;
  // Each direction has its own line. A slow browser then delays its display only,
  // and not what it sends itself.
  const newLine=()=>({tail:Promise.resolve(),queued:0,bytes:0}),input=newLine(),output=newLine();
  let pendingReceive=null,sent=false,keepAliveTimer=null;
  const early=[],inflight=new Set(),notifications=new Set();let earlyBytes=0,agentClosed=false,writePermit=null,upgradeAllowed=false,handshakeFence=null;
  const clock=()=>{const current=now();if(!Number.isFinite(current) || current<0 || current<last)throw reject();last=current;return current;};
  const destroyOwned=()=>{
    let failed=false;
    // Each exact owner gets its close attempt even if another one throws.
    for(const action of [()=>{if(websocket && websocket.readyState!==WebSocket.CLOSED)websocket.terminate();},
      ()=>{if(request && !request.destroyed)request.destroy();},()=>{if(socket && !socket.destroyed)socket.destroy();},
      ()=>{if(agent && !agentClosed){agent.destroy();agentClosed=true;}}])try{action();}catch{failed=true;}
    return !failed && (!socket || socket.destroyed);
  };
  const deny=stage=>{
    if(state==='CLOSED')return;state='DENIED';pendingReceive=null;clearInterval(keepAliveTimer);
    if(!denyAttempted){
      denyAttempted=true;
      recordGatewayTransportFailure(stage);
      if(!destroyOwned())state='HOLD';
      try{
        const pending=Promise.resolve(onFailure());notifications.add(pending);
        const remove=()=>notifications.delete(pending);pending.then(remove,remove);
      }catch{}
    }
  };
  const live=()=>{
    if(state!=='OPEN' || socket?.destroyed || websocket?.readyState!==WebSocket.OPEN)throw reject();
    assertForward();
  };
  const writing=(fence,action)=>{
    if(writePermit)throw reject();writePermit=()=>{live();fence();};
    try{writePermit();return action();}finally{writePermit=null;}
  };
  const guardSocketWrites=()=>{
    const original=socket.write;
    socket.write=function(...args){
      try{
        if(state==='CONNECTING' && upgradeAllowed)handshakeFence();
        else{live();if(!writePermit)throw reject();writePermit();}
        return Reflect.apply(original,socket,args);
      }catch{
        // ws emits some automatic close/error control frames outside its public
        // message API. Terminate without echo instead of allowing those writes
        // to bypass the current session latch and explicit native permit.
        deny('upstream-write');const callback=args.at(-1);if(typeof callback==='function')queueMicrotask(()=>callback(reject()));return false;
      }
    };
  };
  const budget=(milliseconds,maximum=5000)=>{
    if(!Number.isFinite(milliseconds) || milliseconds<100 || milliseconds>maximum)throw reject();
    const start=clock();return()=>{const remaining=milliseconds-(clock()-start);if(remaining<100)throw reject();return remaining;};
  };
  const dataFence=left=>()=>{assertFresh();left();};
  const enqueue=(line,bytes,action,left,batch=null)=>{
    if(line.queued>=4 || line.bytes+bytes>262144){deny('upstream-capacity');return Promise.reject(reject());}
    try{live();left();}catch{deny('upstream-input-budget');return Promise.reject(reject());}
    // A ping seals an earlier receive batch so joining later display data can
    // never move it ahead of an intervening operation.
    if(line===output)pendingReceive=batch;line.queued++;line.bytes+=bytes;
    const work=line.tail.then(async()=>{
      if(batch){batch.started=true;if(pendingReceive===batch)pendingReceive=null;}
      try{live();await authorize(Math.min(5000,left()));live();left();return await action(left);}
      catch{deny('upstream-forward');throw reject();}
    });
    inflight.add(work);const remove=()=>inflight.delete(work);work.then(remove,remove);
    let cancel=()=>{};
    const pending=Promise.race([work,new Promise((_,fail)=>{cancel=expiryTimer(left,()=>{deny('upstream-deadline');fail(reject());});})])
      .finally(()=>cancel())
      .then(result=>{live();left();return result;}).catch(()=>{deny('upstream-result-deadline');throw reject();});
    line.tail=pending.catch(()=>{}).finally(()=>{
      line.queued--;line.bytes-=batch?batch.bytes:bytes;if(batch)batch.text='';
      // Incoming data pauses reads until everything received so far is passed on.
      if(state==='OPEN' && line===output && line.queued===0)try{websocket.resume();}catch{deny('upstream-resume');}
    });return pending;
  };
  const message=data=>{
    if(!Buffer.isBuffer(data) || data.length>65536)throw reject();
    return new TextDecoder('utf-8',{fatal:true}).decode(data);
  };
  const receive=(data,binary)=>{
    try{
      if(binary)throw reject();const text=message(data);
      if(state==='CONNECTING'){
        if(early.length>=4 || earlyBytes+data.length>262144)throw reject();
        early.push(Buffer.from(data));earlyBytes+=data.length;websocket.pause();return;
      }
      // A browser on a busy computer takes the display in late, so this has longer
      // than input has.
      live();websocket.pause();const original=budget(silenceMilliseconds,silenceMilliseconds);
      // Guacamole is an ordered text stream, not one instruction per WebSocket
      // message. A display burst may share a check only while its batch has
      // not started authorization. Retain the first arrival's deadline, four
      // queued operations/256KiB, and twelve frames/64KiB.
      if(pendingReceive && !pendingReceive.started && pendingReceive.count<12 && pendingReceive.bytes+data.length<=65536){
        original();pendingReceive.left();
        if(output.bytes+data.length>262144){deny('upstream-capacity');throw reject();}
        pendingReceive.text+=text;pendingReceive.bytes+=data.length;pendingReceive.count++;output.bytes+=data.length;return;
      }
      const batch={text,bytes:data.length,count:1,started:false,left:original};
      enqueue(output,data.length,async effectFence=>{
        const outputFence=()=>{live();effectFence();};
        outputFence();await onMessage(batch.text,outputFence);outputFence();
      },original,batch).catch(()=>{});
    }catch{deny('upstream-input-format');}
  };
  const closeSocket=async()=>{
    // Explicit close-only retry acts on these same retained objects. It does
    // not reconnect or claim that the native worker or web token was revoked.
    state='DENIED';
    if(!destroyOwned())throw reject();
    await input.tail;await output.tail;
    await Promise.allSettled([...inflight]);
    if(socket && !socket.destroyed)throw reject();
    early.length=0;earlyBytes=0;
    state='CLOSED';
  };
  return Object.freeze({
    get state(){return state;},
    deny,
    connect(remainingMilliseconds=5000,originalFence=()=>5000){
      if(state!=='NEW' || typeof originalFence!=='function')return Promise.reject(reject());
      let left;try{left=budget(remainingMilliseconds);assertForward();}catch{deny('upstream-open');return Promise.reject(reject());}
      state='CONNECTING';
      const fence=(allowOpen=false)=>{
        if(state!=='CONNECTING' && !(allowOpen && state==='OPEN'))throw reject();assertForward();const own=left(),outer=originalFence();
        if(!Number.isFinite(outer) || outer<100 || outer>5000)throw reject();return Math.min(own,outer);
      };
      handshakeFence=fence;
      let timeout;
      const work=async()=>{
        fence();await authorize(fence());fence();
        socket=connect({host:'127.0.0.1',port:8080,rejectUnauthorized:false,minVersion:'TLSv1.2',maxVersion:'TLSv1.3',ALPNProtocols:['http/1.1']});
        socket.on('error',()=>deny('upstream-socket-error'));socket.once('close',()=>{if(state!=='CLOSED')deny('upstream-socket-closed');});
        guardSocketWrites();
        await new Promise((resolve,fail)=>{
          socket.once('error',()=>fail(reject()));socket.once('close',()=>fail(reject()));
          socket.once('secureConnect',()=>{
            try{
              fence();if(socket.destroyed || !['TLSv1.2','TLSv1.3'].includes(socket.getProtocol()))throw reject();
              const raw=socket.getPeerCertificate()?.raw;
              if(!Buffer.isBuffer(raw) || raw.length===0 || raw.length>16384 || !crypto.timingSafeEqual(crypto.createHash('sha256').update(raw).digest(),pin))throw reject();
              fence();resolve();
            }catch{fail(reject());}
          });
        });
        fence();await authorize(fence());fence();upgradeAllowed=true;
        agent=new http.Agent({keepAlive:false,maxSockets:1,maxFreeSockets:0});let used=false;
        agent.createConnection=()=>{fence();if(used || socket.destroyed)throw reject();used=true;return socket;};
        await new Promise((resolve,fail)=>{
          try{
            // finishRequest roots the actual ws/request BEFORE private output.
            new WebSocket('ws://127.0.0.1:8080/guacamole/websocket-tunnel?'+query,'guacamole',{
              agent,followRedirects:false,perMessageDeflate:false,skipUTF8Validation:false,autoPong:false,
              maxPayload:65536,maxFragments:64,maxBufferedChunks:64,maxHeaderSize:16384,closeTimeout:1000,
              headers:{'X-HyperWatch-Gateway-Admission':admission,Origin:'https://127.0.0.1:8080'},
              finishRequest:(actual,owned)=>{
                request=actual;websocket=owned;
                owned.on('error',()=>{deny('upstream-ws-error');fail(reject());});owned.once('close',code=>{deny(closeStage('upstream',code));fail(reject());});
                owned.on('upgrade',response=>{
                  // HTTP upgrade bytes are finished. From this boundary even
                  // vendor control frames require an explicit message permit;
                  // final native authorization has not yet published OPEN.
                  upgradeAllowed=false;
                  try{
                    fence();if(response.statusCode!==101)throw reject();
                    for(const name of ['upgrade','connection','sec-websocket-accept','sec-websocket-protocol']){
                      let count=0;for(let i=0;i<response.rawHeaders.length;i+=2)if(response.rawHeaders[i].toLowerCase()===name)count++;
                      if(count!==1)throw reject();
                    }
                  }catch{deny('upstream-handshake');fail(reject());}
                });
                owned.once('open',()=>{try{fence();resolve();}catch{deny('upstream-open');fail(reject());}});
                owned.on('message',receive);
                owned.on('ping',data=>{
                  let left;try{if(state!=='OPEN')throw reject();left=budget(silenceMilliseconds,silenceMilliseconds);}catch{deny('upstream-ping');return;}
                  enqueue(output,data.length,async effectFence=>{writing(dataFence(effectFence),()=>owned.pong(data));effectFence();live();},left).catch(()=>{});
                });
                fence();actual.end();
              },
            });
          }catch{deny('upstream-open');fail(reject());}
        });
        fence();await authorize(fence());fence();state='OPEN';
        // Guacamole may put its initial UUID instruction in the same read as
        // the HTTP101. Retain bounded data until final native publication.
        const buffered=early.splice(0);earlyBytes=0;for(const data of buffered)receive(data,false);
        // This carries nothing from the browser, so it also passes during a pause.
        keepAliveTimer=setInterval(()=>{
          try{
            if(!sent)writing(()=>{},()=>websocket.send(keepAlive,{binary:false,compress:false},error=>{if(error)deny('upstream-send');}));
            sent=false;
          }catch{deny('upstream-send');}
        },keepAliveMilliseconds);keepAliveTimer.unref();
        fence(true);
      };
      const clear=()=>{const current=timeout;timeout=null;if(current!==null && current!==undefined)clearTimeout(current);};
      opening=Promise.race([work(),new Promise((_,fail)=>{timeout=setTimeout(()=>{deny('upstream-open');fail(reject());},Math.min(remainingMilliseconds,5000));})])
        .then(()=>{clear();fence(true);})
        .catch(()=>{deny('upstream-open');throw reject();}).finally(clear);
      return opening;
    },
    send(text,remainingMilliseconds=5000,originalFence=()=>5000){
      if(typeof text!=='string' || !text.isWellFormed() || Buffer.byteLength(text)>65536)return Promise.reject(reject());
      let messages;try{messages=upstreamMessages(text);}catch{return Promise.reject(reject());}
      let remaining;try{
        if(typeof originalFence!=='function')throw reject();const own=budget(remainingMilliseconds);
        remaining=()=>{const mine=own(),outer=originalFence();if(!Number.isFinite(outer) || outer<100 || outer>5000)throw reject();return Math.min(mine,outer);};
      }catch{deny('upstream-input-budget');return Promise.reject(reject());}
      return enqueue(input,Buffer.byteLength(text),async left=>{for(const [index,message] of messages.entries()){
        if(index){await authorize(left());live();left();}
        await new Promise((resolve,fail)=>{
          let settled=false;const cancel=expiryTimer(left,()=>{if(!settled){settled=true;deny('upstream-send-deadline');fail(reject());}});
          try{
            live();if(websocket.bufferedAmount+Buffer.byteLength(message)>262144)throw reject();left();
            sent=true;writing(dataFence(left),()=>websocket.send(message,{binary:false,compress:false},error=>{
              if(settled)return;settled=true;cancel();
              try{if(error)throw reject();live();left();resolve();}catch{deny('upstream-send');fail(reject());}
            }));
          }catch{settled=true;cancel();deny('upstream-send');fail(reject());}
        });
      }},remaining);
    },
    close(){
      if(state==='CLOSED')return Promise.resolve();if(closing)return closing;
      deny('upstream-close-requested');
      if(!closeWork){
        closeWork=(async()=>{try{await opening;}catch{}await closeSocket();})();
        closeWork.catch(()=>{closeWork=null;state='HOLD';});
      }
      let timer;
      closing=Promise.race([closeWork,new Promise((_,fail)=>{timer=setTimeout(()=>fail(reject()),5000);})])
        .catch(()=>{state='HOLD';throw reject();}).finally(()=>{clearTimeout(timer);closing=null;});return closing;
    },
  });
}
