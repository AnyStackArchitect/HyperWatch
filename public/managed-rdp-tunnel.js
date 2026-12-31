// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {managedDesktopApplicationPath} from './managed-rdp-publication.js';
// Allow the server's bounded WebSocket setup to deliver the first instruction.
const webSocketStartupMilliseconds=10000;
// HyperWatch keeps an open session for this long without hearing from its window.
const silenceMilliseconds=30000;
// Input that waits to be sent. The longest copied text takes 350 KB on its way,
// and what the user does meanwhile must fit as well.
const waitingInputBytes=1048576;
const uuid=value=>typeof value==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const exact=(value,keys)=>value && typeof value==='object' && !Array.isArray(value) && Object.keys(value).length===keys.length && Object.keys(value).every(key=>keys.includes(key));

// One page, one session, one nonpersistent channel. This adapter handles only
// browser transport; current Windows/SID/policy/native authority stays in Core.
// A page reload must launch a NEW session. No token, target or guest password is
// placed in a URL, storage, console output, or an error message.
export function createManagedRdpTunnel({sessionId,Guacamole,
  fetchRequest=globalThis.fetch,WebSocketType=globalThis.WebSocket,origin=globalThis.location?.origin,
  randomUUID=()=>globalThis.crypto.randomUUID(),schedule=setTimeout,cancel=clearTimeout,now=()=>performance.now()}={}){
  let parsed;try{parsed=new URL(origin);}catch{throw new Error('Remote desktop transport unavailable.');}
  if(!uuid(sessionId) || parsed.protocol!=='https:' || parsed.origin!==origin || !Guacamole?.Tunnel || !Guacamole?.Parser || !Guacamole?.Status ||
     [fetchRequest,WebSocketType,randomUUID,schedule,cancel,now].some(value=>typeof value!=='function'))throw new Error('Remote desktop transport unavailable.');
  const channel=randomUUID();if(!uuid(channel))throw new Error('Remote desktop transport unavailable.');
  const tunnel=new Guacamole.Tunnel(),base=managedDesktopApplicationPath(`api/managed-rdp/sessions/${sessionId}`),encoder=new TextEncoder();
  let mode='NEW',generation=0,socket=null,accepted=false,startupTimer=null,closing=null,readSequence=0,writeSequence=1,writing=false,startupBudget=null,startupEpoch=null;
  let pendingBytes=0,batch=null,syncBatch=null;const pending=[],requests=new Set(),sockets=new Set();
  const budget=(milliseconds=5000)=>{
    const start=now();let last=start,expired=false;if(!Number.isFinite(start) || start<0)throw new Error('Invalid clock');
    const left=()=>{const time=now();if(expired || !Number.isFinite(time) || time<last || time-start>=milliseconds){expired=true;throw new Error('Expired');}last=time;return milliseconds-(time-start);};
    left.expire=()=>{expired=true;};return left;
  };
  const current=epoch=>{if(mode==='CLOSED' || epoch!==generation)throw new Error('Remote desktop transport closed.');};
  const stopRequests=()=>{for(const request of requests)request.controller.abort();};
  const closeSocket=owned=>{if(!owned)return;try{owned.close();}catch{}};
  const finish=()=>{
    if(mode==='CLOSED')return;mode='CLOSED';generation++;cancel(startupTimer);startupTimer=null;stopRequests();for(const owned of sockets)closeSocket(owned);
    pending.length=0;pendingBytes=0;if(batch){batch.data='';batch=null;}if(syncBatch){syncBatch.data='';syncBatch=null;}tunnel.setState(Guacamole.Tunnel.State.CLOSED);
  };
  // Fixed reason labels only (HW-22): no data, target, token or credential.
  const fail=(reason='closed')=>{
    if(mode==='CLOSED')return;tunnel.disconnect().catch(()=>{});
    try{tunnel.onerror?.(new Guacamole.Status(0x0200,'transport '+(typeof reason==='string'?reason:'closed')));}catch{}
  };
  const reply=async(response,request,maxBytes=1600000)=>{
    if(!response.ok)throw new Error('Rejected');if(!response.body || typeof response.body.getReader!=='function')throw new Error('Missing response');
    const reader=response.body.getReader();request.reader=reader;const decoder=new TextDecoder('utf-8',{fatal:true});let bytes=0,text='';
    try{
      for(;;){const next=await reader.read();if(next.done)break;if(!(next.value instanceof Uint8Array))throw new Error('Invalid response');bytes+=next.value.byteLength;if(bytes>maxBytes)throw new Error('Large response');text+=decoder.decode(next.value,{stream:true});}
      text+=decoder.decode();return JSON.parse(text);
    }finally{try{reader.releaseLock();}catch{}request.reader=null;}
  };
  const post=async(operation,value,epoch,retries=1)=>{
    // Once the session is open, an answer that is lost or late is asked for again. HyperWatch
    // sends the same data then, and takes the same input only once.
    const patient=tunnel.uuid!==null,body=JSON.stringify({channel,...value}),operationBudget=budget(patient?silenceMilliseconds:5000);
    for(let attempt=0;;attempt++){
      current(epoch);operationBudget();const began=now();
      const request={controller:new AbortController(),reader:null,expired:false};requests.add(request);let timer,result,success=false,retry=false;
      const fresh=()=>{current(epoch);if(request.expired)throw new Error('Expired');operationBudget();if(startupBudget && tunnel.uuid===null)startupBudget();};
      const remaining=()=>{fresh();return Math.min(5000,operationBudget(),startupBudget && tunnel.uuid===null?startupBudget():5000);};
      // Root late work until it quiesces even when a public timeout or page
      // cancellation wins first. Its own fences prohibit late publication.
      const work=Promise.resolve().then(async()=>{
        fresh();const response=await fetchRequest(base+'/'+operation,{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',
          headers:{'Content-Type':'application/json'},body,signal:request.controller.signal});fresh();
        if(!response.ok){const error=new Error('Rejected');error.definitive=![502,503,504].includes(response.status);throw error;}
        const value=await reply(response,request);fresh();return value;
      });
      const remove=()=>requests.delete(request);work.then(remove,remove);
      try{
        result=await Promise.race([work,new Promise((_,reject)=>{timer=schedule(()=>{request.expired=true;if(!patient)operationBudget.expire();request.controller.abort();reject(new Error('Expired'));},remaining());})]);success=true;
      }catch(error){retry=!error?.definitive && (patient || attempt<retries) && mode!=='CLOSED' && epoch===generation;}
      finally{
        cancel(timer);request.controller.abort();
        if(request.reader)try{Promise.resolve(request.reader.cancel()).catch(()=>{});}catch{}
      }
      if(success){fresh();return result;}
      if(!retry)throw new Error('Remote desktop request rejected.');
      operationBudget();if(patient && now()-began<1000)await new Promise(resolve=>schedule(resolve,1000));
    }
  };
  const parser=new Guacamole.Parser();let unparsedBytes=0;
  const receive=text=>{unparsedBytes+=encoder.encode(text).length;if(unparsedBytes>1048576)throw new Error('Incomplete instruction too large');parser.receive(text);};
  parser.oninstruction=(opcode,args)=>{
    if(mode==='CLOSED')return;unparsedBytes=0;
    if(tunnel.uuid===null){
      if(opcode!=='' || args.length!==1 || args[0]!==sessionId)throw new Error('Invalid session');
      const opening=startupBudget;if(!opening)throw new Error('No startup owner');
      const epoch=startupEpoch;cancel(startupTimer);startupTimer=null;current(epoch);opening();
      tunnel.setUUID(sessionId);current(epoch);opening();tunnel.setState(Guacamole.Tunnel.State.OPEN);current(epoch);opening();
      if(mode==='CLOSED')throw new Error('Closed');startupBudget=null;return;
    }
    if(opcode!=='')tunnel.oninstruction?.(opcode,args);
  };
  const read=async epoch=>{
    let duplicate=0;
    while(mode==='HTTP'){
      const result=await post('read',{ack:readSequence},epoch);current(epoch);
      if(!exact(result,['sequence','messages']) || !Number.isSafeInteger(result.sequence) || !Array.isArray(result.messages) || result.messages.length>262144 ||
         result.messages.some(value=>typeof value!=='string' || !value.isWellFormed()) || result.messages.reduce((sum,value)=>sum+encoder.encode(value).length,0)>262144)throw new Error('Invalid batch');
      if(result.sequence===readSequence){if(++duplicate>2)throw new Error('Repeated batch');continue;}
      if(result.sequence!==readSequence+1)throw new Error('Out of order');duplicate=0;
      // Commit dedup state BEFORE handing bytes to client callbacks. A callback
      // failure closes this page; the batch is never fed a second time.
      readSequence=result.sequence;for(const message of result.messages){current(epoch);receive(message);}
    }
  };
  const pump=async epoch=>{
    if(writing)return;writing=true;
    try{
      while(mode==='HTTP' && pending.length){
        current(epoch);const {data,bytes}=pending[0],sequence=writeSequence;
        const result=await post('write',{sequence,data},epoch);current(epoch);
        if(!exact(result,['accepted']) || result.accepted!==sequence)throw new Error('Invalid acknowledgement');
        pending.shift();pendingBytes-=bytes;writeSequence++;
      }
    }catch{fail('http-write');}finally{writing=false;}
  };
  const fallback=epoch=>{
    if(mode!=='WS' || accepted)return;mode='HTTP_CONNECTING';cancel(startupTimer);startupTimer=null;closeSocket(socket);
    try{startupEpoch=epoch;startupBudget=budget();}catch{fail('http-start');return;}
    (async()=>{
      const result=await post('connect',{},epoch);current(epoch);if(!exact(result,['connected']) || result.connected!==true)throw new Error('Invalid connection');mode='HTTP';
      startupTimer=schedule(()=>{startupBudget?.expire();fail('http-startup-timeout');},startupBudget());await read(epoch);
    })().catch(()=>fail('http-read'));
  };
  tunnel.connect=data=>{
    if(mode!=='NEW' || (data!==undefined && data!=='')){fail('connect-arguments');return;}
    mode='WS';const epoch=generation;
    try{startupEpoch=epoch;startupBudget=budget(webSocketStartupMilliseconds);tunnel.setState(Guacamole.Tunnel.State.CONNECTING);current(epoch);startupBudget();}catch{fail('ws-start');return;}
    try{
      socket=new WebSocketType(origin.replace(/^https:/,'wss:')+base+'/websocket','guacamole');sockets.add(socket);const owned=socket;
      owned.onopen=()=>{if(mode!=='WS' || epoch!==generation){closeSocket(owned);return;}accepted=true;try{startupBudget?.();}catch{fail('ws-open');}};
      owned.onmessage=event=>{let reason='ws-frame';try{current(epoch);if(mode!=='WS' || !accepted || typeof event.data!=='string' || !event.data.isWellFormed() || encoder.encode(event.data).length>65536)throw new Error('Invalid frame');if(startupBudget)startupBudget();reason='instruction';receive(event.data);}catch{fail(reason);}};
      const lost=code=>{if(mode==='CLOSED' || epoch!==generation)return;if(mode==='WS' && !accepted)fallback(epoch);else if(mode==='WS')fail(code==='error'?'ws-error':Number.isInteger(code)&&code>=1000&&code<=4999?'ws-closed-'+code:'ws-closed');};
      owned.onerror=()=>lost('error');owned.onclose=event=>{sockets.delete(owned);lost(event?.code);};
      startupTimer=schedule(()=>{if(!accepted)fallback(epoch);else{startupBudget?.expire();fail('ws-startup-timeout');}},startupBudget());
    }catch{fallback(epoch);}
  };
  const sendInput=(data,bytes)=>{
    if(mode==='WS'){if(!accepted || socket.bufferedAmount+bytes>waitingInputBytes)throw new Error('Backpressure');socket.send(data);}
    else if(mode==='HTTP'){
      if(pendingBytes+bytes>waitingInputBytes)throw new Error('Backpressure');
      // The first item is on its way already. What follows travels together in the
      // next request, so that a quick turn of the mouse wheel is not many requests.
      const next=pending.length>1?pending.at(-1):null;
      if(next && next.bytes+bytes<=65536){next.data+=data;next.bytes+=bytes;}else pending.push({data,bytes});
      pendingBytes+=bytes;pump(generation);
    }else throw new Error('Closed input');
  };
  // A display flush can acknowledge several completed frames synchronously.
  // Keep their complete instructions in one finite item instead of exhausting
  // Core's four pending native checks with tiny WebSocket/HTTP messages.
  // The first instruction owns the deadline; joining never refreshes it.
  const flushSync=()=>{
    const owned=syncBatch;if(!owned)return;syncBatch=null;
    try{current(owned.epoch);owned.left();sendInput(owned.data,owned.bytes);}
    finally{owned.data='';}
  };
  const sendSync=(data,bytes)=>{
    if(syncBatch && (syncBatch.count>=128 || syncBatch.bytes+bytes>65536))flushSync();
    if(!syncBatch){
      const owned={data:'',bytes:0,count:0,epoch:generation,left:budget()};syncBatch=owned;
      queueMicrotask(()=>{if(syncBatch!==owned)return;try{flushSync();}catch{fail('input-sync');}});
    }
    syncBatch.left();syncBatch.data+=data;syncBatch.bytes+=bytes;syncBatch.count++;
  };
  // One credential form produces several synchronous Guacamole instructions.
  // Send them as one bounded transport item; packet coalescing must not turn
  // a normal submission into a four-item queue overflow on either transport.
  tunnel.sendMessageBatch=callback=>{
    if(typeof callback!=='function' || batch || !tunnel.isConnected() || mode==='CLOSED')throw new Error('Closed input');
    try{flushSync();}catch{fail('input-flush');throw new Error('Remote desktop input rejected.');}
    const owned={data:'',bytes:0,count:0},epoch=generation;batch=owned;
    try{
      const result=callback();current(epoch);
      if(result!==undefined || batch!==owned || !owned.count)throw new Error('Invalid batch');
      batch=null;sendInput(owned.data,owned.bytes);
    }catch{fail('input-batch');throw new Error('Remote desktop input rejected.');}
    finally{owned.data='';if(batch===owned)batch=null;}
  };
  tunnel.sendMessage=(...elements)=>{
    if(mode==='CLOSED' || !tunnel.isConnected() || elements.length===0)return;
    try{
      const data=Guacamole.Parser.toInstruction(elements),bytes=encoder.encode(data).length;
      if(bytes>65536)throw new Error('Large input');
      if(startupBudget)startupBudget();
      if(batch){
        if(batch.count>=12 || batch.bytes+bytes>65536)throw new Error('Large batch');
        batch.data+=data;batch.bytes+=bytes;batch.count++;
      }else if(elements[0]==='sync' || elements[0]==='ack')sendSync(data,bytes); // HW-22: Guacamole acks every received blob; coalesce them with frame syncs, in order.
      else{flushSync();sendInput(data,bytes);}
    }catch(error){fail(error?.message==='Backpressure'?'input-backpressure':'input');}
  };
  tunnel.disconnect=()=>{
    if(closing)return closing;
    // Reserve BEFORE the actual pinned Tunnel callbacks can synchronously
    // reenter disconnect through a CLOSED state notification.
    let settle,closeBudget;closing=new Promise(resolve=>{settle=resolve;});
    try{closeBudget=budget();}catch{}
    try{finish();}catch{}
    const request={controller:new AbortController(),reader:null};requests.add(request);let timer;
    const work=Promise.resolve().then(async()=>{
      const response=await fetchRequest(base+'/end',{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',keepalive:true,
        headers:{'Content-Type':'application/json'},body:'{}',signal:request.controller.signal});
      try{
        if(response.status!==200 || !closeBudget)return false;
        closeBudget();
        const result=await reply(response,request,4096);
        closeBudget();
        return exact(result,['closed']) && result.closed===true;
      }finally{
        if(response.body && !response.body.locked)Promise.resolve(response.body.cancel?.()).catch(()=>{});
      }
    });
    const remove=()=>requests.delete(request);work.then(remove,remove);
    Promise.race([work,new Promise(resolve=>{timer=schedule(()=>{closeBudget?.expire();resolve(false);},5000);})])
      .catch(()=>false).then(confirmed=>{
        try{
          cancel(timer);request.controller.abort();
          if(request.reader)Promise.resolve(request.reader.cancel()).catch(()=>{});
        }finally{settle(confirmed===true);}
      }).catch(()=>settle(false));
    return closing;
  };
  return tunnel;
}
