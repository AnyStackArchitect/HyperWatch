// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {managedDesktopApplicationPath} from './managed-rdp-publication.js';
import {createManagedRdpTunnel} from './managed-rdp-tunnel.js';

const validId=value=>typeof value==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const rejected=()=>new Error('Remote desktop unavailable.');
const credentialNames=['username','password','domain'];
// HW-33: plain-text clipboard both ways, bounded. The gateway still enforces
// the policy (disable-copy / disable-paste); the page only carries the text.
// guacd holds 256 KB, first in UTF-8 and then with two bytes per character for the
// guest, and cuts off the rest without a message. So a longer text is not sent.
// It holds as much of a guest's text and sends nothing if that is full. But it leaves
// out characters that do not fit, and if one or two bytes stay free, it sends the rest
// as if it were the whole text. So a guest text of that size is not taken over.
const clipboardLimit=262144,guestTextLimit=clipboardLimit-3;
// In a new Windows session, the guest does not take over the first text that is
// offered after its first paste, and pastes the text before it again. Why is not
// known. So each text is offered until the guest has taken it twice. While the clipboard
// service of Windows runs in the session, Windows often refuses a text at first and takes
// it 0.1 seconds later. It also refuses one while a program there has the clipboard open,
// for example because that looks at each new text. Both can happen to the same text, so
// four offers follow each other before the page is told: offerLimit. Each one waits for the
// answer to the one before, because a refusal can mean that something was copied there.
const clipboardRepeatMilliseconds=100,offerLimit=4;
// The gateway reports what becomes of each text, as a word and a number. The number
// counts the texts that this window has sent completely. A second number counts what was
// copied on the guest. With each text, the window says which of these copies it knows, and
// the gateway holds back a text that would replace a newer one. A report never has any copied
// text. See GUAC_RDP_CLIPBOARD_MESSAGE_MIMETYPE in clipboard-reports.patch of the gateway.
const clipboardReportType='application/vnd.hyperwatch.clipboard',clipboardReport=/^(?:waiting|taken|refused|fetched|copied) \d{1,10}$|^(?:copied|crossed) \d{1,10} \d{1,10}$/;
// Guacamole sends the two halves of an emoji by themselves, so that it takes six bytes there instead of four.
const textBytes=text=>{let bytes=0;for(let index=0;index<text.length;index++){const unit=text.charCodeAt(index);bytes+=unit<0x80?1:unit<0x800?2:3;}return bytes;};
export const pasteFits=text=>text.length<=clipboardLimit/2 && textBytes(text)<=clipboardLimit;
// HW-37: drive redirection, printing and microphone. guacd decides from the
// session policy (enable-drive, enable-printing, enable-audio-input); the page
// only moves the bytes. Guest downloads are held in memory under one shared
// session budget; uploads are streamed and retain their existing file limit.
const uploadLimit=268435456,incomingFileLimit=33554432,incomingSessionLimit=67108864,incomingChunkLimit=1048576,incomingTransferLimit=3;
const incomingEncodedChunkLimit=Math.ceil(incomingChunkLimit/3)*4;
const audioInputType='audio/L16;rate=44100,channels=2';
const printNotices=new Map([
  ['application/vnd.hyperwatch.print-too-large','it needs more than 256 MB on the gateway. Print fewer pages at a time.'],
  ['application/vnd.hyperwatch.print-refused','the gateway has no room left for it. Try again when another session has ended.']
]);
const fileName=value=>{
  const name=String(value??'').split(/[\\/]/).pop().replace(/[\u0000-\u001f\u007f<>:"|?*]/g,'_').trim().slice(0,200);
  return name && name!=='.' && name!=='..'?name:'download';
};
const decodedLength=value=>{
  if(typeof value!=='string' || value.length>incomingEncodedChunkLimit || value.length%4!==0 ||
     !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))return null;
  return value.length/4*3-(value.endsWith('==')?2:value.endsWith('=')?1:0);
};

// Inert controller. The page receives only an opaque session ID; all policy,
// native receipts, guest endpoint and gateway admission remain in Core.
export function createManagedRdpViewer({sessionId,Guacamole,view,
  fetchRequest=globalThis.fetch,tunnelFactory=createManagedRdpTunnel,
  schedule=setTimeout,cancel=clearTimeout,reported=()=>{},now=()=>performance.now(),locks=globalThis.navigator?.locks}={}){
  if(!validId(sessionId) || !Guacamole?.Client || !Guacamole?.StringWriter || !view ||
     ['status','display','credentials','clearCredentials','closed'].some(key=>typeof view[key]!=='function') ||
     [fetchRequest,tunnelFactory,schedule,cancel,reported,now].some(value=>typeof value!=='function'))throw rejected();
  // The report of this window names its own session. A report of another window of
  // this browser does not count for it.
  const base=`/api/managed-rdp/sessions/${sessionId}`,report=JSON.stringify({session:sessionId}),pending=new Set(),timers=new Set(),incomingTransfers=new Set();
  let state='NEW',client=null,tunnel=null,closing=null,generation=0,renewAt=null,last=-1,required=null,desiredSize=null,filesystem=null,recorder=null,incomingBytes=0;
  const clock=()=>{const time=now();if(!Number.isFinite(time) || time<0 || time<last)throw rejected();last=time;return time;};
  const current=epoch=>{if(state==='CLOSED' || epoch!==generation)throw rejected();};
  const later=(callback,delay)=>{const timer=schedule(()=>{timers.delete(timer);callback();},delay);timers.add(timer);return timer;};
  // A renewal or the first view can wait for another session's launch. The server
  // takes at most 8 seconds for that and closes the session itself if its permission
  // was not renewed, so the page only asks again when no answer can be on its way any
  // more, for example because this computer is busy.
  const answerMilliseconds=20000;
  const post=async(path,epoch,limit=5000,body='{}')=>{
    current(epoch);const start=clock(),controller=new AbortController(),owned={controller};pending.add(owned);
    let timer,expired=false;
    const fresh=()=>{current(epoch);if(expired || clock()-start>=limit){expired=true;throw rejected();}};
    const work=Promise.resolve().then(async()=>{
      fresh();const response=await fetchRequest(managedDesktopApplicationPath(path.slice(1)),{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',
        headers:{'Content-Type':'application/json'},body,signal:controller.signal});fresh();
      // IIS answers with one of these three when HyperWatch did not answer in time.
      if(!response.ok)throw Object.assign(rejected(),{refused:![502,503,504].includes(response.status)});
      if(!response.body?.getReader)throw rejected();
      const reader=response.body.getReader();owned.reader=reader;let bytes=0,text='';const decoder=new TextDecoder('utf-8',{fatal:true});
      try{for(;;){const next=await reader.read();fresh();if(next.done)break;
        if(!(next.value instanceof Uint8Array) || (bytes+=next.value.byteLength)>4096)throw rejected();text+=decoder.decode(next.value,{stream:true});}
        text+=decoder.decode();return JSON.parse(text);
      }finally{reader.releaseLock();owned.reader=null;}
    });
    const remove=()=>pending.delete(owned);work.then(remove,remove);
    let result;
    try{result=await Promise.race([work,new Promise((_,reject)=>{timer=later(()=>{expired=true;controller.abort();reject(rejected());},limit);})]);}
    finally{cancel(timer);timers.delete(timer);controller.abort();if(owned.reader)try{Promise.resolve(owned.reader.cancel()).catch(()=>{});}catch{}}
    fresh();return result;
  };
  const delay=value=>{if(!Number.isFinite(value) || value<0 || value>60000)throw rejected();return value;};
  // HW-25: the guest desktop follows the browser viewport (RDP display update),
  // as in the Guacamole and RD web clients. Only the latest bounded size is kept
  // and it is sent once the remote session is connected.
  const sendSize=()=>{if(state==='OPEN' && desiredSize)client.sendSize(desiredSize[0],desiredSize[1]);};
  // guacd forgets that size when the guest opens its display channel after the
  // request, as it does when Windows switches to an existing session. The desktop
  // then keeps its first size, so ask again while it differs. Someone can wait at
  // a Windows dialog before that switch, so this slows down but does not give up.
  let sizeAsked='',sizeTries=0;
  const checkSize=()=>{
    if(state!=='OPEN')return;
    const display=client.getDisplay(),width=display?.getWidth?.(),height=display?.getHeight?.();
    let wait=2000;
    if(desiredSize && width>0 && height>0){
      const wanted=desiredSize.join('x');
      if(wanted===`${width}x${height}`)sizeAsked='';
      else{
        if(wanted!==sizeAsked){sizeAsked=wanted;sizeTries=0;}
        if(++sizeTries>=5)wait=10000;
        sendSize();
      }
    }
    later(checkSize,wait);
  };
  // A fixed, data-free reason is shown with the disconnect so a failed
  // session can be diagnosed from the page (HW-22).
  let reason=null;
  // A window that sends no heartbeat for this long was paused by the browser or
  // by a sleeping computer. HyperWatch may have ended its session meanwhile.
  const pauseMilliseconds=10000;let beat=null,pausedAt=null,wake=null;
  // HyperWatch pauses a session that was not confirmed for nine seconds and closes it
  // after thirty. A pause starts when this window is not heard, or when the server's
  // own checks are late. Keys and clicks would arrive late then, so none are sent.
  const confirmedMilliseconds=9000,silenceMilliseconds=30000;let confirmedAt=null,serverPaused=false,pauseShown=false,pauseTimer=null;
  const unconfirmed=()=>{try{return serverPaused || (confirmedAt!==null && clock()-confirmedAt>=confirmedMilliseconds);}catch{return true;}};
  // The texts of this computer are counted, and the reports of the gateway name that number. offer: the text that the guest
  // has not answered yet. copiedAt: the number of the last text that the guest had answered before something was copied there.
  // copies: the number of the last copy on the guest that the gateway has reported.
  let clipboardCount=0,copiedAt=0,offer=null,copies=0;
  const endOffer=result=>{const owned=offer;offer=null;if(owned){timers.delete(owned.timer);cancel(owned.timer);owned.answered(result);}};
  const reportClipboard=(event,number,copy)=>{
    // A copy has news only once. If its own report is late or lost, a text that crossed it is the first to tell of it.
    const news=copy===undefined?event==='copied':copy>copies;if(copy>copies)copies=copy;
    if(number>clipboardCount)return;
    if(news)try{view.clipboardCopied?.();}catch{}
    if(event==='copied'){
      if(!news)return;copiedAt=Math.max(copiedAt,number);
      // It came after this text, and not before it. If the guest has not answered the text yet, that can still take the place of the copy.
      if(offer && number===clipboardCount)endOffer('replaced');
    }else if(event==='fetched'){if(number>copiedAt)try{view.clipboardFetched?.(number);}catch{}}
    else if(!offer || number<offer.first || number<=copiedAt)return;
    else if(event==='crossed')endOffer('replaced');
    else if(event==='taken' || event==='refused'){
      if(number<=offer.answer)return;offer.answer=number;if(event==='taken')offer.taken++;
      if(offer.taken===2)endOffer('taken');else if(number-offer.first+1<offerLimit)offer.repeat();else endOffer('refused');
    }
    else endOffer(event);
  };
  const showPause=()=>{const value=unconfirmed();if(value===pauseShown)return;pauseShown=value;try{view.paused?.(value);}catch{}};
  const confirm=(at,late)=>{
    confirmedAt=at;serverPaused=late;showPause();
    if(pauseTimer!==null){cancel(pauseTimer);timers.delete(pauseTimer);}
    pauseTimer=later(()=>{pauseTimer=null;showPause();},Math.max(0,confirmedMilliseconds-(clock()-at))+50);
  };
  const notice=()=>{const at=clock();if(beat!==null && at-beat>=pauseMilliseconds)pausedAt=at;return at;};
  const paused=()=>{try{const at=notice();return pausedAt!==null && at-pausedAt<pauseMilliseconds;}catch{return false;}};
  // Browsers put hidden pages to sleep to save memory, and a sleeping page cannot
  // renew its session. A page that holds a Web Lock is left awake.
  const stayAwake=()=>{
    try{
      if(typeof locks?.request!=='function')return;
      Promise.resolve(locks.request(`hyperwatch-desktop-${sessionId}`,()=>state==='CLOSED'?undefined:new Promise(resolve=>{wake=resolve;}))).catch(()=>{});
    }catch{}
  };
  const label=value=>typeof value==='string' && /^[a-z0-9 .x-]{1,64}$/.test(value)?value:null;
  const statusReason=status=>{const code=Number(status?.code);return Number.isInteger(code)&&code>=0&&code<=0xffff?'gateway status 0x'+code.toString(16).padStart(4,'0'):'gateway error';};
  // What a person can read and act on. The label itself is kept for support.
  const explain=value=>{
    const code=/gateway status (0x[0-9a-f]{4})$/.exec(value)?.[1];
    if(value.startsWith('credential') || code==='0x0301')return 'The sign-in to the remote computer was not accepted.';
    if(code)return ({
      '0x0202':'The remote computer did not answer in time.',
      '0x0203':'The remote computer reported a problem and ended the session.',
      '0x0207':'The remote computer could not be reached.',
      '0x0208':'The remote computer closed the connection or could not be reached.',
      '0x0209':'Another connection took over this Windows session.',
      '0x020a':'Windows ended the session because it was idle or reached its time limit.',
      '0x020b':'The session was signed out or ended on the remote computer.',
      '0x0303':'The remote computer does not allow this account to connect.',
      '0x0308':'The connection between this window and the gateway stalled for too long.',
    })[code]??'The remote desktop gateway ended the session.';
    if(value==='this window was paused')return 'The computer slept or the browser paused this window, so the session could not be kept open.';
    if(value==='heartbeat' || value==='renewal')return 'HyperWatch did not confirm the session in time. The computer may have slept, the server may be busy or unreachable, or your access has changed.';
    if(value==='connection lost')return 'The connection to HyperWatch was interrupted, for example because the computer slept or lost its network.';
    if(value==='remote disconnected')return 'The remote computer ended the session.';
    if(value.startsWith('transport'))return 'The connection to HyperWatch was interrupted.';
    if(value==='start')return 'The remote desktop could not be started.';
    return 'The remote desktop session ended.';
  };
  const releaseIncoming=transfer=>{
    if(!incomingTransfers.delete(transfer))return;
    incomingBytes-=transfer.bytes;transfer.bytes=0;transfer.chunks=[];
    try{transfer.stream.onblob=null;transfer.stream.onend=null;}catch{}
  };
  const rejectIncoming=(transfer,message,status,detail)=>{
    if(!incomingTransfers.has(transfer))return;
    releaseIncoming(transfer);try{transfer.stream.sendAck(message,status);}catch{}try{view.transferStatus?.(detail);}catch{}
  };
  const refuseIncoming=(stream,message,status)=>{try{stream.onblob=null;stream.onend=null;stream.sendAck(message,status);}catch{}};
  const close=()=>{
    if(closing)return closing;
    const pause=reason!==null && paused();if(pause)reason='this window was paused';
    let done;closing=new Promise(resolve=>{done=resolve;});state='CLOSED';generation++;wake?.();wake=null;try{reported(null);}catch{}
    for(const timer of timers)cancel(timer);timers.clear();offer=null;for(const owned of pending)owned.controller.abort();
    // A file still arriving is lost with the session, so say so. A finished
    // one has been handed to the browser and has no stream handler any more.
    const unfinished=[...incomingTransfers].filter(transfer=>transfer.stream.onend).map(transfer=>transfer.name);
    for(const transfer of [...incomingTransfers])releaseIncoming(transfer);
    required=null;try{view.clearCredentials();}catch{}
    filesystem=null;if(recorder){try{recorder.onclose=null;}catch{}recorder=null;}
    try{client?.disconnect();}catch{}
    try{view.closed();}catch{}
    if(unfinished.length)try{view.transferStatus?.(`${unfinished.join(', ')} did not finish downloading because the session ended.`);}catch{}
    // The tunnel owns one finite /end request and validates its acknowledgement.
    Promise.resolve().then(()=>tunnel?.disconnect()).catch(()=>false).then(confirmed=>{
      try{view.status((confirmed===true || pause?'Disconnected':'Gateway disconnect unconfirmed')+(reason?` (${reason})`:''));}
      finally{if(reason)try{view.ended?.(explain(reason),reason);}catch{}done(confirmed===true);}
    }).catch(()=>done(false));
    return closing;
  };
  const fail=value=>{if(!reason)reason=label(value)||'closed';close().catch(()=>{});};
  const refresh=async epoch=>{
    const started=notice();beat=started;current(epoch);
    // The worker of the timers steps in when the next report is late.
    try{reported(managedDesktopApplicationPath('api/managed-rdp/heartbeat'),report);}catch{}
    let proof=null;
    try{proof=await post('/api/managed-rdp/heartbeat',epoch,9000,report);}
    catch(error){
      // Without an answer it asks again, for as long as HyperWatch keeps the session.
      // A refusal is final.
      current(epoch);if(error.refused || confirmedAt===null || clock()-confirmedAt>=silenceMilliseconds)throw error;
    }
    if(proof!==null && (Object.keys(proof).length!==2 || proof.refreshed!==true || !Array.isArray(proof.sessions) || proof.sessions.some(value=>!validId(value?.id) || typeof value.paused!=='boolean')))throw rejected();
    current(epoch);
    const own=proof?.sessions.find(value=>value.id===sessionId);
    // HyperWatch has ended this session. Its closing message can still be on the way and
    // knows the reason, unless the network was gone or the computer slept meanwhile.
    if(proof!==null && !own){later(()=>fail('connection lost'),1000);return;}
    // Heartbeat owns its own non-overlapping cadence. A slow renewal cannot
    // postpone proof refresh. Count from request START, not response delivery.
    // Browsers slow down the timers of a hidden page, but this one starts again from
    // an answer of the server and keeps its pace. A late one follows without a timer,
    // because on a busy computer a hidden page can wait seconds for each of its turns.
    const next=()=>{refresh(epoch).catch(()=>fail('heartbeat'));},rest=3000-(clock()-started);
    if(rest>0)later(next,rest);
    if(own)confirm(started,own.paused);
    if(rest<=0)next();
  };
  // An answer can be lost or late. Asking again is harmless, and the heartbeats
  // decide when to give up.
  const ask=async(path,epoch)=>{
    for(;;){
      try{return await post(base+path,epoch,answerMilliseconds);}
      catch(error){current(epoch);if(error.refused)throw error;}
      await new Promise(resolve=>later(resolve,1000));current(epoch);
    }
  };
  const poll=async epoch=>{
    try{
      current(epoch);
      if(clock()>=renewAt){
        const renewed=await ask('/renew',epoch);
        if(!renewed || Object.keys(renewed).length!==1)throw rejected();
        renewAt=clock()+delay(renewed.renewAfterMilliseconds)+100;
      }
      current(epoch);later(()=>poll(epoch),Math.max(100,renewAt-clock()));
    }catch{fail('renewal');}
  };
  return Object.freeze({
    get state(){return state;},
    async start(){
      if(state!=='NEW')throw rejected();state='STARTING';const epoch=generation;stayAwake();
      try{
        tunnel=tunnelFactory({sessionId,Guacamole,fetchRequest,schedule,cancel});current(epoch);
        view.status('Connecting');await refresh(epoch);
        const metadata=await ask('/view',epoch);current(epoch);
        // clipboardPaste is false if the policy of the session does not allow to paste.
        const {clipboardPaste=true,...described}=metadata??{},keys=['id','clusterId','vmId','state','vmName','clusterName','renewAfterMilliseconds'];
        if(typeof clipboardPaste!=='boolean' || Object.keys(described).length!==keys.length || keys.some(key=>!Object.hasOwn(described,key)) || metadata.id!==sessionId || metadata.state!=='ACTIVE' ||
           ['clusterId','vmId','vmName','clusterName'].some(key=>typeof metadata[key]!=='string' || metadata[key].length>256))throw rejected();
        renewAt=clock()+delay(metadata.renewAfterMilliseconds)+100;
        client=new Guacamole.Client(tunnel);current(epoch);
        tunnel.onerror=status=>fail(typeof status?.message==='string' && status.message.startsWith('transport ')?status.message:'transport error');
        client.onerror=status=>fail(statusReason(status));
        // Ask guacd for microphone input once connected, as the Guacamole web
        // client does. guacd refuses the stream unless the policy allows it,
        // and the browser asks for the microphone only after guacd accepts.
        const requestAudio=()=>{
          // Only offer a stream this browser can actually record.
          if(state!=='OPEN' || !Guacamole.AudioRecorder || typeof Guacamole.AudioRecorder.isSupportedType!=='function' || !Guacamole.AudioRecorder.isSupportedType(audioInputType))return;
          try{
            const stream=client.createAudioStream(audioInputType),owned=Guacamole.AudioRecorder.getInstance(stream,audioInputType);
            if(!owned){stream.sendEnd();return;}
            recorder=owned;owned.onclose=()=>{if(recorder===owned){recorder=null;if(state==='OPEN')later(requestAudio,1000);}};
          }catch{}
        };
        client.onstatechange=value=>{if(state==='CLOSED')return;if(value===Guacamole.Client.State.CONNECTED){state='OPEN';view.status('Connected');sendSize();later(checkSize,2000);requestAudio();}
          else if(value===Guacamole.Client.State.DISCONNECTED)fail('remote disconnected');};
        client.onclipboard=(stream,mimetype)=>{
          if(state!=='CLOSED' && mimetype===clipboardReportType && Guacamole.StringReader){
            const reader=new Guacamole.StringReader(stream);let report='';
            reader.ontext=chunk=>{if(report.length<=32)report+=chunk;};
            reader.onend=()=>{if(state!=='CLOSED' && clipboardReport.test(report)){const [event,...numbers]=report.split(' ');reportClipboard(event,...numbers.map(Number));}};
            return;
          }
          if(state==='CLOSED' || typeof view.clipboardText!=='function' || mimetype!=='text/plain' || !Guacamole.StringReader){
            try{stream.sendAck('Unsupported clipboard',0x0100);}catch{}return;}
          const reader=new Guacamole.StringReader(stream);let text='',over=false;
          reader.ontext=chunk=>{if(over)return;text+=chunk;if(text.length>guestTextLimit){over=true;text='';}};
          reader.onend=()=>{
            if(state==='CLOSED')return;
            // The gateway has reported the copy already, and always before its text. So the text is no copy of its own, no matter how late it comes.
            if(!over && textBytes(text)<=guestTextLimit)try{view.clipboardText?.(text);}catch{}
          };
        };
        client.onfilesystem=object=>{
          if(state==='CLOSED' || !object || typeof object.createOutputStream!=='function')return;
          filesystem=object;try{view.transfer?.(true);}catch{}
        };
        client.onfile=(stream,mimetype,filename)=>{
          if(state==='CLOSED' || typeof view.download!=='function' || typeof globalThis.atob!=='function' || typeof globalThis.Blob!=='function'){
            refuseIncoming(stream,'Unsupported file',0x0100);return;}
          const name=fileName(filename),type=typeof mimetype==='string' && /^[\w.+-]+\/[\w.+-]+$/.test(mimetype)?mimetype:'application/octet-stream';
          // The gateway reports a print job over its storage limit as an empty file of its own type,
          // before it ends the incomplete PDF.
          if(printNotices.has(type)){
            for(const transfer of [...incomingTransfers])if(transfer.type==='application/pdf' && transfer.name===name)rejectIncoming(transfer,'Print job refused',0x030d,'');
            refuseIncoming(stream,'Received',0);try{view.transferStatus?.(`${name} was not printed because ${printNotices.get(type)}`);}catch{}return;
          }
          if(incomingTransfers.size>=incomingTransferLimit){refuseIncoming(stream,'Transfer limit reached',0x030d);try{view.transferStatus?.(`${name} was not downloaded because three incoming files are already retained.`);}catch{}return;}
          const transfer={stream,name,type,bytes:0,chunks:[]};incomingTransfers.add(transfer);
          stream.onblob=data=>{
            if(!incomingTransfers.has(transfer))return;
            const length=decodedLength(data);
            if(length===null){rejectIncoming(transfer,'Invalid file data',0x0100,`${name} contained invalid file data and was not downloaded.`);return;}
            if(transfer.bytes+length>incomingFileLimit){rejectIncoming(transfer,'File too large',0x030d,`${name} is larger than 32 MB and was not downloaded.`);return;}
            if(incomingBytes+length>incomingSessionLimit){rejectIncoming(transfer,'Transfer limit reached',0x030d,`${name} exceeds the 64 MB incoming download budget and was not downloaded.`);return;}
            transfer.bytes+=length;incomingBytes+=length;
            try{
              const binary=globalThis.atob(data);if(binary.length!==length)throw rejected();
              const chunk=new Uint8Array(length);for(let index=0;index<length;index++)chunk[index]=binary.charCodeAt(index);
              transfer.chunks.push(new globalThis.Blob([chunk]));
            }catch{rejectIncoming(transfer,'Invalid file data',0x0100,`${name} contained invalid file data and was not downloaded.`);return;}
            try{stream.sendAck('Received',0);}catch{releaseIncoming(transfer);}
          };
          stream.onend=()=>{
            if(!incomingTransfers.has(transfer))return;
            if(state==='CLOSED'){releaseIncoming(transfer);return;}
            try{
              stream.onblob=null;stream.onend=null;const blob=new globalThis.Blob(transfer.chunks,{type});transfer.chunks=[];
              const release=()=>releaseIncoming(transfer);if(view.download({name,type,blob,release})!==true)release();
            }catch{releaseIncoming(transfer);}
          };
          try{view.transferStatus?.(`Receiving ${name}`);}catch{}
          try{stream.sendAck('Ready',0);}catch{releaseIncoming(transfer);}
        };
        client.onrequired=names=>{
          if(state==='CLOSED')return;
          if(!Array.isArray(names) || !names.length || names.length>3 || new Set(names).size!==names.length || names.some(name=>!credentialNames.includes(name))){fail('credential request');return;}
          required=Object.freeze([...names]);view.clearCredentials();view.credentials(required);
        };
        view.display(client.getDisplay(),Object.freeze({key(down,keysym){if(state!=='CLOSED' && !(down && unconfirmed()))client.sendKeyEvent(down,keysym);},
          mouse(value){if(state!=='CLOSED' && !unconfirmed())client.sendMouseState(value,true);},
          // Offers a text to the guest. Returns its number, or null if the session cannot take it now. answered gets what the guest or
          // the gateway says: 'taken', 'refused', 'waiting', or 'replaced' if something was copied there after it. Without an answer, it is not called.
          clipboard(text,answered){
            if(state!=='OPEN' || unconfirmed() || !pasteFits(text))return null;
            let sentAt=0;const send=()=>{sentAt=clock();const writer=new Guacamole.StringWriter(client.createClipboardStream(owned.known?`text/plain;copies=${owned.known}`:'text/plain'));writer.sendText(text);writer.sendEnd();return ++clipboardCount;};
            endOffer('replaced');
            const repeat=()=>{owned.timer=later(()=>{if(state==='OPEN' && !unconfirmed())try{send();}catch{}},Math.max(0,sentAt+clipboardRepeatMilliseconds-clock()));};
            // A repeated text also tells only the copies that were known when the page decided to send it.
            const owned=offer={first:clipboardCount+1,answer:0,taken:0,answered,repeat,timer:null,known:copies};
            try{return send();}catch{offer=null;return null;}
          },
          // Upload one file into the session's HyperWatch Transfer drive. The result is true, or the
          // reason if the storage limits of the gateway do not allow the file, or false.
          upload(file,progress=()=>{}){
            const object=filesystem;
            if(state!=='OPEN' || !object || !file || typeof file.size!=='number' || typeof file.slice!=='function' || file.size>uploadLimit || !Guacamole.BlobWriter)return Promise.resolve(false);
            const name=fileName(file.name),type=typeof file.type==='string' && file.type?file.type:'application/octet-stream';
            return new Promise(resolve=>{
              let done=false;const finish=value=>{if(!done){done=true;resolve(value);}};
              const refused=status=>finish(status.code===0x030d?'drive full':status.code===0x0201?'gateway full':false);
              try{
                const stream=object.createOutputStream(type,'/'+name);
                stream.onack=status=>{
                  if(status.isError()){refused(status);return;}
                  if(state!=='OPEN' || filesystem!==object){finish(false);return;}
                  const writer=new Guacamole.BlobWriter(stream);let sent=0;
                  writer.onprogress=(blob,offset)=>{sent=offset;try{progress(offset,file.size);}catch{}};
                  writer.onack=next=>{if(next.isError())refused(next);else if(state!=='OPEN')finish(false);};
                  writer.oncomplete=()=>{try{writer.sendEnd();}catch{}finish(true);};
                  writer.onerror=()=>finish(false);
                  writer.sendBlob(file);
                };
              }catch{finish(false);}
            });
          },
          size(width,height){
            if(state==='CLOSED' || ![width,height].every(value=>Number.isInteger(value) && value>=200 && value<=8192))return;
            desiredSize=[width,height];sendSize();
          }}),metadata);
        current(epoch);client.connect();current(epoch);later(()=>poll(epoch),Math.max(100,renewAt-clock()));
      }catch{fail('start');throw rejected();}
    },
    submitCredentials(values){
      if(state==='CLOSED' || !required)throw rejected();const names=required;required=null;
      // Clear the actual form before any fallible callback or stream write.
      try{
        view.clearCredentials();
        if(!values || typeof values!=='object' || Array.isArray(values) || Object.keys(values).length!==names.length ||
           names.some(name=>!Object.hasOwn(values,name) || typeof values[name]!=='string' || values[name].length>2048 || !values[name].isWellFormed() || /[\0\r\n]/.test(values[name])))throw rejected();
        tunnel.sendMessageBatch(()=>{
          for(const name of names){
            if(state==='CLOSED')throw rejected();const writer=new Guacamole.StringWriter(client.createArgumentValueStream('text/plain',name));
            writer.onack=status=>{if(status.isError())fail('credential '+statusReason(status));};writer.sendText(values[name]);writer.sendEnd();
          }
        });
      }catch{fail('credentials');throw rejected();}
      finally{for(const name of names)try{values[name]='';}catch{}}
    },
    close,
  });
}
