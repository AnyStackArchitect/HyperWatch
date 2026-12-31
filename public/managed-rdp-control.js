// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {managedDesktopApplicationPath} from './managed-rdp-publication.js';
const uuid=value=>typeof value==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const rejected=()=>new Error('Managed desktop request unavailable.');
// Core answers a launch with 429 when it opened no session, because the checks of
// the open ones would no longer be done in time.
export class ManagedDesktopBusy extends Error{
  constructor(){super('The server is too busy to open another remote desktop. Try again in a moment, or close one first.');this.name='ManagedDesktopBusy';}
}

function transport({fetchRequest=globalThis.fetch,schedule=setTimeout,cancel=clearTimeout,now=()=>performance.now()}={}){
  if([fetchRequest,schedule,cancel,now].some(value=>typeof value!=='function'))throw rejected();
  const pending=new Set();
  return async(path,body,onReceipt=()=>{},cleanup=false,milliseconds=5000)=>{
    const started=now();if(!Number.isFinite(started) || started<0)throw rejected();
    let last=started,expired=false,timer,result;const controller=new AbortController(),owned={controller,reader:null};pending.add(owned);
    const fresh=()=>{const current=now();if(expired || !Number.isFinite(current) || current<last || current-started>=milliseconds){expired=true;throw rejected();}last=current;};
    const work=Promise.resolve().then(async()=>{
      fresh();const response=await fetchRequest(managedDesktopApplicationPath(path.slice(1)),{method:'POST',credentials:'same-origin',redirect:'error',cache:'no-store',
        headers:{'Content-Type':'application/json'},body,signal:controller.signal,...(cleanup?{keepalive:true}:{})});
      if(response.status===429)throw new ManagedDesktopBusy();
      if(!response.ok || !response.body?.getReader)throw rejected();
      const reader=response.body.getReader();owned.reader=reader;const decoder=new TextDecoder('utf-8',{fatal:true});let bytes=0,text='';
      try{
        // An already-owned late response may be decoded ONLY to retain and
        // clean its accepted receipt. It cannot authorize a forward/UI effect.
        for(;;){const next=await reader.read();if(next.done)break;
          if(!(next.value instanceof Uint8Array) || (bytes+=next.value.byteLength)>4096)throw rejected();text+=decoder.decode(next.value,{stream:true});}
        text+=decoder.decode();const value=JSON.parse(text);onReceipt(value);fresh();return value;
      }finally{reader.releaseLock();owned.reader=null;}
    });
    const remove=()=>pending.delete(owned);work.then(remove,remove);
    try{result=await Promise.race([work,new Promise((_,reject)=>{timer=schedule(()=>{expired=true;controller.abort();reject(rejected());},milliseconds);})]);}
    catch(error){expired=true;throw error instanceof ManagedDesktopBusy?error:rejected();}
    finally{
      cancel(timer);controller.abort();if(owned.reader)try{Promise.resolve(owned.reader.cancel()).catch(()=>{});}catch{}
    }
    fresh();return result;
  };
}

// Receipt ownership and cleanup are independent of the app's signed-off
// forward-request latch. Core still requires actual IIS identity, current SID,
// exact browser cookie and Origin. There is no retry or caller-selected URL.
export function createManagedDesktopIssueOwner({clusterId,vmId,...dependencies}={}){
  if([clusterId,vmId].some(value=>typeof value!=='string' || !value || value.length>256))throw rejected();
  const post=transport(dependencies),body=JSON.stringify({clusterId,vmId});
  let started=false,receipt=null,abandoned=false,closing=null;
  const close=()=>{
    abandoned=true;if(!receipt)return Promise.resolve();if(closing)return closing;
    const selected=receipt;
    closing=Promise.resolve().then(()=>post(`/api/managed-rdp/sessions/${selected}/end`,'{}',undefined,true)).then(result=>{if(!result || Object.keys(result).length!==1 || result.closed!==true)throw rejected();return result;});return closing;
  };
  return Object.freeze({
    get sessionId(){return receipt;},
    async issue(){
      if(started || abandoned)throw rejected();started=true;
      try{
        const result=await post('/api/managed-rdp/sessions',body,value=>{
          if(uuid(value?.id)){receipt=value.id;if(abandoned)close().catch(()=>{});}
        },false,10000);
        if(abandoned || !receipt || result.id!==receipt)throw rejected();return result;
      }catch(error){abandoned=true;if(receipt)try{await close();}catch{}throw error instanceof ManagedDesktopBusy?error:rejected();}
    },
    close,
  });
}

export function signOffManagedDesktops(dependencies){
  return transport(dependencies)('/api/managed-rdp/signoff','{}',undefined,true).then(result=>{if(!result || Object.keys(result).length!==1 || result.closed!==true)throw rejected();return result;});
}
