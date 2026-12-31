// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';
import {securityHeaders} from './http-utils.mjs';
import {createGatewayBrowserBridge} from './gateway-browser-bridge.mjs';
import {createGatewayBrowserWebSocket} from './gateway-browser-websocket.mjs';

const denied=()=>Object.assign(new Error('GW_TUNNEL_REQUEST_REJECTED'),{code:'GW_TUNNEL_REQUEST_REJECTED'});
const operationMilliseconds=5000;
// Establishing both WebSocket legs requires several sequential native checks.
// Keep one ingress deadline for the upgrade and the existing cap for each leg.
export const managedGatewayUpgradeMilliseconds=9000;
const channelValid=value=>typeof value==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const route=new RegExp('^/api/managed-rdp/sessions/([0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})/(connect|read|write|websocket)(\\?)?$');
const single=(req,name,required=true)=>{
  if(!Array.isArray(req.rawHeaders) || req.rawHeaders.length%2)throw denied();const values=[];
  for(let i=0;i<req.rawHeaders.length;i+=2){if(typeof req.rawHeaders[i]!=='string' || typeof req.rawHeaders[i+1]!=='string')throw denied();if(req.rawHeaders[i].toLowerCase()===name)values.push(req.rawHeaders[i+1]);}
  if(values.length>1 || (required && values.length!==1))throw denied();return values[0];
};
const readBody=(req,maximum,left)=>new Promise((resolve,reject)=>{
  let settled=false,size=0,timer;const chunks=[];
  const late=()=>{};
  const finish=(error,value)=>{
    if(settled)return;settled=true;clearTimeout(timer);for(const [event,listener] of [['data',data],['end',end],['aborted',abort],['error',abort],['close',closed]])req.off(event,listener);
    chunks.length=0;
    if(error){req.on('error',late);req.once('close',()=>req.off('error',late));req.resume();reject(denied());}else resolve(value);
  };
  const abort=()=>finish(true),closed=()=>{if(!req.complete)finish(true);};
  const data=chunk=>{try{left();const bytes=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);size+=bytes.length;if(size>maximum)throw denied();chunks.push(bytes);}catch{finish(true);}};
  const end=()=>{
    try{
      const length=single(req,'content-length',false);if(length!==undefined && (!/^(0|[1-9][0-9]{0,5})$/.test(length) || Number(length)!==size))throw denied();
      const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks,size)) || '{}');
      if(!value || typeof value!=='object' || Array.isArray(value))throw denied();left();finish(false,value);
    }catch{finish(true);}
  };
  timer=setTimeout(()=>finish(true),Math.min(2000,left()));req.on('data',data);req.once('end',end);req.once('aborted',abort);req.once('error',abort);req.once('close',closed);
});

// Dormant composition: mount BEFORE the smaller intent boundary, AFTER a new
// actual IIS authentication on each HTTP/upgrade request. Both factories are
// private Core dependencies. There is no URL/target/token choice in browser JSON.
export function createGatewayTunnelBoundary({registry,now=()=>performance.now(),createBridge=createGatewayBrowserBridge,createBrowserLeg=createGatewayBrowserWebSocket}){
  if(!registry || typeof registry.authorize!=='function' || [now,createBridge,createBrowserLeg].some(value=>typeof value!=='function'))throw denied();
  const bridges=new Map();
  const start=(req,originalBudget,maximum=operationMilliseconds)=>{
    const parent=originalBudget??{deadline:Infinity,assertAdmitted:()=>{}};
    if(!parent || typeof parent!=='object' || Array.isArray(parent))throw denied();
    const descriptors=Object.getOwnPropertyDescriptors(parent),keys=Reflect.ownKeys(descriptors);
    if(keys.length!==2 || !keys.every(key=>['deadline','assertAdmitted'].includes(key) && descriptors[key].enumerable && Object.hasOwn(descriptors[key],'value')))throw denied();
    const deadline=descriptors.deadline.value,assertAdmitted=descriptors.assertAdmitted.value;
    if((deadline!==Infinity && (!Number.isFinite(deadline) || deadline<0 || deadline>Number.MAX_SAFE_INTEGER)) || typeof assertAdmitted!=='function')throw denied();
    const initial=now(),authenticatedAt=req.hyperwatchAuthenticatedAt;let last=initial,expired=false;
    if(!Number.isFinite(initial) || initial<0 || !Number.isFinite(authenticatedAt) || authenticatedAt<0 || authenticatedAt>initial || initial-authenticatedAt>=10000)throw denied();
    const principal=Object.freeze({...req.hyperwatchUser});
    const context=Object.freeze({principal,authenticatedAt,origin:single(req,'origin'),cookie:single(req,'cookie')});
    const left=()=>{
      try{
        if(expired)throw denied();assertAdmitted();const current=now();
        const remaining=Math.floor(Math.min(initial+maximum,deadline,authenticatedAt+10000)-current);
        if(!Number.isFinite(current) || current<last || remaining<100)throw denied();last=current;return remaining;
      }catch{expired=true;throw denied();}
    };
    left();
    left.expire=()=>{expired=true;};return {context,left};
  };
  const within=async(work,left)=>{
    let timer,result;try{result=await Promise.race([work,new Promise((_,reject)=>{timer=setTimeout(()=>{left.expire();reject(denied());},left());})]);}
    finally{clearTimeout(timer);}left();return result;
  };
  const entryFor=async(context,id,mode,left,channel=null)=>{
    await within(registry.authorize(context,id,Math.min(operationMilliseconds,left())),left);
    for(const [key,entry] of bridges)if(entry.bridge?.state==='CLOSED')bridges.delete(key);
    let entry=bridges.get(id);
    if(!entry){
      if(!mode || bridges.size>=64)throw denied();left();
      // Reserve the immutable page channel/mode before the first factory. A
      // failed construction remains owned and cannot be implicitly retried.
      entry={bridge:null,mode,channel,opening:null};bridges.set(id,entry);
      entry.bridge=createBridge({registry,request:context,sessionId:id});
    }else if(mode==='WEBSOCKET' || entry.mode!=='HTTP' || entry.channel!==channel)throw denied();
    if(!entry.bridge)throw denied();left();return entry;
  };
  const http=async(req,res)=>{
    const match=typeof req.url==='string'?route.exec(req.url):null;
    if(!match || match[2]==='websocket')return false;
    const error=()=>res.destroy();res.on('error',error);res.once('close',()=>res.off('error',error));
    let started=null;
    const write=(status,value,left)=>{
      const bytes=JSON.stringify(value);if(Buffer.byteLength(bytes)>1600000)throw denied();value.assertOutput?.();left?.();
      res.writeHead(status,{...securityHeaders,'content-type':'application/json; charset=utf-8','cache-control':'no-store','content-length':Buffer.byteLength(bytes)});
      value.assertOutput?.();left?.();res.end(bytes);
    };
    try{
      if(req.method!=='POST' || match[3] || !/^application\/json(?:;\s*charset=utf-8)?$/i.test(single(req,'content-type')) || single(req,'transfer-encoding',false)!==undefined)throw denied();
      const {context,left}=start(req),operation=match[2],id=match[1];started=left;
      const value=await readBody(req,operation==='write'?393300:128,left);left();if(req.aborted || res.destroyed)throw denied();
      const channel=value.channel;if(!channelValid(channel))throw denied();
      const payload={...value};delete payload.channel;
      if(operation==='connect' && Object.keys(payload).length)throw denied();
      const entry=await entryFor(context,id,operation==='connect'?'HTTP':null,left,channel);let result;
      if(operation==='connect'){
        if(!entry.opening)entry.opening=Promise.resolve().then(()=>entry.bridge.connectHttp(context,left(),left));
        await within(entry.opening,left);entry.bridge.assertLive();result={connected:true};
      }else{
        if(entry.mode!=='HTTP')throw denied();result=await entry.bridge[operation](context,payload,left(),left);
      }
      if(res.destroyed)throw denied();write(200,result,left);
    }catch(error){
      // A request that only ran out of time is asked again by the page. Everything else is refused.
      let late=error?.busy===true;if(started && !late)try{started();}catch{late=true;}
      try{if(!res.headersSent && !res.destroyed)write(late?503:403,{error:'Managed remote transport request rejected.'});else if(!res.writableFinished)res.destroy();}catch{res.destroy();}
    }
    return true;
  };
  const upgrade=async(req,socket,head,originalBudget)=>{
    const match=typeof req.url==='string'?route.exec(req.url):null;if(!match || match[2]!=='websocket')return false;
    let entry=null,leg=null,claimed=false,disconnected=false;
    const lost=()=>{disconnected=true;socket.destroy();};
    socket.on('error',lost);socket.once('close',()=>{disconnected=true;socket.off('error',lost);});
    try{
      if(req.method!=='GET')throw denied();const {context,left}=start(req,originalBudget,managedGatewayUpgradeMilliseconds);
      const legLeft=()=>Math.min(operationMilliseconds,left());
      entry=await entryFor(context,match[1],'WEBSOCKET',left);
      claimed=true;if(disconnected || socket.destroyed || req.aborted)throw denied();
      leg=createBrowserLeg({request:req,socket,head,now:entry.bridge.clock,pausedMilliseconds:entry.bridge.pausedMilliseconds,
        assertForward:()=>entry.bridge.assertLive(),assertFresh:()=>entry.bridge.assertFresh(),authorize:remaining=>entry.bridge.authorizeWebSocket(remaining),onMessage:(data,fence)=>entry.bridge.sendWebSocket(data,fence(),fence),onFailure:()=>entry.bridge.deny()});
      socket.off('error',lost);
      await entry.bridge.connectWebSocket(context,leg,legLeft(),legLeft);
      await leg.accept(legLeft(),legLeft);left();
    }catch{
      // No second transport may adopt a bridge once a WebSocket mode was
      // claimed, even if HTTP101 was lost before the callback. Exact owners
      // remain rooted in registry cleanup; never write a second HTTP response.
      if(claimed){entry.bridge.deny();if(leg)try{await leg.close();}catch{}}
      socket.destroy();
    }
    return true;
  };
  return Object.freeze({http,upgrade,get retainedBridgeCount(){return bridges.size;}});
}
