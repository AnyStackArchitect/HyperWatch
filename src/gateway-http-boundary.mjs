// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';
import {securityHeaders} from './http-utils.mjs';
import {gatewayBusyCode,managedGatewayLaunchMilliseconds} from './gateway-native-client.mjs';

const deny=()=>Object.assign(new Error('GW_HTTP_REQUEST_REJECTED'),{code:'GW_HTTP_REQUEST_REJECTED'});
// The request came through too slowly, on a server without a free processor. That says
// nothing about the user's access, so the page may ask again.
const lateCode='GW_HTTP_REQUEST_LATE';
const late=()=>Object.assign(new Error(lateCode),{code:lateCode});
const prefix='/api/managed-rdp/';
const uuid='[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}';
function header(req,name,required=true){
  if(!Array.isArray(req.rawHeaders) || req.rawHeaders.length%2!==0)throw deny();
  const values=[];
  for(let index=0;index<req.rawHeaders.length;index+=2){
    if(typeof req.rawHeaders[index]!=='string' || typeof req.rawHeaders[index+1]!=='string')throw deny();
    if(req.rawHeaders[index].toLowerCase()===name)values.push(req.rawHeaders[index+1]);
  }
  if(values.length>1 || (required && values.length!==1))throw deny();
  return values[0];
}
function body(req){
  return new Promise((resolve,reject)=>{
    let bytes=0,settled=false;const chunks=[];
    const finish=(error,value)=>{
      if(settled)return;settled=true;clearTimeout(timer);req.off('data',onData);req.off('end',onEnd);req.off('aborted',onAbort);
      req.off('error',onAbort);req.off('close',onClose);chunks.length=0;
      if(error){
        // Oversized/aborted streams may emit another error while draining.
        req.on('error',lateError);req.once('close',()=>req.off('error',lateError));req.resume();reject(error===lateCode?late():deny());
      }else resolve(value);
    };
    const lateError=()=>{};
    const onAbort=()=>finish(true);
    const onClose=()=>{if(!req.complete && !settled)finish(true);};
    const onData=chunk=>{const data=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);bytes+=data.length;if(bytes>2048)return finish(true);chunks.push(data);};
    const onEnd=()=>{
      try{
        const length=header(req,'content-length',false);
        if(length!==undefined && (!/^(0|[1-9][0-9]{0,3})$/.test(length) || Number(length)!==bytes))throw deny();
        const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks,bytes)) || '{}');
        if(!value || Array.isArray(value) || typeof value!=='object')throw deny();finish(false,value);
      }catch{finish(true);}
    };
    const timer=setTimeout(()=>finish(lateCode),2000);
    req.on('data',onData);req.once('end',onEnd);req.once('aborted',onAbort);req.once('error',onAbort);req.once('close',onClose);
  });
}

// Dormant adapter. Production composition must call AFTER authentication on each
// actual HTTP request, with req.hyperwatchUser assigned exclusively by Core's
// existing authenticator. It never trusts identity from JSON/headers, infers an
// origin from Host/Forwarded, enables local-wsl, or changes external RDP routes.
export function createGatewayHttpBoundary(registry,{now=()=>performance.now()}={}){
  if(!registry || typeof now!=='function' || ['createBrowser','heartbeat','launch','describe','renew','end','signOff'].some(key=>typeof registry[key]!=='function'))throw deny();
  return async(req,res)=>{
    if(typeof req.url!=='string' || !req.url.startsWith(prefix))return false;
    let context=null,session=null,abort,cleanup=null;
    const closeSession=()=>{
      if(!cleanup && session && context)cleanup=Promise.resolve().then(()=>registry.end(context,session.id));
      return cleanup??Promise.resolve();
    };
    const responseError=()=>{
      if(abort)abort();
      res.destroy();
    };
    // Node response errors can arrive after end() but before finish/close. Own
    // that event before body parsing, issuance or writes; no private error leaks.
    res.on('error',responseError);res.once('close',()=>res.off('error',responseError));
    const write=(status,value,cookie,fence=()=>{})=>{
      const data=JSON.stringify(value);fence();
      res.writeHead(status,{...securityHeaders,'content-type':'application/json; charset=utf-8','cache-control':'no-store',
        'content-length':Buffer.byteLength(data),...(cookie?{'set-cookie':cookie}:{})});fence();res.end(data);
    };
    try{
      if(req.method!=='POST' || req.url.includes('?') || req.url.includes('#') || !/^application\/json(?:;\s*charset=utf-8)?$/i.test(header(req,'content-type')) || header(req,'transfer-encoding',false)!==undefined)throw deny();
      const path=req.url.slice(prefix.length),ending=new RegExp(`^sessions/(${uuid})/(end|view|renew)$`).exec(path);
      if(!['browser','heartbeat','sessions','signoff'].includes(path) && !ending)throw deny();
      const started=now(),authenticatedAt=req.hyperwatchAuthenticatedAt;
      if(!Number.isFinite(started) || started<0 || !Number.isFinite(authenticatedAt) || authenticatedAt<0 || authenticatedAt>started)throw deny();
      if(started-authenticatedAt>=10000)throw late();
      context=Object.freeze({principal:Object.freeze({...req.hyperwatchUser}),authenticatedAt,origin:header(req,'origin'),cookie:header(req,'cookie',path!=='browser')??''});
      const value=await body(req),current=now();
      if(!Number.isFinite(current) || current<started || req.aborted || res.destroyed)throw deny();
      if(current-started>=2000 || current-authenticatedAt>=10000)throw late();
      // A window reports for its own session only.
      if(path==='heartbeat'?Object.keys(value).length!==1 || typeof value.session!=='string' || !new RegExp(`^${uuid}$`).test(value.session):
         path!=='sessions' && Object.keys(value).length!==0)throw deny();
      if(path==='browser'){
        const result=registry.createBrowser(context);write(200,{ready:true},result.setCookie);
      }else if(path==='heartbeat'){
        write(200,{refreshed:true,sessions:registry.heartbeat(context,value.session)});
      }else if(path==='sessions'){
        // Register disconnect handling before any pending native issuance. A
        // lost response never silently leaves an accepted session unowned.
        let disconnected=false;
        abort=()=>{if(res.writableFinished)return;disconnected=true;closeSession().catch(()=>{});};
        res.once('close',abort);
        res.once('finish',()=>res.off('close',abort));
        // The audit log also names the VM of a launch that is refused.
        if(['clusterId','vmId'].every(key=>typeof value[key]==='string' && /^[^\p{Cc}]{1,256}$/u.test(value[key])))
          req.hyperwatchAuditDetails={clusterId:value.clusterId,vmId:value.vmId};
        session=await registry.launch(context,value);
        if(disconnected || res.destroyed){await closeSession();throw deny();}
        req.hyperwatchAuditDetails={sessionId:session.id,clusterId:session.clusterId,vmId:session.vmId};
        write(200,session);
      }else if(path==='signoff'){
        await registry.signOff(context);write(200,{closed:true},'__Host-HyperWatchGateway=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0');
      }else if(ending[2]==='view' || ending[2]==='renew'){
        let last=current,expired=false;
        const fence=()=>{
          const value=now();if(expired || !Number.isFinite(value) || value<last){expired=true;throw deny();}
          if(value-started>=managedGatewayLaunchMilliseconds || value-authenticatedAt>=10000){expired=true;throw late();}
          last=value;
        };
        fence();const result=await registry[ending[2]==='view'?'describe':'renew'](context,ending[1],managedGatewayLaunchMilliseconds-(last-started));
        write(200,result,undefined,fence);
      }else{
        await registry.end(context,ending[1]);write(200,{closed:true});
      }
    }catch(error){
      if(session && context)try{await closeSession();}catch{}
      const slow=error?.code===lateCode,busy=error?.code===gatewayBusyCode || (slow && req.url===prefix+'sessions');
      try{
        if(!res.headersSent && !res.destroyed)write(busy?429:slow?503:403,{error:busy?'The server is too busy for another managed remote session.':slow?'The server is too busy to answer in time.':'Managed remote session request rejected.'});
        else if(!res.writableFinished)res.destroy();
      }catch{res.destroy();}
    }finally{if(abort && (!session || res.writableFinished))res.off('close',abort);}
    return true;
  };
}
