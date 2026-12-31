// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';

// Every request through IIS carries its own signed identity, and an open page
// sends several a minute. Recording each one would push privileged actions out
// of the capped audit log, so an unchanged user and role is recorded at intervals.
const SUCCESS_AUDIT_INTERVAL_MS=15*60*1000;
const MAXIMUM_RECENT_SUCCESSES=1000;

// Shared actual HTTP/upgrade authentication path. The gateway observation is
// synchronous and precedes generic role authorization, body reads and audits.
export function createApplicationRequestAuthenticator({authenticator,observeAuthenticated=()=>{},now=()=>performance.now(),audit,log}){
  if(typeof authenticator?.authenticate!=='function' || [observeAuthenticated,now,audit,log?.warn].some(value=>typeof value!=='function'))throw new Error('Invalid application authentication composition.');
  const recent=new Map();
  const isNewSuccess=(user,at)=>{
    const key=JSON.stringify([user.sid||user.name,user.authType]),last=recent.get(key);
    if(last?.role===user.role && at-last.at<SUCCESS_AUDIT_INTERVAL_MS)return false;
    if(recent.size>=MAXIMUM_RECENT_SUCCESSES)recent.clear();
    recent.set(key,{role:user.role,at});return true;
  };
  return async(req,url)=>{
    const result=await authenticator.authenticate(req);
    if(!result.ok){
      if(result.internalError)log.warn('Authentication dependency failed:',result.internalError.message || result.internalError);
      audit({eventType:result.status===403?'authentication.denied':'authentication.failed',actor:result.username||null,authType:'windows',
        method:req.method,path:url.pathname,outcome:'denied',statusCode:result.status||401,remoteAddress:String(req.socket?.remoteAddress||''),details:{reason:result.reason||'Authentication required'}});
      return result;
    }
    req.hyperwatchUser=Object.freeze({...result.user});
    req.hyperwatchAuthenticatedAt=now();
    observeAuthenticated(req);
    const captured=Object.freeze({...result,user:req.hyperwatchUser});
    if(captured.freshAuthentication && isNewSuccess(captured.user,req.hyperwatchAuthenticatedAt))audit({eventType:'authentication.succeeded',actor:captured.user.name,role:captured.user.role,authType:captured.user.authType,
      method:req.method,path:url.pathname,outcome:'success',statusCode:200,remoteAddress:String(req.socket?.remoteAddress||'')});
    return captured;
  };
}
