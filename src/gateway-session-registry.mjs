// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {createHash,randomBytes,randomUUID} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {confirmationMilliseconds,pauseMilliseconds,silenceMilliseconds} from './gateway-browser-proof.mjs';
import {createGatewaySessionPolicy} from './gateway-session-policy.mjs';
import {gatewayBusy,gatewayBusyCode,gatewayCheckMilliseconds,grantRequestMilliseconds,managedGatewayLaunchMilliseconds,renewalDeferredCode,renewalMilliseconds,signOutTurnMilliseconds} from './gateway-native-client.mjs';
import {recordGatewayTransportFailure,recordGatewayTransportTiming} from './gateway-transport-evidence.mjs';

const denied=()=>Object.assign(new Error('GW_SESSION_REJECTED'),{code:'GW_SESSION_REJECTED'});
const cookieName='__Host-HyperWatchGateway';
const closureReceiptMilliseconds=10000;
// Counted from the browser's first remote desktop window, whatever is renewed.
const browserLifetimeMilliseconds=8*60*60*1000;
// The browser asks again this soon when a renewal could not be sent in time.
const renewalRetryMilliseconds=250;
// The access of every session and the gateway itself are checked every second, and
// sessions pause when a check is late. While one is this old the server is behind,
// for example after a stall. Then no session is opened, and a renewal that has time
// to spare lets the checks go first.
const behindMilliseconds=4000;
const maximumClosureReceipts=64;
const hash=value=>createHash('sha256').update(value).digest('hex');
const text=value=>typeof value==='string' && value.length>0 && value.length<=256 && value.trim()===value && value.isWellFormed() && !/\p{Cc}/u.test(value);
const windowsIdentity=value=>value?.authType==='windows' && text(value.sid) && /^S-1-(?:[0-9]+-){1,14}[0-9]+$/.test(value.sid) && text(value.name);
const principalValid=value=>windowsIdentity(value) && ['Admin','Operator'].includes(value.role);
const selectionValid=value=>value && Object.keys(value).length===2 && Object.keys(value).every(key=>['clusterId','vmId'].includes(key)) && text(value.clusterId) && text(value.vmId);
const sessionId=value=>typeof value==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);

// Private Core owner, not an HTTP authenticator. The future HTTP/upgrade adapter
// must supply req.hyperwatchUser from a NEW authenticated IIS request, a single
// raw Origin and Cookie header, and the protected installer-owned HTTPS origin.
// No browser data may select readCurrent, nativeClient, clocks or owned tunnels.
// Import is inert and existing local-wsl readiness guards remain closed.
export function createGatewaySessionRegistry({nativeClient,readCurrent,approvedOrigin,now=()=>performance.now(),
  schedule=(callback)=>setInterval(callback,250),cancel=clearInterval,recordSession=null}={}) {
  let url;try{url=new URL(approvedOrigin);}catch{throw denied();}
  if(typeof approvedOrigin!=='string' || url.origin!==approvedOrigin || url.protocol!=='https:' || url.port!=='' ||
     url.username || url.password || url.hostname==='localhost' || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(url.hostname) ||
     typeof readCurrent!=='function' || typeof now!=='function' || typeof schedule!=='function' || typeof cancel!=='function' ||
     (recordSession!==null && typeof recordSession!=='function') ||
     !nativeClient || ['issue','validate','renewCoordinated','renewalDelayMilliseconds','renewalRetryable','renewalOverdue','checkGateway','gatewayCheckAge','end','recoverAndClose','createWebSocket'].some(key=>typeof nativeClient[key]!=='function'))throw denied();
  const browsers=new Map(),sessions=new Map(),closedSessions=new Map(),validations=new Set(),validationWaiters=new Set(),closing=new WeakMap(),tunnelOwners=new WeakMap();
  let state='OPEN',last=-1,timer,recovery=null;
  let runtimeStop='not-requested';
  const clock=()=>{const value=now();if(!Number.isFinite(value) || value<0 || value<last)throw denied();last=value;return value;};
  // History for Admins only: who opened which VM, and when that ended. It is
  // written after the decision it describes and can never change that decision.
  const record=(entry,event)=>{
    if(!recordSession || !entry.policy)return;
    const {user,cluster,vm,target}=entry.policy.plan;
    try{recordSession(Object.freeze({event,id:entry.id,actor:user,role:entry.browser.role,clusterId:entry.clusterId,clusterName:cluster,vmId:entry.vmId,vmName:vm,target}));}catch{}
  };
  // Relayed data that waits for a paused session looks again: the session goes on,
  // or it was closed.
  const resume=entry=>{for(const look of entry.waiting)look();entry.waiting.clear();};
  const latch=(entry,stage)=>{
    if(entry.revoked)return;
    if(stage)recordGatewayTransportFailure(stage);
    entry.revoked=true;entry.generation++;entry.policy?.revoke();resume(entry);
    // deny is an internal synchronous forwarding latch, never a network await.
    // A failed deny retains the owner and forces whole-registry uncertainty.
    for(const resource of entry.tunnels)try{resource.deny();}catch{if(state!=='HOLD')hold();}
    if(entry.recorded){entry.recorded=false;record(entry,'ended');}
  };
  const hold=()=>{
    if(state==='CLOSED')return;
    state='HOLD';for(const browser of browsers.values())browser.revoked=true;
    for(const entry of sessions.values())latch(entry);
    // Launches and renewals that were waiting for the checks are refused now.
    proceed();
  };
  const time=()=>{try{return clock();}catch{hold();throw denied();}};
  const browserLive=browser=>{
    const current=time();
    if(state!=='OPEN' || browser.revoked || current-browser.observedAt>=silenceMilliseconds || current-browser.created>=browserLifetimeMilliseconds){
      if(state==='OPEN' && !browser.revoked)recordGatewayTransportFailure(current-browser.observedAt>=silenceMilliseconds?'browser-proof-stale':'browser-lifetime');
      revoke(browser);throw denied();
    }
    return current;
  };
  const entryLive=entry=>{browserLive(entry.browser);if(entry.revoked)throw denied();};
  // An open session is confirmed by three things: the last authenticated request of
  // its own window, the last check of its access and the last answer of the gateway.
  // Another window of the same browser proves who the user is, but not that this
  // window still answers. The oldest one counts. Data passes only while that is
  // recent. Otherwise the session is paused, and its own time stands still until all
  // three are recent again. The access is still checked every second, so removed
  // access closes it at once.
  const pausedFor=(entry,at)=>entry.paused+Math.max(0,at-entry.confirmedAt-pauseMilliseconds);
  const confirm=entry=>{
    const at=time(),age=nativeClient.gatewayCheckAge();
    const confirmedAt=Math.min(entry.observedAt,entry.verifiedAt,Number.isFinite(age) && age>=0?at-age:-Infinity);
    if(confirmedAt>entry.confirmedAt){
      const paused=pausedFor(entry,at);
      if(at-entry.confirmedAt>=pauseMilliseconds && at-confirmedAt<pauseMilliseconds)recordGatewayTransportTiming('session-paused',at-entry.confirmedAt);
      entry.confirmedAt=confirmedAt;entry.paused=paused-Math.max(0,at-confirmedAt-pauseMilliseconds);
      if(at-confirmedAt<pauseMilliseconds)resume(entry);
    }
    return at;
  };
  const isPaused=entry=>confirm(entry)-entry.confirmedAt>=pauseMilliseconds;
  // Closes a session that was not confirmed for too long.
  const latchStale=(entry,at)=>{
    latch(entry,at-entry.observedAt>=silenceMilliseconds?'session-window-stale':'session-check-stale');cleanup(entry).catch(()=>{});
  };
  // One launch, renewal or close runs at a time. A close that waits until the
  // grant has expired costs every session, and a renewal that waits too long
  // costs its own. These two take turns and go first. Then come launches, which
  // are refused after a short wait, and then renewals with time to spare. A
  // session has at most one place in each line, so a close always finds room.
  const lines={close:[],renew:[],launch:[]};let working=null,previous='renew';
  const behind=()=>{
    if(state!=='OPEN')return false;
    const current=time(),open=[...sessions.values()].filter(entry=>!entry.revoked && entry.handle);
    return open.length>0 && (nativeClient.gatewayCheckAge()>=behindMilliseconds || open.some(entry=>current-entry.verifiedAt>=behindMilliseconds));
  };
  // The renewals in line follow one after the other, so each of them needs its time,
  // and a launch or close that starts now can take a few seconds first.
  const canWait=({entry})=>{try{return !entry.revoked && nativeClient.renewalRetryable(entry.handle,4000+1000*lines.renew.length)===true;}catch{return false;}};
  const nextInLine=()=>{
    if(!Object.values(lines).some(line=>line.length))return null;
    const urgent=()=>{const at=lines.renew.findIndex(item=>!canWait(item));return at<0?undefined:lines.renew.splice(at,1)[0];};
    const next={close:()=>lines.close.shift(),renew:urgent};
    for(const kind of previous==='close'?['renew','close']:['close','renew']){const item=next[kind]();if(item){previous=kind;return item;}}
    if(!behind())return lines.launch.shift() ?? lines.renew.shift();
    checkOpen();return null;
  };
  const refuseLaunches=()=>{
    const current=time();
    for(const item of [...lines.launch])if(item.entry.revoked || item.deadline-current<grantRequestMilliseconds){
      lines.launch.splice(lines.launch.indexOf(item),1);item.reject(item.entry.revoked?denied():gatewayBusy());
    }
  };
  const proceed=()=>{
    if(working)return;
    let item;try{item=nextInLine();}catch{hold();return;}
    if(!item)return;
    working=Promise.resolve().then(()=>{
      const remaining=item.deadline-time();if(remaining<100)throw denied();return item.action(Math.min(renewalMilliseconds,remaining));
    }).then(item.resolve,item.reject).then(()=>{working=null;proceed();});
  };
  const enqueue=(kind,entry,action,deadline,since=0)=>{
    const item={entry,action,deadline,since},line=lines[kind];
    const work=new Promise((resolve,reject)=>{item.resolve=resolve;item.reject=reject;});
    const before=line.findIndex(other=>other.since>since);line.splice(before<0?line.length:before,0,item);
    proceed();
    return work;
  };
  const closeResource=async resource=>{
    // A timeout cannot prove closure and must not start a second close while
    // the first is unresolved. Keep awaiting that exact owned attempt on retry.
    let pending=closing.get(resource);
    if(!pending){
      pending=Promise.resolve().then(()=>resource.close());closing.set(resource,pending);
      // A late successful close remains consumable without invoking close a
      // second time. Only a settled failure permits a new explicit attempt.
      pending.catch(()=>closing.delete(resource));
    }
    let timeout;
    try{
      await Promise.race([pending,new Promise((_,reject)=>{timeout=setTimeout(()=>reject(denied()),5000);})]);
      closing.delete(resource);
    }
    finally{clearTimeout(timeout);}
  };
  const finish=async entry=>{
    // Pending issuance owns the handle assignment even after revocation. Do not
    // release capacity until that exact late result has settled and been closed.
    try{await entry.pending;}catch{}
    await Promise.allSettled([...entry.validations]);
    await Promise.allSettled([...entry.validationWaiters]);
    for(const resource of [...entry.tunnels]){
      await closeResource(resource);entry.tunnels.delete(resource);
    }
    if(entry.handle){
      if(state!=='OPEN' || nativeClient.state!=='RUNNING')throw denied();
      // Its tunnels are closed already. Waiting for a slow launch or renewal is
      // harmless here, while giving up would end every other session.
      await enqueue('close',entry,()=>nativeClient.end(entry.handle),time()+signOutTurnMilliseconds);entry.handle=null;
      // The socket can complete teardown before the authenticated /end arrives.
      // Keep only the short-lived ownership proof after native closure succeeds.
      const expiresAt=time()+closureReceiptMilliseconds;
      if(closedSessions.size>=maximumClosureReceipts)closedSessions.delete(closedSessions.keys().next().value);
      closedSessions.set(entry.id,{browser:entry.browser,expiresAt});
    }
    sessions.delete(entry.id);entry.browser.sessions.delete(entry);
    if(entry.browser.revoked && entry.browser.sessions.size===0)browsers.delete(entry.browser.key);
  };
  const cleanup=entry=>{
    if(!entry.cleanup)entry.cleanup=finish(entry).catch(()=>{entry.cleanup=null;hold();throw denied();});
    return entry.cleanup;
  };
  const revoke=browser=>{
    browser.revoked=true;for(const entry of browser.sessions)latch(entry);
    if(browser.sessions.size===0)browsers.delete(browser.key);
    for(const entry of browser.sessions)cleanup(entry).catch(()=>{});
  };
  const proofTime=(request,current)=>{
    const value=request.authenticatedAt;
    if(!Number.isFinite(value) || value<0 || value>current || current-value>=10000)throw denied();return value;
  };
  const context=request=>{
    if(!windowsIdentity(request?.principal) || request.origin!==approvedOrigin || typeof request.cookie!=='string' || request.cookie.length>8192)throw denied();
    const matches=request.cookie.split(';').map(value=>value.trim()).filter(value=>value.split('=',1)[0]===cookieName);
    if(matches.length!==1 || !new RegExp(`^${cookieName}=[A-Za-z0-9_-]{43}$`).test(matches[0]))throw denied();
    const nonce=matches[0].slice(cookieName.length+1);
    if(Buffer.from(nonce,'base64url').toString('base64url')!==nonce)throw denied();
    const browser=browsers.get(hash(nonce));if(!browser)throw denied();
    // Foreign requests never revoke another SID's session (cross-user DoS).
    if(browser.sid!==request.principal.sid)throw denied();
    if(!principalValid(request.principal) || browser.role!==request.principal.role){revoke(browser);throw denied();}
    const current=browserLive(browser);return {browser,authenticatedAt:proofTime(request,current)};
  };
  const selected=(request,id)=>{
    const {browser,authenticatedAt}=context(request);if(!sessionId(id))throw denied();
    const entry=sessions.get(id);if(!entry || entry.browser!==browser)throw denied();entryLive(entry);
    observe(browser,request.principal,authenticatedAt);answered(entry,authenticatedAt);return entry;
  };
  const observe=(browser,principal,authenticatedAt)=>{
    // A body reader or queued operation must not rebase an earlier IIS proof.
    // Reordered same-owner requests also cannot move the proof backwards.
    browser.observedAt=Math.max(browser.observedAt,authenticatedAt);
    browser.principal=Object.freeze({...principal,observedAt:browser.observedAt});
  };
  // Only a request that names a session shows that the window of that session answers.
  const answered=(entry,authenticatedAt)=>{
    entry.observedAt=Math.max(entry.observedAt,authenticatedAt);
    if(entry.handle && !entry.revoked)confirm(entry);
  };
  const snapshot=entry=>Object.freeze({id:entry.id,clusterId:entry.clusterId,vmId:entry.vmId,state:'ACTIVE'});
  // HW-22: every caller waits for a check of the session that STARTS after its own
  // call, but concurrent callers share it. Reading the access can mean reading a
  // large inventory, and a desktop paint is many display batches and browser acks.
  const startCheck=(entry,generation,budget)=>{
    const pending=Promise.resolve().then(async()=>{
      try{
        entryLive(entry);if(!entry.handle || entry.generation!==generation)throw denied();
        budget();await nativeClient.validate(entry.handle);
        entryLive(entry);if(entry.generation!==generation)throw denied();
        const at=time();if(!(at<entry.verifiedAt))entry.verifiedAt=at;current(entry);return true;
      }catch{recordGatewayTransportFailure('session-validation');latch(entry);if(nativeClient.state!=='RUNNING')hold();cleanup(entry).catch(()=>{});throw denied();}
    });
    entry.validations.add(pending);validations.add(pending);
    const remove=()=>{entry.validations.delete(pending);validations.delete(pending);if(entry.currentCheck===pending){entry.currentCheck=null;}};
    pending.then(remove,remove);entry.currentCheck=pending;return pending;
  };
  const nextCheck=(entry,generation,budget)=>{
    // One check in flight per entry; later callers join the single next one.
    if(!entry.currentCheck){
      if(validations.size>=64){recordGatewayTransportFailure('session-validation-capacity');throw denied();}
      return startCheck(entry,generation,budget);
    }
    if(!entry.nextCheck){
      const after=entry.currentCheck.catch(()=>{});
      const queued=after.then(()=>{if(entry.nextCheck===queued)entry.nextCheck=null;if(validations.size>=64)throw denied();return startCheck(entry,generation,budget);});
      entry.nextCheck=queued;queued.catch(()=>{});
    }
    return entry.nextCheck;
  };
  // HW-22 (RD Gateway model): relayed browser data is authorized against the
  // session state held here. The session must be live (browser proof, not
  // revoked), and the last check of its access and of the gateway recent; the
  // sweep repeats both about every second and any failure closes the session.
  const current=entry=>{
    entryLive(entry);
    const at=confirm(entry);if(!entry.handle || at-entry.confirmedAt>=silenceMilliseconds){latchStale(entry,at);throw denied();}
  };
  // What both connections of a session need to pass data on, and to stand still
  // while the session is paused.
  const relay=entry=>{
    let last=-1;
    return {
      async authorize(remaining=5000){
        if(!Number.isFinite(remaining) || remaining<100 || remaining>5000)throw denied();
        for(;;){current(entry);if(!isPaused(entry))return true;await new Promise(resolve=>entry.waiting.add(resolve));}
      },
      assertFresh(){entryLive(entry);if(confirm(entry)-entry.confirmedAt>=confirmationMilliseconds)throw denied();},
      clock(){const at=confirm(entry);return last=Math.max(last,at-pausedFor(entry,at));},
      pausedMilliseconds(){return pausedFor(entry,confirm(entry));},
    };
  };
  const validateEntry=(entry,remaining)=>{
    const generation=entry.generation,start=time();
    const left=()=>{entryLive(entry);const result=remaining-(time()-start);if(entry.generation!==generation || result<100)throw denied();return result;};
    if(entry.validationWaiters.size>=256 || validationWaiters.size>=1024){recordGatewayTransportFailure('session-validation-capacity');return Promise.reject(denied());}
    const waiting=Promise.resolve().then(async()=>{
      let timer;
      try{
        left();if(!entry.handle)throw denied();
        const shared=nextCheck(entry,generation,left);
        await Promise.race([shared,new Promise((_,reject)=>{timer=setTimeout(()=>reject(denied()),left());})]);
        entryLive(entry);if(entry.generation!==generation || time()-start>=remaining)throw denied();return true;
      }catch{recordGatewayTransportFailure('session-validation');latch(entry);if(nativeClient.state!=='RUNNING')hold();cleanup(entry).catch(()=>{});throw denied();}
      finally{clearTimeout(timer);}
    });
    entry.validationWaiters.add(waiting);validationWaiters.add(waiting);
    const remove=()=>{entry.validationWaiters.delete(waiting);validationWaiters.delete(waiting);};waiting.then(remove,remove);
    return waiting;
  };
  const sweep=()=>{
    try{
      const current=time();
      for(const [id,receipt] of closedSessions)if(current>=receipt.expiresAt)closedSessions.delete(id);
      for(const browser of browsers.values())if(current-browser.observedAt>=silenceMilliseconds || current-browser.created>=browserLifetimeMilliseconds){
        if(!browser.revoked)recordGatewayTransportFailure(current-browser.observedAt>=silenceMilliseconds?'browser-proof-stale':'browser-lifetime');revoke(browser);
      }
      for(const entry of sessions.values())if(!entry.revoked && entry.recorded && confirm(entry)-entry.confirmedAt>=silenceMilliseconds)latchStale(entry,current);
      // A window can still report while it no longer renews its session. End only
      // this session, before its grant expires: closing it later would fail and
      // stop the whole gateway.
      for(const entry of sessions.values())if(!entry.revoked && entry.handle && nativeClient.renewalOverdue(entry.handle)){
        latch(entry,'session-renew-overdue');cleanup(entry).catch(()=>{});
      }
      // A launch that waited too long is refused, so that the user can try again.
      refuseLaunches();checkOpen();proceed();
    }catch{hold();}
  };
  // The regular checks. Whether a user may still use a session is read from
  // HyperWatch's own data. That never waits for the helper, so opening, renewing
  // and closing other sessions cannot delay it, and removed access closes its
  // session at once. One session is read at a time, longest unchecked first, with
  // a pause as long as the read, so that many sessions cannot take all of Core.
  let accessCheck=null,accessFrom=0;
  const checkAccess=()=>{
    const start=time();if(state!=='OPEN' || accessCheck || start<accessFrom)return;
    let entry=null;
    for(const other of sessions.values())if(!other.revoked && other.handle && start-other.checkedAt>=1000 && (!entry || other.checkedAt<entry.checkedAt))entry=other;
    if(!entry)return;
    entry.checkedAt=start;const generation=entry.generation;
    const work=Promise.resolve().then(async()=>{
      try{
        entryLive(entry);await nativeClient.validate(entry.handle);
        entryLive(entry);if(entry.generation!==generation)throw denied();
        const at=time();if(!(at<entry.verifiedAt))entry.verifiedAt=at;
      }catch{
        // One that was closed meanwhile is not a failure of its own.
        if(entry.generation===generation)recordGatewayTransportFailure('session-validation');
        latch(entry);if(nativeClient.state!=='RUNNING')hold();cleanup(entry).catch(()=>{});
      }
    });
    accessCheck=work;entry.validations.add(work);
    work.then(()=>{
      entry.validations.delete(work);accessCheck=null;
      try{
        const at=time(),pause=Math.min(250,at-start);accessFrom=at+pause;
        if(pause===0)checkAccess();else setTimeout(()=>{try{checkAccess();}catch{hold();}},pause).unref();
      }catch{hold();}
      proceed();
    });
  };
  // The helper answers one request at a time, so it is asked once for all open
  // sessions and not once for each. A launch, renewal or close asks as well.
  let gatewayCheck=null;
  const checkGateway=()=>{
    if(state!=='OPEN' || gatewayCheck || nativeClient.gatewayCheckAge()<gatewayCheckMilliseconds || ![...sessions.values()].some(entry=>!entry.revoked && entry.handle))return;
    // Waiting too long for a turn is no answer. The next sweep starts it again.
    gatewayCheck=Promise.resolve().then(()=>nativeClient.checkGateway()).catch(()=>{if(nativeClient.state!=='RUNNING')hold();}).then(()=>{gatewayCheck=null;proceed();});
  };
  const checkOpen=()=>{checkAccess();checkGateway();};
  timer=schedule(sweep);timer?.unref?.();
  return Object.freeze({
    get state(){return state;},
    get retainedSessionCount(){return sessions.size;},
    get retainedBrowserCount(){return browsers.size;},
    createBrowser(request){
      if(state!=='OPEN' || !windowsIdentity(request?.principal) || request.origin!==approvedOrigin || typeof request.cookie!=='string' || request.cookie.length>8192)throw denied();
      const current=time(),authenticatedAt=proofTime(request,current);
      const matches=request.cookie.split(';').map(value=>value.trim()).filter(value=>value.split('=',1)[0]===cookieName);
      if(matches.length>1)throw denied();
      if(matches.length===1){
        if(!new RegExp(`^${cookieName}=[A-Za-z0-9_-]{43}$`).test(matches[0]))throw denied();
        const candidate=matches[0].slice(cookieName.length+1);
        if(Buffer.from(candidate,'base64url').toString('base64url')!==candidate)throw denied();
        let owned=null;try{owned=context(request).browser;}catch{if(state!=='OPEN')throw denied();}
        if(!principalValid(request.principal))throw denied();
        if(owned){observe(owned,request.principal,authenticatedAt);return Object.freeze({setCookie:`${cookieName}=${candidate}; Path=/; Secure; HttpOnly; SameSite=Strict`});}
      }
      if(!principalValid(request.principal) || browsers.size>=64)throw denied();
      const nonce=randomBytes(32).toString('base64url'),key=hash(nonce);
      const browser={key,sid:request.principal.sid,role:request.principal.role,created:current,observedAt:current,revoked:false,sessions:new Set()};
      browser.observedAt=authenticatedAt;observe(browser,request.principal,authenticatedAt);browsers.set(key,browser);
      return Object.freeze({setCookie:`${cookieName}=${nonce}; Path=/; Secure; HttpOnly; SameSite=Strict`});
    },
    // The report of one window. It confirms the session of that window and no other
    // one. Returns the open sessions of this browser, and whether each is paused.
    heartbeat(request,id){
      const {browser,authenticatedAt}=context(request);if(!sessionId(id))throw denied();
      observe(browser,request.principal,authenticatedAt);
      const entry=sessions.get(id);if(entry?.browser===browser)answered(entry,authenticatedAt);
      // A window that slept or lost its network learns here that its session is gone.
      return [...browser.sessions].filter(entry=>entry.recorded).map(entry=>({id:entry.id,paused:isPaused(entry)}));
    },
    async launch(request,selection){
      const {browser,authenticatedAt}=context(request);if(!selectionValid(selection))throw denied();
      if(sessions.size>=64){recordGatewayTransportFailure('session-launch-busy');throw gatewayBusy();}
      observe(browser,request.principal,authenticatedAt);const start=time(),id=randomUUID();
      // Issue and loopback admission share the original launch window and
      // remain bounded by this request's authenticated proof.
      const deadline=Math.min(start+managedGatewayLaunchMilliseconds,authenticatedAt+10000);
      const entry={id,browser,clusterId:selection.clusterId,vmId:selection.vmId,generation:0,revoked:false,policy:null,handle:null,pending:null,cleanup:null,tunnels:new Set(),checkedAt:start,validations:new Set(),validationWaiters:new Set(),observedAt:authenticatedAt,verifiedAt:-Infinity,confirmedAt:-Infinity,paused:0,waiting:new Set(),recorded:false,renewing:false,renewalSince:null,renewal:null};
      sessions.set(id,entry);browser.sessions.add(entry);const generation=entry.generation;
      let launching=true;
      const guard=()=>{entryLive(entry);if(entry.generation!==generation || (launching && time()>=deadline))throw denied();};
      entry.pending=enqueue('launch',entry,async()=>{
        guard();if(deadline-time()<grantRequestMilliseconds)throw gatewayBusy();
        entry.policy=await createGatewaySessionPolicy({principal:browser.principal,clusterId:entry.clusterId,vmId:entry.vmId,now:time,
          readCurrent:async binding=>{
            guard();const value=await readCurrent(binding);guard();
            // Current configured role/provider identity remains authoritative;
            // only the proof time comes from this browser's actual IIS request.
            return {...value,principal:{...value?.principal,observedAt:browser.observedAt}};
          }});
        guard();const remaining=deadline-time();if(remaining<100)throw denied();
        entry.handle=await nativeClient.issue(entry.policy.plan,async()=>{guard();await entry.policy.authorize();guard();},remaining);
        // It took too long, so the user is told to try again. This session is closed.
        entryLive(entry);if(time()>=deadline)throw gatewayBusy();
        guard();entry.verifiedAt=time();confirm(entry);entry.paused=0;const result=snapshot(entry);launching=false;entry.recorded=true;record(entry,'started');return result;
      },deadline);
      try{return await entry.pending;}catch(error){
        const busy=error?.code===gatewayBusyCode;
        const failed=!entry.recorded && !entry.revoked;latch(entry,busy?'session-launch-busy':'session-launch');if(failed)record(entry,'failed');if(nativeClient.state!=='RUNNING')hold();
        // Do not await cleanup here: it must first observe this exact pending
        // promise settle. Caller gets a fixed denial and retained work remains.
        cleanup(entry).catch(()=>{});throw busy?gatewayBusy():denied();
      }
    },
    async authorize(request,id,remaining=5000){
      if(!Number.isFinite(remaining) || remaining<100 || remaining>5000)throw denied();
      return validateEntry(selected(request,id),remaining);
    },
    async describe(request,id,remaining=5000){
      if(!Number.isFinite(remaining) || remaining<100 || remaining>managedGatewayLaunchMilliseconds)throw denied();
      const entry=selected(request,id),generation=entry.generation,start=time();
      try{
        await validateEntry(entry,remaining);
        const renewAfterMilliseconds=nativeClient.renewalDelayMilliseconds(entry.handle);
        entryLive(entry);
        if(entry.generation!==generation || time()-start>=remaining || !Number.isFinite(renewAfterMilliseconds) || renewAfterMilliseconds<0 || renewAfterMilliseconds>60000)throw denied();
        // The policy of a session never changes. The page needs to know whether copied text can get to the guest at all.
        return Object.freeze({...snapshot(entry),vmName:entry.policy.plan.vm,clusterName:entry.policy.plan.cluster,renewAfterMilliseconds,clipboardPaste:entry.policy.plan.paste});
      }catch{latch(entry,'session-describe');if(nativeClient.state!=='RUNNING')hold();cleanup(entry).catch(()=>{});throw denied();}
    },
    async renew(request,id,remainingMilliseconds=managedGatewayLaunchMilliseconds){
      if(!Number.isFinite(remainingMilliseconds) || remainingMilliseconds<100 || remainingMilliseconds>managedGatewayLaunchMilliseconds)throw denied();
      const entry=selected(request,id),generation=entry.generation,start=time();
      // A page asks for one renewal at a time. It asks again when the answer was lost
      // or came too late, and is told how long that has time.
      const first=!entry.renewing;let timer=null;
      const due=()=>{
        const renewAfterMilliseconds=nativeClient.renewalDelayMilliseconds(entry.handle);
        if(!Number.isFinite(renewAfterMilliseconds) || renewAfterMilliseconds<0 || renewAfterMilliseconds>60000)throw denied();
        return renewAfterMilliseconds;
      };
      const usable=()=>{entryLive(entry);if(entry.generation!==generation || !entry.handle)throw denied();};
      // The current grant is still valid and still checked every second. This
      // throws once the session has ended or must be closed.
      const tryLater=()=>{
        usable();if(nativeClient.state!=='RUNNING' || (!entry.renewal?.begun && nativeClient.renewalRetryable(entry.handle)!==true))throw denied();
        recordGatewayTransportTiming('session-renew-deferred',time()-start);
        return Object.freeze({renewAfterMilliseconds:renewalRetryMilliseconds});
      };
      const begin=()=>{
        const renewal={begun:false,work:null};
        // One that has to ask again keeps its place before those that became due later.
        entry.renewalSince??=start;
        const work=enqueue('renew',entry,async remaining=>{
          renewal.begun=true;
          usable();if(nativeClient.renewalDelayMilliseconds(entry.handle)!==0)throw denied();
          await nativeClient.renewCoordinated(entry.handle,remaining);entryLive(entry);
          // Renewal ends with the same policy and native check.
          entry.checkedAt=entry.verifiedAt=time();entry.renewalSince=null;
          usable();due();
        },Infinity,entry.renewalSince);
        renewal.work=work.then(()=>{entry.renewal=null;},error=>{
          entry.renewal=null;if(error?.code===renewalDeferredCode)throw error;
          latch(entry,'session-renew');if(nativeClient.state!=='RUNNING')hold();cleanup(entry).catch(()=>{});throw denied();
        });
        renewal.work.catch(()=>{});
        return renewal;
      };
      try{
        if(!first)return tryLater();entry.renewing=true;
        if(!entry.renewal){usable();const after=due();if(after>0)return Object.freeze({renewAfterMilliseconds:after});}
        const renewal=entry.renewal??=begin();
        // Do not spend the whole request waiting behind another one. The renewal
        // keeps its place: a page on a slow computer could otherwise come back too
        // late each time. It still needs a live browser and a current policy.
        const waited=new Promise(resolve=>{timer=setTimeout(()=>resolve(!renewal.begun),Math.max(0,remainingMilliseconds-grantRequestMilliseconds));});
        if(await Promise.race([renewal.work,waited])===true)return tryLater();
        // It is running now, perhaps since a moment ago. Its own limits end it.
        clearTimeout(timer);const late=new Promise(resolve=>{timer=setTimeout(()=>resolve(true),Math.max(0,remainingMilliseconds-(time()-start)-500));});
        if(entry.renewal===renewal && await Promise.race([renewal.work,late])===true)return tryLater();
        usable();return Object.freeze({renewAfterMilliseconds:due()});
      }catch(error){
        if(error?.code===renewalDeferredCode)try{return tryLater();}catch{}
        latch(entry,'session-renew');if(nativeClient.state!=='RUNNING')hold();cleanup(entry).catch(()=>{});throw denied();
      }finally{clearTimeout(timer);if(first)entry.renewing=false;}
    },
    ownTunnel(request,id,resource){
      const entry=selected(request,id);
      if(!resource || typeof resource.deny!=='function' || typeof resource.close!=='function' || entry.tunnels.size>=2 || tunnelOwners.has(resource))throw denied();
      entry.tunnels.add(resource);tunnelOwners.set(resource,entry);
      // Owner is retained BEFORE its caller is allowed to connect either leg.
      return Object.freeze({assertLive:()=>entryLive(entry),...relay(entry),revoke(stage='session-tunnel-revoked'){latch(entry,stage);cleanup(entry).catch(()=>{});}});
    },
    createUpstream(request,id,callbacks){
      const entry=selected(request,id);
      if(!entry.handle || !callbacks || Object.keys(callbacks).length!==2 || Object.keys(callbacks).some(key=>!['onMessage','onFailure'].includes(key)) ||
         typeof callbacks.onMessage!=='function' || typeof callbacks.onFailure!=='function')throw denied();
      const {authorize,assertFresh,clock}=relay(entry);
      try{return nativeClient.createWebSocket(entry.handle,{authorize,assertForward:()=>entryLive(entry),assertFresh,clock,onMessage:callbacks.onMessage,
        onFailure:()=>{latch(entry,'session-upstream-failure');cleanup(entry).catch(()=>{});return callbacks.onFailure();}});}
      catch{latch(entry,'session-upstream-create');cleanup(entry).catch(()=>{});throw denied();}
    },
    async end(request,id){
      const {browser}=context(request);if(!sessionId(id))throw denied();
      const entry=sessions.get(id);
      if(entry?.browser===browser){if(!entry.revoked)recordGatewayTransportFailure('session-end-requested');latch(entry);await cleanup(entry);return;}
      const receipt=closedSessions.get(id);
      if(receipt?.browser!==browser || time()>=receipt.expiresAt)throw denied();
    },
    async signOff(request){const {browser}=context(request);recordGatewayTransportFailure('browser-signoff');revoke(browser);await Promise.all([...browser.sessions].map(cleanup));},
    recoverAndClose({stopRuntime=false}={}){
      if(state==='CLOSED')return runtimeStop==='unconfirmed'?Promise.reject(denied()):Promise.resolve();
      if(recovery)return recovery;
      if(stopRuntime && runtimeStop==='not-requested')runtimeStop='requested';
      hold();
      recovery=(async()=>{
      cancel(timer);
      // A pre-existing sign-off/end cleanup may already own an in-flight close.
      // Drain it before the recovery loop touches any of those same resources.
      await Promise.allSettled([...sessions.values()].map(entry=>entry.cleanup).filter(Boolean));
      await gatewayCheck;
      // No native global cleanup while issue/renew/end is still in flight.
      while(working)await working;
      for(const entry of sessions.values()){
        try{await entry.pending;}catch{}
        await Promise.allSettled([...entry.validations]);
        await Promise.allSettled([...entry.validationWaiters]);
        for(const resource of [...entry.tunnels]){await closeResource(resource);entry.tunnels.delete(resource);}
      }
      // A live owner can commit its normal stop before recovery revokes the
      // native claim. A failed stop still requires recovery and cannot be replayed.
      if(runtimeStop==='requested'){
        runtimeStop='unconfirmed';
        try{await nativeClient.stop();runtimeStop='confirmed';}catch{}
      }
      try{await nativeClient.recoverAndClose();}catch{throw denied();}
      sessions.clear();browsers.clear();closedSessions.clear();state='CLOSED';
      if(runtimeStop==='unconfirmed')throw denied();
      })().catch(()=>{throw denied();}).finally(()=>{recovery=null;});
      return recovery;
    },
    sweep,
  });
}
