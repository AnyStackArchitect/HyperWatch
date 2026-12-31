// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';
import {callHyperWatchService} from './service-ipc.mjs';
import {createLocalGatewayTransport,signOutMilliseconds} from './gateway-local-http.mjs';
import {createLocalGatewayWebSocket} from './gateway-local-websocket.mjs';
import {createGatewayCoreLifetimeChannel} from './gateway-core-lifetime-channel.mjs';
import {createGatewayOwnerChannelClient,gatewayRequestMilliseconds} from './gateway-owner-channel-client.mjs';
import {recordGatewayTransportFailure,recordGatewayTransportTiming} from './gateway-transport-evidence.mjs';

export const managedGatewayLaunchMilliseconds=8000;
// HW-22: the last check of a session's access and the last answer of the gateway may
// each be at most this old for relayed data to pass. Both are due every second.
export const sessionCheckFreshMilliseconds=10000;
// A helper validation call needs at least this much budget to be attempted.
export const minimumValidationCallMilliseconds=1000;
// While sessions are open, the gateway itself is checked this often, once for all
// of them. A check waits this long for its turn before it is started again.
export const gatewayCheckMilliseconds=1000;
const gatewayTurnMilliseconds=30000;
// A sign-out that gives up ends every session. It waits for its turn as long as its
// grant can live, and so does its place in the line of the registry.
export const signOutTurnMilliseconds=120000;
// With less than this left, or if the helper is so slow now that the checks after a
// grant request would not fit either, the request is refused before it is sent.
export const minimumIssueCallMilliseconds=2000;
// A renewal is not sent with less than this left. Until it is sent the current
// grant stays valid, so it can be tried again with a full budget instead.
export const minimumRenewalMilliseconds=4000;
// A grant request of up to five seconds still leaves time for the check after it.
// Callers start with at least this much. One that takes longer is not cut off, but
// its grant comes too late to be used.
export const grantRequestMilliseconds=6000;
// The page asks for a renewal and does not wait for a slow one. That goes on here for
// up to this long, while the current grant and its checks still stand.
export const renewalMilliseconds=60000;
// Closing a session needs its grant to be valid still, and a close that fails
// ends every session. Renewal therefore gives up while this much is left, or a
// quarter of the lifetime of a short grant.
export const closingReserveMilliseconds=30000;
// The Launch-token lifetime of the policy limits how long a new grant can be used
// to sign in to the gateway. The grants that keep an open session going are never
// used for that and never leave Core, so they live as long as the helper allows.
// A slow server then has more than a minute to renew one, and renews less often.
const openSessionGrantSeconds=120;
// A retained mint counts a little longer than its grant lives.
const mintGraceMilliseconds=5000;
// How long an answer counts when judging whether the next request will fit.
export const recentAnswerMilliseconds=10000;
// Signing in to the gateway and out of it checks the grant twice before the request
// is sent and once after its answer. Signing in may take five seconds. Signing out
// may take 45, because the connection to the VM is closed already then. The request
// is sent only with this much of that left. From then on the answer has its own time,
// because a request that is cut off ends every session.
const requestMilliseconds=2000,signInMilliseconds=5000;
export const renewalDeferredCode='GW_RENEWAL_DEFERRED';
export const gatewayBusyCode='GW_GATEWAY_BUSY';
const denied=()=>Object.assign(new Error('GW_NATIVE_CLIENT_REJECTED'),{code:'GW_NATIVE_CLIENT_REJECTED'});
const deferral=()=>Object.assign(new Error(renewalDeferredCode),{code:renewalDeferredCode});
// A launch was not sent, because the server is too slow for it at the moment.
export const gatewayBusy=()=>Object.assign(new Error(gatewayBusyCode),{code:gatewayBusyCode});
const hex=(value,length)=>typeof value==='string' && value.length===length && /^[0-9a-f]+$/.test(value);
const id=value=>typeof value==='string' && value.length===36 && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const text=(value,max,empty=false)=>typeof value==='string' && (empty || value.length>0) && value.length<=max && value.trim()===value && value.isWellFormed() && !/\p{Cc}/u.test(value);
const exact=(value,keys)=>value!==null && typeof value==='object' && !Array.isArray(value) && Object.keys(value).length===keys.length && Object.keys(value).every(key=>keys.includes(key));
const fields=['user','cluster','vm','target','certificate','ttl','copy','paste','print','drive','audio','microphone'];
const certificatePattern=/^sha256:(?:[0-9a-f]{2}:){31}[0-9a-f]{2}$/;
const grantFields=['grantId','installationId','sourceCommit','sourceTree','bundleSha256','workerSession','keyGeneration','webCertificateSha256','webAdmission','encryptedToken'];

function plan(value) {
  if(!exact(value,fields) || !text(value.user,256) || !text(value.cluster,256,true) || !text(value.vm,256) || !text(value.target,255) ||
     !/^[A-Za-z0-9.:-]+$/.test(value.target) || typeof value.certificate!=='string' || !certificatePattern.test(value.certificate) ||
     !Number.isInteger(value.ttl) || value.ttl<10 || value.ttl>120 ||
     fields.slice(6).some(field=>typeof value[field]!=='boolean'))throw denied();
  return Object.freeze({...value});
}

// Private Core coordinator. Importing this module performs no IPC or native
// operation. A future installed lifecycle owner must supply actual package
// identity and derive every policy closure from current IIS/SID/VM state.
// Handles serialize as {} and never contain a token, admission value or URL.
export function createGatewayNativeClient(build,{
  call=callHyperWatchService,now=()=>performance.now(),transport=createLocalGatewayTransport,websocketTransport=createLocalGatewayWebSocket,
  lifetime=createGatewayCoreLifetimeChannel,
}={}) {
  if(!exact(build,['sourceCommit','sourceTree','manifestSha256']) || !hex(build.sourceCommit,40) || !hex(build.sourceTree,40) || !hex(build.manifestSha256,64) ||
     typeof call!=='function' || typeof now!=='function' || typeof transport!=='function' || typeof websocketTransport!=='function' || typeof lifetime!=='function')throw denied();
  const fixed=Object.freeze({...build});
  let state='NEW',busy=false,binding=null,lastClock=-1,provenAt=-Infinity;
  const handles=new WeakMap(),entries=new Set(),mints=new Set(),deniedTunnels=new WeakSet();
  const denyTunnel=tunnel=>{if(deniedTunnels.has(tunnel))return;deniedTunnels.add(tunnel);try{tunnel.deny();}catch{deniedTunnels.delete(tunnel);throw denied();}};
  const owned=createGatewayOwnerChannelClient({sourceCommit:fixed.sourceCommit,sourceTree:fixed.sourceTree},{call,lifetime,now,onLoss:()=>{
    // Seal forwarding before touching any transport or invoking fallible code.
    state='HOLD';for(const value of entries)value.state='HOLD';
    let failed=false;for(const value of entries)for(const tunnel of value.tunnels){try{denyTunnel(tunnel);}catch{failed=true;}}
    if(failed)throw denied();
  }});
  const clock=()=>{
    try{const current=now();if(!Number.isFinite(current) || current<0 || current<lastClock || current>Number.MAX_SAFE_INTEGER-660000)throw denied();lastClock=current;return current;}
    catch{owned.deny();throw denied();}
  };
  const budget=(milliseconds=5000)=>{
    if(!Number.isFinite(milliseconds) || milliseconds<100 || milliseconds>660000)throw denied();
    const start=clock();let last=start;
    const left=()=>{
      const current=clock();if(current<last || current-start>=milliseconds)throw denied();
      last=current;const left=Math.floor(milliseconds-(current-start));if(left<100)throw denied();return left;
    };
    Object.defineProperty(left,'deadline',{value:start+milliseconds});return left;
  };
  const transportBudget=(milliseconds,maximum=5000)=>{
    if(!Number.isFinite(milliseconds) || milliseconds<100 || milliseconds>maximum)throw denied();
    return budget(milliseconds);
  };
  // The Host Helper serves one gateway request at a time, and a request that
  // times out ends every session. Requests therefore wait for their turn here,
  // where running out of time affects only the caller. A launch or a close keeps
  // its turn for all of its own checks.
  let turnHeld=false,lastIssue=null,lastCheck=null;const turns=new Set();
  // Only a recent answer says how fast the helper is now. An older one must
  // not keep refusing requests after the server has recovered.
  const recent=answer=>answer && clock()-answer.at<recentAnswerMilliseconds?answer:null;
  // One check. It needs its minimum budget even if the helper is quick.
  const checkTakes=each=>Math.max(each,minimumValidationCallMilliseconds)+250;
  // The two checks before a sign-in request, and the time for the request.
  const signInTakes=(each=recent(lastCheck)?.milliseconds??0)=>2*each+requestMilliseconds;
  // How long a grant request and the checks after it will probably take. While a
  // session is open the gateway is checked about once a second, so the last check
  // shows whether the helper is still slow. A request takes at most a few times as
  // long as a check.
  const expected=after=>{
    const issue=recent(lastIssue),check=recent(lastCheck);
    if(!issue && !check)return 0;
    if(!check || (issue && check.at<issue.at))return issue.milliseconds+after(issue.milliseconds);
    return (issue?Math.min(issue.milliseconds,4*check.milliseconds):check.milliseconds)+after(check.milliseconds);
  };
  const launchFits=milliseconds=>milliseconds>=Math.max(minimumIssueCallMilliseconds,expected(signInTakes)) && signInTakes()<=signInMilliseconds;
  const nextTurn=()=>{
    const grant=turns.values().next().value;
    if(grant){turns.delete(grant);grant();}else turnHeld=false;
  };
  const turnRelease=()=>{let released=false;return ()=>{if(!released){released=true;nextTurn();}};};
  const takeTurn=async(left,onExpire)=>{
    left();if(!turnHeld){turnHeld=true;return turnRelease();}
    let release=null,grant;
    const granted=new Promise(resolve=>{grant=()=>{release=turnRelease();resolve();};});turns.add(grant);
    try{await waitWithin(granted,left,onExpire);return release;}
    catch{turns.delete(grant);release?.();throw denied();}
  };
  const invoke=async(operation,payload,left)=>{
    if(!Number.isFinite(left.deadline))throw denied();
    const sent=clock();let timeoutMs=Math.floor(left.deadline-sent),originalDeadline=left.deadline;
    if(timeoutMs<100)throw denied();
    // HW-22: the host helper serves one request at a time. A transport call
    // sent with too little budget cannot complete, and a helper call timeout
    // denies the whole owner channel (every session and the runtime). Fail
    // only this caller instead; no IPC is attempted.
    if(operation==='GatewayTransportValidate' && timeoutMs<minimumValidationCallMilliseconds){
      recordGatewayTransportFailure('owner-ipc-budget-short');throw denied();
    }
    // The helper gets its full time to answer. A caller that runs out of time
    // first is still refused, without ending the other sessions.
    const granting=operation==='GatewayTransportIssue';
    if(granting || operation==='GatewayTransportValidate'){timeoutMs=gatewayRequestMilliseconds;originalDeadline=sent+gatewayRequestMilliseconds;}
    const response=await owned.call('helper',operation,payload,{timeoutMs,originalDeadline});
    if(granting){const at=clock();lastIssue={milliseconds:at-sent,at};}
    if(operation==='GatewayTransportValidate'){const at=clock();lastCheck={milliseconds:at-sent,at};}
    // A grant that comes too late is known and unused. Its caller lets it expire.
    if(!granting)left();
    if(response?.ok!==true || response.outcomeIndeterminate===true)throw denied();
    if(operation==='GatewayRuntimeRecover'){if(owned.state!=='CLOSED')throw denied();}
    else if(owned.state!=='LIVE' || state==='HOLD')throw denied();
    return response.result;
  };
  // The helper checks the gateway before it answers a grant request or a check.
  const proven=()=>{const at=clock();if(!(at<provenAt))provenAt=at;};
  const askGateway=async(receipt,left)=>{
    const started=performance.now();
    try{booleanReply(await invoke('GatewayTransportValidate',{grantId:receipt.grantId},left),'validated');}
    catch{recordGatewayTransportFailure('native-validation-ipc');throw denied();}
    proven();
    recordGatewayTransportTiming('native-validation-ipc-slow',performance.now()-started);
  };
  const booleanReply=(reply,key)=>{if(!exact(reply,[key]) || reply[key]!==true)throw denied();};
  const mintAvailable=()=>{
    const at=clock();for(const mint of mints)if(at>=mint.expires)mints.delete(mint);
    return mints.size<256;
  };
  const reserveMint=selected=>{
    if(!mintAvailable())throw denied();
    // The helper starts its own retained TTL during the bounded IPC call, and at
    // the latest when that ends. Local capacity is not reused before.
    const started=clock(),mint={started,expires:started+selected.ttl*1000+gatewayRequestMilliseconds};mints.add(mint);return mint;
  };
  const minted=(mint,selected)=>{mint.expires=Math.min(mint.expires,clock()+selected.ttl*1000+mintGraceMilliseconds);};
  const enter=()=>{if(busy)throw denied();busy=true;};
  const get=handle=>{const value=handles.get(handle);if(!value)throw denied();return value;};
  const grantEnd=value=>value.started+value.ttl*1000;
  const live=value=>{
    owned.assertLive();
    const current=clock();
    if(state!=='RUNNING' || value.state!=='ACTIVE' || !Number.isFinite(current) || current<value.started || current>=grantEnd(value))throw denied();
    return current;
  };
  // HW-22 (RD Gateway model): relayed data is authorized against the session
  // state held here, not by a helper IPC per message. The session must be
  // live (runtime, native grant TTL, owner channel) and its last complete
  // policy check and the last answer of the gateway must both be recent. The
  // regular checks and a renewal refresh them; any failed check, revocation, end
  // or expiry closes the session.
  const current=value=>{
    live(value);
    const at=clock();
    if([at-value.verifiedAt,at-provenAt].some(age=>!Number.isFinite(age) || age<0 || age>=sessionCheckFreshMilliseconds)){recordGatewayTransportFailure('native-validation-stale');throw denied();}
  };
  const waitWithin=async(work,left,onExpire=()=>{})=>{
    let timer,result;
    try{result=await Promise.race([work,new Promise((_,fail)=>{timer=setTimeout(()=>{onExpire();fail(denied());},left());})]);}
    finally{clearTimeout(timer);}
    // Timer cleanup is fallible from the caller's clock perspective too.
    // The final publication fence follows cleanup, never precedes it.
    left();return result;
  };
  // One check by the helper for a sign-in or sign-out, which has the turn already.
  const check=async(value,milliseconds)=>{
    let original;
    try{original=transportBudget(milliseconds,gatewayRequestMilliseconds);}catch{recordGatewayTransportFailure('native-validation-budget');throw denied();}
    let expired=false;
    const left=()=>{if(expired)throw denied();return original();};
    Object.defineProperty(left,'deadline',{value:original.deadline});
    const work=Promise.resolve().then(async()=>{
      left();if(state!=='RUNNING' || !value.receipt)throw denied();
      await askGateway(value.receipt,left);
      left();if(state!=='RUNNING' || !['ACTIVE','CLOSING'].includes(value.state) || owned.state!=='LIVE')throw denied();
    });
    // One that timed out still runs in the helper. It keeps the turn until then.
    value.reads.add(work);const remove=()=>{value.reads.delete(work);};work.then(remove,remove);
    try{await waitWithin(work,left,()=>{expired=true;});}
    catch{if(expired)recordGatewayTransportFailure('native-validation-deadline');expired=true;throw denied();}
  };
  // A sign-in or sign-out that is cut off after its request was sent ends every
  // session. Before that it can stop without consequences, so the check right
  // before the request also decides whether there is time for it. The one after
  // the answer has its own time, because the outcome is certain then.
  const exchangeCheck=async(value,exchange,remaining)=>{
    if(!answered(exchange))exchange.until=clock()+remaining;
    await check(value,Math.min(gatewayRequestMilliseconds,remaining));
    if(++exchange.checks===2 && !exchange.last && exchange.until-clock()<requestMilliseconds){
      exchange.slow=true;throw denied();
    }
  };
  const answered=exchange=>exchange.checks>=2;
  const newExchange=(last=false)=>({checks:0,until:Infinity,slow:false,last});
  const ranOut=exchange=>exchange.slow || clock()>=exchange.until-minimumValidationCallMilliseconds;
  // A sign-out that ran out of time before its request was sent is tried again,
  // as long as the grant stays valid for that.
  const signOut=async value=>{
    for(;;){
      const release=await takeTurn(budget(signOutTurnMilliseconds));
      try{
        value.signOut=newExchange(grantEnd(value)-clock()<signOutMilliseconds+2000);
        try{await value.http.revoke();break;}
        catch{if(value.signOut.last || value.http.state!=='ACTIVE' || !ranOut(value.signOut))throw denied();}
        await Promise.allSettled([...value.reads]);
      }finally{release();}
    }
    value.httpResult=null;value.state='CLOSED';entries.delete(value);
  };
  // A closed session or changed policy refuses. Running out of time still throws.
  const permitted=(value,left)=>waitWithin(Promise.resolve().then(()=>value.authorizePolicy()).then(()=>true,()=>false),left);
  const acceptGrant=value=>{
    const receipt=value.receipt;
    if(!exact(receipt,grantFields) || !id(receipt.grantId) || !id(receipt.installationId) || !id(receipt.keyGeneration) ||
       !hex(receipt.workerSession,64) || !hex(receipt.webCertificateSha256,64) || !hex(receipt.webAdmission,64) ||
       receipt.sourceCommit!==fixed.sourceCommit || receipt.sourceTree!==fixed.sourceTree || receipt.bundleSha256!==fixed.manifestSha256 ||
       typeof receipt.encryptedToken!=='string' || receipt.encryptedToken.length<64 || receipt.encryptedToken.length>16384 ||
       Buffer.from(receipt.encryptedToken,'base64').toString('base64')!==receipt.encryptedToken)throw denied();
    const current=[receipt.installationId,receipt.workerSession,receipt.keyGeneration,receipt.webCertificateSha256,receipt.webAdmission];
    if(binding && current.some((value,index)=>value!==binding[index]))throw denied();
    if([...entries].some(other=>other!==value && other.receipt?.grantId===receipt.grantId))throw denied();
    binding??=Object.freeze(current);value.receipt=Object.freeze({...receipt});
  };
  const lifecycle=async(operation,allowed,next,key,milliseconds=5000,payload={})=>{
    const left=budget(milliseconds);enter();
    try {
      if(!allowed.includes(state))throw denied();
      state=operation;
      booleanReply(await invoke(operation,payload,left),key);
      if(state!==operation || owned.state!=='LIVE')throw denied();
      state=next;
    }catch{if(state===operation)state='HOLD';throw denied();}
    finally{busy=false;}
  };
  // Renewal starts after a third of the grant's lifetime, so that one delayed
  // by a busy server can be tried again. Short grants scale the limits down.
  // Below 15 seconds that takes five retained mints per session. With too many
  // sessions for the 256 slots they start a little later and take four. The time
  // is fixed with the grant, because the browser is told when to ask.
  const renewalAfter=ttl=>Math.ceil(Math.max(ttl*1000/3,entries.size*5>256?(ttl*1000+mintGraceMilliseconds)/4:0));
  const renewalDue=value=>value.started+value.renewAfter;
  const renewalEnd=value=>grantEnd(value)-Math.min(closingReserveMilliseconds,value.ttl*250);
  const renewalMinimum=value=>Math.max(minimumIssueCallMilliseconds,Math.min(minimumRenewalMilliseconds,value.ttl*250));
  const renewalRoom=value=>Math.max(renewalMinimum(value),expected(checkTakes));
  // After this no renewal can start any more. A session that is still not renewed,
  // for example because the browser paused its window, is closed on its own now,
  // while its grant is valid for the closing check.
  const renewalLast=value=>Math.max(renewalDue(value)+2000,renewalEnd(value)-500-renewalMinimum(value));
  // A slow helper delays a renewal but does not end the session yet: the next
  // check can show that it has recovered, up to the last moment for a renewal.
  const retryable=(value,spare)=>{const at=live(value);return at>=renewalDue(value) && renewalEnd(value)-at-500-spare>renewalMinimum(value);};
  const renew=async(handle,remainingMilliseconds=5000,coordinated=false)=>{
      const value=get(handle);
      if(coordinated)remainingMilliseconds=Math.min(remainingMilliseconds,renewalEnd(value)-clock());
      const left=transportBudget(remainingMilliseconds,renewalMilliseconds);enter();let submitted=false,unused=false,release=null,late=false,deferred=false;
      const old=value.receipt,oldStarted=value.started,next=Object.freeze({...value.plan,ttl:openSessionGrantSeconds});
      const unchanged=()=>{live(value);if(value.receipt!==old || value.started!==oldStarted)throw denied();};
      // Wait only while the request and its check would still fit afterwards. With
      // enough time that means the five seconds that the helper may take.
      const outOfTime=()=>{late=true;};
      const room=Math.min(grantRequestMilliseconds,remainingMilliseconds)-1000;
      const patient=()=>{
        let spare=0;try{spare=left()-Math.max(room,renewalRoom(value));}catch{}
        if(!(spare>0)){outOfTime();throw denied();}return spare;
      };
      try {
        unchanged();if(clock()<renewalDue(value))throw denied();
        // Sessions that were opened and closed quickly can fill the retained mints
        // for a moment. An older one expires soon, so the browser asks again then.
        if(!mintAvailable()){outOfTime();throw denied();}
        value.renewal={oldReceipt:old,oldStarted,receipt:null,mint:null};
        // Nothing has been sent yet, so a slow answer here only delays the renewal.
        await waitWithin(Promise.resolve().then(()=>value.authorizePolicy()),coordinated?patient:left,outOfTime);unchanged();
        if(coordinated){release=await takeTurn(patient,outOfTime);unchanged();patient();}
        if(!mintAvailable()){outOfTime();throw denied();}
        value.renewal.mint=reserveMint(next);submitted=true;
        value.renewal.receipt=await invoke('GatewayTransportIssue',next,left);minted(value.renewal.mint,next);
        // Both old and new native receipts remain rooted until every final
        // fence passes. No second web admission POST is performed.
        const candidate={receipt:value.renewal.receipt};acceptGrant(candidate);value.renewal.receipt=candidate.receipt;proven();
        // The new grant is known and unused. If it or its check comes too late, it
        // only expires, and the current grant is renewed on the next try.
        unused=true;unchanged();if(left()<minimumValidationCallMilliseconds){outOfTime();throw denied();}
        await askGateway(candidate.receipt,left);unchanged();
        // A refusal here ends this session only.
        const allowed=await permitted(value,left);unchanged();left();
        if(!allowed)throw denied();
        const started=value.renewal.mint.started,current=clock();
        if(current<started || current-started>=next.ttl*1000)throw denied();
        // Last fallible clock fence BEFORE a pure atomic metadata swap. Both
        // receipts remain rooted if that final original budget has expired.
        left();
        if(state!=='RUNNING' || value.state!=='ACTIVE' || owned.state!=='LIVE' || value.receipt!==old || value.started!==oldStarted)throw denied();
        value.receipt=candidate.receipt;value.started=started;value.ttl=next.ttl;value.renewAfter=renewalAfter(next.ttl);value.renewal=null;value.verifiedAt=clock();
      }catch{
        if(submitted && !unused){value.state='HOLD';state='HOLD';}
        else value.renewal=null;
        if(unused && clock()>=left.deadline-100)late=true;
        // No new grant is in use, so the current one and its checks still stand.
        if(late && (!submitted || unused))try{unchanged();deferred=retryable(value,0);}catch{}
        throw deferred?deferral():denied();
      }finally{release?.();busy=false;}
    };
  return Object.freeze({
    get state(){return state;},
    // Opening reads and checks the whole gateway, which takes much longer than
    // five seconds on a busy server. It gets the same time as an installation.
    open(){return lifecycle('GatewayRuntimeOpen',['NEW'],'OPEN','retained',660000,{sourceCommit:fixed.sourceCommit,sourceTree:fixed.sourceTree});},
    install(){return lifecycle('GatewayRuntimeInstall',['NEW'],'OPEN','retained',660000,{manifestSha256:fixed.manifestSha256,sourceCommit:fixed.sourceCommit,sourceTree:fixed.sourceTree});},
    removalOpen(){return lifecycle('GatewayRuntimeRemovalOpen',['NEW'],'REMOVAL_OPEN','retained',660000,{sourceCommit:fixed.sourceCommit,sourceTree:fixed.sourceTree});},
    remove(){return lifecycle('GatewayRuntimeRemove',['REMOVAL_OPEN'],'REMOVED','removed',660000);},
    start(){return lifecycle('GatewayRuntimeStart',['OPEN','STOPPED'],'RUNNING','retained',660000);},
    async issue(input,authorizePolicy,remainingMilliseconds=5000){
      const selected=plan(input);if(typeof authorizePolicy!=='function')throw denied();
      const left=transportBudget(remainingMilliseconds,managedGatewayLaunchMilliseconds);enter();let value,release=null,slow=false;const signIn=newExchange();
      try {
        if(state!=='RUNNING' || entries.size>=256)throw denied();
        const handle=Object.freeze(Object.create(null));
        value={handle,plan:selected,ttl:selected.ttl,authorizePolicy,started:clock(),renewAfter:0,state:'PREPARING',receipt:null,http:null,httpResult:null,tunnels:new Set(),reads:new Set(),verifiedAt:-Infinity,signOut:newExchange(true)};
        handles.set(handle,value);entries.add(value);value.renewAfter=renewalAfter(selected.ttl);
        await authorizePolicy();left();if(state!=='RUNNING')throw denied();
        release=await takeTurn(left);if(state!=='RUNNING')throw denied();
        slow=!launchFits(left());if(slow)throw denied();
        // The grant's lifetime starts with this request. Time spent waiting for it
        // must not count, or a slow launch would be due for closing at once.
        const mint=reserveMint(selected);value.started=mint.started;
        value.state='ISSUING_NATIVE';
        value.receipt=await invoke('GatewayTransportIssue',selected,left);minted(mint,selected);acceptGrant(value);proven();
        value.state='ACTIVE';
        // A slow answer can leave too little time for signing in to the gateway, or
        // none of the grant's lifetime. Nothing has used it yet, so it only expires.
        slow=left.deadline-clock()<Math.max(100,signInTakes());
        if(slow){value.state='CLOSED';entries.delete(value);throw denied();}
        live(value);
        // The user can close the session, or its policy can change, while it is
        // being launched. Nothing has used the grant yet, so it only expires.
        if(!await permitted(value,left)){live(value);value.state='CLOSED';entries.delete(value);throw denied();}
        live(value);
        // Root the HTTP owner before its single POST. A failed or lost reply
        // cannot discard the native grant or authorize a second issuance.
        let admitting=true,refused=false;
        value.http=transport(value.receipt,{expectedUsername:selected.user,
          authorize:async remaining=>{
            if(!admitting)throw denied();
            // Stopping halfway would leave an admission of unknown outcome, which
            // ends every session. Finish it, then close it below.
            const time=answered(signIn)?budget(remaining):left;
            if(!await permitted(value,time))refused=true;
            await exchangeCheck(value,signIn,Math.min(remaining,time()));time();
          },authorizeCleanup:remaining=>exchangeCheck(value,value.signOut,remaining)});
        value.state='ADMITTING';
        // Authorization during admission uses the same native receipt, while
        // keeping the browser-facing handle inaccessible until final success.
        const admissionLeft=()=>Math.min(5000,left());
        value.state='ACTIVE';value.httpResult=await value.http.issue(admissionLeft(),admissionLeft);live(value);
        if(!await permitted(value,budget(5000)))refused=true;
        live(value);
        if(state!=='RUNNING' || value.state!=='ACTIVE' || owned.state!=='LIVE')throw denied();admitting=false;
        // The gateway has this session now, too late or without permission. That
        // is certain, so it is signed out again and only this launch fails.
        try{left();}catch{slow=!refused;}
        if(refused || slow){
          value.state='CLOSING';await Promise.allSettled([...value.reads]);release();release=null;
          await signOut(value);throw denied();
        }
        // Establishment is a complete authorization (policy, native Issue, admission).
        value.verifiedAt=Math.max(value.verifiedAt,clock());
        return handle;
      }catch{
        if(value){
          if(value.state==='PREPARING'){value.state='FAILED_BEFORE_ISSUE';entries.delete(value);}
          // The gateway was not asked yet. The grant is unused and only expires.
          else if(value.http?.state==='FAILED_BEFORE_ISSUE' && state==='RUNNING' && owned.state==='LIVE' && ranOut(signIn)){slow=true;value.state='CLOSED';entries.delete(value);}
          else if(value.state!=='CLOSED'){value.state='HOLD';state='HOLD';}
        }
        throw slow?gatewayBusy():denied();
      }finally{
        // A check that is still running keeps its turn. The next request would
        // otherwise spend its own time waiting for the helper.
        if(value?.reads.size)Promise.allSettled([...value.reads]).then(release);else release?.();
        busy=false;
      }
    },
    renewalDelayMilliseconds(handle){
      const value=get(handle),current=live(value);
      return Math.max(0,renewalDue(value)-current);
    },
    // True while a renewal that was not sent can still be tried again, or can
    // wait this long and still be.
    renewalRetryable(handle,spare=0){return retryable(get(handle),spare);},
    // True once a session was not renewed in time and no renewal is running.
    renewalOverdue(handle){
      const value=get(handle);
      return state==='RUNNING' && value.state==='ACTIVE' && !value.renewal && clock()>=renewalLast(value);
    },
    // Checks the access of one session. It is read from HyperWatch's own data, so
    // this does not wait for the helper, a launch or a renewal.
    async validate(handle){
      const value=get(handle);live(value);
      try{await value.authorizePolicy();}catch{recordGatewayTransportFailure('native-validation-policy');throw denied();}
      live(value);value.verifiedAt=Math.max(value.verifiedAt,clock());
    },
    // The helper answers for the running gateway: its worker, key and files. Every
    // grant here belongs to that same gateway (acceptGrant), and its lifetime is
    // counted here, so one answer covers all of them. A check that has to wait for
    // its turn keeps its place. Whoever has the turn meanwhile asks the same.
    async checkGateway(){
      const release=await takeTurn(budget(gatewayTurnMilliseconds));
      try{
        if(state!=='RUNNING')throw denied();
        const at=clock();if(at-provenAt<gatewayCheckMilliseconds)return;
        const value=[...entries].filter(entry=>entry.state==='ACTIVE' && entry.receipt && grantEnd(entry)-at>5000)
          .sort((a,b)=>grantEnd(b)-grantEnd(a))[0];
        if(value)await askGateway(value.receipt,budget(gatewayRequestMilliseconds));
      }finally{release();}
    },
    gatewayCheckAge(){return clock()-provenAt;},
    createWebSocket(handle,callbacks){
      const value=get(handle);live(value);
      if(!exact(callbacks,['authorize','assertForward','assertFresh','clock','onMessage','onFailure']) || Object.values(callbacks).some(callback=>typeof callback!=='function') ||
         !value.httpResult || value.tunnels.size>=2)throw denied();
      let connectionId='HyperWatch'+(value.plan.cluster?' - '+value.plan.cluster:'')+' - '+value.plan.vm;
      connectionId=connectionId.slice(0,180);
      const last=connectionId.charCodeAt(connectionId.length-1);if(last>=0xd800 && last<=0xdbff)connectionId=connectionId.slice(0,-1);
      const owner=websocketTransport(value.receipt,{authToken:value.httpResult.authToken,connectionId,
        // This waits while the session is paused.
        authorize:async remaining=>{if(!Number.isFinite(remaining) || remaining<1)throw denied();await callbacks.authorize(remaining);current(value);},
        assertForward:()=>{live(value);callbacks.assertForward();},assertFresh:callbacks.assertFresh,
        onMessage:(...args)=>{live(value);return callbacks.onMessage(...args);},onFailure:callbacks.onFailure},{now:callbacks.clock});
      // Creation is inert. Root the exact transport before its caller may
      // register its other leg or connect; native/session material stays here.
      value.tunnels.add(owner);return owner;
    },
    renew(handle,remainingMilliseconds=5000){return renew(handle,remainingMilliseconds);},
    renewCoordinated(handle,remainingMilliseconds=5000){return renew(handle,remainingMilliseconds,true);},
    async end(handle){
      const value=get(handle);if(['CLOSED','STOPPED'].includes(value.state))return;enter();
      try {
        live(value);value.state='CLOSING';
        for(const owner of value.tunnels)denyTunnel(owner);
        for(const owner of [...value.tunnels]){await owner.close();value.tunnels.delete(owner);}
        await signOut(value);
      }catch{value.state='HOLD';state='HOLD';throw denied();}
      finally{busy=false;}
    },
    async stop(){
      const left=budget(660000);enter();try {
        if(!['OPEN','RUNNING','STOPPED'].includes(state))throw denied();
        state='GatewayRuntimeStop';
        for(const value of entries)for(const owner of value.tunnels)denyTunnel(owner);
        booleanReply(await invoke('GatewayRuntimeStop',{},left),'stopped');if(state!=='GatewayRuntimeStop' || owned.state!=='LIVE')throw denied();state='STOPPED';
        for(const value of entries){
          for(const owner of [...value.tunnels]){await owner.close();value.tunnels.delete(owner);}
          value.http?.recoverManagedCleanup();value.httpResult=null;value.state='STOPPED';entries.delete(value);
        }
        left();if(state!=='STOPPED' || owned.state!=='LIVE')throw denied();binding=null;
        mints.clear();
      }catch{state='HOLD';throw denied();}finally{busy=false;}
    },
    async recoverAndClose(){
      const left=budget(660000);enter();try {
        if(state==='NEW')throw denied();state='GatewayRuntimeRecover';
        for(const value of entries)for(const owner of value.tunnels)denyTunnel(owner);
        booleanReply(await invoke('GatewayRuntimeRecover',{},left),'closed');
        for(const value of entries){
          for(const owner of [...value.tunnels]){await owner.close();value.tunnels.delete(owner);}
          value.http?.recoverManagedCleanup();value.httpResult=null;value.state='STOPPED';entries.delete(value);
        }
        left();if(owned.state!=='CLOSED')throw denied();state='CLOSED';
        mints.clear();
      }catch{state='HOLD';throw denied();}finally{busy=false;}
    },
  });
}
