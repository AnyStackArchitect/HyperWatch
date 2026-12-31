// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';
import {createGatewayNativeClient} from './gateway-native-client.mjs';
import {createGatewayOwnerRecovery} from './gateway-owner-recovery.mjs';
import {captureGatewayReconcileTarget} from './gateway-owner-identity.mjs';
import {createGatewayCurrentState} from './gateway-current-state.mjs';
import {createGatewaySessionRegistry} from './gateway-session-registry.mjs';
import {createGatewayHttpBoundary} from './gateway-http-boundary.mjs';
import {createGatewayTunnelBoundary} from './gateway-tunnel-boundary.mjs';

const denied=()=>Object.assign(new Error('GW_CORE_OWNER_REJECTED'),{code:'GW_CORE_OWNER_REJECTED'});
const ownedPath=req=>typeof req?.url==='string' && req.url.startsWith('/api/managed-rdp/');

// Private lifecycle composition, not an activation switch. Installed Core must
// first verify its protected package/bundle/origin and native qualification.
// It must call observeAuthenticated immediately AFTER its actual authenticator,
// before request bodies, for BOTH HTTP and upgrade requests. Import/factory
// construction performs no IPC, native operation or timer registration.
export function createGatewayCoreOwner({build,approvedOrigin,getCluster,getLatestSnapshot,getSetting,recordSession=null,startupOperation='open',
  now=()=>performance.now(),nativeFactory=createGatewayNativeClient,recoveryFactory=createGatewayOwnerRecovery,currentFactory=createGatewayCurrentState,
  registryFactory=createGatewaySessionRegistry,httpFactory=createGatewayHttpBoundary,tunnelFactory=createGatewayTunnelBoundary}={}){
  if(!['open','install','remove'].includes(startupOperation) || [now,nativeFactory,recoveryFactory,currentFactory,registryFactory,httpFactory,tunnelFactory].some(value=>typeof value!=='function'))throw denied();
  let origin;try{origin=new URL(approvedOrigin);}catch{throw denied();}
  if(typeof approvedOrigin!=='string' || origin.origin!==approvedOrigin || origin.protocol!=='https:' || origin.port!=='' || origin.username || origin.password || origin.hostname==='localhost' || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(origin.hostname))throw denied();
  // This selection belongs to protected installed composition, never a VM
  // request. A failed or ambiguous Open is never an implicit Install request.
  const source=Object.freeze({sourceCommit:build?.sourceCommit,sourceTree:build?.sourceTree});
  captureGatewayReconcileTarget(null,source.sourceCommit,source.sourceTree);
  const native=nativeFactory(build),current=currentFactory({getCluster,getLatestSnapshot,getSetting,now});
  let preflightDeadline=Infinity,preflightLast=-1;
  const recovery=recoveryFactory(source,{now,originalDeadline:()=>preflightDeadline});
  const preflightRemaining=()=>{
    const at=now();if(!Number.isFinite(at) || at<0 || at<preflightLast || at>Number.MAX_SAFE_INTEGER-660000)throw denied();
    preflightLast=at;const left=Math.floor(preflightDeadline-at);if(left<100)throw denied();return left;
  };
  const preflightSettled=()=>Number.isInteger(recovery.pendingCount) && recovery.pendingCount===0;
  const authenticated=new WeakMap(),consumed=new WeakSet();let state='NEW',startWork=null,stopWork=null,registry=null,http=null,tunnel=null,nativeAttempted=false;
  const claim=req=>{if(state!=='RUNNING' || !authenticated.has(req))throw denied();const proof=authenticated.get(req);authenticated.delete(req);consumed.add(req);req.hyperwatchUser=proof.principal;req.hyperwatchAuthenticatedAt=proof.authenticatedAt;};
  return Object.freeze({
    get state(){return state;},
    // The session registry latches HOLD on native uncertainty and never reopens
    // in-process; Core's supervisor reads this to restart through custody recovery.
    get sessionState(){return registry?.state??null;},
    observeAuthenticated(req){
      if(['STOPPING','CLOSED','HOLD','REMOVED'].includes(state) || !req || typeof req!=='object' || authenticated.has(req) || consumed.has(req))throw denied();
      current.observe(req);authenticated.set(req,Object.freeze({principal:Object.freeze({...req.hyperwatchUser}),authenticatedAt:req.hyperwatchAuthenticatedAt}));
    },
    start(){
      if(!['NEW','STARTING','RUNNING'].includes(state))return Promise.reject(denied());if(startWork)return startWork;state='STARTING';
      startWork=Promise.resolve().then(async()=>{
        if(state!=='STARTING')throw denied();
        // Describe is observation only. Reconcile must independently enforce
        // exact dead-owner custody (or explicit absence) in HostHelper. Healthy
        // and STARTING roots block; no adoption, replay or current-owner cleanup.
        preflightRemaining();preflightDeadline=preflightLast+660000;
        const target=captureGatewayReconcileTarget(await recovery.describe(null,Math.min(5000,preflightRemaining())),source.sourceCommit,source.sourceTree);
        if(state!=='STARTING')throw denied();
        await recovery.reconcile(target,preflightRemaining());
        preflightRemaining();if(state!=='STARTING' || !preflightSettled())throw denied();
        nativeAttempted=true;
        if(startupOperation==='remove'){
          await native.removalOpen();if(state!=='STARTING')throw denied();
          await native.remove();if(state!=='STARTING')throw denied();
          await native.recoverAndClose();if(state!=='STARTING')throw denied();state='REMOVED';return;
        }
        await native[startupOperation]();if(state!=='STARTING')throw denied();
        await native.start();if(state!=='STARTING')throw denied();
        // Root the actual registry before any subsequent fallible factory.
        registry=registryFactory({nativeClient:native,readCurrent:current.readCurrent,approvedOrigin,now,recordSession});
        if(state!=='STARTING')throw denied();http=httpFactory(registry,{now});
        if(state!=='STARTING' || typeof http!=='function')throw denied();tunnel=tunnelFactory({registry,now});
        if(state!=='STARTING' || typeof tunnel?.http!=='function' || typeof tunnel?.upgrade!=='function')throw denied();state='RUNNING';
      }).catch(()=>{if(state!=='STOPPING')state='HOLD';throw denied();});
      return startWork;
    },
    async handleHttp(req,res){
      if(!ownedPath(req))return false;claim(req);
      if(await tunnel.http(req,res))return true;return http(req,res);
    },
    async handleUpgrade(req,socket,head,originalBudget){
      if(!ownedPath(req))return false;claim(req);return tunnel.upgrade(req,socket,head,originalBudget);
    },
    stop(){
      if(state==='CLOSED')return Promise.resolve();if(stopWork)return stopWork;
      const stopRuntime=state==='RUNNING';
      state='STOPPING';
      // Reserve before any synchronous cleanup callback may reenter stop.
      let resolve,reject;const result=new Promise((yes,no)=>{resolve=yes;reject=no;});stopWork=result;
      let cleanup,closeFailed=false;
      try{current.close();}catch{closeFailed=true;}
      if(registry)try{cleanup=registry.recoverAndClose({stopRuntime});}catch{cleanup=Promise.reject(denied());}
      cleanup?.catch(()=>{});
      Promise.resolve().then(async()=>{
        if(startWork)try{await startWork;}catch{}
        if(registry)await (cleanup??registry.recoverAndClose());
        else if(nativeAttempted)await native.recoverAndClose();
        if(closeFailed || !preflightSettled())throw denied();state='CLOSED';
      }).then(()=>{if(stopWork===result)stopWork=null;resolve();},()=>{state='HOLD';if(stopWork===result)stopWork=null;reject(denied());});
      return result;
    },
  });
}
