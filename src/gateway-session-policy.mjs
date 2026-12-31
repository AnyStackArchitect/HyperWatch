// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {performance} from 'node:perf_hooks';
import {normalizeRdpOverride,remoteAccessPolicyForRole} from './remote-access.mjs';
import {silenceMilliseconds} from './gateway-browser-proof.mjs';
import {recordGatewayTransportFailure} from './gateway-transport-evidence.mjs';
import {isRdpCertificateFingerprint} from './rdp-certificate.mjs';

const fail=()=>Object.assign(new Error('GW_SESSION_POLICY_REVOKED'),{code:'GW_SESSION_POLICY_REVOKED'});
const text=(value,max,empty=false)=>typeof value==='string' && (empty || value.length>0) && value.length<=max && value.trim()===value && value.isWellFormed() && !/\p{Cc}/u.test(value);
const sid=value=>text(value,184) && /^S-1-(?:[0-9]+-){1,14}[0-9]+$/.test(value);
const flags=['clipboardCopy','clipboardPaste','printing','drive','audio','microphone'];
const exact=(value,keys)=>value && typeof value==='object' && !Array.isArray(value) && Object.keys(value).length===keys.length && Object.keys(value).every(key=>keys.includes(key));

// Private Core policy lease; not a native grant and not a browser input parser.
// readCurrent MUST derive principal proof, role, selection, policy, eligibility
// and inventory identity from trusted IIS/current application state. In
// particular a copied WebSocket handshake does not refresh observedAt. Only a new
// authenticated same-origin HTTP request does. The policy can still be read while a
// browser is silent, so that other changes end its session at once. The registry
// lets no data pass without a request in the last ten seconds.
// This component does not remove local-wsl activation or qualification guards.
export async function createGatewaySessionPolicy({principal,clusterId,vmId,readCurrent,now=()=>performance.now()}) {
  if(!principal || principal.authType!=='windows' || !sid(principal.sid) || !text(principal.name,256) ||
     !['Admin','Operator'].includes(principal.role) || !text(clusterId,256) || !text(vmId,256) || typeof readCurrent!=='function' || typeof now!=='function')throw fail();
  const owner=Object.freeze({sid:principal.sid,name:principal.name,role:principal.role,clusterId,vmId});
  let revoked=false,last=-1;
  const clock=()=>{
    const value=now();if(!Number.isFinite(value) || value<0 || value<last)throw fail();last=value;return value;
  };
  const inspect=async()=>{
    if(revoked)throw fail();const start=clock();
    const current=await readCurrent(Object.freeze({sid:owner.sid,clusterId:owner.clusterId,vmId:owner.vmId}));
    const time=clock();if(revoked || time-start>=5000)throw fail();
    const identity=current?.principal,policy=current?.policy,selection=current?.selection;
    if(!identity || identity.authType!=='windows' || identity.sid!==owner.sid || identity.role!==owner.role ||
       !Number.isFinite(identity.observedAt) || identity.observedAt<0 || identity.observedAt>time || time-identity.observedAt>=silenceMilliseconds ||
       !exact(policy,['enabled','provider','baseUrl','allowOperator','tokenTtlSeconds','redirection','gatewayMode']) ||
       policy.enabled!==true || policy.provider!=='guacamole' || policy.gatewayMode!=='local-wsl' || policy.baseUrl!=='' ||
       typeof policy.allowOperator!=='boolean' || (identity.role==='Operator' && !policy.allowOperator) ||
       !Number.isInteger(policy.tokenTtlSeconds) || policy.tokenTtlSeconds<10 || policy.tokenTtlSeconds>120 ||
       !exact(policy.redirection,flags) || flags.some(flag=>typeof policy.redirection[flag]!=='boolean') ||
       !exact(selection,['clusterId','vmId','clusterName','vmName']) || selection.clusterId!==owner.clusterId || selection.vmId!==owner.vmId ||
       !text(selection.clusterName,256,true) || !text(selection.vmName,256) || current.eligible!==true ||
       current.vmState!=='running' || !text(current.inventoryIdentity,512) || !text(current.target,255))throw fail();
    const target=normalizeRdpOverride(current.target);if(!target || target!==current.target)throw fail();
    if(!isRdpCertificateFingerprint(current.certificate))throw fail();
    const effectivePolicy=remoteAccessPolicyForRole(identity.role,policy);
    const selected=Object.freeze({user:owner.name,cluster:selection.clusterName,vm:selection.vmName,target,certificate:current.certificate,ttl:policy.tokenTtlSeconds,
      copy:effectivePolicy.redirection.clipboardCopy,paste:effectivePolicy.redirection.clipboardPaste,print:effectivePolicy.redirection.printing,
      drive:effectivePolicy.redirection.drive,audio:effectivePolicy.redirection.audio,microphone:effectivePolicy.redirection.microphone});
    // Explicit canonical order: serialization order from a provider cannot
    // change the fingerprint, and unbound fields never become permission.
    const fingerprint=JSON.stringify([owner.sid,identity.role,selection.clusterId,selection.vmId,selection.clusterName,selection.vmName,
      current.inventoryIdentity,current.vmState,policy.enabled,policy.provider,policy.gatewayMode,policy.baseUrl,policy.allowOperator,
      selected.ttl,...flags.map(flag=>policy.redirection[flag]),target,current.certificate]);
    const end=clock();if(revoked || end-start>=5000 || end-identity.observedAt>=silenceMilliseconds)throw fail();
    return {selected,fingerprint};
  };
  let initial;try{initial=await inspect();}catch{revoked=true;throw fail();}
  return Object.freeze({
    plan:initial.selected,
    get revoked(){return revoked;},
    revoke(){revoked=true;},
    async authorize(){
      let stage='session-policy-current';
      try{const current=await inspect();stage='session-policy-fingerprint';if(current.fingerprint!==initial.fingerprint)throw fail();stage='session-policy-revoked';if(revoked)throw fail();return true;}
      catch{recordGatewayTransportFailure(stage);revoked=true;throw fail();}
    },
  });
}
