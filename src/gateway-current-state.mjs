// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {createHash} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {silenceMilliseconds} from './gateway-browser-proof.mjs';
import {snapshotActionEligibility} from './snapshot-evidence.mjs';
import {approvedRdpCertificateTarget,normalizeRdpOverride} from './remote-access.mjs';
import {recordGatewayTransportFailure} from './gateway-transport-evidence.mjs';
import {rdpCertificateApprovalFor} from './rdp-certificate.mjs';

const denied=()=>Object.assign(new Error('GW_CURRENT_STATE_REJECTED'),{code:'GW_CURRENT_STATE_REJECTED'});
const text=(value,max=256)=>typeof value==='string' && value.length>0 && value.length<=max && value.trim()===value && value.isWellFormed() && !/\p{Cc}/u.test(value);
const identity=value=>value?.authType==='windows' && text(value.sid,184) && /^S-1-(?:[0-9]+-){1,14}[0-9]+$/.test(value.sid) && text(value.name) && ['Admin','Operator','Reader'].includes(value.role);

// Private composition adapter. Only Core may call observe AFTER its existing
// IIS authenticator succeeds. No browser JSON, Host header, cached handshake,
// mocked collector or caller-selected target can supply current authority.
// This factory is inert and does not activate the guarded local-wsl mode.
export function createGatewayCurrentState({getCluster,getLatestSnapshot,getSetting,
  now=()=>performance.now(),wallNow=Date.now,collectorMode=()=>process.env.HYPERWATCH_COLLECTOR_MODE||(process.platform==='win32'?'powershell':'mock')}={}){
  if([getCluster,getLatestSnapshot,getSetting,now,wallNow,collectorMode].some(value=>typeof value!=='function'))throw denied();
  const principals=new Map();let last=-1,closed=false;
  const clock=()=>{const current=now();if(closed || !Number.isFinite(current) || current<0 || current<last){closed=true;principals.clear();throw denied();}last=current;return current;};
  return Object.freeze({
    observe(request){
      const current=clock(),principal=request?.hyperwatchUser,at=request?.hyperwatchAuthenticatedAt;
      if(!identity(principal) || !Number.isFinite(at) || at<0 || at>current || current-at>=10000)throw denied();
      // A silent browser's session is only paused at first, and its access still checked.
      for(const [sid,entry] of principals)if(current-entry.at>=silenceMilliseconds)principals.delete(sid);
      const old=principals.get(principal.sid);
      // An older request arriving late must not undo a newer role observation.
      if(old && at<old.at)throw denied();
      if(old && at===old.at){
        if(old.uncertain)throw denied();
        if(['sid','name','role','authType'].every(key=>old.principal[key]===principal[key]))return;
        principals.set(principal.sid,Object.freeze({...old,uncertain:true}));throw denied();
      }
      // Every HyperWatch user passes here. One who does not fit gets no browser
      // RDP, and the requests and sessions of all others go on.
      if(!old && principals.size>=1024)return;
      principals.set(principal.sid,Object.freeze({at,principal:Object.freeze({sid:principal.sid,name:principal.name,role:principal.role,authType:'windows'})}));
    },
    async readCurrent(binding){
      let stage='current-state-binding';
      try{
      const start=clock();
      if(!binding || Object.keys(binding).length!==3 || !text(binding.sid,184) || !text(binding.clusterId) || !text(binding.vmId) || collectorMode()!=='powershell')throw denied();
      binding=Object.freeze({sid:binding.sid,clusterId:binding.clusterId,vmId:binding.vmId});
      stage='current-state-principal';const record=principals.get(binding.sid);if(!record || record.uncertain || start-record.at>=silenceMilliseconds)throw denied();
      // Read the existing durable application state on EVERY call. Never reuse
      // a launch snapshot or accept a network endpoint from the request.
      stage='current-state-inventory';const cluster=getCluster(binding.clusterId),snapshot=getLatestSnapshot(binding.clusterId);
      const policy=getSetting('remote-access-policy',null),overrides=getSetting('remote-access-overrides',{});
      if(!cluster || !snapshot || !text(cluster.stableIdentity) || !text(cluster.configurationRevision) || !text(cluster.endpoint) || !text(cluster.name) ||
         String(snapshot.targetType||'cluster').toLowerCase()!==String(cluster.targetType||'cluster').toLowerCase())throw denied();
      const stable=String((cluster.targetType||'cluster')==='cluster'?snapshot.clusterIdentity:snapshot.stableIdentity);
      if(stable.toLowerCase()!==cluster.stableIdentity.toLowerCase())throw denied();
      const matches=Array.isArray(snapshot.vms)?snapshot.vms.filter(vm=>String(vm?.id)===binding.vmId):[];
      if(matches.length!==1)throw denied();const vm=matches[0];
      const wall=wallNow();if(!Number.isFinite(wall) || wall<0)throw denied();
      stage='current-state-eligibility';if(!text(vm.name) || String(vm.state).toLowerCase()!=='running' || snapshotActionEligibility(cluster,snapshot,vm,wall).available!==true)throw denied();
      stage='current-state-target';
      if(!overrides || typeof overrides!=='object' || Array.isArray(overrides))throw denied();
      const saved=Object.hasOwn(overrides,binding.clusterId)?overrides[binding.clusterId]:{};
      if(!saved || typeof saved!=='object' || Array.isArray(saved))throw denied();
      const override=Object.hasOwn(saved,binding.vmId)?saved[binding.vmId]:'';
      if(typeof override!=='string')throw denied();
      // The gateway verifies the RDP certificate against the Admin-approved
      // fingerprint for this exact VM and target (HW-21).
      const certificates=getSetting('remote-access-certificates',{});
      if(!certificates || typeof certificates!=='object' || Array.isArray(certificates))throw denied();
      const approvals=Object.hasOwn(certificates,binding.clusterId)?certificates[binding.clusterId]:{};
      if(!approvals || typeof approvals!=='object' || Array.isArray(approvals))throw denied();
      const approval=Object.hasOwn(approvals,binding.vmId)?approvals[binding.vmId]:null;
      // Re-read the VM's Admin approval on every lease check. Guest address
      // telemetry never supplies or replaces the managed gateway's target.
      const target=normalizeRdpOverride(override)||approvedRdpCertificateTarget(approval);
      if(!target)throw denied();
      const certificate=rdpCertificateApprovalFor(approval,target);
      if(!certificate)throw denied();
      const result=Object.freeze({principal:Object.freeze({...record.principal,observedAt:record.at}),
        policy:structuredClone(policy),selection:Object.freeze({clusterId:binding.clusterId,vmId:binding.vmId,clusterName:cluster.name,vmName:vm.name}),
        eligible:true,vmState:'running',target,certificate,
        inventoryIdentity:createHash('sha256').update(JSON.stringify([cluster.targetType||'cluster',cluster.stableIdentity.toLowerCase(),cluster.configurationRevision,cluster.endpoint.toLowerCase(),binding.vmId])).digest('hex')});
      stage='current-state-final';const current=clock();if(current-start>=5000 || current-record.at>=silenceMilliseconds || principals.get(binding.sid)!==record)throw denied();return result;
      }catch{recordGatewayTransportFailure(stage);throw denied();}
    },
    close(){closed=true;principals.clear();},
  });
}
