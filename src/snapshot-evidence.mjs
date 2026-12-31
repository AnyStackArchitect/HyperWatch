// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export const effectiveCollectorMode=()=>process.env.HYPERWATCH_COLLECTOR_MODE||(process.platform==='win32'?'powershell':'mock');
// Historical inventory remains readable but does not authorize current actions.
export function snapshotActionEligibility(cluster,snapshot,vm,now=Date.now()){
 const deny=(state,reason)=>({available:false,state,target:null,source:null,reason});
 if(!cluster?.enabled)return deny('cluster-disabled','Collection is disabled for this Hyper-V environment.');
 if(cluster.lastError)return deny('collection-failed','The last collection attempt failed; collect fresh inventory before launching RDP.');
 const proof=snapshot?.collection;
 if(!proof||!cluster.configurationRevision||proof.configurationRevision!==cluster.configurationRevision||
    proof.mode!==effectiveCollectorMode()||String(proof.endpoint||'').toLowerCase()!==String(cluster.endpoint||'').toLowerCase()){
  return deny('connection-unverified','This snapshot does not prove the current connection; collect fresh inventory.');
 }
 const at=Date.parse(snapshot.collectedAt),success=Date.parse(cluster.lastSuccessfulPollAt);
 const maxAgeSeconds=Math.min(300,Math.max(120,(Number(cluster.pollIntervalSeconds)||60)*2));
 if(!Number.isFinite(at)||!Number.isFinite(success)||at!==success||at>now+30000||now-at>maxAgeSeconds*1000){
  return deny('inventory-stale','Current connection inventory is stale or has an invalid collection timestamp.');
 }
 const metadata=snapshot.vmInventory;
 const actual=Array.isArray(snapshot.vms)?snapshot.vms.map(row=>String(row?.id||'').toLowerCase()):[];
 const expected=Array.isArray(metadata?.expectedIds)?metadata.expectedIds.map(id=>String(id||'').toLowerCase()):[];
 const reported=Array.isArray(metadata?.observedIds)?metadata.observedIds.map(id=>String(id||'').toLowerCase()):[];
 const expectedSet=new Set(expected),actualSet=new Set(actual);
 if(metadata?.complete!==true||metadata.identityVerified!==true||expected.length!==metadata.expectedCount||actual.length!==metadata.collectedCount||
    actual.length!==expected.length||reported.length!==actual.length||new Set(reported).size!==reported.length||
    expectedSet.size!==expected.length||actualSet.size!==actual.length||!expected.every(Boolean)||
    !actual.every(id=>id&&expectedSet.has(id))||!reported.every(id=>actualSet.has(id))||!actualSet.has(String(vm?.id||'').toLowerCase())){
  return deny('inventory-unverified','Stable VM identity is not verified; collect complete current environment inventory.');
 }
 return{available:true,reason:null};
}
