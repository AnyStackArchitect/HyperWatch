// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Diagnostic success must prove every mandatory surface for this target type.
export function permissionProofReady(diagnostics,targetType='cluster',stableIdentity=undefined) {
  if(!['cluster','standalone'].includes(targetType) || !diagnostics ||
    typeof diagnostics!=='object' || Array.isArray(diagnostics) || diagnostics.ok!==true ||
    (diagnostics.targetType && diagnostics.targetType!==targetType) || !Array.isArray(diagnostics.checks))return false;
  if(targetType==='standalone' && stableIdentity!==undefined && (!stableIdentity ||
    String(diagnostics.stableIdentity||'').trim().toLowerCase()!==String(stableIdentity).trim().toLowerCase()))return false;
  const required=targetType==='standalone'
    ? ['identity','token','hyperv','cim','remoteHostState','performance','vmMetadata']
    : ['cluster','clusterIdentityContinuity','hyperv','cim','remoteHostState','performance','vmMetadata','quorum','cau'];
  const checks=new Map();
  for(const check of diagnostics.checks){
    if(!check || typeof check!=='object' || Array.isArray(check) || typeof check.id!=='string' ||
      !check.id || checks.has(check.id))return false;
    if(check.status!=='ok'){
      const allowed=targetType==='cluster' && check.status==='notApplicable' && (
        (check.id==='vmMetadata' && check.notApplicableReason==='no-vms') ||
        (check.id==='cau' && ['cmdlets-unavailable','role-not-configured'].includes(check.notApplicableReason)));
      if(!allowed)return false;
    }
    checks.set(check.id,check);
  }
  // no-vms is meaningful only after successful Hyper-V inventory.
  return required.every(id=>checks.has(id)) && checks.get('hyperv').status==='ok';
}
