// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {clearVaultCleanupFailure,listTargets,vaultCleanupState} from './db.mjs';
import {deleteTargetCredential,getCollectorVaultStatus} from './collector-service-client.mjs';

// Must run under the same connection-operation lock as creation, rotation and
// backup. A successful VaultStatus is also a barrier through the serial service.
export async function reconcileVaultReservations({now=Date.now()}={}){
  const due=vaultCleanupState().failures.filter(item=>{
    const bound=item.reconcileAfter?Date.parse(item.reconcileAfter):Date.parse(item.at)+635000;
    return Number.isFinite(bound)&&bound<=now;
  });
  if(!due.length)return {resolved:0,pending:0};
  const status=await getCollectorVaultStatus();
  if(status?.ok!==true || !Array.isArray(status.secrets))throw new Error('Vault reconciliation requires authenticated complete vault status.');
  const targets=listTargets();let resolved=0;
  for(const item of due){
    const secret=status.secrets.find(value=>value.secretRef===item.secretRef);
    const references=targets.filter(target=>target.credentialSecretRef===item.secretRef);
    if(references.length){
      if(references.length!==1 || !secret || references[0].id!==secret.targetId ||
        references[0].endpoint.toLowerCase()!==String(secret.endpoint).toLowerCase() ||
        references[0].credentialUsername!==secret.username)continue;
    }else if(secret){
      if(secret.targetId!==item.targetId || (item.endpoint && String(secret.endpoint).toLowerCase()!==item.endpoint.toLowerCase()) ||
        (item.username && secret.username!==item.username))continue;
      const removed=await deleteTargetCredential({secretRef:item.secretRef,targetId:secret.targetId,endpoint:secret.endpoint,username:secret.username});
      if(removed?.ok!==true)continue;
      const after=await getCollectorVaultStatus();
      if(after?.ok!==true || !Array.isArray(after.secrets) || after.secrets.some(value=>value.secretRef===item.secretRef))continue;
    }
    clearVaultCleanupFailure(item.secretRef);resolved++;
  }
  return {resolved,pending:due.length-resolved};
}
