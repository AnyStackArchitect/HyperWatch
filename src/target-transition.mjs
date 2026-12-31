// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

const norm=value=>String(value||'').trim().toLowerCase();

export function standaloneToClusterIdentityProven(anchor, proof){
  const expected=norm(anchor);
  if(!expected || proof?.ok!==true) return false;
  const members=Array.isArray(proof?.hostStableIdentities)?proof.hostStableIdentities:[];
  return members.some(value=>norm(value)===expected);
}

export function clusterToStandaloneIdentityProven(clusterProof, standaloneProof){
  if(clusterProof?.ok!==true || standaloneProof?.ok!==true) return false;
  const observed=norm(standaloneProof?.stableIdentity);
  if(!observed) return false;
  const members=Array.isArray(clusterProof?.hostStableIdentities)?clusterProof.hostStableIdentities:[];
  return members.some(value=>norm(value)===observed);
}


export function clusterEndpointIdentityProven(currentProof, candidateProof){
  if(currentProof?.ok!==true || candidateProof?.ok!==true) return false;
  const currentClusterIdentity=norm(currentProof?.clusterIdentity);
  const candidateClusterIdentity=norm(candidateProof?.clusterIdentity);
  return Boolean(
    currentClusterIdentity &&
    candidateClusterIdentity &&
    currentClusterIdentity===candidateClusterIdentity
  );
}
