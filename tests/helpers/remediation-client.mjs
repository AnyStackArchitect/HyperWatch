// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Deterministic dependency faults at the real runtime/route service boundary.
export const handlers={};
const invoke=(name,args)=>{
  if(!handlers[name])throw new Error('Unexpected fixture operation: '+name);
  return handlers[name](...args);
};
export const collectTarget=(...args)=>invoke('collectTarget',args);
export const testTarget=(...args)=>invoke('testTarget',args);
export const testConfiguredTarget=(...args)=>invoke('testConfiguredTarget',args);
export const testStoredTarget=(...args)=>invoke('testStoredTarget',args);
export const testCluster=(...args)=>invoke('testCluster',args);
export const storeTargetCredential=(...args)=>invoke('storeTargetCredential',args);
export const deleteTargetCredential=(...args)=>invoke('deleteTargetCredential',args);
export const getCollectorVaultStatus=(...args)=>invoke('getCollectorVaultStatus',args);
