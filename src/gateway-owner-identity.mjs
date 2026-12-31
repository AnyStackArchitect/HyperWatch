// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Private metadata parsing only: these values select an already retained owner.
// They never establish native authority, health, stopped proof or permission.
const rejected=()=>Object.assign(new Error('GW_OWNER_IDENTITY_REJECTED'),{code:'GW_OWNER_IDENTITY_REJECTED'});
const names=['coreNonce','helperEpoch','sourceCommit','sourceTree'];
const hex=(value,size)=>typeof value==='string' && value.length===size && /^[0-9a-f]+$/.test(value);
function fields(value,expected){
  if(value===null || typeof value!=='object' || Array.isArray(value) || ![Object.prototype,null].includes(Object.getPrototypeOf(value)))throw rejected();
  const descriptors=Object.getOwnPropertyDescriptors(value),keys=Reflect.ownKeys(descriptors);
  if(keys.length!==expected.length || keys.some(key=>typeof key!=='string' || !expected.includes(key)))throw rejected();
  const result=Object.create(null);
  for(const key of expected){const entry=descriptors[key];if(!entry || !Object.hasOwn(entry,'value') || !entry.enumerable)throw rejected();result[key]=entry.value;}
  return result;
}
function identity(value){
  const result=fields(value,names);
  if(!hex(result.coreNonce,64) || !hex(result.helperEpoch,64) || !hex(result.sourceCommit,40) || !hex(result.sourceTree,40))throw rejected();
  return Object.freeze({...result});
}
export function captureGatewayOwnerIdentity(value,sourceCommit,sourceTree){
  try{
    if(!hex(sourceCommit,40) || !hex(sourceTree,40))throw rejected();
    const result=identity(value);if(result.sourceCommit!==sourceCommit || result.sourceTree!==sourceTree)throw rejected();return result;
  }catch{throw rejected();}
}
export function sameGatewayOwnerIdentity(left,right){
  try{const a=identity(left),b=identity(right);return names.every(name=>a[name]===b[name]);}catch{throw rejected();}
}
export function captureGatewayOwnerReply(value,expected){
  try{
    const wanted=identity(expected),reply=fields(value,['owner','result']);
    const actual=captureGatewayOwnerIdentity(reply.owner,wanted.sourceCommit,wanted.sourceTree);
    if(!sameGatewayOwnerIdentity(actual,wanted))throw rejected();
    // The operation-specific caller must still validate and retain its actual
    // result. Matching owner metadata alone cannot certify any operation.
    return Object.freeze({owner:actual,result:reply.result});
  }catch{throw rejected();}
}
export function captureGatewayReconcileTarget(value,sourceCommit,sourceTree){
  // Explicit absence stays absence. A later current owner must never be
  // substituted by the caller after Describe/cleanup reply uncertainty.
  if(!hex(sourceCommit,40) || !hex(sourceTree,40))throw rejected();
  return value===null?null:captureGatewayOwnerIdentity(value,sourceCommit,sourceTree);
}
