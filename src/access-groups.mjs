// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {callHostHelperOperation} from './host-helper-operations.mjs';

const timeoutMs=Math.max(5000,Math.min(30000,Number(process.env.HYPERWATCH_ACCESS_HELPER_TIMEOUT_MS)||25000));
const SID_PATTERN=/^S-\d-(?:\d+-){1,14}\d+$/i;
const roles=new Set(['Admin','Operator','Reader']);

export function accessOperationErrorMessage(error){
  const message=String(error?.message||error||'HyperWatch access operation failed.');
  if(/could not be resolved to one Windows SID/i.test(message)){
    return 'Windows account could not be resolved on the HyperWatch server. Use an account local to this server or a reachable trusted domain. Credentials for a monitored host belong in Add Hyper-V Environment, under Stored credential.';
  }
  return message;
}

const role=value=>{
  const normalized=String(value||'').trim();
  if(!roles.has(normalized))throw new Error('Access role must be Admin, Operator, or Reader.');
  return normalized;
};

const principal=value=>{
  const normalized=String(value||'').trim();
  if(!normalized||normalized.length>256||/[\r\n\0]/.test(normalized))throw new Error('Windows principal is invalid.');
  return normalized;
};

const sid=value=>{
  const normalized=String(value||'').trim();
  if(!SID_PATTERN.test(normalized)||normalized.length>184)throw new Error('Windows SID is invalid.');
  return normalized;
};

async function helper(operation,payload={}){
  try{
    const response=await callHostHelperOperation(operation,payload,{timeoutMs,requestLimitBytes:32*1024});
    if(response?.ok!==true)throw new Error(response?.error||'HyperWatch Host Helper rejected the access operation.');
    return response.result;
  }catch(error){
    throw new Error(accessOperationErrorMessage(error),{cause:error});
  }
}

export const getAccessGroupStatus=()=>helper('AccessGroupStatus');

export const resolveAccessPrincipal=input=>
  helper('ResolveAccessPrincipal',{principal:principal(input?.principal??input)});

export const addAccessMember=input=>
  helper('AddAccessMember',{
    role:role(input?.role),
    principal:principal(input?.principal)
  });

export const removeAccessMember=(input,{actorSid=''}={})=>
  helper('RemoveAccessMember',{
    role:role(input?.role),
    memberSid:sid(input?.memberSid),
    actorSid:actorSid ? sid(actorSid) : ''
  });
