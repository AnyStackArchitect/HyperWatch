// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {callHyperWatchService} from './service-ipc.mjs';

const cleanError=error=>String(error?.message || error || 'Service unavailable')
  .replace(/[\r\n\0]+/g,' ')
  .slice(0,500);

const probe=async(service,call)=>{
  try{
    const response=await call(service,'Status',{}, {timeoutMs:1500});
    const result=response?.result && typeof response.result==='object' ? response.result : {};
    return {
      ok:true,
      state:String(result.state || 'ready'),
      account:String(result.account || ''),
      sid:String(result.sid || '')
    };
  }catch(error){
    return {ok:false,state:'unavailable',account:'',sid:'',error:cleanError(error)};
  }
};

// Any signed-in Reader can ask for the system status. However many ask at once,
// the services answer one request, and its result is reused for a moment.
export function shareBriefly(read,{reuseMs=2000,now=()=>performance.now()}={}){
  let current=null,until=0;
  return ()=>{
    if(current&&now()<until)return current;
    const work=Promise.resolve().then(read);
    current=work;until=Infinity;
    const settle=()=>{if(current===work)until=now()+reuseMs;};
    work.then(settle,settle);
    return work;
  };
}

export async function getServiceIpcStatus({call=callHyperWatchService,coreService=process.env.HYPERWATCH_CORE_SERVICE==='true'}={}){
  if(!coreService){
    return {mode:'legacy',core:{ok:true,state:'legacy-runtime'},collector:null,helper:null};
  }
  const [collector,helper]=await Promise.all([
    probe('collector',call),
    probe('helper',call)
  ]);
  return {
    mode:'services',
    core:{ok:true,state:'ready'},
    collector,
    helper
  };
}

export function collectionIdentityFromServiceStatus(status){
  if(status?.mode!=='services')return null;
  const collector=status.collector;
  if(!collector?.ok){
    return {error:collector?.error || 'Collector service is unavailable.'};
  }
  return {
    ok:true,
    status:{
      processAccount:collector.account || '',
      processSid:collector.sid || '',
      configuredAccount:collector.account || '',
      configuredSid:collector.sid || '',
      configuredKind:null,
      restartRequired:false,
      serviceManaged:true
    }
  };
}
