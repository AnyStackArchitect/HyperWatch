// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {callHyperWatchService,isHyperWatchMutation} from './service-ipc.mjs';

const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));

// The Host Helper answers one request at a time and must keep answering browser
// RDP session checks, so it only starts this work. Short status requests then
// follow it. The result has the same shape as a direct helper response.
export async function callHostHelperOperation(operation,payload={},{
  timeoutMs=60000,requestLimitBytes=256*1024,call=callHyperWatchService,firstPollMs=50,maxPollMs=500
}={}){
  const deadline=performance.now()+timeoutMs;
  const left=limit=>Math.max(100,Math.min(limit,Math.ceil(deadline-performance.now())));
  // Only a change can have an unknown outcome. A lost read can simply be repeated.
  const lost=message=>isHyperWatchMutation(operation)
    ? Object.assign(new Error(message+' Its outcome is indeterminate.'),{code:'HYPERWATCH_IPC_OUTCOME_INDETERMINATE'})
    : new Error(message);
  let started,delay=firstPollMs;
  const wait=async()=>{await pause(delay);delay=Math.min(maxPollMs,delay*1.5);};
  for(;;){
    ({result:started}=await call('helper',operation,payload,{timeoutMs:left(15000),requestLimitBytes}));
    if(started?.state!=='busy')break;
    await wait();
    if(performance.now()>=deadline)throw new Error('The Host Helper is still busy with another operation. This request was not started. Try again.');
  }
  const operationId=String(started?.operationId||'');
  if(!operationId)throw lost('The Host Helper did not identify the operation it started.');
  delay=firstPollMs;
  let unread=null;
  while(performance.now()<deadline){
    await wait();
    let status;
    try{
      ({result:status}=await call('helper','OperationStatus',{operationId},{timeoutMs:left(5000)}));
      unread=null;
    }catch(error){
      // Reading the status changes nothing, so a missed reply is asked again.
      unread=error;
      continue;
    }
    if(status?.state==='completed')return {ok:true,result:status.result};
    if(status?.state==='failed'){
      const error=new Error(String(status.error||'The Host Helper operation failed.'));
      if(status.outcomeIndeterminate===true&&isHyperWatchMutation(operation))error.code='HYPERWATCH_IPC_OUTCOME_INDETERMINATE';
      throw error;
    }
    if(status?.state!=='running')throw lost('The Host Helper restarted during the operation.');
  }
  throw lost('The Host Helper operation did not report a result in time.'+(unread?' Last status error: '+unread.message:''));
}
