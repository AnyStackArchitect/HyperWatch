// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Synthetic-only lifetime/helper protocol for tests of the actual Core client.
// The production pairing adapter still runs; no socket, key or native owner is
// constructed. Existing operation fakes supply their operation-specific result.
export function fakeGatewayOwnerOptions(build,call){
  const identity=Object.freeze({coreNonce:'1'.repeat(64),helperEpoch:'2'.repeat(64),sourceCommit:build.sourceCommit,sourceTree:build.sourceTree});
  const controls={cleanup:false,loss:null,identity};let live=false;
  const lifetime=(source,{onLoss})=>{
    controls.loss=()=>{live=false;onLoss();};
    return Object.freeze({coreNonce:identity.coreNonce,helperEpoch:identity.helperEpoch,
      async start(){live=true;},assertLive(){if(!live)throw Error('FAKE_CHANNEL_DEAD');},
      deny(){live=false;onLoss();},async close(){live=false;},
    });
  };
  const wire=async(service,operation,payload,limits)=>{
    if(operation==='GatewayRuntimeDescribe')return {ok:true,result:{owner:identity}};
    if(controls.cleanup && operation==='GatewayRuntimeRecover')return {ok:true,result:{owner:identity,result:{closed:true}}};
    const response=await call(service,operation,payload,limits);
    if(response?.ok!==true)return response;
    return {...response,result:{owner:identity,result:response.result}};
  };
  return {call:wire,lifetime,controls};
}
