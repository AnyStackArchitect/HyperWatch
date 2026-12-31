// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export const managedSessionProvider='local gateway';

// Writes the sessions of the local gateway to the same history as those of an
// external gateway: who opened which VM, when, and when it ended.
export function createManagedSessionHistory({create,end,endInterrupted,log}){
  const guarded=work=>{try{work();}catch(error){log.error('Remote session history failed:',error);}};
  return Object.freeze({
    recover(){guarded(()=>{endInterrupted(managedSessionProvider,'HyperWatch Core restarted');});},
    record({event,...session}){
      guarded(()=>{
        if(event==='ended'){end(session.id,session.actor,{state:'ended'});return;}
        create({...session,provider:managedSessionProvider,state:event==='failed'?'failed':'issued',
          failure:event==='failed'?'The remote session could not be started.':null});
      });
    }
  });
}
