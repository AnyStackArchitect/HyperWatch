// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// A response belongs to the authorization and dialog generation that requested it.
export class StaleUiOperation extends Error {
  constructor(){super('The originating view is no longer active.');this.name='StaleUiOperation';}
}
export const isStaleUiError=error=>error?.name==='StaleUiOperation'||error?.name==='AbortError';

export function createDialogManager({identity,request,mount,refresh}){
  let active=null,generation=0;
  const cancel=()=>{
    const prior=active;active=null;generation++;
    prior?.controller.abort();
    prior?.root?._hyperwatchClose?.({restoreFocus:false});
  };
  const begin=()=>{
    const focus=active?.root?._hyperwatchPreviousFocus||globalThis.document?.activeElement;
    cancel();
    const owner={generation,signature:identity(),controller:new AbortController(),root:null};
    active=owner;
    const current=(root=owner.root)=>active===owner&&generation===owner.generation&&identity()===owner.signature&&
      !owner.controller.signal.aborted&&(!root||(root===owner.root&&root.isConnected));
    const assert=(root=owner.root)=>{if(!current(root))throw new StaleUiOperation();};
    const invalidate=()=>{if(active!==owner)return;active=null;generation++;owner.controller.abort();};
    return{
      current,assert,
      async api(path,init={}){
        const root=owner.root;assert(root);
        try{const value=await request(path,{...init,signal:owner.controller.signal});assert(root);return value;}
        catch(error){assert(root);throw error;}
      },
      async load(){const root=owner.root;assert(root);await refresh();assert(root);},
      showModal(title,body){
        assert();const root=mount(title,body);owner.root=root;
        if(root){root._hyperwatchPreviousFocus=focus;root._hyperwatchOnClose=invalidate;}
        return root;
      },
      query(selector){if(selector==='#modal')return owner.root;return owner.root?.querySelector(selector==='#modal .modal'?'.modal':selector)||null;},
      queryAll(selector){return owner.root?.querySelectorAll(selector)||[];},
      close(){if(current())owner.root?._hyperwatchClose?.();},
      invalidate
    };
  };
  return{begin,cancel,get signature(){return active?.signature||null;}};
}
