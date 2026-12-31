// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {managedDesktopApplicationPath} from './managed-rdp-publication.js';
import {createManagedDesktopIssueOwner,ManagedDesktopBusy} from './managed-rdp-control.js';
import {StaleUiOperation} from './dialog-lifetime.js';
const id=value=>typeof value==='string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);

// The existing VM action selects only stable inventory IDs. No target, user,
// credential, gateway token or caller-supplied redirect crosses this boundary.
export async function launchManagedDesktop({api,clusterId,vmId,signal,assertCurrent,
  locks=globalThis.navigator?.locks,fetchRequest=globalThis.fetch}={}){
  if(typeof api!=='function' || typeof assertCurrent!=='function' || [clusterId,vmId].some(value=>typeof value!=='string' || !value || value.length>256))throw new Error('Managed desktop launch rejected.');
  const owner=createManagedDesktopIssueOwner({clusterId,vmId,fetchRequest});
  const abandon=()=>{owner.close().catch(()=>{});};
  const current=()=>{if(signal?.aborted)throw new StaleUiOperation();assertCurrent();};
  try{
    current();
    const prepare=async()=>{current();const reply=await api('/api/managed-rdp/browser',{method:'POST',body:'{}',signal});current();if(reply?.ready!==true)throw new Error('Managed desktop unavailable.');};
    // Serialize cookie bootstrap across same-origin tabs when Web Locks is
    // available. Core independently reuses an already current exact cookie.
    if(typeof locks?.request==='function')await locks.request('hyperwatch-managed-browser',{mode:'exclusive',...(signal?{signal}:{})},prepare);
    else await prepare();
    current();signal?.addEventListener('abort',abandon,{once:true});
    const result=await owner.issue();
    if(!id(result?.id))throw new Error('Managed desktop unavailable.');const issued=result.id;current();
    if(result.clusterId!==clusterId || result.vmId!==vmId || result.state!=='ACTIVE')throw new Error('Managed desktop unavailable.');
    const launched={sessionId:issued,launchUrl:managedDesktopApplicationPath('managed-rdp.html#session='+issued)};Object.defineProperty(launched,'close',{value:owner.close});return Object.freeze(launched);
  }catch(error){
    try{await owner.close();}catch{}
    if(error?.name==='StaleUiOperation' || error?.name==='AbortError' || error instanceof ManagedDesktopBusy)throw error;
    throw new Error('Managed desktop launch failed.');
  }finally{signal?.removeEventListener('abort',abandon);}
}
