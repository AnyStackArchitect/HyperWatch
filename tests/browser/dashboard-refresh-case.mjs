// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// The page draws itself again on every automatic refresh. Someone who reads a
// long list, or uses the keyboard, must not lose the place each time.
export async function verifyDashboardRefresh({caseRun,reset,click,wait,evaluate,cdp,assert,base,headers}){
  await caseRun('An automatic refresh keeps the place in a long VM list and the keyboard focus',async()=>{
    const targets=await(await fetch(base+'/api/targets',{headers:headers('Admin')})).json();
    const [first,second]=targets.filter(target=>target.snapshot?.vms?.length>20);
    assert(first&&second,'No fixture with a long VM list');
    const vmId=first.snapshot.vms.at(-3).id,list="document.querySelector('.table-scroll.tall')";
    const button=`[data-rdp-target][data-vm-id="${vmId}"]`;
    await reset();await click(`[data-cluster="${first.id}"]`);
    await wait(`!!document.querySelector(${JSON.stringify(button)})`);
    await evaluate(`(()=>{const node=document.querySelector(${JSON.stringify(button)});node.scrollIntoView({block:'center'});node.focus();})()`);
    // Leave the control and return to it, so that the browser knows that the keyboard is in use.
    for(const modifiers of [8,0])for(const type of ['keyDown','keyUp'])await cdp('Input.dispatchKeyEvent',{type,key:'Tab',code:'Tab',windowsVirtualKeyCode:9,modifiers});
    const place=()=>evaluate(`({top:${list}.scrollTop,page:window.scrollY,vm:document.activeElement?.dataset.vmId,target:document.activeElement?.hasAttribute('data-rdp-target')})`);
    const before=await place();
    assert(before.top>300&&before.vm===vmId&&before.target,'The fixture did not reach the end of the list: '+JSON.stringify(before));
    for(let refresh=0;refresh<2;refresh++){
      await evaluate(`window.__hwList=${list}`);await evaluate('window.__hwPoll()');
      await wait('!window.__hwList.isConnected');
      const after=await place();
      assert(JSON.stringify(after)===JSON.stringify(before),'A refresh lost the place: '+JSON.stringify({before,after}));
    }
    await click('[data-action="back"]');await wait(`!!document.querySelector('[data-cluster="${second.id}"]')`);
    await click(`[data-cluster="${second.id}"]`);await wait(`!!${list}`);
    assert(await evaluate(`${list}.scrollTop===0`),'Another environment opened in the middle of its list');
  });
}
