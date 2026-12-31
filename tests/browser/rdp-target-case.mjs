// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export async function verifyRdpTarget({caseRun,reset,click,wait,evaluate,assert,base,headers,saveScreenshot}){
  await caseRun('RDP target uses discovered addresses, validates custom input and clears the persisted override',async()=>{
    const targets=await(await fetch(base+'/api/targets',{headers:headers('Admin')})).json();
    const target=targets.find(t=>t.enabled&&t.snapshot?.vms?.some(v=>v.ipAddresses?.length));
    assert(target,'No discovered VM address fixture');
    const vm=target.snapshot.vms.find(v=>v.ipAddresses?.length);
    const read=async()=>{
      const current=await(await fetch(base+'/api/targets/'+target.id,{headers:headers('Admin')})).json();
      return current.snapshot.vms.find(v=>v.id===vm.id).rdp;
    };
    await reset();await click(`[data-cluster="${target.id}"]`);
    const button=`[data-rdp-target][data-vm-id="${vm.id}"]`;
    await wait(`!!document.querySelector(${JSON.stringify(button)})`);await click(button);
    await wait("!!document.querySelector('#rdp-discovered-target')");
    const options=await evaluate("[...document.querySelector('#rdp-discovered-target').options].map(o=>o.value).filter(Boolean)");
    assert(JSON.stringify(options)===JSON.stringify(vm.ipAddresses),'Address list differs from actual fixture inventory');
    assert(await evaluate("document.querySelector('#modal').textContent.includes('does not enable RDP')"),'Target selection implies enabling RDP');
    // The Admin is told to read and compare the certificate before approving it.
    assert(await evaluate(`(()=>{const steps=document.querySelector('[data-rdp-certificate-steps]'),code=steps?.querySelector('code'),r=steps?.getBoundingClientRect(),approve=document.querySelector('#rdp-certificate-approve').getBoundingClientRect();
      return !!steps && steps.textContent.includes('Read the certificate before you approve it') && steps.querySelectorAll('li').length===3 && code.textContent.startsWith("$c=Get-ChildItem 'Cert:")
        && r.width>0 && r.bottom<=approve.top && code.scrollWidth<=code.clientWidth+1;})()`),'Certificate directions missing, misplaced or overflowing');
    await evaluate("document.querySelector('[data-rdp-certificate-steps]').scrollIntoView({block:'center'})");
    if(saveScreenshot)await saveScreenshot('rdp-certificate-directions.png');
    await evaluate(`(()=>{const n=document.querySelector('#rdp-discovered-target');n.value=${JSON.stringify(vm.ipAddresses[0])};n.dispatchEvent(new Event('change'));})()`);
    await click('#rdp-target-save');await wait("document.querySelector('#rdp-target-message').textContent.includes('Target setting updated')");
    await wait("document.querySelector('#rdp-target-save').disabled===false");
    assert((await read()).preferredTarget===vm.ipAddresses[0],'Discovered selection was not persisted');
    await evaluate("document.querySelector('#rdp-preferred-target').value='https://invalid.example/path'");
    await click('#rdp-target-save');await wait("!!document.querySelector('#rdp-target-message .error')");
    await wait("document.querySelector('#rdp-target-save').disabled===false");
    assert((await read()).preferredTarget===vm.ipAddresses[0],'Invalid target changed persisted configuration');
    await evaluate("document.querySelector('#rdp-preferred-target').value='rdp-browser.example.invalid'");
    await click('#rdp-target-save');await wait("document.querySelector('[data-rdp-saved-target]').textContent==='rdp-browser.example.invalid'");
    await wait("document.querySelector('#rdp-target-clear').disabled===false");
    assert((await read()).preferredTarget==='rdp-browser.example.invalid','Custom override was not persisted');
    await click('#rdp-target-clear');await wait("document.querySelector('[data-rdp-saved-source]').textContent==='No approved target'");
    assert(!(await read()).preferredTarget,'Clear approved target retained the target');
    await click('[data-close]');
  });
}
