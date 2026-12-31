// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export async function verifyGatewayModes({caseRun,reset,click,wait,evaluate,assert,base,headers}) {
  await caseRun('Gateway modes separate monitoring from deployment and keep uninstalled WSL inactive',async()=>{
    await reset();await click('[data-action="remote-access"]');
    await wait("!!document.querySelector('#ra-gateway-mode')");
    assert(await evaluate("document.querySelector('#ra-gateway-mode').options.length===3"),'Missing gateway deployment path');
    const choose=async mode=>evaluate(`(()=>{const n=document.querySelector('#ra-gateway-mode');n.value=${JSON.stringify(mode)};n.dispatchEvent(new Event('change'));})()`);
    await choose('local-wsl');
    assert(await evaluate("document.querySelector('#ra-enabled').disabled&&!document.querySelector('#ra-enabled').checked"),'Uninstalled WSL can activate browser control');
    await click('#ra-save');await wait("!!document.querySelector('#ra-message .test-ok')");
    await wait("document.querySelector('#ra-save').disabled===false");
    const saved=await(await fetch(base+'/api/settings/remote-access',{headers:headers('Admin')})).json();
    assert(saved.policy.gatewayMode==='local-wsl'&&saved.policy.enabled===false&&saved.gateway.state==='not-installed','Local selection claimed installed or enabled');
    await choose('external-linux');
    assert(await evaluate("!document.querySelector('#ra-enabled').disabled&&!document.querySelector('#ra-base-url').disabled"),'External path disabled its own controls');
    await choose('core-only');await click('#ra-save');
    await wait("document.querySelector('[data-ra-gateway-status]').textContent.includes('Monitoring only')");
    await wait("document.querySelector('#ra-save').disabled===false");
    await click('#ra-check-gateway');await wait("!!document.querySelector('#ra-message .error')");
    assert(await evaluate("!document.querySelector('#ra-check-gateway').disabled"),'Rejected check left control disabled');
    await click('[data-close]');
  });
}
