// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Uses the actual application's auth endpoint and dialog, with only the unrelated
// estate response fault-injected at Chromium's response boundary.
export async function verifyAuthRefreshIsolation({caseRun,reset,click,wait,until,holds,cdp,headers,evaluate,release,assert}){
 await caseRun('HW-03 a dashboard dependency failure cannot suppress a confirmed role downgrade',async()=>{
  await reset();
  await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'},{urlPattern:'*/api/targets',requestStage:'Response'}]});
  const pending={mode:'wait',ids:[],count:0};
  holds.set('GET /api/settings/access',pending);
  try{
   await click('[data-action="access"]');await until(()=>pending.ids.length,'held Admin access response');
   holds.set('GET /api/targets',{mode:'fail',ids:[],count:0});
   await cdp('Network.setExtraHTTPHeaders',{headers:headers('Reader')});
   await evaluate('window.__hwPoll()');
   await wait("document.querySelector('.user-chip .account-role')?.textContent==='Reader'");
   assert(await evaluate("!document.querySelector('#modal')&&!document.querySelector('[data-action=access]')"),'Confirmed downgrade retained privileged content');
   await release(pending);
   await evaluate('new Promise(resolve=>setTimeout(resolve,150))');
   assert(await evaluate("!document.querySelector('#modal')"),'Late Admin response reopened a dialog after downgrade');
   assert(await evaluate("document.querySelector('.connection-banner')?.textContent.includes('deliberate fixture dependency failure')"),'Unrelated failure was not displayed');
  }finally{
   for(const rule of holds.values())await release(rule);
   holds.clear();
   await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'}]});
  }
 });
}
