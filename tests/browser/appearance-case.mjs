// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export async function verifyAppearance({caseRun,reset,click,wait,evaluate,cdp,headers,assert,saveScreenshot,holds,until,release,base}){
  const open=async()=>{
    if(await evaluate("document.querySelector('[data-account-toggle]')?.getAttribute('aria-expanded')!=='true'"))await click('[data-account-toggle]');
    if(await evaluate("document.querySelector('[data-account-appearance]')?.getAttribute('aria-expanded')!=='true'"))await click('[data-account-appearance]');
  };
  const choose=async theme=>{await open();await click(`[data-appearance="${theme}"]`);};
  const key=async(key,code)=>{await cdp('Input.dispatchKeyEvent',{type:'keyDown',key,windowsVirtualKeyCode:code});await cdp('Input.dispatchKeyEvent',{type:'keyUp',key,windowsVirtualKeyCode:code});};
  await caseRun('Account Appearance is contained on desktop and mobile; theme persists without duplicate controls',async()=>{
    for(const width of [1366,390]){
      await reset(width,768);
      for(const theme of ['dark','light']){
        await choose(theme);
        assert(await evaluate(`document.documentElement.dataset.theme===${JSON.stringify(theme)} && document.querySelector('[data-appearance="${theme}"]').getAttribute('aria-checked')==='true'`),'Appearance did not switch');
        assert(await evaluate("!document.querySelector('select[data-appearance]') && document.querySelectorAll('[data-appearance]').length===2"),'Duplicate appearance controls remain');
        assert(await evaluate("[...document.querySelectorAll('#account-options > button')].map(n=>n.textContent.trim()).join('|')==='Appearance|Sign off'"),'Account action order changed');
        assert(await evaluate("(()=>{const r=document.querySelector('#account-options').getBoundingClientRect();return r.left>=0&&r.right<=innerWidth&&r.bottom<=innerHeight})()"),'Account menu escapes viewport');
        await saveScreenshot(`account-${theme}-${width}.png`);
        await evaluate('window.__hwPoll()');
        assert(await evaluate(`document.activeElement?.dataset.appearance===${JSON.stringify(theme)} && !document.querySelector('#account-options').hidden`),'Polling lost the active account menu focus');
        await key('Escape',27);
        assert(await evaluate("document.querySelector('#account-options').hidden && document.activeElement===document.querySelector('[data-account-toggle]')"),'Escape did not close and return focus');
        await reset(width,768);
        assert(await evaluate(`document.documentElement.dataset.theme===${JSON.stringify(theme)} && document.querySelector('#account-options').hidden`),'Saved appearance or closed menu was not restored');
      }
    }
    await evaluate("document.querySelector('[data-account-toggle]').focus()");await key('ArrowDown',40);
    assert(await evaluate("document.activeElement.hasAttribute('data-account-appearance')"),'Keyboard cannot reach Appearance');
    await key('End',35);assert(await evaluate("document.activeElement.hasAttribute('data-account-signoff')"),'Keyboard cannot reach Sign off');
    await key('Tab',9);assert(await evaluate("document.querySelector('#account-options').hidden"),'Tab left the account menu open');
    await open();await click('h1');assert(await evaluate("document.querySelector('#account-options').hidden"),'Outside click did not dismiss account menu');
  });
  await caseRun('Appearance updates preserve active modal inputs without adding controls to dialogs',async()=>{
    await reset(1366,768);
    for(const theme of ['dark','light']){
      await choose(theme);await click('h1');
      await click('.sidebar-footer [data-action="add"]');await wait("!!document.querySelector('#m-name')");
      await evaluate("document.querySelector('#m-name').value='Unsaved appearance fixture';document.querySelector('#m-endpoint').value='theme.example.invalid'");
      // A preference update from another tab must not rebuild an open form.
      await evaluate(`dispatchEvent(new StorageEvent('storage',{key:'hyperwatch.appearance',newValue:${JSON.stringify(theme==='dark'?'light':'dark')}}))`);
      assert(await evaluate("document.querySelector('#m-name').value==='Unsaved appearance fixture' && document.querySelector('#m-endpoint').value==='theme.example.invalid' && !document.querySelector('#modal [data-appearance]')"),'Appearance replaced form state or retained a dialog control');
      await evaluate(`HyperWatchAppearance.set(${JSON.stringify(theme)})`);
      const header=await evaluate("getComputedStyle(document.querySelector('.modal-head')).backgroundColor");
      assert(!/rgba\(.+,\s*0?\.\d+\)/.test(header),'Sticky modal header is translucent');
      await saveScreenshot('appearance-'+theme+'-add-environment.png');await click('[data-close]');
      for(const action of ['connections','remote-access','system']){
        await click(`[data-action="${action}"]`);
        await wait(action==='system'?"!!document.querySelector('[data-system-backup]')":action==='remote-access'?"!!document.querySelector('#ra-save')":"!!document.querySelector('#ci-kind')");
        assert(await evaluate("!document.querySelector('#modal [data-appearance]')"),'Appearance control remains inside a dialog');
        await saveScreenshot('appearance-'+theme+'-'+action+'.png');await click('[data-close]');
      }
    }
  });
  await caseRun('Appearance is available to Reader Operator and Admin without altering authorization',async()=>{
    await reset();
    try{
      for(const role of ['Reader','Operator','Admin']){
        await cdp('Network.setExtraHTTPHeaders',{headers:headers(role)});await evaluate('window.__hwPoll()');
        await wait(`document.querySelector('.user-chip .account-role')?.textContent===${JSON.stringify(role)}`);
        await choose('dark');assert(await evaluate("document.documentElement.dataset.theme==='dark'"),'Role could not change appearance');
        if(role!=='Admin')assert(await evaluate("!document.querySelector('[data-action=access]')"),'Appearance exposed an unauthorized Admin action');
      }
    }finally{await cdp('Network.setExtraHTTPHeaders',{headers:headers('Admin')});await choose('light');}
  });
  await caseRun('Sign off clears protected content, cancels pending reads and survives reload until explicit sign-in',async()=>{
    await reset();
    await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'},{urlPattern:'*/api/targets',requestStage:'Response'}]});
    const pending={mode:'wait',ids:[],count:0};holds.set('GET /api/targets',pending);
    try{
      await evaluate('void window.__hwPoll()');await until(()=>pending.ids.length,'held dashboard response');
      await open();await click('[data-account-signoff]');
      await wait("!!document.querySelector('[data-sign-in]')");
      assert(await evaluate("!document.querySelector('.topbar,.sidebar,.cluster-row,#modal,[data-appearance]') && document.activeElement?.id==='signed-off-title'"),'Sign off retained protected UI or lost focus');
      await release(pending);holds.clear();
      await evaluate("window.__postSignOffRequests=[];const f=window.fetch;window.fetch=(...args)=>{window.__postSignOffRequests.push(String(args[0]));return f(...args)};window.__hwPoll();dispatchEvent(new PageTransitionEvent('pageshow',{persisted:true}))");
      await evaluate('new Promise(resolve=>setTimeout(resolve,200))');
      assert(await evaluate("window.__postSignOffRequests.length===0 && !!document.querySelector('[data-sign-in]') && !document.querySelector('.cluster-row')"),'Polling, BFCache or a late response revived data after sign off');
      await saveScreenshot('account-signed-off.png');
      await cdp('Page.reload');await wait("!!document.querySelector('[data-sign-in]')");
      assert(await evaluate("!document.querySelector('.user-chip,.cluster-row')"),'Reload silently signed in again');
      await click('[data-sign-in]');await wait("document.querySelector('h1')?.textContent==='Dashboard'");
      assert(await evaluate("document.querySelector('.account-role')?.textContent==='Admin' && sessionStorage.getItem('hyperwatch.signedOff')===null"),'Explicit sign-in did not revalidate the Windows identity');
    }finally{
      for(const rule of holds.values())await release(rule);holds.clear();
      await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'}]});
    }
  });
  await caseRun('Back to an older document cannot revive the view after sign-off in a later document',async()=>{
    await reset();
    await cdp('Page.navigate',{url:base+'?account-history=second'});
    await wait("document.querySelector('h1')?.textContent==='Dashboard'");
    await open();await click('[data-account-signoff]');await wait("!!document.querySelector('[data-sign-in]')");
    await evaluate('history.back()');
    await wait(`location.href===${JSON.stringify(base+'/')} && !!document.querySelector('[data-sign-in]')`);
    assert(await evaluate("!document.querySelector('.topbar,.sidebar,.cluster-row,#modal')"),'Older document restored protected data after sign-off');
    await click('[data-sign-in]');await wait("document.querySelector('h1')?.textContent==='Dashboard'");
  });
}
