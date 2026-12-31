// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export async function verifyConnectionForm({caseRun,reset,click,wait,until,holds,cdp,evaluate,release,assert}){
  const fill=(selector,value)=>evaluate(`(()=>{const n=document.querySelector(${JSON.stringify(selector)});n.value=${JSON.stringify(value)};n.dispatchEvent(new Event('change',{bubbles:true}));})()`);
  const fulfill=async(rule,value,status=200)=>{
    for(const requestId of rule.ids.splice(0))await cdp('Fetch.fulfillRequest',{requestId,responseCode:status,responseHeaders:[{name:'content-type',value:'application/json'}],body:Buffer.from(JSON.stringify(value)).toString('base64')});
  };
  await caseRun('Both sidebar and onboarding Connections buttons open the authorized dialog',async()=>{
    await reset();
    for(const selector of ['.nav-item[data-action="connections"]','.first-run-actions [data-action="connections"]']){
      await click(selector);
      // The loading shell has this same title. Prove the real Connections form
      // arrived before measuring/clicking its close control after layout settles.
      await wait("document.querySelector('#modal-title')?.textContent==='Connections' && !!document.querySelector('#ci-kind')");
      await click('[data-close]');await wait("!document.querySelector('#modal')");
    }
  });
  await caseRun('Scrolling a dialog past its end, or over its backdrop, leaves the page behind it in place (HW-28)',async()=>{
    await reset(1440,640);
    await evaluate("document.querySelector('.app').style.minHeight='3000px';window.scrollTo(0,200)");
    await wait("window.scrollY===200");
    await click('.nav-item[data-action="connections"]');
    await wait("document.querySelector('#modal-title')?.textContent==='Connections' && !!document.querySelector('#ci-kind')");
    const box=await evaluate("(()=>{const r=document.querySelector('.modal').getBoundingClientRect();return {x:Math.round(r.left+r.width/2),y:Math.round(r.top+r.height/2),scrollable:document.querySelector('.modal').scrollHeight>document.querySelector('.modal').clientHeight}})()");
    assert(box.scrollable,'Fixture dialog does not overflow, so chaining cannot be tested');
    // The click helper may scroll its target into view; measure from the open dialog.
    const baseline=await evaluate("window.scrollY");assert(baseline>0,'Fixture page did not scroll');
    for(const [x,y] of [[box.x,box.y],[box.x,box.y],[box.x,box.y],[box.x,box.y],[8,320]]){
      await cdp('Input.dispatchMouseEvent',{type:'mouseWheel',x,y,deltaX:0,deltaY:2400});
      await new Promise(resolve=>setTimeout(resolve,150));
    }
    assert(await evaluate(`(()=>{const m=document.querySelector('.modal');return window.scrollY===${baseline} && m.scrollTop>0 && Math.abs(m.scrollTop+m.clientHeight-m.scrollHeight)<=1 && getComputedStyle(document.documentElement).overflowY==='hidden'})()`),'Dialog scroll moved the page behind it');
    await click('[data-close]');await wait("!document.querySelector('#modal')");
    assert(await evaluate(`getComputedStyle(document.documentElement).overflowY!=='hidden' && window.scrollY===${baseline}`),'Page stayed locked or moved after the dialog closed');
  });
  await caseRun('Test permissions shows a spinner and elapsed counter until the result arrives (HW-29)',async()=>{
    await reset();await click('[data-action="connections"]');
    await wait("!!document.querySelector('[data-connection-cluster] [data-connection-action=\"test\"]')");
    const id=await evaluate("document.querySelector('[data-connection-cluster]').dataset.connectionCluster");
    const card=`[data-connection-cluster="${id}"]`;
    const rule={mode:'wait',ids:[],count:0};holds.set('POST /api/targets/'+id+'/test',rule);
    await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'},{urlPattern:'*/api/targets/*/test',requestStage:'Request'}]});
    try{
      await click(card+' [data-connection-action="test"]');await until(()=>rule.count===1,'held permission test');
      assert(await evaluate(`(()=>{const m=document.querySelector(${JSON.stringify(card+' [data-connection-message]')});const s=m.querySelector('.operation-meter .busy-spinner');
        return m.textContent.includes('Testing permissions') && !!s && getComputedStyle(s).animationName==='busy-spin' && document.querySelector(${JSON.stringify(card+' [data-connection-action="test"]')}).disabled;})()`),'Test permissions shows no progress while running');
      await wait(`parseInt(document.querySelector(${JSON.stringify(card+' .operation-elapsed')})?.textContent,10)>=1`);
      await fulfill(rule,{ok:true,diagnostics:{ok:true,checks:[]}});
      await wait(`document.querySelector(${JSON.stringify(card+' [data-connection-message]')}).textContent.includes('Collection permissions validated')`);
      assert(await evaluate(`!document.querySelector(${JSON.stringify(card+' .connection-progress')})`),'Progress stayed after the result');
    }finally{holds.delete('POST /api/targets/'+id+'/test');await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'}]});}
  });
  await caseRun('Active stored-credential form retains masked password through tests and failed Add; clears on close',async()=>{
    await reset();await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/*',requestStage:'Request'}]});
    try{
      await click('.sidebar-footer [data-action="add"]');await wait("!!document.querySelector('#m-auth')");
      await fill('#m-type','standalone');await fill('#m-auth','stored');
      await fill('#m-name','Connection form fixture');await fill('#m-endpoint','connection-form.example.invalid');
      await fill('#m-auth-user','FIXTURE\\operator');await fill('#m-auth-password','TransientFormFixture!');
      for(const result of [{ok:false,collectionError:'WinRM authentication failed',collectionAlerts:[{title:'Standalone discovery unavailable',message:'The supplied credential was rejected'}]},{ok:true,targetType:'standalone',hosts:1,registeredVms:3}]){
        const rule={mode:'wait',ids:[],count:0};holds.set('POST /api/targets/test',rule);
        await click('#m-test');await until(()=>rule.count===1,'held connection test');
        assert(await evaluate("!document.querySelector('#m-progress').hidden && document.querySelector('#m-progress').textContent.includes('Testing connection') && document.querySelector('#m-test').textContent==='Testing…' && document.querySelector('#m-save').disabled && document.querySelector('#m-test').disabled"),'Test lacks immediate progress or duplicate protection');
        // HW-27: the spinner sits above the elapsed timer on the right and keeps
        // turning (more slowly) when the OS asks for reduced motion.
        assert(await evaluate(`(()=>{const p=document.querySelector('#m-progress'),s=p.querySelector('.operation-meter .busy-spinner').getBoundingClientRect(),e=p.querySelector('.operation-meter .operation-elapsed').getBoundingClientRect(),t=p.querySelector('[role=status]').getBoundingClientRect();
          return s.bottom<=e.top+0.5 && Math.abs((s.left+s.right)/2-(e.left+e.right)/2)<=1 && s.left>=t.right && getComputedStyle(p.querySelector('.busy-spinner')).animationName==='busy-spin';})()`),'Progress spinner is not above the timer on the right or does not spin');
        await cdp('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
        try{assert(await evaluate("(()=>{const c=getComputedStyle(document.querySelector('#m-progress .busy-spinner'));return c.animationName==='busy-spin' && c.animationDuration==='1.6s' && c.borderTopStyle==='solid'})()"),'Spinner stops under reduced motion');}
        finally{await cdp('Emulation.setEmulatedMedia',{features:[]});}
        if(!result.ok){
          await cdp('Emulation.setDeviceMetricsOverride',{width:540,height:480,deviceScaleFactor:1,mobile:false});
          try{
            await wait("innerHeight===480");
            assert(await evaluate(`(()=>{const modal=document.querySelector('.add-cluster-modal');const progress=document.querySelector('#m-progress');modal.scrollTop=modal.scrollHeight;const frame=modal.getBoundingClientRect();const status=progress.getBoundingClientRect();return modal.scrollTop>0 && status.top>=frame.top && status.bottom<=frame.bottom;})()`),'In-flight status left the visible area on a short viewport');
            await wait("parseInt(document.querySelector('#m-progress .operation-elapsed').textContent,10)>=1");
          }finally{await cdp('Emulation.clearDeviceMetricsOverride');}
        }
        await evaluate("document.querySelector('#m-test').click();document.querySelector('#m-save').click()");
        assert(rule.count===1,'Duplicate connection test sent');
        await fulfill(rule,result);holds.delete('POST /api/targets/test');
        await wait("document.querySelector('#m-test')?.disabled===false");
        assert(await evaluate("document.querySelector('#m-progress').hidden && document.querySelector('#m-test').textContent==='Test access'"),'Completed Test left stale progress');
        assert(await evaluate("document.querySelector('#m-auth-password').value==='TransientFormFixture!' && document.querySelector('#m-auth-password').type==='password'"),'Test cleared the active form password');
        if(!result.ok)assert(await evaluate("document.querySelector('#m-msg').textContent.includes('supplied credential was rejected') && !document.querySelector('#m-msg').textContent.includes('Access was reached')"),'Actionable diagnostics were lost');
      }
      const rule={mode:'wait',ids:[],count:0};holds.set('POST /api/targets',rule);
      await click('#m-save');await until(()=>rule.count===1,'held Add');
      assert(await evaluate("!document.querySelector('#m-progress').hidden && document.querySelector('#m-progress').textContent.includes('Adding environment') && document.querySelector('#m-progress').textContent.includes('first collection') && document.querySelector('#m-save').textContent==='Adding…' && document.querySelector('#m-test').disabled && document.querySelector('#m-save').disabled"),'Add lacks immediate progress or duplicate protection');
      await fulfill(rule,{error:'Connection fixture rejected'},400);holds.delete('POST /api/targets');
      await wait("document.querySelector('#m-save')?.disabled===false");
      assert(await evaluate("document.querySelector('#m-progress').hidden && document.querySelector('#m-save').textContent==='Add environment'"),'Failed Add left stale progress');
      assert(await evaluate("document.querySelector('#m-auth-password').value==='TransientFormFixture!'"),'Failed Add cleared the active password');
      await evaluate("window.__closedPasswordField=document.querySelector('#m-auth-password')");
      await click('[data-close]');
      assert(await evaluate("window.__closedPasswordField.value==='' && window.__closedPasswordField.type==='password'"),'Close did not clear detached password field');
      await evaluate("delete window.__closedPasswordField");
    }finally{
      for(const rule of holds.values())await release(rule);holds.clear();
      await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'}]});
    }
  });
}
