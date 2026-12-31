// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export async function verifyPasswordVisuals({caseRun,reset,click,wait,evaluate,cdp,assert,saveScreenshot}){
  await caseRun('Primary identity hides stored credentials and switching modes clears transient secrets',async()=>{
    await reset(1366,768);await click('.add-cluster[data-action="add"]');
    await wait('!!document.querySelector("#m-auth")');
    const set=async(selector,value)=>evaluate(`(()=>{const n=document.querySelector(${JSON.stringify(selector)});n.value=${JSON.stringify(value)};n.dispatchEvent(new Event('change',{bubbles:true}))})()`);
    await set('#m-type','standalone');
    assert(await evaluate("document.querySelector('#m-auth').value==='integrated' && getComputedStyle(document.querySelector('#m-stored-auth')).display==='none' && !document.querySelector('#m-auth-password').getClientRects().length"),'Primary identity displays stored credential fields');
    await saveScreenshot('step12-primary-identity-credentials-hidden.png');
    await set('#m-auth','stored');
    assert(await evaluate("getComputedStyle(document.querySelector('#m-stored-auth')).display!=='none' && document.querySelector('#m-auth-password').getClientRects().length>0"),'Stored credentials are not visibly available');
    await evaluate("document.querySelector('#m-auth-user').value='FIXTURE\\\\Reader';document.querySelector('#m-auth-password').value='VisualFixtureOnly!'");
    await click('[data-password-target="m-auth-password"]');
    await set('#m-auth','integrated');
    assert(await evaluate("getComputedStyle(document.querySelector('#m-stored-auth')).display==='none' && document.querySelector('#m-auth-user').value==='' && document.querySelector('#m-auth-password').value==='' && document.querySelector('#m-auth-password').type==='password'"),'Switching to primary identity retains visible or transient credentials');
    await set('#m-auth','stored');
    assert(await evaluate("document.querySelector('#m-auth-user').value==='' && document.querySelector('#m-auth-password').value===''"),'Switching back resurrects transient credentials');
    await click('[data-close]');
  });
  await caseRun('Step 12 passwords are masked, independently revealable, keyboard usable and cleared on reopen',async()=>{
    for(const dialog of ['connections','smtp','add']){
      const opener=dialog==='add'?'.add-cluster[data-action="add"]':`[data-action="${dialog}"]`;
      await reset(1366,768);await click(opener);
      await wait('!!document.querySelector(".password-field input")');
      await evaluate(`(()=>{
        const set=(selector,value)=>{const n=document.querySelector(selector);if(n){n.value=value;n.dispatchEvent(new Event('change',{bubbles:true}))}};
        if(${JSON.stringify(dialog)}==='connections'){
          set('#ci-kind','service-account');
          document.querySelectorAll('[data-auth-field="mode"]').forEach(n=>{n.value='stored';n.dispatchEvent(new Event('change',{bubbles:true}))});
        }
        if(${JSON.stringify(dialog)}==='smtp')set('#s-auth','login');
        if(${JSON.stringify(dialog)}==='add'){set('#m-type','standalone');set('#m-auth','stored');}
      })()`);
      const ids=await evaluate("[...document.querySelectorAll('.password-field input')].filter(n=>!n.disabled&&n.getClientRects().length).map(n=>n.id)");
      assert(ids.length>0,'No visible password field in '+dialog);
      for(const id of ids){
        const selector=`[data-password-target="${id}"]`;
        assert(await evaluate(`document.getElementById(${JSON.stringify(id)}).type==='password'&&document.getElementById(${JSON.stringify(id)}).value===''`),'Password must start empty and masked: '+id);
        await evaluate(`document.getElementById(${JSON.stringify(id)}).value='VisualFixtureOnly!';`);
        await click(selector);
        assert(await evaluate(`document.getElementById(${JSON.stringify(id)}).type==='text'&&document.querySelector(${JSON.stringify(selector)}).getAttribute('aria-label')==='Hide password'`),'Eye must reveal its own field: '+id);
        assert(await evaluate(`Array.from(document.querySelectorAll('.password-field input')).filter(n=>n.id!==${JSON.stringify(id)}).every(n=>n.type==='password')`),'Reveal leaked to another field');
        await saveScreenshot(`step12-${dialog}-${id}-revealed.png`);
        await evaluate(`document.querySelector(${JSON.stringify(selector)}).focus()`);
        await cdp('Input.dispatchKeyEvent',{type:'keyDown',key:' ',code:'Space',windowsVirtualKeyCode:32});
        await cdp('Input.dispatchKeyEvent',{type:'keyUp',key:' ',code:'Space',windowsVirtualKeyCode:32});
        assert(await evaluate(`document.getElementById(${JSON.stringify(id)}).type==='password'`),'Keyboard activation must remask: '+id);
        await saveScreenshot(`step12-${dialog}-${id}-masked.png`);
      }
      await click('[data-close]');await click(opener);
      await wait('!!document.querySelector(".password-field input")');
      assert(await evaluate("[...document.querySelectorAll('.password-field input')].every(n=>n.type==='password'&&n.value==='')"),'Reopened dialog retained transient password state');
    }
  });
}
