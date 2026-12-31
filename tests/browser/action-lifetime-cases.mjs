// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Actual DOM input and HTTP operations. Faults are injected before a request
// reaches the server; successful writes are verified through the real API.
export async function verifyOperatorActionLifetimes(context) {
  const {caseRun,reset,click,wait,until,holds,cdp,headers,evaluate,release,assert}=context;
  let serial=0;
  const pause=()=>evaluate('new Promise(resolve=>setTimeout(resolve,150))');
  const read=async pathname=>{
    const base=await evaluate('location.origin');
    const response=await fetch(base+pathname,{headers:headers('Admin'),signal:AbortSignal.timeout(15000)});
    assert(response.ok,'Evidence API failed: '+pathname+' ('+response.status+')');
    return response.json();
  };
  const fill=async(selector,value)=>evaluate(`(()=>{const input=document.querySelector(${JSON.stringify(selector)});if(!input)throw Error('Missing input');input.value=${JSON.stringify(value)};input.dispatchEvent(new Event('input',{bubbles:true}));input.dispatchEvent(new Event('change',{bubbles:true}));})()`);
  const begin=async()=>{
    await reset();
    await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/*',requestStage:'Request'}]});
  };
  const cleanup=async()=>{
    for(const rule of holds.values())await release(rule);
    holds.clear();
    await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'}]});
  };
  const rejectHeld=async rule=>{
    const ids=rule.ids.splice(0);
    for(const requestId of ids)await cdp('Fetch.fulfillRequest',{
      requestId,responseCode:500,responseHeaders:[{name:'content-type',value:'application/json'}],
      body:Buffer.from(JSON.stringify({error:'delayed action fixture failure'})).toString('base64')
    });
  };
  async function prepare(kind) {
    const label='browser-lifetime-'+(++serial)+'-'+Date.now();
    if(kind==='add-access'||kind==='add-save') {
      await click('.sidebar-footer [data-action="add"]');await wait("!!document.querySelector('#m-save')");
      await fill('#m-name',label);await fill('#m-endpoint',label+'.example.test');
      return {button:kind==='add-access'?'#m-test':'#m-save',key:'POST '+(kind==='add-access'?'/api/targets/test':'/api/targets'),message:'#m-msg',
        success:async()=>{
          if(kind==='add-access')await wait("document.querySelector('#m-test')?.disabled===false&&!!document.querySelector('#m-msg .test-ok')");
          else {await wait("!document.querySelector('#modal')");assert((await read('/api/targets')).filter(row=>row.name===label).length===1,'Environment was not created exactly once');}
        },
        unchanged:async()=>{if(kind==='add-save')assert(!(await read('/api/targets')).some(row=>row.name===label),'Rejected create reached the server');}
      };
    }
    if(kind==='maintenance-save') {
      await click('[data-action="maintenance"]');await wait("!!document.querySelector('#mw-new')");
      await click('#mw-new');await wait("!!document.querySelector('#mw-save')");await fill('#mw-reason',label);
      const future=await evaluate("(()=>{const d=new Date(Date.now()+3600000);return new Date(d.getTime()-d.getTimezoneOffset()*60000).toISOString().slice(0,16)})()");
      await fill('#mw-start',future);
      return {button:'#mw-save',key:'POST /api/maintenance',message:'#mw-edit-msg',
        success:async()=>{await wait("!!document.querySelector('#mw-new')");assert((await read('/api/maintenance')).windows.filter(row=>row.reason===label).length===1,'Maintenance was not persisted exactly once');},
        unchanged:async()=>assert(!(await read('/api/maintenance')).windows.some(row=>row.reason===label),'Rejected maintenance reached the server')
      };
    }
    if(kind==='acknowledge'||kind==='note') {
      await click('[data-action="history"]');await wait("!!document.querySelector('#history-cluster')");
      const attribute=kind==='acknowledge'?'data-alert-ack':'data-alert-note';
      await wait('!!document.querySelector('+JSON.stringify('['+attribute+']')+')');
      const fingerprint=await evaluate('document.querySelector('+JSON.stringify('['+attribute+']')+').getAttribute('+JSON.stringify(attribute)+')');
      await click('['+attribute+']');await wait("!!document.querySelector('[data-history-submit]')");
      await fill('.history-workflow-editor textarea',label);
      const history=()=>read('/api/alerts/history?range=30d&fingerprint='+encodeURIComponent(fingerprint));
      return {button:'[data-history-submit]',key:'POST /api/alerts/'+encodeURIComponent(fingerprint)+'/'+(kind==='acknowledge'?'acknowledge':'notes'),message:'[data-history-workflow-message]',
        success:async()=>{await wait("!document.querySelector('.history-workflow-editor')&&!!document.querySelector('#history-cluster')");const data=await history();assert(data.events.filter(event=>event.note===label).length===1,'Operator action was not persisted exactly once');},
        unchanged:async()=>assert(!(await history()).events.some(event=>event.note===label),'Rejected operator action reached the server')
      };
    }
    if(kind==='refresh') {
      await click('.cluster-row');await wait("!!document.querySelector('[data-action=refresh]')");
      const targetId=await evaluate("new URLSearchParams(location.search).get('target')||new URLSearchParams(location.search).get('cluster')");
      assert(targetId,'Selected Hyper-V environment identity is absent');
      return {button:'[data-action="refresh"]',key:'POST /api/targets/'+targetId+'/refresh',message:'[data-refresh-error]',
        success:()=>wait("document.querySelector('[data-action=refresh]')?.disabled===false")};
    }
    throw new Error('Unknown action fixture: '+kind);
  }
  for(const kind of ['add-access','add-save','maintenance-save','acknowledge','note','refresh']) {
    // Rejection precedes success so acknowledgement is not consumed by its fixture.
    for(const outcome of ['failure','success'])await caseRun('HW-01 delayed '+kind+' '+outcome+' restores its owning UI',async()=>{
      await begin();
      try {
        const action=await prepare(kind),rule={mode:'wait',ids:[],count:0};holds.set(action.key,rule);
        await click(action.button);await until(()=>rule.ids.length===1,'held '+kind+' request');
        assert(await evaluate('document.querySelector('+JSON.stringify(action.button)+').disabled'),'Pending action is not disabled');
        await click(action.button);await pause();assert(rule.count===1,'Pending action submitted twice');
        if(outcome==='failure') {
          await rejectHeld(rule);holds.delete(action.key);
          await wait('document.querySelector('+JSON.stringify(action.button)+')?.disabled===false');
          if(action.message)await wait('document.querySelector('+JSON.stringify(action.message)+')?.textContent.includes("delayed action fixture failure")');
          if(action.unchanged)await action.unchanged();
        } else {holds.delete(action.key);await release(rule);await action.success();}
        assert(rule.count===1,'Action request count changed during completion');
      } finally {await cleanup();}
    });
  }
  for(const kind of ['add-access','add-save','maintenance-save','note'])await caseRun('HW-01 pending '+kind+' cannot overwrite a replacement dialog',async()=>{
    await begin();
    try {
      // Hold the actual successful response, not a mocked mutation result.
      await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/*',requestStage:'Response'}]});
      const action=await prepare(kind),rule={mode:'wait',ids:[],count:0};holds.set(action.key,rule);
      await click(action.button);await until(()=>rule.ids.length===1,'pending response '+kind);
      await click('[data-close]');await click('[data-action="access"]');await wait("!!document.querySelector('.access-add[data-role=Admin]')");
      holds.delete(action.key);await release(rule);await pause();
      assert(await evaluate("document.querySelector('#modal-title')?.textContent==='Access Control'&&!!document.querySelector('.access-add[data-role=Admin]')"),'Old action replaced current dialog');
    } finally {await cleanup();}
  });
  await caseRun('HW-01 periodic rendering cannot admit a second in-flight environment refresh',async()=>{
    await begin();
    try {
      const action=await prepare('refresh'),rule={mode:'wait',ids:[],count:0};holds.set(action.key,rule);
      await click(action.button);await until(()=>rule.ids.length===1,'pending environment refresh');
      await evaluate('window.__hwPoll()');
      assert(await evaluate("document.querySelector('[data-action=refresh]')?.disabled===true"),'Periodic rendering enabled a duplicate cluster refresh');
      await click(action.button);await pause();assert(rule.count===1,'Periodic rendering admitted a duplicate request');
      holds.delete(action.key);await release(rule);await action.success();
    } finally {await cleanup();}
  });
  await caseRun('Manual refresh updates the VM list while other dashboard requests are pending',async()=>{
    await begin();
    try {
      const action=await prepare('refresh');
      const {snapshot}=await read(action.key.split(' ')[1].replace(/\/refresh$/,''));
      const vm=snapshot?.vms?.[0];
      assert(vm,'No VM in the refresh fixture');
      const rowText=()=>evaluate(`(()=>{
        const row=Array.from(document.querySelectorAll('tr')).find(row=>row.cells[0]?.textContent===${JSON.stringify(vm.name)});
        const stateColumn=Array.from(row?.closest('table').tHead.rows[0].cells||[]).findIndex(cell=>cell.textContent==='State');
        return row?.cells[stateColumn]?.textContent;
      })()`);
      const previous=await rowText();
      assert(previous,'The pre-refresh VM state is missing');
      const next=previous.trim()==='Running'?'Off':'Running';
      const refresh={mode:'wait',ids:[],count:0};
      holds.set(action.key,refresh);
      await click(action.button);
      await until(()=>refresh.ids.length===1,'held manual refresh');
      assert(await evaluate("/^ ?Collecting \\d+s$/.test(document.querySelector('[data-action=refresh]')?.textContent||'') && !!document.querySelector('[data-action=refresh] .busy-spinner')"),'No visible collection progress');
      // HW-35: the counter advances while the refresh is still running.
      await wait("parseInt(document.querySelector('[data-refresh-elapsed]')?.textContent,10)>=2");
      const dashboard={mode:'wait',ids:[],count:0};
      holds.set('GET /api/onboarding/readiness',dashboard);
      holds.delete(action.key);
      await cdp('Fetch.fulfillRequest',{
        requestId:refresh.ids.shift(),responseCode:200,responseHeaders:[{name:'content-type',value:'application/json'}],
        body:Buffer.from(JSON.stringify({...snapshot,collectedAt:new Date().toISOString(),vms:[{...vm,state:next},...snapshot.vms.slice(1)]})).toString('base64')
      });
      await until(()=>dashboard.ids.length>0,'held dashboard readiness request');
      assert((await rowText())?.trim()===next,'VM state did not update from the manual collection response');
      await action.success();
    } finally { await cleanup(); }
  });
}
