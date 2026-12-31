// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export async function verifyBackupFeedback({caseRun,reset,click,wait,until,holds,cdp,evaluate,release,assert}){
  const begin=async()=>{
    await reset();await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/*',requestStage:'Request'}]});
    await click('[data-action="system"]');await wait("!!document.querySelector('[data-system-backup]')");
  };
  const finish=async()=>{
    for(const rule of holds.values())await release(rule);holds.clear();
    await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'}]});
  };
  const fulfill=async(rule,status,body)=>{
    for(const requestId of rule.ids.splice(0))await cdp('Fetch.fulfillRequest',{requestId,responseCode:status,responseHeaders:[{name:'content-type',value:'application/json'}],body:Buffer.from(JSON.stringify(body)).toString('base64')});
    holds.delete('POST /api/system/backup');
  };
  await caseRun('Backup busy state prevents duplicates and reports validated server-side location',async()=>{
    await begin();
    try{
      const rule={mode:'wait',ids:[],count:0};holds.set('POST /api/system/backup',rule);
      await click('[data-system-backup]');await until(()=>rule.count===1,'held backup request');
      assert(await evaluate("document.querySelector('[data-system-backup]').textContent.includes('Creating and validating backup') && !!document.querySelector('[data-system-backup] .busy-spinner') && document.querySelector('[data-system-backup]').disabled"),'Backup lacks busy feedback');
      await evaluate("document.querySelector('[data-system-backup]').click()");assert(rule.count===1,'Duplicate backup was submitted');
      await fulfill(rule,201,{validation:'passed',backupPath:'C:\\ProgramData\\HyperWatch-Backups\\browser-fixture',createdAt:'2026-10-15T12:00:00Z',completeForRestore:false});
      await wait("document.querySelector('.system-message')?.textContent.includes('Application backup validated')");
      const message=await evaluate("document.querySelector('.system-message').textContent");
      assert(message.includes('browser-fixture')&&message.includes('No browser download')&&message.includes('rebuilt server'),'Backup result loses destination or recovery distinction');
    }finally{await finish();}
  });
  await caseRun('Indeterminate backup stays explicit after closing and reopening its dialog',async()=>{
    await begin();
    try{
      const rule={mode:'wait',ids:[],count:0};holds.set('POST /api/system/backup',rule);
      await click('[data-system-backup]');await until(()=>rule.count===1,'held indeterminate backup');
      await fulfill(rule,502,{error:'Backup helper response lost',outcomeIndeterminate:true});
      await wait("document.querySelector('.system-message')?.textContent.includes('may have completed')");
      assert(await evaluate("document.querySelector('[data-system-backup]').disabled"),'Unknown mutation permits a blind retry');
      await click('[data-close]');await click('[data-action="system"]');
      await wait("!!document.querySelector('[data-system-backup]')");
      assert(await evaluate("document.querySelector('[data-system-backup]').disabled && document.querySelector('.system-message').textContent.includes('unproven')"),'Reopened dialog lost pending backup uncertainty');
    }finally{await finish();}
  });
}
