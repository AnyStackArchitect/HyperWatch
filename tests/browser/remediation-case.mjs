// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {execFileSync} from 'node:child_process';
export function seedRemediation(root,data) {
    execFileSync(process.execPath,['--input-type=module','-e',`
      const db=await import('./src/db.mjs');
      const {evaluateStandalone}=await import('./src/health.mjs');
      const {collectCluster}=await import('./src/collector.mjs');
      const {defaultThresholdPolicy}=await import('./src/thresholds.mjs');
      for(const [name,endpoint] of [['HV-PROD-01','hv-prod-01.contoso.local'],['HV-PROD-02','hv-prod-02.contoso.local'],['HV-DR-01','hv-dr-01.contoso.local']]){
        const id=crypto.randomUUID();db.insertCluster({id,name,endpoint,enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString()});
        db.commitSuccessfulPoll(await collectCluster(db.getCluster(id),defaultThresholdPolicy()));
      }
      const id='browser-standalone-remediation',now=Date.now();
      db.insertTarget({id,name:'REMEDIATION-HOST',endpoint:'remediation.invalid',targetType:'standalone',enabled:false,pollIntervalSeconds:3600,createdAt:new Date(now).toISOString()});
      // An earlier version stored such text from a host without a check.
      const markup='"><i data-host-markup>text</i>';
      const node={name:'REMEDIATION-HOST',state:'Up',cpuPercent:99,memoryTotalBytes:100,memoryFreeBytes:50,pendingReboot:false,logicalProcessorCount:markup};
      const vms=[{id:'stored-vm',name:'STORED-VM',state:'Off',checkpointStatusKnown:true,checkpointCount:markup,storageStatusKnown:true,vhdBytes:0}];
      const signals=[{severity:markup,category:'operations',resource:'STORED-VM',title:'Stored signal',message:'Stored signal'}];
      const sample=(cpu,at)=>{
        const nodes=[{...node,cpuPercent:cpu}];
        return {clusterId:id,clusterName:'REMEDIATION-HOST',targetType:'standalone',collectedAt:new Date(at).toISOString(),nodes,vms,csvs:[],
          vmInventory:{complete:true,identityVerified:true,expectedIds:['stored-vm']},...evaluateStandalone({targetId:id,targetName:'REMEDIATION-HOST',nodes,vms,signals})};
      };
      db.commitSuccessfulPoll(sample(99,now-10000));db.commitSuccessfulPoll(sample(null,now-1000));db.db.close();
    `],{cwd:root,env:{...process.env,HYPERWATCH_DATA_DIR:data,NODE_ENV:'test',HYPERWATCH_COLLECTOR_MODE:'mock'},stdio:'pipe'});
}
export async function verifyRemediation({caseRun,reset,click,wait,evaluate,assert,root,data,base,headers}) {
  await caseRun('Rediscovery preserves connection metadata and displays the committed poll time',async()=>{
    const targets=await (await fetch(base+'/api/targets',{headers:headers('Admin')})).json();
    const target=targets.find(item=>item.enabled);
    assert(target,'No enabled rediscovery fixture');
    await reset();await click('[data-action="connections"]');
    const card=`[data-connection-cluster="${target.id}"]`;
    await wait(`!!document.querySelector(${JSON.stringify(card+' [data-connection-action="rediscover"]')})`);
    await click(card+' [data-connection-action="rediscover"]');
    await wait(`document.querySelector(${JSON.stringify(card+' [data-connection-message]')})?.textContent.includes('Rediscovery completed')`);
    const current=await (await fetch(base+'/api/targets/'+target.id,{headers:headers('Admin')})).json();
    const summary=await evaluate(`(()=>{const card=document.querySelector(${JSON.stringify(card)});return Object.fromEntries(
      [...card.querySelectorAll('[data-connection-summary]')].map(node=>[node.dataset.connectionSummary,node.textContent]));})()`);
    assert(summary.name===current.name&&summary.endpoint===current.endpoint&&summary.enabled==='Enabled','Rediscovery lost connection metadata: '+JSON.stringify(summary));
    assert(summary.success&&summary.success!=='Never'&&current.lastSuccessfulPollAt,'Rediscovery lost the committed poll timestamp');
  });
  await caseRun('Standalone unverified health persists through API history and renders standalone dimensions',async()=>{
    // Seed actual SQLite through the candidate's public persistence functions.
    // Hyper-V remains an explicit fixture; the API and browser are real.
    const target=await (await fetch(base+'/api/targets/browser-standalone-remediation',{headers:headers('Admin')})).json();
    assert(target.snapshot.health.model==='standalone'&&target.snapshot.health.resiliency===null,'API changed standalone scoring model');
    assert(target.snapshot.health.observationComplete===false,'API lost unverified observation state');
    const history=await (await fetch(base+'/api/history?clusterId=browser-standalone-remediation&hours=24',{headers:headers('Admin')})).json();
    assert(history.series.healthScore.at(-1)?.targetType==='standalone'&&
      history.series.healthScore.at(-1)?.value===target.snapshot.health.score,'History changed persisted standalone score or type');
    await reset();await wait("!!document.querySelector('[data-cluster=browser-standalone-remediation]')");
    await click('[data-cluster=browser-standalone-remediation]');await wait("document.body.textContent.includes('Standalone host telemetry only')");
    const dimensions=target.snapshot.health.dimensions;
    assert(dimensions.storage.max===25&&dimensions.compute.max===45&&dimensions.operations.max===30,'Wrong standalone score dimensions: '+JSON.stringify(dimensions));
    // The last poll has no CPU reading, so the page must not present a number as the score.
    assert(target.snapshot.health.evidenceComplete===false,'API lost incomplete evidence state');
    assert(await evaluate("document.querySelector('.score.unknown')?.textContent.includes('Unknown')&&!document.querySelector('.score-bars')&&!document.body.textContent.includes('Resiliency')"),'UI presented a score without complete evidence');
    assert(await evaluate("document.body.textContent.includes('unverified')||document.body.textContent.includes('Unverified')"),'UI lost unverified alert evidence');
    // The stored text of the host is not part of the page, and its counts are unknown.
    assert(target.snapshot.vms[0].checkpointCount.includes('data-host-markup'),'Fixture lost the stored host text');
    const stored=await evaluate(`(()=>{const cells=name=>[...document.querySelectorAll('tr')].find(row=>row.cells[0].textContent.startsWith(name)).cells;
      return{added:document.querySelectorAll('[data-host-markup]').length,processors:cells('REMEDIATION-HOST')[3].textContent,checkpoints:cells('STORED-VM')[4].textContent,
        signal:[...document.querySelectorAll('.alert-row')].find(row=>row.textContent.includes('Stored signal')).firstElementChild.className};})()`);
    assert(JSON.stringify(stored)==='{"added":0,"processors":"—","checkpoints":"—","signal":"alert-icon warning"}','Stored host text reached the page: '+JSON.stringify(stored));
    // Remove fixture through the actual API so later estate tests are unaffected.
    assert((await fetch(base+'/api/targets/browser-standalone-remediation',{method:'DELETE',headers:headers('Admin')})).status===204,'Fixture cleanup failed');
  });
  await caseRun('System Administration represents Collector sweep partial failure and counts',async()=>{
    await reset();
    const rendered=await evaluate(`(async()=>{
      const {openSystemModal}=await import('/system-ui.js');
      const root=document.createElement('div');root.id='system-admin-root';document.body.append(root);
      try{
        await openSystemModal({state:{user:{capabilities:{admin:true}}},api:async()=>({runtime:{collectorSweep:{status:'partial-failure',total:3,succeeded:1,failed:1,cancelled:1}}}),
          showModal:()=>{},esc:String,when:String});
        return root.innerHTML;
      }finally{root.remove();}
    })()`);
    assert(rendered.includes('partial-failure')&&rendered.includes('1 succeeded / 1 failed / 1 not committed / 3 due'),'Sweep failure evidence missing in System UI');
  });
}
