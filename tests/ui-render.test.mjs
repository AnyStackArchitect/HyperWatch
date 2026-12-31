// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {mockSnapshot} from '../src/mock.mjs';
import {parseStoredSnapshot} from '../src/snapshot-validation.mjs';

const snapshot = {
  clusterId:'c1',
  clusterName:'HV-TEST',
  collectedAt:'2026-09-26T15:00:00.000Z',
  nodes:[],
  csvs:[],
  vms:[],
  cau:null,
  quorum:null,
  vmInventory:{complete:true,expectedCount:0,collectedCount:0},
  health:{score:100,evidenceComplete:true,storage:30,compute:30,resiliency:25,operations:15},
  capacity:{available:false,reason:'No running VMs'},
  alerts:[]
};

const cluster = {
  id:'c1',
  name:'HV-TEST',
  endpoint:'hv-test.contoso.local',
  targetType:'cluster',
  pollIntervalSeconds:60,
  lastSuccessfulPollAt:'2026-09-26T15:00:00.000Z',
  lastError:null,
  snapshot
};

const identities = {
  Reader:{name:'CONTOSO\\reader',role:'Reader',authentication:'Windows',capabilities:{read:true,operate:false,admin:false}},
  Operator:{name:'CONTOSO\\operator',role:'Operator',authentication:'Windows',capabilities:{read:true,operate:true,admin:false}},
  Admin:{name:'CONTOSO\\admin',role:'Admin',authentication:'Windows',capabilities:{read:true,operate:true,admin:true}}
};

let moduleSerial = 0;
const accessSignature = user => [
  user?.name || '',
  user?.role || '',
  user?.capabilities?.admin === true ? 'admin' : '',
  user?.capabilities?.operate === true ? 'operator' : ''
].join('|');

async function renderCase({role, selected=false, revoke=false, maintenance=[], alerts=[], trackModal=false}) {
  const original = {
    document:globalThis.document,
    fetch:globalThis.fetch,
    history:globalThis.history,
    location:globalThis.location,
    setInterval:globalThis.setInterval,
    clearInterval:globalThis.clearInterval
  };

  const app = {innerHTML:''};
  let authorized = true;
  let intervalCallback = null;
  let modal = null;
  let modalClosed = 0;

  globalThis.document = {
    querySelector(selector){
      if (selector === '#app') return app;
      if (selector === '#modal') return modal;
      return null;
    },
    querySelectorAll(){ return []; },
    body:{insertAdjacentHTML(){}}
  };
  globalThis.history = {replaceState(){}};
  globalThis.location = {search:selected?'?cluster=c1':'',pathname:'/',href:'http://hyperwatch.test/'+(selected?'?cluster=c1':'')};
  globalThis.setInterval = callback => { intervalCallback = callback; return 1; };
  globalThis.clearInterval = () => {};
  globalThis.fetch = async input => {
    const requestUrl = new URL(String(input), 'http://hyperwatch.test');
    const publicApiMarker = '/public/api/';
    const pathname = requestUrl.protocol === 'file:' && requestUrl.pathname.includes(publicApiMarker)
      ? '/api/' + requestUrl.pathname.split(publicApiMarker)[1]
      : requestUrl.pathname;
    if (!authorized) {
      return new Response(JSON.stringify({error:'This account is not authorized for HyperWatch.'}), {
        status:403,
        headers:{'content-type':'application/json'}
      });
    }
    const body = pathname === '/api/auth/me'
      ? identities[role]
      : pathname === '/api/targets'
        ? [cluster]
        : pathname === '/api/capabilities'
          ? {monitoring:['cluster','standalone']}
          : pathname === '/api/alerts'
            ? alerts
            : pathname === '/api/maintenance'
              ? {windows:maintenance,suppressed:[],schema:{}}
              : {error:'Unexpected test route'};
    const status = pathname.startsWith('/api/') && body?.error ? 404 : 200;
    return new Response(JSON.stringify(body), {status,headers:{'content-type':'application/json'}});
  };

  try {
    moduleSerial++;
    await import(new URL(`../public/app.js?ui-render-${moduleSerial}`, import.meta.url));
    await new Promise(resolve=>setImmediate(resolve));

    const initialHtml = app.innerHTML;
    if (trackModal) {
      modal = {
        dataset:{authSignature:accessSignature(identities[role])},
        _hyperwatchClose(){ modalClosed++; modal = null; },
        remove(){ modalClosed++; modal = null; }
      };
    }
    if (revoke) {
      authorized = false;
      assert.equal(typeof intervalCallback, 'function');
      await intervalCallback();
      await new Promise(resolve=>setImmediate(resolve));
    }

    return {initialHtml, finalHtml:app.innerHTML, modalClosed};
  } finally {
    globalThis.document = original.document;
    globalThis.fetch = original.fetch;
    globalThis.history = original.history;
    globalThis.location = original.location;
    globalThis.setInterval = original.setInterval;
    globalThis.clearInterval = original.clearInterval;
  }
}

test('Reader render exposes monitoring context without Admin or Operator controls', async()=>{
  const {initialHtml}=await renderCase({role:'Reader'});
  assert.match(initialHtml,/CONTOSO\\reader/);
  assert.match(initialHtml,/>Reader</);
  assert.match(initialHtml,/data-action="history"/);
  assert.match(initialHtml,/data-action="system"/);
  assert.doesNotMatch(initialHtml,/data-action="add"/);
  assert.doesNotMatch(initialHtml,/data-action="smtp"/);
  assert.doesNotMatch(initialHtml,/data-action="connections"/);
  assert.doesNotMatch(initialHtml,/data-action="thresholds"/);
  assert.doesNotMatch(initialHtml,/data-action="refresh"/);
  assert.doesNotMatch(initialHtml,/data-action="maintenance"/);
});

test('Operator cluster render exposes refresh but not Admin configuration controls', async()=>{
  const {initialHtml}=await renderCase({role:'Operator',selected:true});
  assert.match(initialHtml,/CONTOSO\\operator/);
  assert.match(initialHtml,/data-action="history"/);
  assert.match(initialHtml,/data-action="system"/);
  assert.match(initialHtml,/data-action="refresh"/);
  assert.match(initialHtml,/data-action="maintenance"/);
  assert.doesNotMatch(initialHtml,/data-action="cluster-thresholds"/);
  assert.doesNotMatch(initialHtml,/data-action="add"/);
  assert.doesNotMatch(initialHtml,/data-action="access"/);
  assert.doesNotMatch(initialHtml,/data-action="connections"/);
});

test('health score rendering withholds imported markup while preserving numeric scores',async()=>{
  const original=snapshot.health.score,previousPoll=cluster.lastSuccessfulPollAt;
  try{
    cluster.lastSuccessfulPollAt=new Date().toISOString();
    snapshot.health.score='<img src=x style="position:fixed">';
    const overview=await renderCase({role:'Reader'});
    const detail=await renderCase({role:'Reader',selected:true});
    assert.doesNotMatch(overview.initialHtml,/<img src=x|position:fixed/);
    assert.doesNotMatch(detail.initialHtml,/<img src=x|position:fixed/);
    assert.match(overview.initialHtml,/health-stack[\s\S]*?<strong>—<\/strong>/);
    assert.match(detail.initialHtml,/class="score unknown"><strong>—<\/strong><span>Unknown<\/span>/);

    snapshot.health.score=92;
    const legitimate=await renderCase({role:'Reader',selected:true});
    assert.match(legitimate.initialHtml,/class="score ok"><strong>92<\/strong><span>\/ 100<\/span>/);

    // The same score from an old poll is not shown as current.
    cluster.lastSuccessfulPollAt=new Date(Date.now()-3600000).toISOString();
    const old=await renderCase({role:'Reader',selected:true});
    assert.match(old.initialHtml,/class="score unknown"><strong>—<\/strong>[\s\S]*?No poll has succeeded recently\.[\s\S]*?1h ago\. The score was 92 then\./);
  }finally{snapshot.health.score=original;cluster.lastSuccessfulPollAt=previousPoll;}
});

test('standalone host table displays observed VM counts and marks missing counts unknown', async()=>{
  const previousNodes=snapshot.nodes,previousType=cluster.targetType;
  try {
    cluster.targetType='standalone';
    for(const count of [0,1,undefined]) {
      snapshot.nodes=[{name:'VM-COUNT-HOST',state:'Up',cpuPercent:0,logicalProcessorCount:4,
        memoryFreeBytes:1048576,memoryTotalBytes:2097152,networkBytesPerSec:0,vmCount:count}];
      const {initialHtml}=await renderCase({role:'Reader',selected:true});
      const row=initialHtml.match(/<tr><td><strong>VM-COUNT-HOST<\/strong>[\s\S]*?<\/tr>/)?.[0];
      assert.ok(row,'the real host table must render');
      assert.ok(row.includes(`<td>${count ?? '—'}</td>`),row);
      assert.doesNotMatch(row,/undefined|null/);
    }
  } finally {snapshot.nodes=previousNodes;cluster.targetType=previousType;}
});

test('Admin render exposes current administration controls', async()=>{
  const {initialHtml}=await renderCase({role:'Admin'});
  assert.match(initialHtml,/CONTOSO\\admin/);
  assert.match(initialHtml,/data-action="history"/);
  assert.match(initialHtml,/data-action="system"/);
  assert.match(initialHtml,/data-action="maintenance"/);
  assert.match(initialHtml,/data-action="connections"/);
  assert.match(initialHtml,/data-action="access"/);
  assert.match(initialHtml,/data-action="thresholds"/);
  assert.match(initialHtml,/data-action="smtp"/);
  assert.match(initialHtml,/data-action="add"/);
});

test('live authorization loss removes previously rendered protected estate data', async()=>{
  const {initialHtml,finalHtml}=await renderCase({role:'Reader',revoke:true});
  assert.match(initialHtml,/>Dashboard<\/h1>/);
  assert.match(initialHtml,/HV-TEST/);
  assert.match(finalHtml,/Access denied/);
  assert.match(finalHtml,/not currently mapped to a HyperWatch role/);
  assert.doesNotMatch(finalHtml,/HV-TEST/);
  assert.doesNotMatch(finalHtml,/>Dashboard<\/h1>/);
});


test('live authorization loss dismisses an open privileged modal', async()=>{
  const {finalHtml,modalClosed}=await renderCase({role:'Admin',revoke:true,trackModal:true});
  assert.equal(modalClosed,1);
  assert.match(finalHtml,/Access denied/);
});

test('active maintenance is visible to read-only users without exposing mutation controls', async()=>{
  const maintenance=[{
    id:'mw-visible',
    scopeType:'global',
    clusterId:'',
    resources:[],
    startsAt:'2026-09-26T14:00:00.000Z',
    endsAt:null,
    reason:'Planned maintenance',
    description:'',
    status:'active'
  }];
  const {initialHtml}=await renderCase({role:'Reader',maintenance});
  assert.match(initialHtml,/Maintenance active/);
  assert.match(initialHtml,/Planned maintenance/);
  assert.doesNotMatch(initialHtml,/data-action="maintenance"/);
});

// The page gets stored samples and alerts from the database, also those that an
// earlier version stored without a check of what the host had sent.
const hostText='"><i data-host-markup>text</i>';
const readable=value=>parseStoredSnapshot(JSON.stringify(value));
const telemetry=()=>{
  const full=mockSnapshot({...cluster,name:'PROD-01'});
  // The example cluster can survive a failure, and its last update run had a failed node.
  Object.assign(full.cau.lastRun,{nodesSucceeded:5,nodesFailed:1,nodesTotal:6});
  const standalone={...full,targetType:'standalone',nodes:full.nodes.slice(0,1),csvs:[],
    storage:[{vmId:full.vms[0].id,vmName:'SQL01',fileSizeBytes:1024,sizeBytes:2048}]};
  for(const key of ['cau','quorum','capacity','placement'])delete standalone[key];
  return{cluster:full,standalone};
};
const alertsFor=(sample,kind)=>[
  {id:'a1',clusterId:'c1',clusterName:'HV-TEST',severity:'warning',category:'operations',resource:sample.vms[0].name,title:'Stale VM checkpoint',message:'Old checkpoint'},
  ...(kind==='cluster'?[{id:'a2',clusterId:'c1',clusterName:'HV-TEST',severity:'warning',category:'storage',resource:sample.csvs[0].name,title:'CSV capacity warning',message:'CSV is filling'}]:[])
].map(alert=>({...alert,targetType:kind,active:true,lastSeenAt:new Date().toISOString()}));
async function renderSample(sample,{kind='cluster',alerts=[],selected=true}={}){
  const previous={snapshot:cluster.snapshot,targetType:cluster.targetType,poll:cluster.lastSuccessfulPollAt};
  Object.assign(cluster,{snapshot:readable(sample),targetType:kind,lastSuccessfulPollAt:new Date().toISOString()});
  try{return(await renderCase({role:'Operator',selected,alerts})).initialHtml;}
  finally{Object.assign(cluster,{snapshot:previous.snapshot,targetType:previous.targetType,lastSuccessfulPollAt:previous.poll});}
}
// Every field of a sample once, list items under one name: "vms[].checkpointCount".
function fieldsOf(value,path=''){
  if(Array.isArray(value))return[...new Set(value.flatMap(item=>fieldsOf(item,path+'[]')))];
  if(value&&typeof value==='object')return Object.entries(value).flatMap(([key,child])=>fieldsOf(child,path?path+'.'+key:key));
  return[path];
}
function setField(value,path,text){
  const parts=path.replaceAll('[]','.*').split('.').filter(Boolean),last=parts.pop();
  let targets=[value];
  for(const part of parts)targets=targets.flatMap(item=>part==='*'?item:[item[part]]);
  for(const target of targets){if(last==='*')target.fill(text);else target[last]=text;}
  return value;
}

test('no field of a stored sample or alert can add markup to the dashboard',async()=>{
  const found=[],notShown=[];
  for(const kind of ['cluster','standalone']){
    const sample=telemetry()[kind],alerts=alertsFor(sample,kind);
    const check=async(name,changed,changedAlerts,selected)=>{
      const html=await renderSample(changed,{kind,alerts:changedAlerts,selected});
      const place=kind+(selected?'':' overview')+': '+name;
      if(!html.includes(selected?'class="cluster-title"':'class="cluster-list"'))notShown.push(place);
      if(html.includes('<i data-host-markup'))found.push(place);
    };
    for(const field of fieldsOf(sample))for(const selected of [true,false])
      await check(field,setField(structuredClone(sample),field,hostText),alerts,selected);
    for(const field of fieldsOf(alerts))for(const selected of [true,false])
      if(!field.endsWith('.clusterId'))await check('alerts'+field,sample,setField(structuredClone(alerts),field,hostText),selected);
  }
  // HyperWatch calculates these percentages itself. With text there it shows no page at all, so no markup either.
  assert.deepEqual(notShown,['capacity.currentMemoryHeadroomPercent','capacity.currentCpuHeadroomPercent',
    'capacity.scenarios[].memoryHeadroomPercent','capacity.scenarios[].cpuHeadroomPercent','placement.hosts[].modeledMemoryUtilizationPercent',
    'placement.modeledMemoryUtilizationSpreadPercent','placement.cpuUtilizationSpreadPercent'].map(field=>'cluster: '+field));
  assert.deepEqual(found,[]);
});

test('counts keep their display, zero stays zero, and anything else is unknown',async()=>{
  const cells=(html,name)=>[...(html.match(new RegExp('<tr><td><strong>'+name+'</strong>[\\s\\S]*?</tr>'))?.[0]||'').matchAll(/<td[^>]*>([\s\S]*?)<\/td>/g)].map(match=>match[1]);
  const shown=[[7,'7'],[0,'0'],[null,'—'],[undefined,'—'],[hostText,'—'],['7','—'],[-1,'—'],[1.5,'—'],[true,'—'],[{},'—'],[[3],'—']];
  for(const [value,text] of shown){
    const {cluster:full,standalone}=telemetry(),label=JSON.stringify(value)??'missing';
    for(const [sample,kind,column] of [[full,'cluster',6],[standalone,'standalone',4]]){
      Object.assign(sample.nodes[0],{name:'COUNT-HOST',logicalProcessorCount:value,vmCount:value});
      Object.assign(sample.vms[0],{name:'COUNT-VM',checkpointCount:value});
      if(kind==='cluster'){
        Object.assign(sample.cau.lastRun,{nodesSucceeded:value,nodesFailed:value,nodesTotal:6});
        Object.assign(sample.placement,{runningVmCount:value,vmCountSpread:value});
        sample.placement.hosts[0]={...sample.placement.hosts[0],name:'PLACED-HOST',runningVmCount:value};
        sample.capacity.survivableNodeFailures=value;
        sample.capacity.scenarios[0].failures=value;
      }
      const html=await renderSample(sample,{kind});
      assert.equal(cells(html,'COUNT-HOST')[3],text,kind+' processors '+label);
      assert.equal(cells(html,'COUNT-HOST')[5],text,kind+' VMs '+label);
      assert.equal(cells(html,'COUNT-VM')[column],text,kind+' checkpoints '+label);
      if(kind!=='cluster')continue;
      assert.equal(cells(html,'PLACED-HOST')[1],text,'placed VMs '+label);
      assert.ok(html.includes('<span>Running VMs</span><strong>'+text+'</strong>'),'running VMs '+label);
      assert.ok(html.includes('<span>VM-count spread</span><strong>'+text+'</strong>'),'spread '+label);
      assert.ok(html.includes('<span>Nodes succeeded</span><strong>'+text+'/6</strong><small>'+(value?text:'0')+' failed</small>'),'update run '+label);
      assert.ok(html.includes('N+'+text+'<span>Memory'),'failure capacity '+label);
      assert.ok(html.includes('<span>Lose '+text+' host'),'scenario '+label);
    }
  }
});

test('alerts keep their two colors, and any other severity is shown as a warning',async()=>{
  const {cluster:sample}=telemetry();
  for(const [severity,tone] of [['critical','critical'],['warning','warning'],['critical modal-backdrop','warning'],[hostText,'warning'],[null,'warning']]){
    const html=await renderSample(sample,{alerts:alertsFor(sample,'cluster').map(alert=>({...alert,severity}))});
    assert.equal(html.split('<div class="alert-icon '+tone+'">').length-1,2,String(severity));
    assert.ok(html.includes('<div class="csv-card '+tone+'"><div><strong>'+sample.csvs[0].name+'<'),String(severity));
  }
});
