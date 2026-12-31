// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// The dialog handlers and policy code are real; the DOM and the API are fixtures.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {bindRemoteAccessActions} from '../public/remote-access-ui.js';
import {openHistoryModal} from '../public/history-ui.js';
import {normalizeRdpOverride,normalizeRemoteAccessPolicy,resolveRdpReadiness} from '../src/remote-access.mjs';
import {alertFamilySchemaForClient,defaultThresholdPolicy,normalizeThresholdPolicy,thresholdSchemaForClient} from '../src/thresholds.mjs';

const app=fs.readFileSync(new URL('../public/app.js',import.meta.url),'utf8');
const between=(start,end)=>app.slice(app.indexOf(start),app.indexOf(end,app.indexOf(start)));
const source=app.slice(app.indexOf('const accessRoleCopy ='),app.indexOf('globalThis.addEventListener',app.indexOf('const accessRoleCopy =')));
const accessModal=vm.runInContext(source+'\naccessModal',vm.createContext({esc:String,confirm:()=>true,isStaleUiError:()=>false}));

for(const method of ['POST','DELETE'])for(const failing of ['none','audit','members'])test(`${method} membership result survives a failed refresh of: ${failing}`,async()=>{
  const sid='S-1-5-21-1',principal='TEST\\reader',action={dataset:{role:'Reader',sid}},message={};
  let present=method==='DELETE',saved=false,modal='';
  await accessModal({
    query:selector=>selector==='#a-msg'?message:selector==='#a-add-reader'?{value:principal}:{classList:{add(){}}},
    queryAll:selector=>selector===(method==='POST'?'.access-add':'.access-remove')?[action]:[],
    showModal:(_,html)=>{modal=html;message.innerHTML='';},
    async api(route,init){
      if(init){saved=true;present=method==='POST';return {changed:true,principal};}
      if(route==='/api/settings/access'){
        if(saved&&failing==='members')throw new Error('Members unavailable');
        return {groups:[{role:'Reader',members:present?[{sid,account:principal,resolved:true}]:[]}]};
      }
      if(saved&&failing==='audit')throw new Error('Audit unavailable');
      return {events:[]};
    }
  });
  await action.onclick({currentTarget:action});
  assert.match(message.innerHTML,/test-ok.*(was added|was removed)/);
  assert.equal(/out of date/.test(message.innerHTML),failing==='members');
  if(failing!=='members')assert.equal(modal.includes(principal),present);
  assert.equal(modal.includes('Audit unavailable'),failing==='audit');
});

const fakeDom=()=>{
  const nodes=new Map();
  return selector=>{
    if(!nodes.has(selector))nodes.set(selector,{isConnected:true,disabled:false,dataset:{},addEventListener(event,handler){this[event]=handler;}});
    return nodes.get(selector);
  };
};
async function withDocument(document,work){
  const previous=globalThis.document;globalThis.document=document;
  try{return await work();}finally{globalThis.document=previous;}
}

for(const ttl of [10,45,30])test(`saving another setting keeps a ${ttl} second launch lifetime and repaints the policy`,async()=>{
  const node=fakeDom(),body={},settings={localGatewayRuntimeAvailable:true,gateway:{message:'Ready'},
    policy:normalizeRemoteAccessPolicy({enabled:true,gatewayMode:'local-wsl',allowOperator:false,tokenTtlSeconds:ttl})};
  const query=selector=>['#ra-use-setup-selection','[data-ra-setup-selection]'].includes(selector)?null
    :selector==='#modal .modal'?{querySelector:()=>body,classList:{add(){}}}:node(selector);
  let open,saved;
  const operation={query,queryAll:()=>[],showModal(){},load:async()=>{},async api(url,init){
    if(url.startsWith('/api/remote-access/sessions'))return {sessions:[]};
    if(init?.method!=='PUT')return settings;
    saved=normalizeRemoteAccessPolicy(JSON.parse(init.body).policy);
    return {...settings,policy:saved};
  }};
  await withDocument({querySelectorAll:()=>[],querySelector:()=>({addEventListener:(_,handler)=>{open=handler;}})},async()=>{
    bindRemoteAccessActions({state:{},esc:String,openDialogSafely:(_,handler)=>handler(operation)});
    node('#ra-gateway-mode').value='local-wsl';node('#ra-enabled').checked=true;
    await open();
    const options=[...body.innerHTML.split('id="ra-ttl">')[1].split('</select>')[0].matchAll(/<option value="(\d+)" (selected)?>/g)];
    assert.deepEqual(options.filter(option=>option[2]).map(option=>Number(option[1])),[ttl]);
    node('#ra-ttl').value=String(ttl);node('#ra-operator').checked=true;
    await node('#ra-save').onclick({currentTarget:node('#ra-save')});
  });
  assert.equal(saved.tokenTtlSeconds,ttl);assert.equal(saved.allowOperator,true);
  assert.equal(node('[data-ra-operator-access]').textContent,'Allowed');
  assert.equal(node('[data-ra-gateway-url]').textContent,'Private managed gateway');
});

test('approving a certificate shows its target, and a blank Approve target never clears it',async()=>{
  const node=fakeDom(),address='192.0.2.4',presented={target:address,fingerprint:'sha256:'+Array(32).fill('ab').join(':')};
  const guest={id:'vm',name:'Example',state:'Running',ipAddresses:[address]},state={},writes=[];
  let override='',certificate=null;
  const readiness=()=>resolveRdpReadiness(guest,{policy:{enabled:true,gatewayMode:'local-wsl'},override,certificate});
  const load=async()=>{state.clusters=[{id:'c',snapshot:{vms:[{...guest,rdp:{...readiness(),preferredTarget:override,approvedCertificate:certificate}}]}}];};
  await load();
  const operation={query:node,queryAll:()=>[],load,showModal(){},async api(path,init){
    const body=JSON.parse(init.body);
    if(init.method==='POST')return {certificate:presented};
    writes.push(body);
    if(path.endsWith('/certificate')){
      certificate=body.fingerprint?{...presented,approvedBy:'Admin'}:null;if(certificate)override||=address;
      return {approvedCertificate:certificate,rdp:readiness()};
    }
    override=normalizeRdpOverride(body.preferredTarget);if(!override)certificate=null;
    return {preferredTarget:override,rdp:readiness()};
  }};
  const button=node('[data-rdp-target]');button.dataset={clusterId:'c',vmId:'vm'};
  await withDocument({querySelector:()=>null,querySelectorAll:selector=>selector==='[data-rdp-target]'?[button]:[]},async()=>{
    bindRemoteAccessActions({state,esc:value=>String(value??''),openDialogSafely:(_,handler)=>handler(operation)});
    button.click();
    await node('#rdp-certificate-read').onclick();await node('#rdp-certificate-approve').onclick();
    assert.equal(readiness().state,'ready');
    assert.equal(node('[data-rdp-saved-target]').textContent,address);
    assert.equal(node('[data-rdp-saved-source]').textContent,'Admin-approved target');
    assert.equal(node('#rdp-preferred-target').value,address);
    // An approval for the first target survives a change of target, so it stays
    // visible and removable, and applies again when the target is changed back.
    for(const [target,state] of [['192.0.2.9','unapproved'],[address,'ready']]){
      node('#rdp-preferred-target').value=target;await node('#rdp-target-save').onclick();
      assert.equal(readiness().state==='ready',state==='ready');
      assert.match(node('[data-rdp-approved-fingerprint]').textContent,/for 192\.0\.2\.4/);
      assert.equal(/does not cover 192\.0\.2\.9/.test(node('[data-rdp-approved-fingerprint]').textContent),state!=='ready');
      assert.equal(node('#rdp-certificate-clear').disabled,false);
    }
    writes.splice(1);
    node('#rdp-preferred-target').value='  ';
    await node('#rdp-target-save').onclick();
    assert.equal(writes.length,1,'a blank approval must not reach the server');
    assert.match(node('#rdp-target-message').innerHTML,/class="error"/);
    assert.equal(readiness().state,'ready');
    await node('#rdp-target-clear').onclick();
    assert.deepEqual(writes.at(-1),{preferredTarget:''});assert.equal(certificate,null);
    assert.equal(node('[data-rdp-saved-target]').textContent,'None');
    assert.equal(node('#rdp-certificate-clear').disabled,true);
    assert.doesNotMatch(node('#rdp-certificate-message').innerHTML,/Ready for launch/);
  });
});

for(const action of ['#t-save','#t-reset'])test(`${action==='#t-save'?'saving':'resetting'} one environment keeps what another Admin saved meanwhile`,async()=>{
  const thresholdsModal=vm.runInContext(between('function policyResourceOptions','async function smtpModal')+'\nthresholdsModal',vm.createContext({
    esc:String,structuredClone,isStaleUiError:()=>false,window:{confirm:()=>true},openDialogSafely:async()=>{},
    state:{clusters:[{id:'c1',name:'First',targetType:'cluster'}],monitoringCapabilities:['cluster']}
  }));
  const key='csvCapacityWarningPercent';
  let policy=normalizeThresholdPolicy({...defaultThresholdPolicy(),clusters:{c1:{[key]:70}}});
  const node=fakeDom(),input={value:'65',disabled:false,dataset:{thresholdKey:key}};
  await thresholdsModal('c1',null,'',{
    query:selector=>selector==='#modal .modal'?{classList:{add(){}}}:node(selector),
    queryAll:selector=>selector==='[data-threshold-key]'?[input]:[],showModal(){},load:async()=>{},
    async api(url,init){
      if(init?.method==='PUT')policy=normalizeThresholdPolicy(JSON.parse(init.body).policy);
      return {policy:structuredClone(policy),schema:thresholdSchemaForClient(),familySchema:alertFamilySchemaForClient()};
    }
  });
  policy=normalizeThresholdPolicy({...policy,global:{...policy.global,[key]:77},clusters:{...policy.clusters,c2:{[key]:60}}});
  const button=node(action);await button.onclick({currentTarget:button});
  assert.equal(policy.global[key],77);assert.deepEqual(policy.clusters.c2,{[key]:60});
  assert.deepEqual(policy.clusters.c1,action==='#t-save'?{[key]:65}:undefined);
});

test('the email dialog shows the time of the next delivery attempt',async()=>{
  const smtpModal=vm.runInContext(between('async function smtpModal','const accessRoleCopy =')+'\nsmtpModal',vm.createContext({
    esc:String,ago:value=>'ago '+value,when:value=>'at '+value,passwordInput:()=>'',wirePasswordToggles(){},state:{}
  }));
  const node=fakeDom(),next='2026-12-23T15:05:00.000Z';let html='';
  const smtp={port:25,auth:'none',deliveryStatus:{lastError:'421 try later',pending:2,nextRetryAt:next}};
  await smtpModal({query:selector=>selector==='#modal .modal'?{classList:{add(){}}}:node(selector),queryAll:()=>[],showModal:(_,body)=>{html=body;},
    api:async url=>url==='/api/settings/smtp'?smtp:{policy:{},schema:{}}});
  assert.ok(html.includes('421 try later · 2 queued · next try at '+next),html.slice(0,400));
});

test('the history dialog shows the category it filters by when nothing matches',async()=>{
  const body={},node=fakeDom(),asked=[];
  const root={classList:{add(){}},querySelector:selector=>selector==='[data-modal-body]'?body:node(selector),querySelectorAll:()=>[]};
  await withDocument({querySelector:()=>root},async()=>{
    await openHistoryModal({showModal(){},esc:String,when:String,state:{clusters:[{id:'c1',name:'First'}],user:{}},async api(url){
      if(!url.startsWith('/api/alerts/history'))return {sampledPoints:0};
      asked.push(new URL(url,'http://fixture').searchParams.get('category'));
      return {alerts:asked.length===1?[{fingerprint:'f',category:'storage',state:'active'},{fingerprint:'g',category:'compute',state:'active'}]:[]};
    }});
    const options=()=>[...body.innerHTML.split('id="history-category">')[1].split('</select>')[0].matchAll(/value="([^"]*)"/g)].map(match=>match[1]);
    assert.deepEqual(options(),['','compute','storage']);
    for(const [id,value] of [['state',''],['severity',''],['category','storage'],['resource',''],['search','']])node('#history-'+id).value=value;
    node('[data-history-filter]').onclick();await new Promise(setImmediate);
    assert.deepEqual(asked,['','storage']);assert.match(body.innerHTML,/No alerts match these filters/);
    assert.deepEqual(options(),['','storage']);assert.equal(node('#history-category').value,'storage');
  });
});
