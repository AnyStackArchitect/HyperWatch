// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {verifyOperatorActionLifetimes} from './action-lifetime-cases.mjs';
import {verifyAuthRefreshIsolation} from './auth-refresh-case.mjs';
import {verifyDashboardRefresh} from './dashboard-refresh-case.mjs';
import {verifyPasswordVisuals} from './password-visual-case.mjs';
import {verifyConnectionForm} from './connection-form-case.mjs';
import {verifyAppearance} from './appearance-case.mjs';
import {verifyManagedRdpViewer} from './managed-rdp-viewer-case.mjs';
import {verifyManagedPublication} from './managed-publication-case.mjs';
import {verifyBackupFeedback} from './backup-feedback-case.mjs';
import {verifyRdpTarget} from './rdp-target-case.mjs';
import {verifyGatewayModes} from './gateway-case.mjs';
import {verifyRemediation,seedRemediation} from './remediation-case.mjs';
// Actual HyperWatch server, modules, stylesheet and browser event dispatch.
// Hyper-V and reverse-proxy identity are explicit fixtures, not domain proof.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import {spawn,spawnSync} from 'node:child_process';
import {readDevToolsActivePort} from './devtools-port.mjs';
import {resolveSourceProvenance} from './source-provenance.mjs';
const arg=name=>process.argv[process.argv.indexOf(name)+1];
const root=process.argv.includes('--root')?path.resolve(arg('--root')):process.cwd();
const output=process.argv.includes('--output')?path.resolve(arg('--output')):path.join(os.tmpdir(),'hyperwatch-browser-'+Date.now());
fs.mkdirSync(output,{recursive:true});
const temp=fs.mkdtempSync(path.join(os.tmpdir(),'hw-browser-'));
const candidates=process.platform==='win32'?[
 path.join(process.env['ProgramFiles(x86)']||'C:\\Program Files (x86)','Microsoft','Edge','Application','msedge.exe'),
 path.join(process.env.ProgramFiles||'C:\\Program Files','Google','Chrome','Application','chrome.exe')
]:['/usr/bin/chromium'];
const browserPath=process.env.HYPERWATCH_TEST_BROWSER||candidates.find(file=>fs.existsSync(file));
const report={kind:'actual-browser/mock-Hyper-V/test-proxy-identity',platform:process.platform,node:process.version,accessHelperTimeoutMs:5000,cases:[],verdict:'BLOCKED'};
try{Object.assign(report,resolveSourceProvenance(root));}
catch(error){
 report.provenance=error.provenance;report.error=String(error.stack||error);
 fs.writeFileSync(path.join(output,'results.json'),JSON.stringify(report,null,2));
 console.error(report.error);fs.rmSync(temp,{recursive:true,force:true});process.exit(2);
}
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function until(fn,label,timeout=15000){const end=Date.now()+timeout;while(Date.now()<end){const value=await fn();if(value)return value;await sleep(40);}throw new Error('Timed out: '+label);}
const assert=(value,message)=>{if(!value)throw new Error(message);};
let app,browser,socket,cdp,session,splashServer,publicationServer;let appLog='',browserLog='',pageErrors=[];const splashRequests=[];
const bind=net.createServer();await new Promise(resolve=>bind.listen(0,'127.0.0.1',resolve));const port=bind.address().port;await new Promise(resolve=>bind.close(resolve));
const base='http://127.0.0.1:'+port;
const splashListener=net.createServer();await new Promise(resolve=>splashListener.listen(0,'127.0.0.1',resolve));const splashPort=splashListener.address().port;await new Promise(resolve=>splashListener.close(resolve));
const splashBase='http://127.0.0.1:'+splashPort;
const headers=role=>({'x-hyperwatch-proxy-secret':'review-proxy-key-0123456789abcdef0123456789','x-hyperwatch-user':'TEST\\browser','x-hyperwatch-groups':'HyperWatch '+role+'s'});
const holds=new Map();
try{
 if(!browserPath)throw new Error('BLOCKED: no supported browser executable is available.');
 seedRemediation(root,path.join(temp,'data'));
 // This browser fixture has no native access-group helper. Use its supported
 // five-second timeout so response interception stays within the unchanged
 // UI assertion deadline. Real native identity/authorization has its own gate.
 app=spawn(process.execPath,['src/bootstrap.mjs'],{cwd:root,env:{...process.env,PORT:String(port),HYPERWATCH_DATA_DIR:path.join(temp,'data'),HYPERWATCH_COLLECTOR_MODE:'mock',HYPERWATCH_SEED_DEMO:'true',HYPERWATCH_MONITORING_CAPABILITIES:'cluster,standalone',HYPERWATCH_AUTH_MODE:'windows-proxy',HYPERWATCH_GROUP_SOURCE:'proxy',HYPERWATCH_AUTH_TEST_MODE:'true',HYPERWATCH_LEGACY_AUTH_TEST_MODE:'true',HYPERWATCH_PROXY_SECRET:headers('Admin')['x-hyperwatch-proxy-secret'],HYPERWATCH_AD_ADMIN_GROUPS:'HyperWatch Admins',HYPERWATCH_AD_OPERATOR_GROUPS:'HyperWatch Operators',HYPERWATCH_AD_READER_GROUPS:'HyperWatch Readers',HYPERWATCH_ACCESS_HELPER_TIMEOUT_MS:'5000',HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE:'true',HYPERWATCH_COLLECTION_IDENTITY_TEST_ACCOUNT:'TEST\\collector',NODE_ENV:'test'},stdio:['ignore','pipe','pipe']});
 app.stdout.on('data',data=>appLog+=data);app.stderr.on('data',data=>appLog+=data);
 await until(async()=>{if(app.exitCode!=null)throw new Error('Actual application exited: '+app.exitCode);try{return(await fetch(base+'/api/health',{headers:headers('Admin')})).ok;}catch{return false;}},'application readiness');
 const profile=path.join(temp,'browser');fs.mkdirSync(profile);
 browser=spawn(browserPath,['--headless=new','--disable-extensions','--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--no-first-run','--no-default-browser-check','--user-data-dir='+profile,...(process.platform==='win32'?[]:['--no-sandbox','--disable-dev-shm-usage']),'about:blank'],{stdio:['ignore','pipe','pipe']});
 browser.stderr.on('data',data=>browserLog+=data);browser.stdout.on('data',data=>browserLog+=data);
 const active=path.join(profile,'DevToolsActivePort');
 const lines=await until(()=>{if(browser.exitCode!=null)throw new Error('BLOCKED: browser exited before automation started.');return readDevToolsActivePort(fs,active);},'browser automation endpoint',30000);
 socket=new WebSocket('ws://127.0.0.1:'+lines[0]+lines[1]);await new Promise((resolve,reject)=>{socket.addEventListener('open',resolve,{once:true});socket.addEventListener('error',reject,{once:true});});
 let serial=0;const pending=new Map();
 const accessFixture={
  authentication:{mode:'windows-proxy',groupSource:'bridge-role',breakglass:false},
  groups:[
   {role:'Admin',name:'HyperWatch Administrators',sid:'admin-sid',members:[{sid:'browser-user-sid',account:'TEST\\browser',resolved:true,objectClass:'User',principalSource:'ActiveDirectory'}]},
   {role:'Operator',name:'HyperWatch Operators',sid:'operator-sid',members:[]},
   {role:'Reader',name:'HyperWatch Readers',sid:'reader-sid',members:[]}
  ],
  bootstrapPrincipal:'TEST\\browser'
 };
 const fulfillJson=(requestId,status,body)=>cdp('Fetch.fulfillRequest',{
  requestId,responseCode:status,
  responseHeaders:[{name:'content-type',value:'application/json'}],
  body:Buffer.from(JSON.stringify(body)).toString('base64')
 });
 cdp=(method,params={},target=session)=>new Promise((resolve,reject)=>{
  const id=++serial,timer=setTimeout(()=>{pending.delete(id);reject(new Error('CDP timeout: '+method));},15000);
  pending.set(id,{resolve:value=>{clearTimeout(timer);resolve(value);},reject:error=>{clearTimeout(timer);reject(error);}});
  socket.send(JSON.stringify({id,method,params,...(target?{sessionId:target}:{})}));
 });
 socket.addEventListener('message',event=>{
  const message=JSON.parse(String(event.data));
  if(message.id){const request=pending.get(message.id);pending.delete(message.id);if(request){if(message.error)request.reject(new Error(message.error.message));else request.resolve(message.result);}return;}
  if(message.method==='Runtime.exceptionThrown'){
   const details=message.params.exceptionDetails;
   const source=details.url||details.stackTrace?.callFrames?.[0]?.url;
   pageErrors.push((details.exception?.description||details.text)+(source?' [source: '+source+']':''));
  }
  if(message.method==='Fetch.requestPaused'){
   const paused=message.params,key=paused.request.method+' '+new URL(paused.request.url).pathname,rule=holds.get(key);
   if(rule?.mode==='stale'){
    (async()=>{
      const response=await cdp('Fetch.getResponseBody',{requestId:paused.requestId});
      const rows=JSON.parse(response.base64Encoded?Buffer.from(response.body,'base64').toString('utf8'):response.body);
      for(const row of rows){row.lastSuccessfulPollAt=new Date(Date.now()-3600000).toISOString();row.lastPollAt=row.lastSuccessfulPollAt;}
      await cdp('Fetch.fulfillRequest',{requestId:paused.requestId,responseCode:200,responseHeaders:[{name:'content-type',value:'application/json'}],body:Buffer.from(JSON.stringify(rows)).toString('base64')});
    })().catch(error=>pageErrors.push(error.message));return;
   }
   if(rule){
    rule.ids.push(paused.requestId);rule.count++;
    if(key==='GET /api/settings/access')rule.fixture='access';
    if(rule.mode==='fail')fulfillJson(paused.requestId,500,{error:'deliberate fixture dependency failure'}).catch(error=>pageErrors.push(error.message));
   } else if(key==='GET /api/settings/access') {
    fulfillJson(paused.requestId,200,accessFixture).catch(error=>pageErrors.push(error.message));
   } else cdp('Fetch.continueRequest',{requestId:paused.requestId}).catch(()=>{});
  }
 });
 report.browser=(await cdp('Browser.getVersion',{},null)).product;
 const target=await cdp('Target.createTarget',{url:'about:blank'},null);
 session=(await cdp('Target.attachToTarget',{targetId:target.targetId,flatten:true},null)).sessionId;
 await cdp('Page.enable');await cdp('Runtime.enable');await cdp('Network.enable');await cdp('Network.setCacheDisabled',{cacheDisabled:true});
 await cdp('Page.addScriptToEvaluateOnNewDocument',{source:"window.__hwRejections=[];window.addEventListener('unhandledrejection',e=>window.__hwRejections.push(String(e.reason)));const si=window.setInterval;window.setInterval=(fn,ms,...args)=>{if(ms===15000)window.__hwPoll=fn;return si(fn,ms,...args)};"});
 await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'}]});
 const evaluate=async expression=>{const result=await cdp('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true});if(result.exceptionDetails)throw new Error(result.exceptionDetails.exception?.description||result.exceptionDetails.text);return result.result.value;};
 const wait=async expression=>until(()=>evaluate(expression),expression);
 const click=async selector=>{
  const box=await evaluate(`(()=>{const node=document.querySelector(${JSON.stringify(selector)});if(!node)throw Error('Missing control');node.scrollIntoView({block:'center'});const r=node.getBoundingClientRect();return{x:r.x+r.width/2,y:r.y+r.height/2}})()`);
  await cdp('Input.dispatchMouseEvent',{type:'mousePressed',button:'left',clickCount:1,...box});
  await cdp('Input.dispatchMouseEvent',{type:'mouseReleased',button:'left',clickCount:1,...box});
 };
 const release=async rule=>{
  for(const requestId of rule.ids){
   if(rule.fixture==='access')await fulfillJson(requestId,200,accessFixture).catch(()=>{});
   else await cdp('Fetch.continueRequest',{requestId}).catch(()=>{});
  }
  rule.ids=[];delete rule.fixture;
 };
 const reset=async(width=1440,height=1000)=>{
  for(const rule of holds.values())await release(rule);holds.clear();pageErrors=[];
  await cdp('Network.setExtraHTTPHeaders',{headers:headers('Admin')});
  await cdp('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false});
  const navigation=await cdp('Page.navigate',{url:base});
  if(navigation.errorText?.includes('BLOCKED_BY_ADMINISTRATOR'))throw new Error('BLOCKED: browser administrator URL policy prohibits the local test application.');
  if(navigation.errorText)throw new Error(navigation.errorText);
  await wait("document.querySelector('h1')?.textContent==='Dashboard'");
 };
 splashServer=http.createServer((req,res)=>{
  const pathname=new URL(req.url||'/',splashBase).pathname;
   splashRequests.push(pathname);
  const allowed=new Map([
   ['/',path.join(root,'iis','public','index.html')],
   ['/signin.css',path.join(root,'iis','public','signin.css')],
   ['/assets/appearance.js',path.join(root,'public','assets','appearance.js')],
   ['/assets/hyperwatch-mark.svg',path.join(root,'public','assets','hyperwatch-mark.svg')],
   ['/assets/hyperwatch-lockup.svg',path.join(root,'public','assets','hyperwatch-lockup.svg')],
   ['/assets/hyperwatch-mark-64.png',path.join(root,'public','assets','hyperwatch-mark-64.png')],
   ['/assets/hyperwatch-splash-background.svg',path.join(root,'public','assets','hyperwatch-splash-background.svg')],
   ['/access-denied.html',path.join(root,'iis','public','access-denied.html')],
   ['/authentication-unavailable.html',path.join(root,'iis','public','authentication-unavailable.html')]
  ]);
  const file=allowed.get(pathname);
  if(!file){res.writeHead(404,{'content-type':'text/plain','x-content-type-options':'nosniff'});return res.end('Not Found');}
  const type=pathname.endsWith('.js')?'text/javascript; charset=utf-8':pathname.endsWith('.css')?'text/css; charset=utf-8':pathname.endsWith('.svg')?'image/svg+xml':pathname.endsWith('.png')?'image/png':'text/html; charset=utf-8';
  res.writeHead(200,{'content-type':type,'content-security-policy':"default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'",'x-frame-options':'DENY','x-content-type-options':'nosniff','referrer-policy':'no-referrer'});
  fs.createReadStream(file).pipe(res);
 });
 await new Promise(resolve=>splashServer.listen(splashPort,'127.0.0.1',resolve));
 const caseRun=async(name,fn)=>{
  try{
   await fn();await sleep(100);
   const rejections=await evaluate('window.__hwRejections||[]');
   assert(!pageErrors.length&&!rejections.length,'Browser exceptions: '+JSON.stringify([...pageErrors,...rejections]));
   report.cases.push({name,status:'PASS'});
  }catch(error){
   const blocked=String(error.message).startsWith('BLOCKED:');
   report.cases.push({name,status:blocked?'BLOCKED':'FAIL',error:error.message});
   try{
    const file='failure-'+String(report.cases.length).padStart(2,'0');
    fs.writeFileSync(path.join(output,file+'.png'),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'));
    fs.writeFileSync(path.join(output,file+'.json'),JSON.stringify(await evaluate("({title:document.title,modalTitle:document.querySelector('#modal-title')?.textContent,connectionsFormLoaded:!!document.querySelector('#ci-kind'),focusedTag:document.activeElement?.tagName})"),null,2));
   }catch{}
   if(blocked)throw error;
  }
 };
 await caseRun('Step 1 branded splash is keyboard-usable and contained on desktop and mobile',async()=>{
  await cdp('Network.setExtraHTTPHeaders',{headers:{}});
  for(const [width,height] of [[1440,900],[390,844]]){
    splashRequests.length=0;
   await cdp('Emulation.setDeviceMetricsOverride',{width,height,deviceScaleFactor:1,mobile:false});
   const navigation=await cdp('Page.navigate',{url:splashBase});
   if(navigation.errorText)throw new Error(navigation.errorText);
   await wait("document.querySelector('#sign-in-title')?.textContent==='Sign in'");
    await until(()=>splashRequests.includes('/assets/hyperwatch-splash-background.svg'),'splash background asset request');
    assert((await evaluate("getComputedStyle(document.body).backgroundImage")).includes('hyperwatch-splash-background.svg'),'Splash background CSS is not applied');
   assert(await evaluate("document.querySelector('.auth-copy')?.textContent==='Use your Windows account to continue.'"),'Splash copy drifted');
   assert(await evaluate("!document.querySelector('.identity-example') && !document.body.textContent.includes('DOMAIN')"),'Sign-in splash still shows a domain example');
   assert(await evaluate("document.querySelector('.primary-action')?.getAttribute('href')==='/app/'"),'Sign in does not cross to protected /app/');
   const size=await evaluate('({client:document.documentElement.clientWidth,scroll:document.documentElement.scrollWidth})');
   assert(size.scroll<=size.client+1,'Splash overflows viewport: '+JSON.stringify(size));
   await evaluate("document.body.focus();document.querySelector('.primary-action').blur()");
   await cdp('Input.dispatchKeyEvent',{type:'keyDown',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});
   await cdp('Input.dispatchKeyEvent',{type:'keyUp',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});
   assert(await evaluate("document.activeElement?.classList.contains('primary-action')"),'Keyboard focus did not reach Sign in');
   assert(await evaluate("getComputedStyle(document.activeElement).outlineStyle!=='none'"),'Sign in lacks visible focus');
  }
  fs.writeFileSync(path.join(output,'step1-splash-mobile.png'),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'));
 });
 await caseRun('Step 1 branded auth error states render without protected application data',async()=>{
  await cdp('Network.setExtraHTTPHeaders',{headers:{}});
  for(const item of [
   {url:splashBase+'/access-denied.html',heading:'Access denied'},
   {url:splashBase+'/authentication-unavailable.html',heading:'Authentication unavailable'}
  ]){
   await cdp('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:false});
   const navigation=await cdp('Page.navigate',{url:item.url});
   if(navigation.errorText)throw new Error(navigation.errorText);
   await wait("document.querySelector('#state-title')?.textContent==="+JSON.stringify(item.heading));
   assert(await evaluate("[...document.scripts].every(script=>new URL(script.src).pathname==='/assets/appearance.js')&&!document.body.textContent.includes('HV-DR-01')&&!document.querySelector('#app')"),item.heading+' loaded protected application content');
   const size=await evaluate('({client:document.documentElement.clientWidth,scroll:document.documentElement.scrollWidth})');
   assert(size.scroll<=size.client+1,item.heading+' overflows the mobile viewport');
  }
 });
 await caseRun('Step 1 Back/Forward after authorization loss cannot resurrect estate data',async()=>{
  await reset();
  assert(await evaluate("document.body.textContent.includes('HV-DR-01')"),'Authorized estate fixture was not rendered');
  await cdp('Page.navigate',{url:splashBase});
  await wait("document.querySelector('#sign-in-title')?.textContent==='Sign in'");
  const outsider={...headers('Reader'),'x-hyperwatch-groups':'Unmapped Group'};
  await cdp('Network.setExtraHTTPHeaders',{headers:outsider});
  await evaluate('history.back()');
  await until(async()=>{
   const url=await evaluate('location.href');
   return url.startsWith(base);
  },'return to protected application');
  await until(async()=>await evaluate("!!document.body && !document.body.textContent.includes('HV-DR-01')"),'protected estate removal after history return');
  assert(await evaluate("!document.body.textContent.includes('HV-DR-01')"),'Back/Forward restored stale protected estate data');
 });
 await caseRun('SMTP preview clears a replacement password and Save requires re-entry',async()=>{
  const put=body=>fetch(base+'/api/settings/smtp',{method:'PUT',headers:{...headers('Admin'),'content-type':'application/json'},body:JSON.stringify(body)});
  const smtpBefore=await (await fetch(base+'/api/settings/smtp',{headers:headers('Admin')})).json();
  assert(!smtpBefore.passwordConfigured,'Rotation case requires an unconfigured synthetic fixture');
  const configured=await put({enabled:false,host:'127.0.0.1',security:'tls',port:2465,auth:'login',username:'fixture',password:'fixture-initial'});
  assert(configured.ok,'Could not seed the synthetic saved credential');
  try {
   await reset();await click('[data-action="smtp"]');await wait("!!document.querySelector('#s-save')");
   await evaluate("document.querySelector('#s-pass').value='fixture-replacement'");
   await click('#s-preview-btn');await wait("!!document.querySelector('#email-preview-frame') && !document.querySelector('#s-pass').value");
   await evaluate("for(const mode of ['none','login']){const auth=document.querySelector('#s-auth');auth.value=mode;auth.dispatchEvent(new Event('change',{bubbles:true}));}");
   assert(await evaluate("document.querySelector('#s-pass').placeholder.includes('Re-enter')"),'The unsaved rotation disappeared after temporarily switching authentication');
   await click('#s-save');await wait("document.querySelector('#s-msg')?.textContent.includes('Re-enter the replacement')");
   await evaluate("document.querySelector('#s-pass').value='fixture-replacement'");
   const saving={mode:'wait',ids:[],count:0};
   holds.set('PUT /api/settings/smtp',saving);
   await click('#s-save');await until(()=>saving.ids.length,'held SMTP save response');
   assert(await evaluate("['#s-preview-btn','#s-connection','#s-test','#s-save','#s-auth','#s-pass'].every(id=>document.querySelector(id).disabled)"),'A second SMTP operation could start before the first response');
   await release(saving);holds.delete('PUT /api/settings/smtp');
   await wait("document.querySelector('#s-msg')?.textContent.includes('settings saved')");
   const failure={mode:'fail',ids:[],count:0};holds.set('POST /api/settings/smtp/preview',failure);
   await evaluate("document.querySelector('#s-pass').value='fixture-unsaved'");
   await click('#s-preview-btn');await wait("!!document.querySelector('#s-msg .error') && !document.querySelector('#s-pass').value");
   await click('#s-save');await wait("document.querySelector('#s-msg')?.textContent.includes('Re-enter the replacement')");
   await click('[data-close]');await click('[data-action="smtp"]');await wait("!!document.querySelector('#s-save')");
   await click('#s-save');await wait("document.querySelector('#s-msg')?.textContent.includes('settings saved')");
  } finally {holds.clear();assert((await put(smtpBefore)).ok,'Could not restore the synthetic SMTP fixture');}
 });
 await caseRun('History distinguishes unverified critical telemetry from an observed critical alert',async()=>{
  await reset();
  const rule={mode:'wait',ids:[],count:0};holds.set('GET /api/alerts/history',rule);
  await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/alerts/history*',requestStage:'Response'}]});
  try{
   await click('[data-action="history"]');await until(()=>rule.ids.length,'history alert read');
   const row={active:true,state:'active',severity:'critical',category:'compute',resource:'Example target',clusterName:'Fixture',lastSeenAt:new Date().toISOString(),message:'Retained measurement'};
   const requestId=rule.ids.shift();
   await fulfillJson(requestId,200,{alerts:['observed','unverified'].map(flag=>({...row,fingerprint:flag,title:flag,observationState:flag}))});
   await wait("document.querySelectorAll('.history-alert-row').length===2");
   const rows=await evaluate("Array.from(document.querySelectorAll('.history-alert-row'),row=>row.textContent)");
   assert(!rows[0].includes('recovery not confirmed') && rows[1].includes('Unverified: recovery not confirmed'),'History lost observation state');
   assert(rows.every(row=>row.includes('Active') && row.includes('critical')),'Observation state replaced severity or lifecycle');
  }finally{await release(rule);holds.clear();await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'}]});}
 });
 await caseRun('HW-01 delayed save releases its stable button and prevents double submission',async()=>{
  await reset();await click('[data-action="smtp"]');await wait("!!document.querySelector('#s-save')");
  const rule={mode:'wait',ids:[],count:0};holds.set('PUT /api/settings/smtp',rule);
  await click('#s-save');await until(()=>rule.ids.length,'deferred save');assert(await evaluate("document.querySelector('#s-save').disabled"),'Save is not guarded');
  await click('#s-save');assert(rule.count===1,'Duplicate submission escaped guard');
  holds.delete('PUT /api/settings/smtp');await release(rule);await wait("document.querySelector('#s-save')?.disabled===false");
  assert(await evaluate("document.querySelector('#s-msg').textContent.includes('saved')"),'Save result not visible');
 });
 await caseRun('HW-01 closed save cannot overwrite a replacement dialog',async()=>{
  await reset();await click('[data-action="smtp"]');await wait("!!document.querySelector('#s-save')");
  const rule={mode:'wait',ids:[],count:0};holds.set('PUT /api/settings/smtp',rule);
  await click('#s-save');await until(()=>rule.ids.length,'pending save');await click('[data-close]');await click('[data-action="access"]');await wait("document.querySelector('#modal-title')?.textContent==='Access Control'");
  holds.delete('PUT /api/settings/smtp');await release(rule);await sleep(100);
  assert(await evaluate("document.querySelector('#modal-title').textContent==='Access Control'"),'Old callback replaced new dialog');
 });
 await caseRun('HW-03 late Admin response is discarded after downgrade',async()=>{
  await reset();const rule={mode:'wait',ids:[],count:0};holds.set('GET /api/settings/access',rule);await click('[data-action="access"]');await until(()=>rule.ids.length,'pending Admin read');
  await cdp('Network.setExtraHTTPHeaders',{headers:headers('Reader')});await evaluate('window.__hwPoll()');await wait("!document.querySelector('[data-action=access]')");
  holds.delete('GET /api/settings/access');await release(rule);await sleep(100);assert(await evaluate("!document.querySelector('.access-add[data-role=Admin]')"),'Privileged dialog returned after downgrade');
 });
 await caseRun('HW-03 auth restoration cannot revive an older pending privileged response',async()=>{
  await reset();const rule={mode:'wait',ids:[],count:0};holds.set('GET /api/settings/access',rule);
  await click('[data-action="access"]');await until(()=>rule.ids.length,'pending old authorization response');
  await cdp('Network.setExtraHTTPHeaders',{headers:headers('Reader')});await evaluate('window.__hwPoll()');await wait("!document.querySelector('[data-action=access]')");
  await cdp('Network.setExtraHTTPHeaders',{headers:headers('Admin')});await evaluate('window.__hwPoll()');await wait("!!document.querySelector('[data-action=access]')");
  holds.delete('GET /api/settings/access');await click('[data-action="smtp"]');await wait("!!document.querySelector('#s-save')");
  await release(rule);await sleep(120);assert(await evaluate("document.querySelector('#modal-title')?.textContent==='Email Alerting'&&!document.querySelector('.access-add[data-role=Admin]')"),'Old identity generation returned');
 });
 await caseRun('HW-03 closing a pending read cannot reopen its dialog after completion',async()=>{
  await reset();const rule={mode:'wait',ids:[],count:0};holds.set('GET /api/settings/access',rule);
  await click('[data-action="access"]');await until(()=>rule.ids.length,'pending closed read');await click('[data-close]');
  holds.delete('GET /api/settings/access');await release(rule);await sleep(120);
  assert(await evaluate("!document.querySelector('#modal')"),'Closed pending read reopened a dialog');
 });
 await caseRun('Initial dependency failure has a visible owned error state',async()=>{
  await reset();holds.set('GET /api/settings/access',{mode:'fail',ids:[],count:0});await click('[data-action="access"]');await wait("!!document.querySelector('.modal-load-error')");holds.clear();
 });
 for(const item of [
  {action:'smtp',button:'#s-save',method:'PUT',path:'/api/settings/smtp',message:'#s-msg'},
  {action:'smtp',button:'#s-connection',method:'POST',path:'/api/settings/smtp/connection-test',message:'#s-msg'},
  {action:'smtp',button:'#s-test',method:'POST',path:'/api/settings/smtp/test',message:'#s-msg'},
  {action:'smtp',button:'#s-preview-btn',method:'POST',path:'/api/settings/smtp/preview',message:'#s-msg'},
  {action:'access',button:'.access-add[data-role=Admin]',method:'POST',path:'/api/settings/access/members',message:'#a-msg',input:'#a-add-admin',value:'TEST\\browser-new'},
  {action:'thresholds',button:'#t-save',method:'PUT',path:'/api/settings/thresholds',message:'#t-msg'},
  {action:'remote-access',button:'#ra-save',method:'PUT',path:'/api/settings/remote-access',message:'#ra-message'}
 ])await caseRun('HW-01 rejected '+item.button+' restores the actual control',async()=>{
  await reset();await click('[data-action="'+item.action+'"]');await wait('!!document.querySelector('+JSON.stringify(item.button)+')');
  if(item.input){
   await evaluate('(()=>{const n=document.querySelector('+JSON.stringify(item.input)+');n.value='+JSON.stringify(item.value)+';n.dispatchEvent(new Event("input",{bubbles:true}))})()');
  }
  const rule={mode:'fail',ids:[],count:0};holds.set(item.method+' '+item.path,rule);
  await click(item.button);await until(()=>rule.count>0,'actual request '+item.path);
  await wait('document.querySelector('+JSON.stringify(item.button)+')?.disabled===false');
  assert(await evaluate('!!document.querySelector('+JSON.stringify(item.message+' .error')+')'),'Failure was not visible in the owning dialog');
  holds.clear();
 });
 await caseRun('390px detail containment, navigation reset and global collection status',async()=>{
  await reset(390,844);
  await cdp('Fetch.enable',{patterns:[{urlPattern:'*/api/settings/*',requestStage:'Response'},{urlPattern:'*/api/targets',requestStage:'Response'}]});
  holds.set('GET /api/targets',{mode:'stale',ids:[],count:0});
  await evaluate('window.__hwPoll()');
  await wait("document.querySelector('.header-status')?.textContent.includes('Collection issues')");
  assert(await evaluate("getComputedStyle(document.querySelector('.header-status')).display!=='none'"),'Phone hides global status');
  const clusterId=await evaluate("[...document.querySelectorAll('.cluster-row')].find(row=>row.textContent.includes('HV-DR-01')).dataset.cluster");
  await evaluate('window.scrollTo(0,document.documentElement.scrollHeight)');await click('[data-cluster="'+clusterId+'"]');await wait("document.querySelector('h1')?.textContent!=='Dashboard'");
  assert(await evaluate("!document.querySelector('.first-run-readiness')"),'First-run onboarding obscures environment detail');
  const dimensions=await evaluate('({width:document.documentElement.clientWidth,scroll:document.documentElement.scrollWidth,y:window.scrollY})');
  assert(dimensions.scroll<=dimensions.width+1,'Page-wide mobile overflow: '+JSON.stringify(dimensions));assert(dimensions.y===0,'Navigation did not reset scroll');
  assert(await evaluate("[...document.querySelectorAll('th')].some(n=>n.textContent==='Observed moves')"),'Movement heading overstates event coverage');
  fs.writeFileSync(path.join(output,'mobile-detail.png'),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'));
 });
 for(const width of [900,1440])await caseRun(width+'px real dialogs retain accessible names and Escape',async()=>{
  await reset(width,1000);
  for(const action of ['connections','history','system','maintenance','remote-access','thresholds','smtp','access']){
   await click('[data-action="'+action+'"]');await wait("!!document.querySelector('[role=dialog]')");
   const controls={connections:'#ci-validate',history:'#history-cluster',system:'[data-system-self-test]',maintenance:'#mw-new','remote-access':'#ra-save',thresholds:'#t-save',smtp:'#s-save',access:'.access-add[data-role=Admin]'};
   await wait('!!document.querySelector('+JSON.stringify(controls[action])+')');
   if(action==='connections'||action==='access'){
    fs.writeFileSync(path.join(output,action+'-'+width+'.png'),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'));
   }
   assert(await evaluate("document.querySelector('[role=dialog]').getAttribute('aria-labelledby')==='modal-title'&&!!document.querySelector('#modal-title')?.textContent"),'Dialog lost its accessible name: '+action);
   await evaluate("(()=>{const d=document.querySelector('[role=dialog]');const nodes=[...d.querySelectorAll('button:not(:disabled),input:not(:disabled),select:not(:disabled),textarea:not(:disabled),[href]')].filter(n=>!n.hidden&&n.getClientRects().length);nodes.at(-1).focus()})()");
   await cdp('Input.dispatchKeyEvent',{type:'keyDown',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});
   await cdp('Input.dispatchKeyEvent',{type:'keyUp',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});
   assert(await evaluate("document.querySelector('[role=dialog]').contains(document.activeElement)"),'Focus escaped modal: '+action);
   await cdp('Input.dispatchKeyEvent',{type:'keyDown',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});await cdp('Input.dispatchKeyEvent',{type:'keyUp',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});await wait("!document.querySelector('#modal')");
  }
  fs.writeFileSync(path.join(output,'dashboard-'+width+'.png'),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'));
 });
 await verifyManagedRdpViewer({caseRun,evaluate,cdp,wait,assert,base,saveScreenshot:async name=>fs.writeFileSync(path.join(output,name),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'))});
 // Test-only reverse proxy models IIS /app/ publication. Root application/API
 // paths are deliberately unavailable; upstream is the same actual mock app.
 publicationServer=http.createServer((req,res)=>{
  if(!req.url.startsWith('/app/')){res.writeHead(404);res.end();return;}
  const upstream=http.request(base+req.url.slice(4),{method:req.method,headers:req.headers},reply=>{
   res.writeHead(reply.statusCode,reply.headers);reply.pipe(res);
  });
  upstream.on('error',()=>{if(!res.headersSent)res.writeHead(502);res.end();});
  req.on('aborted',()=>upstream.destroy());req.pipe(upstream);
 });
 await new Promise(resolve=>publicationServer.listen(0,'127.0.0.1',resolve));
 const publicationBase='http://127.0.0.1:'+publicationServer.address().port;
 assert((await fetch(publicationBase+'/api/managed-rdp/sessions')).status===404,'Anonymous root API unexpectedly available in publication fixture');
 await verifyManagedPublication({caseRun,evaluate,cdp,wait,assert,base:publicationBase+'/app'});
 await verifyManagedRdpViewer({caseRun:(name,body)=>caseRun('Published /app/: '+name,body),evaluate,cdp,wait,assert,base:publicationBase+'/app',saveScreenshot:async name=>fs.writeFileSync(path.join(output,'published-'+name),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'))});

 await verifyPasswordVisuals({caseRun,reset,click,wait,evaluate,cdp,assert,saveScreenshot:async name=>fs.writeFileSync(path.join(output,name),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'))});
 await verifyAuthRefreshIsolation({caseRun,reset,click,wait,until,holds,cdp,headers,evaluate,release,assert});
 await verifyDashboardRefresh({caseRun,reset,click,wait,evaluate,cdp,assert,base,headers});
 await verifyOperatorActionLifetimes({caseRun,reset,click,wait,until,holds,cdp,headers,evaluate,release,assert});
 await verifyConnectionForm({caseRun,reset,click,wait,until,holds,cdp,evaluate,release,assert});
 await verifyBackupFeedback({caseRun,reset,click,wait,until,holds,cdp,evaluate,release,assert});
 await verifyRdpTarget({caseRun,reset,click,wait,evaluate,assert,base,headers,saveScreenshot:async name=>fs.writeFileSync(path.join(output,name),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'))});
 await verifyGatewayModes({caseRun,reset,click,wait,evaluate,assert,base,headers});
 await verifyAppearance({caseRun,reset,click,wait,evaluate,cdp,headers,assert,holds,until,release,base,saveScreenshot:async name=>fs.writeFileSync(path.join(output,name),Buffer.from((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false})).data,'base64'))});
 await verifyRemediation({caseRun,reset,click,wait,evaluate,assert,root,data:path.join(temp,'data'),base,headers});
 const after=resolveSourceProvenance(root);
 report.after={commit:after.commit,tree:after.tree,dirty:after.dirty};
 assert(after.commit===report.commit&&after.tree===report.tree,'Source identity changed during browser execution');
 assert(!report.dirty&&!after.dirty,'Browser source checkout is dirty');
 report.verdict=report.provenance.status==='PASS'&&report.cases.length>0&&report.cases.every(item=>item.status==='PASS')?'PASS':'FAIL';
 if(report.verdict!=='PASS')process.exitCode=1;
}catch(error){if(error.provenance)report.finalProvenance=error.provenance;report.error=String(error.stack||error);report.verdict=String(error.message).includes('BLOCKED')||String(error.message).includes('browser automation endpoint')?'BLOCKED':'FAIL';process.exitCode=report.verdict==='BLOCKED'?2:1;}
finally{
 const finalExitCode=Number.isInteger(process.exitCode)?process.exitCode:0;
 try{socket?.close();}catch{}
 for(const child of [browser,app])if(child?.pid){
  try{
   if(process.platform==='win32')spawnSync('taskkill',['/PID',String(child.pid),'/T','/F'],{stdio:'ignore'});
   else child.kill('SIGTERM');
  }catch{}
  if(child.exitCode==null){
   await Promise.race([new Promise(resolve=>child.once('exit',resolve)),sleep(1500)]);
  }
  child.stdout?.destroy?.();
  child.stderr?.destroy?.();
 }
 for(const listener of [splashServer,publicationServer])if(listener){
  try{listener.closeAllConnections?.();}catch{}
  try{await Promise.race([new Promise(resolve=>listener.close(()=>resolve())),sleep(1000)]);}catch{}
 }
 fs.writeFileSync(path.join(output,'app.log'),appLog);fs.writeFileSync(path.join(output,'browser.log'),browserLog);fs.writeFileSync(path.join(output,'results.json'),JSON.stringify(report,null,2));
 try{fs.rmSync(temp,{recursive:true,force:true});}catch{}
 const summary=JSON.stringify(report,null,2)+'\n';
 try{fs.writeSync(process.stdout.fd,summary);}catch{}
 // This standalone harness owns all children/servers. Exit explicitly after durable
 // evidence is written so a leaked browser/socket handle cannot turn PASS into timeout.
 process.exit(finalExitCode);
}

