// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const app=await readFile('public/app.js','utf8');
const accountMenu=await readFile('public/account-menu.js','utf8');
const maintenanceUi=await readFile('public/maintenance-ui.js','utf8');
const historyUi=await readFile('public/history-ui.js','utf8');
const systemUi=await readFile('public/system-ui.js','utf8');
const remoteAccessUi=await readFile('public/remote-access-ui.js','utf8');
const styles=await readFile('public/styles.css','utf8');
const indexHtml=await readFile('public/index.html','utf8');
// #105 adds opt-in Dark. Keep the existing exact Light color/contrast
// assertions against its unchanged literal fallbacks, excluding Dark-only rules.
const lightStyles=styles.replace(/:root\[data-theme="dark"\]\s*\{[^}]*\}/g,'')
  .replace(/var\(--theme-[\w-]+,\s*((?:[^()]|\([^()]*\))*)\)/g,'$1');

test('rediscovery fetches target metadata before updating connection summary',async()=>{
  const handlerStart=app.indexOf('rediscoverButton.onclick = async e => {');
  const handlerEnd=app.indexOf('\n    };',handlerStart)+7;
  assert.ok(handlerStart>=0 && handlerEnd>handlerStart);
  const summaryStart=app.indexOf('const refreshSummary = updated => {');
  const summaryEnd=app.indexOf('\n    };',summaryStart)+7;
  const element=()=>({textContent:'',hidden:false,value:'',classList:{toggle(){}}});
  const elements=Array.from({length:10},element);
  const [summaryName,summaryType,typeInput,summaryEndpoint,summaryEnabled,summarySuccess,summaryFailure,summaryAuth,summaryError,message]=elements;
  const target={id:'host',name:'Production host',endpoint:'hv.invalid',targetType:'standalone',enabled:true,
    authenticationMode:'stored',credentialUsername:'HOST\\monitor',lastSuccessfulPollAt:'new-poll-time',lastError:null};
  const cluster={...target,lastSuccessfulPollAt:'old-poll-time'};
  const calls=[];const rediscoverButton={};const progress=[];
  const api=async(url,options)=>{calls.push([url,options?.method||'GET']);return options?.method==='POST'
    ? {clusterId:'host',nodes:[],vms:[],health:{score:100}} : target;};
  new Function('api','id','cluster','rediscoverButton','summaryName','summaryType','typeInput','summaryEndpoint','summaryEnabled',
    'summarySuccess','summaryFailure','summaryAuth','summaryError','message','when','esc','isStaleUiError','showOperationProgress',
    app.slice(summaryStart,summaryEnd)+'\n'+app.slice(handlerStart,handlerEnd))(
    api,'host',cluster,rediscoverButton,summaryName,summaryType,typeInput,summaryEndpoint,summaryEnabled,
    summarySuccess,summaryFailure,summaryAuth,summaryError,message,String,String,()=>false,
    (container,title)=>{progress.push(title);return()=>progress.push('stopped');});
  const button={disabled:false};await rediscoverButton.onclick({currentTarget:button});
  assert.deepEqual(calls,[['/api/targets/host/refresh','POST'],['/api/targets/host','GET']]);
  assert.equal(summaryName.textContent,target.name);assert.equal(summaryEndpoint.textContent,target.endpoint);
  assert.equal(summaryEnabled.textContent,'Enabled');assert.equal(summaryAuth.textContent,'Stored · HOST\\monitor');
  assert.equal(summarySuccess.textContent,'new-poll-time');assert.equal(button.disabled,false);
  assert.equal(cluster.lastSuccessfulPollAt,'new-poll-time');
  assert.deepEqual(progress,['Rediscovering…','stopped'],'Rediscover shows progress while it runs (HW-29)');
});



test('1.0 UI uses the approved daylight operations-console baseline',()=>{
  const styles=lightStyles;
  assert.match(styles,/color-scheme:\s*light/);
  assert.match(styles,/--bg:\s*#f4f6f8/);
  assert.match(styles,/--surface:\s*#ffffff/);
  assert.match(styles,/Approved HyperWatch 1\.0 visual baseline/);
  assert.match(styles,/\.topbar\s*\{[\s\S]*background:\s*rgba\(255,255,255,\.98\)/);
  assert.match(styles,/\.workspace\s*\{[\s\S]*grid-template-columns:\s*196px minmax\(0,1fr\)/);
  assert.match(styles,/\.sidebar\s*\{[\s\S]*background:\s*#fff/);
  assert.match(styles,/\.sidebar \.nav-item\.active\s*\{[\s\S]*background:\s*#e6f1ff/);
  assert.match(styles,/\.workspace-main \.panel\s*\{[\s\S]*background:\s*#fff/);
  assert.doesNotMatch(styles,/color-scheme:\s*dark/);
  assert.doesNotMatch(styles,/font-size:\s*[789]px/);
  assert.match(indexHtml,/meta name="theme-color" content="#f4f6f8"/);
});

test('1.0 UI keeps status colors separate from the interaction accent',()=>{
  assert.match(styles,/--teal:\s*#1769aa/);
  assert.match(styles,/--ok:\s*#248a5a/);
  assert.match(styles,/--warning:\s*#b7791f/);
  assert.match(styles,/--critical:\s*#c2414b/);
  assert.match(styles,/\.header-status \.status-pulse\s*\{[\s\S]*background:\s*var\(--ok\)/);
});

test('1.0 approved shell uses a real left navigation rail with operator labels and icons',()=>{
  assert.match(app,/Hyper-V Operations Console/);
  assert.match(app,/aria-label="HyperWatch navigation"/);
  assert.match(app,/const navIcon = name =>/);
  assert.match(app,/data-action="home">\$\{navIcon\('overview'\)\}<span>Overview<\/span>/);
  assert.match(app,/data-action="history">\$\{navIcon\('history'\)\}<span>History<\/span>/);
  assert.match(app,/data-action="system">\$\{navIcon\('system'\)\}<span>System<\/span>/);
  assert.match(app,/data-action="connections">\$\{navIcon\('connections'\)\}<span>Connections<\/span>/);
  assert.match(app,/data-action="remote-access">\$\{navIcon\('remote'\)\}<span>Remote Access<\/span>/);
  assert.match(app,/data-action="access">\$\{navIcon\('access'\)\}<span>Access<\/span>/);
  assert.match(app,/data-action="thresholds">\$\{navIcon\('thresholds'\)\}<span>Alert Policy<\/span>/);
  assert.match(app,/data-action="smtp">\$\{navIcon\('email'\)\}<span>Email<\/span>/);
  assert.match(app,/nav-section-label">Monitor</);
  assert.match(app,/nav-section-label">Administration</);
  assert.match(app,/\[data-action="home"\].*state\.selected = null/s);
  assert.doesNotMatch(app,/class="head-actions"/);
  assert.doesNotMatch(app,/data-action="(?:history|maintenance|connections|remote-access|access)">[⌁◷◇▱♙]/);
  assert.match(styles,/\.nav-icon\s*\{[\s\S]*stroke:\s*currentColor/);
});



test('1.0 GA dialogs are keyboard-operable and restore navigation state',()=>{
  assert.match(app,/role="dialog" aria-modal="true" aria-labelledby="modal-title"/);
  assert.match(app,/event\.key === 'Escape'/);
  assert.match(app,/event\.key !== 'Tab'/);
  assert.match(app,/querySelectorAll\('button:not\(:disabled\), input:not\(:disabled\), select:not\(:disabled\), textarea:not\(:disabled\)/);
  assert.match(app,/previousFocus\?\.matches\?\.\('\.nav-item'\)/);
  assert.match(app,/queueMicrotask\(\(\) => \{ if\(initialFocus\.isConnected\)initialFocus\.focus\(\); \}\)/);
  assert.match(app,/document\.querySelector\(\`\.nav-item\[data-action="\$\{action\}"\]\`\)\?\.focus\(\)/);
});

test('1.0 GA explicitly styles every shipped operator surface',()=>{
  assert.match(styles,/HyperWatch 1\.0 GA surface completion/);
  for(const selector of [
    '.add-cluster-modal',
    '.connections-modal',
    '.threshold-modal',
    '.email-modal',
    '.access-modal',
    '.maintenance-modal',
    '.maintenance-edit-modal',
    '.history-modal',
    '.remote-access-modal',
    '.system-modal'
  ]) assert.ok(styles.includes(selector),selector+' missing from GA surface styles');
  assert.match(app,/classList\.add\('add-cluster-modal'\)/);
  assert.match(app,/classList\.add\('connections-modal'\)/);
  assert.match(app,/classList\.add\('threshold-modal'\)/);
  assert.match(app,/classList\.add\('email-modal'\)/);
  assert.match(app,/classList\.add\('access-modal'\)/);
  assert.match(maintenanceUi,/classList\.add\('maintenance-modal'\)/);
  assert.match(maintenanceUi,/classList\.add\('maintenance-edit-modal'\)/);
  assert.match(historyUi,/classList\.add\('history-modal'\)/);
  assert.match(remoteAccessUi,/classList\.add\('remote-access-modal'\)/);
  assert.match(systemUi,/classList\.add\('system-modal'\)/);
});

test('1.0 GA removes dark-theme contrast residue from specialized surfaces',()=>{
  const styles=lightStyles;
  assert.match(styles,/\.connection-section-head h3,[\s\S]*color:\s*#101828/);
  assert.match(styles,/\.alerting-section \.panel-head h3\s*\{[\s\S]*color:\s*#101828/);
  assert.match(styles,/\.notification-policy-grid > div > strong\s*\{[\s\S]*color:\s*#475467/);
  assert.match(styles,/\.audit-row strong\s*\{\s*color:\s*#253047/);
  assert.match(styles,/\.rdp-actions \.rdp-connect\s*\{[\s\S]*color:\s*#1769aa/);
  assert.match(styles,/\.history-spark polyline\s*\{\s*color:\s*#1479e8/);
  assert.match(styles,/\.system-section h3\s*\{[\s\S]*color:\s*#475467/);
  assert.doesNotMatch(app,/HyperWatch is watching the boring stuff/);
});

test('1.0 GA invalidates open dialogs when authentication or capabilities change',()=>{
  assert.match(app,/const userAccessSignature = user =>/);
  assert.match(app,/function dismissModalIfAccessChanged\(nextUser\)/);
  assert.match(app,/dismissModalIfAccessChanged\(user\)/);
  assert.match(app,/dismissModalIfAccessChanged\(null\)/);
  assert.match(app,/backdrop\.dataset\.authSignature = userAccessSignature\(state\.user\)/);
  assert.match(app,/backdrop\._hyperwatchClose = close/);
  assert.match(app,/_hyperwatchClose\?\.\(\{restoreFocus:false\}\)/);
});

test('1.0 GA surfaces initial settings-load failures instead of rejecting clicks silently',()=>{
  assert.match(app,/async function openDialogSafely\(title, opener\)/);
  assert.match(app,/modal-load-error/);
  assert.match(app,/openDialogSafely\('Connections', connectionsModal\)/);
  assert.match(app,/openDialogSafely\('Access Control', accessModal\)/);
  assert.match(app,/openDialogSafely\('Email Alerting', smtpModal\)/);
  assert.match(app,/openDialogSafely\('Alert Policy', operation => thresholdsModal\(null, null, '', operation\)\)/);
  assert.match(app,/\[401,403,503\]\.includes\(error\?\.status\)/);
  assert.match(app,/await load\(\)\.catch\(\(\)=>\{\}\)/);
  assert.match(app,/if\(!operation\.current\(\)\)return/);
});

test('Step 2 preserves Add Environment when desktop navigation collapses',()=>{
  assert.ok((app.match(/data-action="add"/g)||[]).length >= 2);
  assert.match(app,/mobile-add-cluster/);
  assert.match(app,/querySelectorAll\('\[data-action="add"\]'\)/);
  assert.match(styles,/\.sidebar \.mobile-add-cluster \{ display: none; \}/);
  assert.match(styles,/@media \(max-width: 820px\)[\s\S]*\.sidebar \.mobile-add-cluster \{ display: flex; \}/);
});

test('1.0 GA async History and Remote Access updates preserve the dialog shell',()=>{
  assert.match(app,/data-modal-body/);
  assert.match(historyUi,/const body = root\?\.querySelector\('\[data-modal-body\]'\)/);
  assert.match(historyUi,/body\.innerHTML =/);
  assert.doesNotMatch(historyUi,/root\.innerHTML =/);
  assert.match(remoteAccessUi,/const body = modal\?\.querySelector\('\[data-modal-body\]'\)/);
  assert.match(remoteAccessUi,/body\.innerHTML =/);
  assert.doesNotMatch(remoteAccessUi,/modal\.innerHTML =/);
  assert.doesNotMatch(maintenanceUi,/q\('#modal'\)\?\.remove\(\)/);
  assert.match(app,/openDialogSafely\('Alert Policy', next => thresholdsModal\(cluster\.id/);
  assert.doesNotMatch(app,/\$\('#modal'\)\.remove\(\);\s*if \(!raw\) return thresholdsModal/);
});

test('1.0 GA remediation keeps small operational text at accessible light-theme contrast',()=>{
  const styles=lightStyles;
  assert.match(styles,/--muted-2:\s*#667085/);
  assert.match(styles,/1\.0 GA gate remediation[\s\S]*\.score\.ok strong \{ color: #1f7a50; \}/);
  assert.match(styles,/1\.0 GA gate remediation[\s\S]*\.patch-status\.running \{[\s\S]*color: #1769aa/);
  assert.match(styles,/1\.0 GA gate remediation[\s\S]*\.maintenance-resource-missing \{ color: #8a5a13; \}/);
  assert.match(styles,/1\.0 GA gate remediation[\s\S]*\.correlation \{[\s\S]*color: #596579/);
  assert.match(styles,/1\.0 GA gate remediation[\s\S]*\.email-delivery-status\.warn strong \{ color: #8a5a13; \}/);
});

test('1.0 GA cluster state remains textual and useful at narrow widths',()=>{
  assert.match(app,/const statusLabel = \(\{ok:'Healthy',warning:'Warning',critical:'Critical',unknown:'Unknown'\}\)\[status\]/);
  assert.match(app,/status-dot \$\{status\}" aria-hidden="true"/);
  assert.match(app,/cluster-status-label status-\$\{status\}/);
  assert.match(app,/stack health-stack/);
  assert.match(styles,/@media \(max-width: 700px\)[\s\S]*\.cluster-row \.stack\.health-stack \{ display: flex; \}/);
  assert.match(styles,/\.cluster-status-label\.status-critical/);
  assert.match(styles,/\.cluster-status-label\.status-unknown/);
});


test('1.0 GA dismisses stale privileged dialogs when identity or capabilities change',()=>{
  assert.match(app,/const userAccessSignature = user =>/);
  assert.match(app,/function dismissModalIfAccessChanged\(nextUser\)/);
  assert.match(app,/backdrop\.dataset\.authSignature = userAccessSignature\(state\.user\)/);
  assert.match(app,/dismissModalIfAccessChanged\(user\)/);
  assert.match(app,/dismissModalIfAccessChanged\(null\)/);
  assert.match(app,/_hyperwatchClose\?\.\(\{restoreFocus:false\}\)/);
});

test('1.0 GA surfaces initial admin dialog load failures instead of rejecting silently',()=>{
  assert.match(app,/async function openDialogSafely\(title, opener\)/);
  assert.match(app,/modal-load-error/);
  assert.match(app,/openDialogSafely\('Connections', connectionsModal\)/);
  assert.match(app,/openDialogSafely\('Access Control', accessModal\)/);
  assert.match(app,/openDialogSafely\('Email Alerting', smtpModal\)/);
  assert.match(app,/openDialogSafely\('Alert Policy', operation => thresholdsModal\(null, null, '', operation\)\)/);
  assert.match(app,/openDialogSafely\('History & Timeline'/);
  assert.match(app,/openDialogSafely\('System Administration'/);
  assert.match(app,/openDialogSafely\('Maintenance'/);
  assert.match(remoteAccessUi,/openDialogSafely \? openDialogSafely\('Remote Access', open\) : open\(\)/);
});

test('Step 2 keeps Add Environment reachable after the navigation rail collapses',()=>{
  assert.ok((app.match(/data-action="add"/g)||[]).length >= 2);
  assert.match(app,/mobile-add-cluster/);
  assert.match(styles,/\.sidebar \.mobile-add-cluster \{ display: none; \}/);
  assert.match(styles,/@media \(max-width: 820px\)[\s\S]*\.sidebar \.mobile-add-cluster \{ display: flex; \}/);
  assert.match(app,/querySelectorAll\('\[data-action="add"\]'\)/);
});

test('Step 2 history UI keeps standalone environments out of cluster-only history semantics',()=>{
  assert.match(historyUi,/No environments configured/);
  assert.doesNotMatch(historyUi,/No clusters configured/);
  assert.match(historyUi,/Correlated items share time and environment context only/);
  assert.doesNotMatch(historyUi,/Correlated items share time and cluster context only/);
  assert.match(historyUi,/<label>Environment<select id="history-cluster">/);
  assert.doesNotMatch(historyUi,/<label>Cluster<select id="history-cluster">/);
  assert.match(historyUi,/const targetType = environment\?\.targetType === 'standalone' \? 'standalone' : 'cluster'/);
  assert.match(historyUi,/const healthPoints = \(history\.series\?\.healthScore \|\| \[\]\)/);
  assert.match(historyUi,/point\.targetType === targetType/);
  assert.match(historyUi,/const historicalTargetTypes = Array\.isArray\(history\.targetTypes\)/);
  assert.match(historyUi,/const hasPriorModelSamples = historicalTargetTypes\.some\(type => type !== targetType\)/);
  assert.match(historyUi,/History includes a different environment type/);
  assert.match(historyUi,/Health Score trend shows only samples from the current/);
  assert.match(historyUi,/const clusterCsvSection = targetType === 'standalone' \? ''/);
  assert.match(historyUi,/const clusterCauSection = targetType === 'standalone' \? ''/);
  assert.match(historyUi,/historyOverview\(history, esc, targetType\)[\s\S]*clusterCsvSection[\s\S]*Host history[\s\S]*clusterCauSection/);
  assert.match(historyUi,/placeholder="Title, message, environment, resource"/);
  assert.doesNotMatch(historyUi,/placeholder="Title, message, cluster, resource"/);
});

test('Step 2 alert policy UI filters standalone environment controls without erasing dormant cluster policy',()=>{
  assert.match(app,/const isStandaloneEnvironment = cluster\?\.targetType === 'standalone'/);
  assert.match(app,/const isStandaloneOnlyGlobal = !cluster/);
  assert.match(app,/installedCapabilities\.includes\('standalone'\)/);
  assert.match(app,/!installedCapabilities\.includes\('cluster'\)/);
  assert.match(app,/\(cluster && isStandaloneEnvironment\) \|\| isStandaloneOnlyGlobal/);
  assert.match(app,/schema\.filter\(item => item\.applies\?\.includes\('standalone'\)\)/);
  assert.match(app,/familySchema\.filter\(item => item\.applies\?\.includes\('standalone'\)\)/);
  assert.match(app,/const environmentScopeLabel = isStandaloneEnvironment \? 'Standalone host' : 'Cluster'/);
  assert.match(app,/const preservedThresholds = isStandaloneEnvironment/);
  assert.match(app,/const preservedFamilies = isStandaloneEnvironment/);
  assert.match(app,/const mergedThresholds = \{\.\.\.preservedThresholds, \.\.\.thresholds\}/);
  assert.match(app,/const mergedFamilies = \{\.\.\.preservedFamilies, \.\.\.families\}/);
  assert.match(app,/\$\('#t-reset'\)\.onclick[\s\S]*if \(isStandaloneEnvironment\)[\s\S]*visibleThresholdKeys[\s\S]*visibleFamilyKeys/);
  assert.match(app,/if \(isStandaloneOnlyGlobal\)[\s\S]*Object\.entries\(policy\.global \|\| \{\}\)[\s\S]*visibleThresholdKeys/);
  assert.match(app,/if \(isStandaloneOnlyGlobal\)[\s\S]*Object\.entries\(policy\.families\?\.global \|\| \{\}\)[\s\S]*visibleFamilyKeys/);
  assert.ok((app.match(/const preservedThresholds =/g)||[]).length >= 4);
  assert.ok((app.match(/const preservedFamilies =/g)||[]).length >= 4);
  assert.match(app,/inherit the environment\/global policy/);
});

test('1.0 GA preserves the modal accessibility shell during async History and Remote Access updates',()=>{
  assert.match(app,/data-modal-body/);
  assert.match(app,/aria-labelledby="modal-title"/);
  assert.match(historyUi,/const body = root\?\.querySelector\('\[data-modal-body\]'\)/);
  assert.match(historyUi,/body\.innerHTML =/);
  assert.doesNotMatch(historyUi,/root\.innerHTML =/);
  assert.match(remoteAccessUi,/const body = modal\?\.querySelector\('\[data-modal-body\]'\)/);
  assert.match(remoteAccessUi,/body\.innerHTML =/);
  assert.doesNotMatch(remoteAccessUi,/modal\.innerHTML =/);
});

test('1.0 GA preserves readable light-theme contrast for operational status text',()=>{
  const styles=lightStyles;
  assert.match(styles,/--muted-2:\s*#667085/);
  assert.match(styles,/\.score\.ok strong \{ color: #1f7a50; \}/);
  assert.match(styles,/\.patch-status\.running\s*\{[\s\S]*color:\s*#1769aa/);
  assert.match(styles,/\.maintenance-resource-missing \{ color: #8a5a13; \}/);
  assert.match(styles,/\.correlation\s*\{[\s\S]*color:\s*#596579/);
  assert.match(styles,/\.email-delivery-status\.warn strong \{ color: #8a5a13; \}/);
});

test('1.0 GA does not rely on color alone for cluster health and retains health on narrow screens',()=>{
  assert.match(app,/const statusLabel = \(\{ok:'Healthy',warning:'Warning',critical:'Critical',unknown:'Unknown'\}\)\[status\]/);
  assert.match(app,/cluster-status-label status-\$\{status\}/);
  assert.match(app,/status-dot \$\{status\}" aria-hidden="true"/);
  assert.match(app,/health-stack/);
  assert.match(app,/cluster-freshness/);
  assert.match(app,/\$\{esc\(fresh\.label\)\}/);
  assert.match(styles,/@media \(max-width: 700px\)[\s\S]*\.cluster-row \.stack\.health-stack \{ display: flex; \}/);
  assert.match(styles,/\.cluster-status-label\.status-unknown/);
});

test('1.0 GA mutation controls block duplicate in-flight submissions',()=>{
  assert.match(app,/\$\('#m-test'\)\.onclick\s*=\s*async\s+e\s*=>\s*\{\s*const\s+eventTarget\s*=\s*e\.currentTarget;\s*eventTarget\.disabled\s*=\s*true/s);
  assert.match(app,/\$\('#m-save'\)\.onclick\s*=\s*async\s+e\s*=>\s*\{\s*const\s+eventTarget\s*=\s*e\.currentTarget;\s*eventTarget\.disabled\s*=\s*true/s);
  assert.match(app,/\$\('#t-save'\)\.onclick = async e => \{\s*const eventTarget = e\.currentTarget;\s*eventTarget\.disabled = true/s);
  assert.match(app,/\$\('#t-reset'\)\.onclick = async e =>[\s\S]*eventTarget\.disabled = true/);
  assert.match(app,/queryAll\('\.access-add'\)\.forEach\(button=>button\.onclick=async e=>\{[\s\S]*target\.disabled=true/);
  assert.match(app,/queryAll\('\.access-remove'\)\.forEach\(button=>button\.onclick=async e=>\{[\s\S]*target\.disabled=true/);
  assert.match(remoteAccessUi,/id="ra-save"/);
  assert.match(remoteAccessUi,/query\('#ra-save'\)\.onclick = async event => \{\s*const eventTarget = event\.currentTarget;\s*eventTarget\.disabled = true/s);
  assert.match(remoteAccessUi,/saveButton\.disabled = true/);
  assert.match(remoteAccessUi,/clearButton\.disabled = true/);
  assert.match(remoteAccessUi,/if \(saveButton\?\.disabled \|\| clearButton\?\.disabled\) return/);
});

test('Step 12 mobile navigation keeps swipe access without exposing a raw browser scrollbar',()=>{
  assert.match(styles,/@media \(max-width: 820px\)[\s\S]*\.side-nav \{[\s\S]*overflow-x: auto;[\s\S]*scrollbar-width: none;[\s\S]*-ms-overflow-style: none;[\s\S]*-webkit-overflow-scrolling: touch;/);
  assert.match(styles,/\.side-nav::\-webkit-scrollbar \{ display: none; \}/);
});

test('1.0 GA phone cluster detail is contained to the viewport',()=>{
  assert.match(styles,/Final mobile gate remediation/);
  assert.match(styles,/\.workspace-main \.page,[\s\S]*\.workspace-main \.panel,[\s\S]*max-width: 100%/);
  assert.match(styles,/\.workspace-main \.table-scroll \{[\s\S]*width: 100%;[\s\S]*min-width: 0;[\s\S]*max-width: 100%;[\s\S]*overflow-x: auto/);
  assert.match(styles,/@media \(max-width: 700px\)[\s\S]*\.workspace-main \.cluster-header,[\s\S]*max-width: 100%/);
  assert.match(styles,/\.workspace-main \.cluster-title h1,[\s\S]*overflow-wrap: anywhere/);
});

test('1.0 GA primary page navigation resets viewport to the top',()=>{
  assert.match(app,/function resetViewportAfterNavigation\(\)/);
  assert.match(app,/scrollTo\?\.\(\{top:0,left:0,behavior:'auto'\}\)/);
  assert.match(app,/data-cluster[\s\S]*render\(\); resetViewportAfterNavigation\(\)/);
  assert.match(app,/data-action="home"[\s\S]*render\(\); resetViewportAfterNavigation\(\)/);
  assert.match(app,/data-action="back"[\s\S]*render\(\); resetViewportAfterNavigation\(\)/);
});

test('1.0 GA phone layout preserves the global collection status badge',()=>{
  assert.match(styles,/@media \(max-width: 640px\)[\s\S]*\.topbar \.header-status \{ display: flex; \}/);
  assert.doesNotMatch(styles,/@media \(max-width: 640px\)[\s\S]*\.topbar \.header-status \{ display: none; \}/);
});

test('UI does not reintroduce hard-coded alert thresholds',()=>{
  assert.doesNotMatch(app,/used\s*>=\s*90/);
  assert.doesNotMatch(app,/used\s*>=\s*80/);
  assert.doesNotMatch(app,/oldestCheckpointAgeDays[^\n]*>=\s*7/);
});

test('UI visibly handles API failure, trend uncertainty, and sandboxed email preview',()=>{
  assert.match(app,/Dashboard connection lost/);
  assert.match(app,/Trend unavailable/);
  assert.match(app,/sandbox=""/);
  assert.match(app,/Delivery problem/);
});


test('UI keeps unknown storage and partial VM inventory counts explicit',()=>{
  assert.match(app,/registeredVmCount/);
  assert.match(app,/vmInventory\?\.complete !== true/);
  assert.match(app,/usedPercent != null/);
  assert.doesNotMatch(app,/map\(x => Number\(x\.usedPercent\)\)\.filter\(Number\.isFinite\)/);
});


test('UI status uses current alerts and independently preserves unknown evidence state',()=>{
  assert.match(app,/currentAlerts = state\.alerts\.filter/);
  assert.match(app,/hasCollectionIssues = state\.clusters\.some\(c => c\.lastError \|\| \(c\.snapshot && c\.snapshot\.health\?\.evidenceComplete !== true\)/);
  assert.match(app,/evidenceUnknown = s\?\.health\?\.evidenceComplete !== true/);
  assert.match(app,/outdated = Boolean\(c\.lastError\) \|\| fresh\.state === 'stale' \|\| fresh\.state === 'unknown'/);
  assert.match(app,/status = outdated \|\| evidenceUnknown/);
  assert.match(app,/Required collection evidence is incomplete/);
  assert.match(app,/Last successful poll · transparent and deterministic/);
  assert.match(app,/patchingAlerts = \(s\.alerts \|\| \[\]\)\.filter/);
});

test('missing evidence does not hide a critical environment',()=>{
  const begin=app.indexOf('function clusterRow('),end=app.indexOf('function alertRow(');
  assert.ok(begin>=0 && end>begin);
  const status=({alerts=[],evidenceComplete=false,fresh='current',lastError=null})=>{
    const clusterRow=new Function('state','freshness','esc','maintenanceForCluster','registeredVmCount','healthScoreText',
      app.slice(begin,end)+';return clusterRow;')({alerts:alerts.map(severity=>({clusterId:'host',severity}))},
      ()=>({state:fresh,label:fresh}),String,()=>[],()=>0,String);
    return clusterRow({id:'host',name:'Host',targetType:'standalone',lastError,snapshot:{nodes:[],csvs:[],health:{evidenceComplete}}})
      .match(/status-dot (\w+)/)[1];
  };
  assert.equal(status({alerts:['warning','critical']}),'critical');
  assert.equal(status({alerts:['warning']}),'unknown');
  assert.equal(status({}),'unknown');
  assert.equal(status({evidenceComplete:true}),'ok');
  // Old data proves nothing about now, not even a critical state.
  assert.equal(status({alerts:['critical'],fresh:'stale'}),'unknown');
  assert.equal(status({alerts:['critical'],lastError:'Host unreachable'}),'unknown');
});

test('the environment rows keep their health column in narrower windows',()=>{
  assert.match(app,/<div class="grid2 overview-panels">/);
  assert.match(styles,/@media \(max-width: 1300px\) \{[^@]*?\.overview-panels \{ grid-template-columns: minmax\(0, 1fr\); \}/);
});

test('an old health score is not shown as current while an environment cannot be polled',()=>{
  const cut=(from,to)=>{const begin=app.indexOf(from),end=app.indexOf(to);assert.ok(begin>=0&&end>begin,from);return app.slice(begin,end);};
  const render=(cluster,alerts=[])=>{
    const state={clusters:cluster?[cluster]:[],alerts,monitoringCapabilities:['cluster'],loadedAt:null,user:{}};
    const {dashboard,healthScore}=new Function('state','esc','maintenanceForCluster','alertRow','firstRunPanel',
      cut('const healthNumber =','const icon =')+app.slice(app.indexOf('const icon ='),app.indexOf('\n',app.indexOf('const icon =')))+cut('function metric(','function alertRow(')+cut('function healthScore(','function capacity(')+
      ';return {dashboard,healthScore};')(state,String,()=>[],()=>'ALERT',()=>'');
    const page=dashboard();
    return {page,score:page.match(/<small>Health<\/small><strong>([^<]*)/)?.[1],panel:cluster?healthScore(cluster.snapshot,cluster):''};
  };
  const at=minutes=>new Date(Date.now()-minutes*60000).toISOString();
  const cluster=changes=>({id:'c',name:'c',targetType:'cluster',pollIntervalSeconds:60,lastError:null,lastSuccessfulPollAt:at(0),
    snapshot:{nodes:[],csvs:[],health:{storage:30,compute:30,resiliency:25,operations:15,score:100,evidenceComplete:true}},...changes});

  let view=render(cluster());
  assert.equal(view.score,'100');assert.match(view.panel,/<strong>100<\/strong>/);
  assert.match(view.page,/Everything is quiet\./);assert.match(view.page,/No active conditions require attention/);
  assert.match(render(null).page,/Everything is quiet\./);

  for(const [changes,reason] of [[{lastError:'unreachable',lastSuccessfulPollAt:at(3)},/The latest poll failed\./],[{lastSuccessfulPollAt:at(10)},/No poll has succeeded recently\./]]){
    view=render(cluster(changes));
    assert.equal(view.score,'—');assert.doesNotMatch(view.panel,/<strong>100<\/strong>/);
    assert.match(view.panel,reason);assert.match(view.panel,/last successful poll, \d+m ago\. The score was 100 then\./);
    assert.doesNotMatch(view.page,/Everything is quiet|No active conditions require attention/);
    assert.match(view.page,/the health of an environment is unknown/);
    // With an alert the panel lists it instead.
    assert.match(render(cluster(changes),[{clusterId:'c',severity:'warning'}]).page,/1 condition need attention\..*ALERT/s);
  }
});

test('blank threshold inputs are not coerced to numeric zero',()=>{
  assert.match(app,/const raw = input\.value\.trim\(\)/);
  assert.match(app,/if \(raw !== ''\) values\[input\.dataset\.thresholdKey\] = Number\(raw\)/);
});


test('checkpoint state becomes unknown when detailed VM inventory is incomplete',()=>{
  assert.match(app,/vmInventory\?\.complete !== true \|\| s\.vms\.some\(v => v\.checkpointStatusKnown === false\)/);
});


test('legacy snapshots without VM inventory proof fail closed in the UI',()=>{
  assert.match(app,/if \(!inventory \|\| typeof inventory !== 'object'\) return null/);
  assert.match(app,/s\.vmInventory\?\.complete !== true/);
  assert.match(app,/Snapshot predates VM inventory completeness tracking/);
  assert.match(app,/Inventory unverified/);
  assert.match(app,/totals\.vmUnknown \? '—' : totals\.vms/);
});


test('UI loads signed-in identity and renders the current HyperWatch role',()=>{
  assert.match(app,/dashboardRequest\('\/api\/auth\/me'\)/);
  assert.match(app,/accountMenuMarkup\(user,esc\)/);
  assert.match(accountMenu,/class="user-chip"/);
  assert.match(accountMenu,/esc\(user\.role\)/);
});

test('UI exposes administrative controls only to Admin and refresh only to Operator or Admin',()=>{
  assert.match(app,/const admin = state\.user\?\.capabilities\?\.admin === true/);
  assert.match(app,/const operator = state\.user\?\.capabilities\?\.operate === true/);
  assert.match(app,/admin \? .*data-action="access"/s);
  assert.match(app,/operator \? .*data-action="refresh"/s);
});

test('Access Control UI manages owned local-role direct members through the protected access API',()=>{
  assert.match(app,/function accessModal\(operation\)/);
  assert.match(app,/api\('\/api\/settings\/access'\)/);
  assert.match(app,/api\('\/api\/audit\?limit=25'\)/);
  assert.match(app,/\/api\/settings\/access\/members/);
  assert.match(app,/method:'POST'/);
  assert.match(app,/method:'DELETE'/);
  assert.match(app,/Manage the direct members of HyperWatch's owned local roles/);
  assert.match(app,/Nested domain-group membership/);
  assert.match(app,/Local administrator recovery/);
  assert.doesNotMatch(app,/roleGroups|Save role mappings|At least one Admin group is required/);
});


test('Connections UI keeps environment and collection identity administration browser-first',()=>{
  assert.match(app,/data-action="connections"/);
  assert.match(app,/async function connectionsModal\(operation\)/);
  assert.match(app,/api\('\/api\/settings\/collection-identity'\)/);
  assert.match(app,/api\('\/api\/settings\/collection-identity\/validate'/);
  assert.match(app,/\/api\/settings\/collection-identity\/restart/);
  assert.match(app,/\/api\/targets\/\$\{encodeURIComponent\(id\)\}\/test/);
  assert.match(app,/\/api\/targets\/\$\{encodeURIComponent\(id\)\}\/refresh/);
  assert.match(app,/data-connection-action="save"/);
  assert.match(app,/data-connection-action="test"/);
  assert.match(app,/data-connection-action="rediscover"/);
  assert.match(app,/collectionProfileId:'primary'/);
  assert.match(app,/Primary collection identity/);
  assert.match(app,/Passwords are transient and are never stored or returned by HyperWatch/);
  assert.match(app,/Changing the Collector identity affects only HyperWatchCollector/);
});

test('Connections UI never prepopulates or retains a fallback service-account password',()=>{
  assert.match(app,/const passwordInput=.*type="password".*autocomplete="\$\{esc\(autocomplete\)\}" value=""/s);
  assert.match(app,/passwordInput\('ci-password',\{placeholder:'Required only for service account'\}\)/);
  assert.match(app,/passwordInput\('ci-current-password',\{placeholder:'Required to prove rollback'\}\)/);
  assert.match(app,/if \(!serviceAccount\) clearPasswordFields\(\$\('#ci-password-wrap'\)\)/);
  assert.match(app,/const clearIdentityPasswords=\(\)=>clearPasswordFields/);
  assert.doesNotMatch(app,/configuredPassword|storedPassword|passwordEnc/);
  assert.doesNotMatch(app,/state\.[A-Za-z0-9_]*password/i);
});

test('Connections has one implementation and one Admin failure-safe binding',()=>{
  assert.equal((app.match(/async function connectionsModal\(operation\)/g)||[]).length,1);
  assert.equal((app.match(/\[data-action="connections"\].*openDialogSafely\('Connections', connectionsModal\)/g)||[]).length,1);
});


test('read-only empty state does not instruct a Reader to perform Admin-only environment setup',()=>{
  assert.match(app,/Environment configuration is maintained by HyperWatch Admins/);
  assert.match(app,/A HyperWatch Admin must add the first environment/);
});


test('Access Control has one implementation and one failure-safe binding',()=>{
  assert.equal((app.match(/async function accessModal\(operation\)/g)||[]).length,1);
  assert.equal((app.match(/\[data-action="access"\].*openDialogSafely\('Access Control', accessModal\)/g)||[]).length,1);
});


test('authentication loss clears previously loaded protected dashboard state',()=>{
  assert.match(app,/error\.status = r\.status/);
  assert.match(app,/\[401, 403, 503\]\.includes\(error\.status\)/);
  assert.match(app,/state\.clusters = \[\]/);
  assert.match(app,/state\.alerts = \[\]/);
  assert.match(app,/state\.selected = null/);
  assert.match(app,/state\.accessError = error\.status/);
  assert.match(app,/dismissModalIfAccessChanged\(null\)/);
  assert.match(app,/Your Windows account is not currently mapped to a HyperWatch role/);
  assert.match(app,/Identity service unavailable/);
});



test('Connections UI keeps permission proof tied to the active collection identity',()=>{
  assert.match(app,/Tested as/);
  assert.match(app,/diagnostics\?\.identity/);
  assert.match(app,/id="ci-restart"/);
  assert.match(app,/\/api\/settings\/collection-identity\/restart/);
  assert.match(app,/cluster\.lastDiagnostics = null/);
  assert.match(app,/cluster\.lastDiagnosticsAt = null/);
  assert.match(app,/ci-state/);
});


test('Connections UI blocks actions against unsaved connection edits',()=>{
  assert.match(app,/const setConnectionDirty = dirty =>/);
  assert.match(app,/testButton\.disabled = dirty/);
  assert.match(app,/rediscoverButton\.disabled = dirty/);
  assert.match(app,/Unsaved changes\. Save before testing or rediscovering\./);
  assert.match(app,/nameInput.*addEventListener\('input'.*setConnectionDirty\(true\)/s);
  assert.match(app,/typeInput\.addEventListener\('change'/);
  assert.match(app,/Environment type change requires identity-proven transition/);
  assert.match(app,/enabledInput\.addEventListener\('change', \(\) => setConnectionDirty\(true\)\)/);
  assert.match(app,/setConnectionDirty\(false\)/);
});

test('Connections UI refreshes visible connection truth after save and rediscovery',()=>{
  assert.match(app,/const refreshSummary = updated =>/);
  assert.match(app,/<span data-connection-summary="name">/);
  assert.match(app,/<span data-connection-summary="type" class="tag">/);
  assert.match(app,/summaryName\.textContent = updated\.name/);
  assert.match(app,/summaryType\.textContent = updated\.targetType === 'standalone' \? 'Standalone' : 'Cluster'/);
  assert.match(app,/typeInput\.value = updated\.targetType \|\| 'cluster'/);
  assert.match(app,/summaryEndpoint\.textContent = updated\.endpoint/);
  assert.match(app,/summaryEnabled\.textContent = updated\.enabled \? 'Enabled' : 'Disabled'/);
  assert.match(app,/summarySuccess\.textContent = updated\.lastSuccessfulPollAt/);
  assert.match(app,/summaryFailure\.textContent = updated\.lastError && updated\.lastAttemptAt/);
  assert.match(app,/summaryError\.hidden = !updated\.lastError/);
  assert.ok((app.match(/refreshSummary\(updated\)/g)||[]).length >= 2);
});

test('Step 2 Connections UI exposes only installed target transitions and uses the identity-proven transition endpoint',()=>{
  assert.match(app,/const installedTargetTypes = new Set/);
  assert.match(app,/type === cluster\.targetType \|\| installedTargetTypes\.has\(type\)/);
  assert.match(app,/<label>Environment type<select data-connection-field="type">/);
  assert.match(app,/const transitioning = nextTargetType !== cluster\.targetType/);
  assert.match(app,/window\.confirm\([\s\S]*identity before preserving this environment and its history/);
  assert.match(app,/\? `\/api\/targets\/\$\{encodeURIComponent\(id\)\}\/transition`/);
  assert.match(app,/method:transitioning \? 'POST' : 'PUT'/);
  assert.match(app,/\{\.\.\.payload,targetType:nextTargetType\}/);
  assert.match(app,/Environment type transition completed\. Environment continuity was proven and retained history remains attached/);
});


test('Alert Policy UI is browser-first across global, cluster, and resource scopes',()=>{
  assert.match(app,/data-action="thresholds">\$\{navIcon\('thresholds'\)\}<span>Alert Policy<\/span>/);
  assert.match(app,/function policyResourceOptions\(cluster\)/);
  assert.match(app,/add\('csv', 'CSV', cluster\.snapshot\.csvs\)/);
  assert.match(app,/add\('host', 'Host', cluster\.snapshot\.nodes\)/);
  assert.match(app,/add\('vm', 'VM', cluster\.snapshot\.vms\)/);
  assert.match(app,/data-family-override/);
  assert.match(app,/data-family-key/);
  assert.match(app,/Inherited · \$\{thresholdInheritedFrom\(key\)\}/);
  assert.match(app,/Inherited · \$\{familyInheritedFrom\(key\)\}/);
  assert.match(app,/Reset resource to inherited/);
  assert.match(app,/Reset \$\{environmentScopeLabel\.toLowerCase\(\)\} to inherited/);
  assert.match(app,/window\.confirm/);
  assert.match(app,/input\.value = thresholdBase\[key\] \?\? ''/);
  assert.match(app,/input\.checked = familyBase\[key\] !== false/);
  assert.match(app,/Save alert policy/);
});

test('resource alert policy handles Windows names case-insensitively',()=>{
  assert.match(app,/function findNamedOverride\(map, resourceName\)/);
  assert.match(app,/item\.toLowerCase\(\) === wanted/);
  assert.match(app,/deleteResourceOverride\(root, clusterId, kind, resourceName\)/);
});

test('Step 2 standalone VM policy hides cluster-only VM movement controls and preserves dormant overrides',()=>{
  assert.match(app,/item\.applies\?\.includes\(resourceKind\) &&[\s\S]*!isStandaloneEnvironment \|\| item\.applies\?\.includes\('standalone'\)/);
  assert.ok((app.match(/Object\.entries\(resourceThresholds\)\.filter\(\(\[key\]\) => !visibleThresholdKeys\.has\(key\)\)/g)||[]).length >= 2);
  assert.ok((app.match(/Object\.entries\(resourceFamilies\)\.filter\(\(\[key\]\) => !visibleFamilyKeys\.has\(key\)\)/g)||[]).length >= 2);
  assert.match(app,/setResourceOverride\([\s\S]*\{\.\.\.preservedThresholds, \.\.\.thresholds\}/);
  assert.match(app,/setResourceOverride\([\s\S]*\{\.\.\.preservedFamilies, \.\.\.families\}/);
});

test('Email UI separates notification routing from SMTP transport',()=>{
  assert.match(app,/api\('\/api\/settings\/notifications'\)/);
  assert.match(app,/Notification policy/);
  assert.match(app,/SMTP transport/);
  assert.match(app,/data-notification-event/);
  assert.match(app,/data-notification-category/);
  assert.match(app,/const standaloneOnly = installedCapabilities\.includes\('standalone'\) && !installedCapabilities\.includes\('cluster'\)/);
  assert.match(app,/visibleNotificationCategories = standaloneOnly/);
  assert.match(app,/item\.applies\?\.includes\('standalone'\)/);
  assert.match(app,/const categories = \{\.\.\.\(notification\.categories \|\| \{\}\)\}/);
  assert.match(app,/id="s-auth"/);
  assert.match(app,/Username \/ password/);
  assert.match(app,/\/api\/settings\/smtp\/connection-test/);
  assert.match(app,/Test connection/);
  assert.match(app,/Send styled test/);
  assert.match(app,/notificationPolicy:policy/);
  assert.match(app,/const saved = await api\('\/api\/settings\/smtp'/);
  assert.match(app,/passwordInput\('s-pass',\{placeholder:f\.passwordConfigured\?'Configured — leave blank to keep':'Required for LOGIN'\}\)/);
  assert.match(app,/const clearSmtpPassword=\(\)=>clearPasswordFields/);
  assert.match(app,/if\(payload\.auth==='login'&&password\)\s*\{\s*payload\.password=password/);
  assert.doesNotMatch(app,/\$\('#s-pass'\)\.value = saved\.password/);
  assert.match(app,/Email settings saved/);
});


test('maintenance UI is Operator-capable, resource-aware, and keeps suppressed-event history visible',()=>{
  assert.match(app,/dashboardRequest\('\/api\/maintenance'\)/);
  assert.match(app,/data-action="maintenance"/);
  assert.match(app,/Maintenance active/);
  assert.match(app,/maintenanceForCluster/);
  assert.match(app,/openMaintenanceModal/);

  assert.match(maintenanceUi,/Schedule Maintenance/);
  assert.match(maintenanceUi,/Selected resources/);
  assert.match(maintenanceUi,/data-mw-resource-kind/);
  assert.match(maintenanceUi,/Leave blank for until ended/);
  assert.match(maintenanceUi,/\/api\/maintenance\/.*\/end/);
  assert.match(maintenanceUi,/maintenance-description/);
  assert.match(maintenanceUi,/window\.description/);
  assert.match(maintenanceUi,/Suppressed email events/);
  assert.match(maintenanceUi,/maintenanceReasons/);
  assert.match(maintenanceUi,/Suppressed by/);
  assert.match(maintenanceUi,/hasClusters \? 'cluster' : 'global'/);
  assert.match(maintenanceUi,/b\.endedAt \|\| b\.endsAt \|\| b\.updatedAt/);
  assert.match(maintenanceUi,/Collection, health scoring, and alert history continue normally/);
  assert.match(maintenanceUi,/maintenance-resource-missing/);
  assert.match(maintenanceUi,/Not currently discovered/);
  assert.match(maintenanceUi,/selectedResources/);
  assert.match(maintenanceUi,/discoveredKeys/);
  assert.match(maintenanceUi,/draftResources/);
  assert.match(maintenanceUi,/captureResources/);
  assert.match(maintenanceUi,/draftResources = \[\]/);
  assert.match(maintenanceUi,/const applicableKinds = new Set/);
  assert.match(maintenanceUi,/priorModelSelections/);
  assert.match(maintenanceUi,/Not applicable to current environment type/);
  assert.match(maintenanceUi,/Previous selections/);
  assert.match(maintenanceUi,/Created by/);
  assert.match(maintenanceUi,/Lifecycle/);
  assert.match(maintenanceUi,/Scheduled windows end automatically/);
  assert.match(maintenanceUi,/Maintenance data is unavailable/);
  assert.match(maintenanceUi,/names\.slice\(0, 6\)/);
  assert.match(maintenanceUi,/Current environment inventory is unavailable/);
  assert.doesNotMatch(maintenanceUi,/Current cluster inventory is unavailable/);
  assert.match(maintenanceUi,/>Environment<\/option>/);
  assert.match(maintenanceUi,/<label id="mw-cluster-wrap">Environment<select id="mw-cluster">/);
  assert.match(maintenanceUi,/cluster\.targetType === 'standalone'/);
  assert.match(app,/maintenanceResourceSummary/);
  assert.match(app,/names\.slice\(0, 4\)/);
});


test('Add Environment test surfaces degraded telemetry without inventing inventory counts',()=>{
  // #102 explicitly replaces the old misleading "Access was reached" copy.
  // Preserve the failure-visibility contract while checking its new renderer.
  assert.match(app,/connectionFailureDetails\(r,\{password:/);
  assert.match(app,/connectionFailureKind\(details\)/);
  assert.match(app,/The host has not supplied enough verified monitoring data/);
  assert.doesNotMatch(app,/Access was reached, but HyperWatch could not prove all required telemetry/);
});


test('0.6 History UI is available to signed-in users and keeps operator mutations separate',()=>{
  assert.match(app,/data-action="history">\$\{navIcon\('history'\)\}<span>History<\/span>/);
  assert.equal((app.match(/<button class="ghost nav-item" data-action="history"/g)||[]).length,1);
  assert.match(app,/openDialogSafely\('History & Timeline', operation => openHistoryModal\(\{\.\.\.operation,state,esc,when\}\)\)/);
  assert.match(historyUi,/api\('\/api\/history\?'/);
  assert.match(historyUi,/api\('\/api\/timeline\?'/);
  assert.match(historyUi,/api\('\/api\/alerts\/history\?'/);
  assert.match(historyUi,/data-alert-ack/);
  assert.match(historyUi,/data-alert-note/);
  assert.match(historyUi,/capabilities\?\.operate\s*!==\s*true/);
  assert.match(historyUi,/Acknowledgement changes workflow state only/);
  assert.match(historyUi,/HyperWatch does not claim causality/);
  assert.match(historyUi,/correlation only/);
  assert.match(historyUi,/const alertQuery = new URLSearchParams\(\{\s*clusterId,\s*range,/s);
  assert.match(historyUi,/history\.corruptSamples > 0/);
  assert.match(historyUi,/History is partial\./);
  assert.match(historyUi,/could not be read and were excluded/);
});

test('0.6 History UI preserves unknown telemetry and total IOPS truth',()=>{
  assert.match(historyUi,/value\s*==\s*null\s*\?\s*'—'/);
  assert.match(historyUi,/totalIops/);
  assert.doesNotMatch(historyUi,/\|\|0\).*historySparkline\(csv\.points,'readIops'/);
});


test('0.7 System Administration is visible to authenticated users with Admin-only lifecycle mutations',()=>{
  assert.match(app,/data-action="system">\$\{navIcon\('system'\)\}<span>System<\/span>/);
  assert.equal((app.match(/<button class="ghost nav-item" data-action="system"/g)||[]).length,1);
  assert.match(app,/openDialogSafely\('System Administration', operation => openSystemModal\(\{\.\.\.operation,state,esc,when\}\)\)/);
  assert.match(systemUi,/api\('\/api\/system'\)/);
  assert.match(systemUi,/Application/);
  assert.match(systemUi,/Schema/);
  assert.match(systemUi,/Data usage/);
  assert.match(systemUi,/Snapshot retention/);
  assert.match(systemUi,/Collector queue/);
  assert.match(systemUi,/SMTP outbox queued/);
  assert.match(systemUi,/Last background job/);
  assert.match(systemUi,/Authentication and collection identity/);
  assert.match(systemUi,/Backup status/);
  assert.match(systemUi,/Last restore state/);
  assert.match(systemUi,/Last restore requires attention/);
  assert.match(systemUi,/restore\?\.error/);
  assert.match(systemUi,/Diagnostics/);
  assert.match(systemUi,/capabilities\?\.admin===true/);
  assert.match(systemUi,/data-system-backup/);
  assert.match(systemUi,/data-system-self-test/);
  assert.match(systemUi,/data-system-export/);
});

test('project attribution stays visible in documentation and the read-only System About section',async()=>{
  const [readme,docs,license,notice]=await Promise.all([
    readFile('README.md','utf8'),
    readFile('docs/README.md','utf8'),
    readFile('LICENSE','utf8'),
    readFile('NOTICE.md','utf8')
  ]);
  assert.match(readme,/HyperWatch was originally created by \*\*Eric Black\*\*/);
  assert.match(docs,/HyperWatch was originally created by \*\*Eric Black\*\*/);
  assert.match(license,/^\s*GNU AFFERO GENERAL PUBLIC LICENSE\r?$/m);
  assert.match(license,/^\s*Version 3, 19 November 2007\r?$/m);
  assert.match(notice,/^Copyright \(c\) 2026 Eric Black\r?$/m);
  assert.match(notice,/section 7\(b\)/);
  assert.match(notice,/based on HyperWatch by Eric Black/);
  assert.match(systemUi,/section\('About HyperWatch'/);
  assert.match(systemUi,/row\('Original creator','Eric Black',esc\)/);
  assert.match(systemUi,/row\('License','GNU AGPL-3\.0',esc\)/);
  assert.match(systemUi,/row\('Copyright','© 2026 Eric Black',esc\)/);
  assert.ok(systemUi.indexOf("section('About HyperWatch'")<systemUi.indexOf("'<div class=\"system-actions\">"),
    'read-only authorship credit is available regardless of Admin capabilities');
});

test('0.7 System Administration keeps unknown and incomplete recovery state explicit',()=>{
  assert.match(systemUi,/return 'Unknown'/);
  assert.match(systemUi,/No self-test has been recorded yet/);
  assert.match(systemUi,/Validated for this server\. A new server needs extra setup/);
  assert.match(systemUi,/To restore it on a new or rebuilt server, you will also need/);
  assert.match(systemUi,/restore\?\.at\?'Unknown':'Not performed'/);
  assert.match(systemUi,/Configuration export failed/);
  assert.match(systemUi,/error\?\.status===503/);
  assert.match(systemUi,/Self-test completed with failures/);
  assert.doesNotMatch(systemUi,/passwordEnc/);
});


test('0.8 UI exposes transparent CPU headroom, placement spread, CSV coverage, and forecast confidence',()=>{
  assert.match(app,/CPU is not a scheduler guarantee/);
  assert.match(app,/Workload Placement/);
  assert.match(app,/VM-count spread/);
  assert.match(app,/Memory-utilization spread/);
  assert.match(app,/logicalProcessorCount/);
  assert.match(app,/forecastConfidence/);
  assert.match(app,/performanceSampledNodeCount/);
  assert.match(app,/nodes sampled/);
});

test('0.8 history UI carries CPU headroom, placement spread, and non-causal relocation labels',()=>{
  assert.match(historyUi,/CPU headroom/);
  assert.match(historyUi,/Placement RAM spread/);
  assert.match(historyUi,/forecastConfidence/);
  assert.match(historyUi,/CSVFS/);
  assert.match(historyUi,/VM relocation burst/);
  assert.match(historyUi,/Host\/VM correlation/);
  assert.match(historyUi,/correlation only/);
});
