// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {signOffManagedDesktops} from './managed-rdp-control.js';
import {accountMenuMarkup,bindAccountMenu,createAccountSession} from './account-menu.js';
import {createDialogManager,isStaleUiError} from './dialog-lifetime.js';
import {openMaintenanceModal} from './maintenance-ui.js';
import {bindRemoteAccessActions, remoteAccessVmCells, closeManagedRemoteWindows} from './remote-access-ui.js';
import {openHistoryModal} from './history-ui.js';
import {openSystemModal} from './system-ui.js';
import {connectionFailureDetails,connectionFailureKind} from './connection-feedback.js';
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#039;'}[c]));
const accountSession=createAccountSession(()=>globalThis.sessionStorage);
const accountView={open:false,appearance:false};
let disposeAccountMenu=()=>{};
const applicationBase = new URL('.', import.meta.url);
const applicationUrl = value => {
  const raw = String(value ?? '');
  return new URL(raw.startsWith('/') ? raw.slice(1) : raw, applicationBase);
};

const api = async (path, init = {}) => {
  const requestOwner=accountSession.capture();
  const {timeoutMs=0,...options}=init;
  options.signal=options.signal?AbortSignal.any([options.signal,requestOwner.signal]):requestOwner.signal;
  const timeout=timeoutMs>0?AbortSignal.timeout(timeoutMs):null;
  if(timeout)options.signal=options.signal?AbortSignal.any([options.signal,timeout]):timeout;
  try {
  const r = await fetch(applicationUrl(path), {headers: {'Content-Type': 'application/json'}, ...options});
  accountSession.assert(requestOwner);
  if (!r.ok) {
    const j = await r.json().catch(() => ({error: r.statusText}));
    accountSession.assert(requestOwner);
    const error = new Error(j.error || r.statusText);
    error.status = r.status;
    if(j.outcomeIndeterminate===true)error.outcomeIndeterminate=true;
    throw error;
  }
  const result=r.status === 204 ? null : await r.json();
  accountSession.assert(requestOwner);
  return result;
  }catch(error){
    if(timeout?.aborted&&!init.signal?.aborted&&!requestOwner.signal.aborted){
      const expired=new Error('The server response deadline expired.');expired.name='TimeoutError';throw expired;
    }
    throw error;
  }
};

const bytes = value => {
  if (value == null || value === '' || !Number.isFinite(Number(value)) || Number(value) < 0) return '—';
  const n = Number(value);
  if (n === 0) return '0 B';
  const units = ['B','KB','MB','GB','TB','PB'];
  const i = Math.min(Math.floor(Math.log(n) / Math.log(1024)), units.length - 1);
  return `${(n / 1024 ** i).toFixed(i < 3 ? 0 : 1)} ${units[i]}`;
};
const compact = value => {
  if (value == null || value === '' || !Number.isFinite(Number(value)) || Number(value) < 0) return '—';
  const n = Number(value);
  return n >= 1e6 ? `${(n/1e6).toFixed(1)}m` : n >= 1e3 ? `${(n/1e3).toFixed(1)}k` : n.toFixed(0);
};
const pct = value => {
  if (value == null || value === '' || !Number.isFinite(Number(value))) return '—';
  const n = Number(value);
  return n >= 0 && n <= 100 ? `${n.toFixed(0)}%` : '—';
};
const healthNumber = (value,{max=100,positive=false}={}) => {
  if(value==null||value===''||typeof value==='boolean')return null;
  const number=Number(value);
  return Number.isFinite(number)&&number>=(positive?Number.EPSILON:0)&&number<=max?number:null;
};
const healthScoreText = value => {
  const score=healthNumber(value);
  return score==null?'—':String(score);
};
// Stored values can come from a monitored host. Whatever is not a count must not become part of the page.
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : '—';
const alertTone = alert => alert.severity === 'critical' ? 'critical' : 'warning';
const registeredVmCount = snapshot => {
  const inventory = snapshot?.vmInventory;
  if (!inventory || typeof inventory !== 'object') return null;
  const expected = inventory.expectedCount;
  if (expected != null && expected !== '' && Number.isInteger(Number(expected)) && Number(expected) >= 0) return Number(expected);
  return null;
};
const ago = iso => {
  if (!iso) return 'Never';
  const time = new Date(iso).getTime();
  if (!Number.isFinite(time)) return 'Unknown';
  const s = Math.max(0, Math.floor((Date.now() - time) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s/60)}m ago`;
  if (s < 86400) return `${Math.floor(s/3600)}h ago`;
  return `${Math.floor(s/86400)}d ago`;
};
const when = iso => {
  if (!iso) return 'Unknown';
  const date = new Date(iso);
  return Number.isFinite(date.getTime()) ? date.toLocaleString([], {dateStyle:'medium', timeStyle:'short'}) : 'Unknown';
};
const freshness = cluster => {
  const success = cluster.lastSuccessfulPollAt || cluster.lastPollAt;
  if (!success) return {state: 'unknown', label: 'No successful poll'};
  const successTime = new Date(success).getTime();
  if (!Number.isFinite(successTime)) return {state: 'unknown', label: 'Invalid poll timestamp'};
  const ageSeconds = Math.max(0, (Date.now() - successTime) / 1000);
  const delayedAfter = Math.max(Number(cluster.pollIntervalSeconds || 60) * 2, 120);
  const staleAfter = Math.max(Number(cluster.pollIntervalSeconds || 60) * 5, 300);
  if (ageSeconds >= staleAfter) return {state: 'stale', label: `Stale · ${ago(success)}`};
  if (ageSeconds >= delayedAfter) return {state: 'delayed', label: `Delayed · ${ago(success)}`};
  return {state: 'fresh', label: ago(success)};
};
// The stored values are no longer current: the latest poll failed, or none succeeded for a while.
const pollOutdated = cluster => Boolean(cluster.lastError) || ['stale','unknown'].includes(freshness(cluster).state);
const icon = n => ({cluster:'◈',host:'▣',vm:'▱',disk:'▰',critical:'▲',warning:'◆',bell:'●',refresh:'↻',back:'‹',plus:'＋',check:'✓'}[n] || '•');
const navIcon = name => {
  const paths = {
    overview:'<path d="M3 11.5 12 4l9 7.5"/><path d="M5.5 10.5V20h13v-9.5"/><path d="M9.5 20v-6h5v6"/>',
    history:'<circle cx="12" cy="12" r="8.5"/><path d="M12 7.5v5l3.5 2"/>',
    maintenance:'<path d="M14.8 6.2a4 4 0 0 0-5 5L4 17l3 3 5.8-5.8a4 4 0 0 0 5-5l-2.4 2.4-3-3 2.4-2.4Z"/>',
    system:'<circle cx="12" cy="12" r="3"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M5 5l2 2m10 10 2 2M19 5l-2 2M7 17l-2 2"/>',
    connections:'<rect x="4" y="5" width="16" height="5" rx="1.5"/><rect x="4" y="14" width="16" height="5" rx="1.5"/><path d="M8 10v4m8-4v4"/>',
    remote:'<rect x="3.5" y="4.5" width="17" height="12" rx="1.5"/><path d="M9 20h6m-3-3.5V20"/>',
    thresholds:'<path d="M4 6h10m4 0h2M4 12h3m4 0h9M4 18h8m4 0h4"/><circle cx="16" cy="6" r="2"/><circle cx="9" cy="12" r="2"/><circle cx="14" cy="18" r="2"/>',
    email:'<rect x="3.5" y="5" width="17" height="14" rx="2"/><path d="m5 7 7 5 7-5"/>',
    access:'<circle cx="9" cy="8" r="3"/><path d="M3.5 19c.5-4 2.5-6 5.5-6 2 0 3.5.8 4.5 2"/><path d="M15 12.5 18 11l3 1.5v3.3c0 2-1.2 3.7-3 4.7-1.8-1-3-2.7-3-4.7Z"/>'
  };
  return '<svg class="nav-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' + (paths[name] || paths.overview) + '</svg>';
};

let state = {user: null, clusters: [], monitoringCapabilities: ['cluster'], alerts: [], maintenance: {windows: [], suppressed: []}, readiness: null, selected: null, loadedAt: null, loadError: null, accessError: null};
let loadSerial = 0;
let activeDashboardLoad = 0;
let checkingIdentity = 0;
let confirmedIdentityLoad = 0;
// The installed readiness helper may need a minute; leave room for the HTTP response.
const dashboardRequest = path => api(path,{timeoutMs:90000});
// Request ownership survives replacement of the rendered refresh button.
const clusterRefreshes = new Map();
const clusterRefreshErrors = new Map();

const userAccessSignature = user => user
  ? [user.name || '', user.role || '', user.capabilities?.admin === true ? 'admin' : '', user.capabilities?.operate === true ? 'operator' : '', user.capabilities?.read === true ? 'reader' : ''].join('|')
  : 'anonymous';

const dialogs=createDialogManager({identity:()=>userAccessSignature(state.user),request:api,mount:showModal,refresh:load});

function clearProtectedUiState({clearDom=false}={}) {
  loadSerial++;
  dialogs.cancel();
  state.user = null;
  resetEstateForIdentity();
  state.loadError = null;
  state.accessError = null;
  if (clearDom) $('#app')?.replaceChildren();
}

function resetEstateForIdentity() {
  state.clusters = [];
  state.monitoringCapabilities = ['cluster'];
  state.alerts = [];
  state.maintenance = {windows: [], suppressed: []};
  state.readiness = null;
  state.selected = null;
  state.loadedAt = null;
  clusterRefreshes.clear();
  clusterRefreshErrors.clear();
}

function dismissModalIfAccessChanged(nextUser) {
  if(dialogs.signature&&dialogs.signature!==userAccessSignature(nextUser))dialogs.cancel();
  const backdrop=$('#modal');
  if(!backdrop||backdrop.dataset.authSignature===userAccessSignature(nextUser))return;
  backdrop._hyperwatchClose?.({restoreFocus:false});
}

async function openDialogSafely(title, opener) {
  const needed=['Connections','Access Control','Email Alerting','Alert Policy','Remote Access','Add Hyper-V Environment','VM RDP target'].includes(title)
    ? 'admin' : title.includes('Maintenance') ? 'operate' : 'read';
  if(state.user?.capabilities?.[needed]!==true)return;
  const operation=dialogs.begin();
  operation.showModal(title,'<div class="modal-intro" role="status">Loading...</div>');
  try {
    await opener(operation);
  } catch(error) {
    if(isStaleUiError(error)||!operation.current())return;
    if([401,403,503].includes(error?.status)){
      await load().catch(()=>{});
      if(!operation.current())return;
    }
    operation.showModal(title,`<div class="error modal-load-error" role="alert"><strong>${esc(title)} could not be loaded.</strong><span>${esc(error?.message||'Request failed')}</span></div>`);
  }
}

async function load(identityRequest) {
  if(accountSession.signedOff()){render();return;}
  const serial = ++loadSerial;
  activeDashboardLoad = serial;
  try {
    // Apply confirmed identity changes even when an unrelated dashboard request fails.
    const user = await (identityRequest || dashboardRequest('/api/auth/me'));
    if (serial !== loadSerial) return;
    const identityChanged = state.user !== null && userAccessSignature(state.user) !== userAccessSignature(user);
    dismissModalIfAccessChanged(user);
    state.user = user;
    confirmedIdentityLoad = serial;
    if (identityChanged) {
      resetEstateForIdentity();
      render();
    }
    const [targets, capabilityState, alerts, maintenance, readiness] = await Promise.all([
      dashboardRequest('/api/targets'),
      dashboardRequest('/api/capabilities'),
      dashboardRequest('/api/alerts'),
      dashboardRequest('/api/maintenance'),
      user?.capabilities?.admin===true ? dashboardRequest('/api/onboarding/readiness') : Promise.resolve(null)
    ]);
    if (serial !== loadSerial) return;
    state.clusters = targets;
    state.monitoringCapabilities = Array.isArray(capabilityState?.monitoring) ? capabilityState.monitoring : ['cluster'];
    state.alerts = alerts;
    state.maintenance = maintenance || {windows: [], suppressed: []};
    state.readiness = user?.capabilities?.admin===true ? readiness : null;
    state.loadedAt = new Date();
    state.loadError = null;
    state.accessError = null;
    if (!state.selected) {
      const params = new URLSearchParams(location.search);
      const requested = params.get('target') || params.get('cluster');
      if (requested && targets.some(target => target.id === requested)) state.selected = requested;
    }
    if (state.selected && !targets.some(target => target.id === state.selected)) state.selected = null;
    render();
  } catch (error) {
      if(isStaleUiError(error))return;
    if (serial === loadSerial) {
      state.loadError = error.message || 'API unavailable';
      if ([401, 403, 503].includes(error.status)) {
        dismissModalIfAccessChanged(null);
        state.user = null;
        resetEstateForIdentity();
        state.accessError = error.status;
      }
      render();
    }
    throw error;
  } finally {
    if (activeDashboardLoad === serial) activeDashboardLoad = 0;
  }
}

async function pollDashboard() {
  if (accountSession.signedOff()) return;
  const serial=loadSerial;
  if (activeDashboardLoad !== serial || !serial) return load();
  // Slow estate data keeps its request. A confirmed change of identity supersedes it.
  if (confirmedIdentityLoad !== serial || checkingIdentity === serial) return;
  checkingIdentity=serial;
  try {
    const identity=dashboardRequest('/api/auth/me');
    let user;
    try { user=await identity; }
    catch (error) {
      if (serial === loadSerial && [401,403,503].includes(error.status)) return load(identity);
      throw error;
    }
    if (serial === loadSerial && userAccessSignature(user) !== userAccessSignature(state.user)) return load(identity);
  } finally {
    if (checkingIdentity === serial) checkingIdentity=0;
  }
}

const activeMaintenanceWindows = () => (state.maintenance?.windows || []).filter(window => window.status === 'active');
const maintenanceForCluster = clusterId => activeMaintenanceWindows().filter(window => window.scopeType === 'global' || window.clusterId === clusterId);
const maintenanceResourceSummary = resources => {
  const names = (Array.isArray(resources) ? resources : []).map(resource => resource?.name).filter(Boolean);
  const visible = names.slice(0, 4).join(', ');
  return names.length > 4 ? `${visible} +${names.length - 4} more` : visible;
};
const maintenanceScopeLabel = window => {
  if (window.scopeType === 'global') return 'Entire estate';
  const clusterName = state.clusters.find(cluster => cluster.id === window.clusterId)?.name || window.clusterName || 'Environment';
  if (window.scopeType === 'cluster') return clusterName;
  const resources = maintenanceResourceSummary(window.resources);
  return resources ? `${clusterName} · ${resources}` : clusterName;
};

function firstRunReadinessPanel(){
  const readiness=state.readiness;
  // Onboarding belongs on Overview; never bury an active environment detail page behind setup guidance.
  if(state.selected||state.user?.capabilities?.admin!==true||!readiness||readiness.complete===true)return '';
  const items=Array.isArray(readiness.items)?readiness.items:[];
  return `<section class="first-run-readiness" aria-label="Finish configuring HyperWatch">
    <div class="first-run-head">
      <div><strong>Finish configuring HyperWatch</strong><span>Complete these setup items before treating monitoring as production-ready.</span></div>
      <span class="readiness-count">${items.filter(item=>item.ready===true).length}/${items.length}</span>
    </div>
    <div class="first-run-items">
      ${items.map(item=>`<div class="first-run-item ${item.ready?'ready':'pending'}">
        <span class="readiness-mark" aria-hidden="true">${item.ready?'✓':'○'}</span>
        <div><strong>${esc(item.label||item.id)}</strong><span>${esc(item.detail||'')}</span></div>
      </div>`).join('')}
    </div>
    <div class="first-run-actions">
      <button class="ghost" data-action="connections">Connections</button>
      <button class="primary" data-action="add">Add Environment</button>
    </div>
  </section>`;
}

function shell(content) {
  const hasCollectionIssues = state.clusters.some(c => c.lastError || (c.snapshot && c.snapshot.health?.evidenceComplete !== true) || ['stale','unknown'].includes(freshness(c).state));
  const statusText = state.accessError === 401 ? 'Authentication required'
    : state.accessError === 403 ? 'Access denied'
      : state.accessError === 503 ? 'Identity service unavailable'
        : state.loadError ? 'Dashboard connection lost'
          : hasCollectionIssues ? 'Collection issues' : 'Monitoring active';
  const user = state.user;
  const admin = user?.capabilities?.admin === true;
  const operator = user?.capabilities?.operate === true;
  const activeMaintenance = activeMaintenanceWindows();
  const overviewActive = !state.selected ? ' active' : '';
  return `<div class="app">
    <header class="topbar">
      <div class="brand">
        <img class="brandmark" src="assets/hyperwatch-mark.svg" alt="" aria-hidden="true">
        <div class="brand-copy"><strong>HyperWatch</strong><span>Hyper-V Operations Console</span></div>
      </div>
      <div class="topbar-right">
        <div class="header-status ${state.loadError ? 'error' : hasCollectionIssues ? 'warning' : ''}"><span class="status-pulse"></span><span>${statusText}</span></div>
        ${user ? accountMenuMarkup(user,esc) : ''}
      </div>
    </header>
    <div class="workspace">
      <aside class="sidebar">
        <nav class="side-nav" aria-label="HyperWatch navigation">
          <div class="nav-section">
            <span class="nav-section-label">Monitor</span>
            <button class="ghost nav-item${overviewActive}" data-action="home">${navIcon('overview')}<span>Overview</span></button>
            ${user ? `<button class="ghost nav-item" data-action="history">${navIcon('history')}<span>History</span></button>` : ''}
            ${operator ? `<button class="ghost nav-item" data-action="maintenance">${navIcon('maintenance')}<span>Maintenance</span>${activeMaintenance.length ? `<span class="nav-count">${activeMaintenance.length}</span>` : ''}</button>` : ''}
          </div>
          ${user ? `<div class="nav-section">
            <span class="nav-section-label">Administration</span>
            <button class="ghost nav-item" data-action="system">${navIcon('system')}<span>System</span></button>
            ${admin ? `<button class="ghost nav-item" data-action="connections">${navIcon('connections')}<span>Connections</span></button>
            <button class="ghost nav-item" data-action="remote-access">${navIcon('remote')}<span>Remote Access</span></button>
            <button class="ghost nav-item" data-action="thresholds">${navIcon('thresholds')}<span>Alert Policy</span></button>
            <button class="ghost nav-item" data-action="smtp">${navIcon('email')}<span>Email</span></button>
            <button class="ghost nav-item" data-action="access">${navIcon('access')}<span>Access</span></button>
            <button class="ghost nav-item mobile-add-cluster" data-action="add">${icon('plus')}<span>Add Environment</span></button>` : ''}
          </div>` : ''}
        </nav>
        ${admin ? `<div class="sidebar-footer"><button class="primary add-cluster" data-action="add">${icon('plus')} Add Environment</button></div>` : ''}
      </aside>
      <div class="workspace-main">
        ${state.loadError && !state.accessError ? `<div class="connection-banner"><strong>HyperWatch API unavailable.</strong><span>${esc(state.loadError)} · Last successful dashboard refresh ${state.loadedAt ? ago(state.loadedAt.toISOString()) : 'never'}.</span></div>` : ''}
        ${activeMaintenance.length ? `<div class="maintenance-banner"><strong>Maintenance active</strong><span>${esc(activeMaintenance.map(window => maintenanceScopeLabel(window) + ' · ' + window.reason).join(' · '))}</span></div>` : ''}
        ${firstRunReadinessPanel()}
        ${content}
      </div>
    </div>
  </div>`;
}
function accessUnavailable() {
  const title = state.accessError === 403 ? 'Access denied'
    : state.accessError === 503 ? 'Identity service unavailable'
      : 'Authentication required';
  const detail = state.accessError === 403
    ? 'Your Windows account is not currently mapped to a HyperWatch role.'
    : state.accessError === 503
      ? 'HyperWatch could not verify access. Retry after the service recovers. If the problem persists, ask an administrator to check the service and its Windows authorization provider.'
      : 'Sign in with an authorized Windows account through the HyperWatch HTTPS site.';
  return `<main class="page access-state"><section class="panel"><h1>${esc(title)}</h1><p>${esc(detail)}</p></section></main>`;
}

function signOff(){
  const managed=closeManagedRemoteWindows();
  if(managed)signOffManagedDesktops().catch(()=>{});
  accountSession.signOff();accountView.open=false;accountView.appearance=false;
  clearPasswordFields(document);$('#modal')?._hyperwatchClose?.({restoreFocus:false});
  clearProtectedUiState({clearDom:true});render();$('#signed-off-title')?.focus();
}
// Every refresh draws the whole page again. A long list keeps its place, and the
// focus of someone who uses the keyboard stays on the same control.
let renderedView;
const scrolledLists=()=>[...document.querySelectorAll('#app .table-scroll')];
const focusNames=['data-appearance','data-account-toggle','data-account-appearance','data-account-signoff',
  'data-action','data-cluster','data-vm-id','data-rdp-connect','data-rdp-target'];
const focusedControl=()=>{
  const node=document.activeElement?.closest?.('#app button');
  if(!node?.matches('[data-account-menu] button,:focus-visible'))return null;
  const selector=focusNames.filter(name=>node.hasAttribute(name)).map(name=>`[${name}="${CSS.escape(node.getAttribute(name))}"]`).join('');
  return selector?{selector,index:[...document.querySelectorAll(selector)].indexOf(node)}:null;
};
function render() {
  const focused=focusedControl();
  const places=renderedView===state.selected?scrolledLists().map(node=>[node.scrollTop,node.scrollLeft]):[];
  renderedView=state.selected;
  disposeAccountMenu();
  if(accountSession.signedOff()){
    $('#app').innerHTML=`<main class="signed-off-page"><section class="signed-off-card"><img src="assets/hyperwatch-mark.svg" alt="" aria-hidden="true"><p class="signed-off-brand">HyperWatch</p><h1 id="signed-off-title" tabindex="-1">You’re signed off</h1><p>Your HyperWatch view has been cleared. Sign in again to continue with your Windows account.</p><button class="primary" data-sign-in>Sign in</button></section></main>`;
    $('[data-sign-in]').onclick=()=>{accountSession.signIn();clearProtectedUiState({clearDom:true});load().catch(()=>{});};
    return;
  }
  const cluster = state.clusters.find(x => x.id === state.selected);
  const content = state.accessError ? accessUnavailable() : (cluster ? clusterView(cluster) : dashboard());
  $('#app').innerHTML = shell(content);
  bind();
  const lists=scrolledLists();
  if(lists.length===places.length)lists.forEach((node,index)=>{[node.scrollTop,node.scrollLeft]=places[index];});
  if(focused)document.querySelectorAll(focused.selector)[focused.index]?.focus({preventScroll:true});
}

function metric(sym, label, value, tone = '') {
  const key = String(label || 'metric').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  return `<div class="metric metric-${key} ${tone}"><div class="metric-icon">${sym}</div><div><strong>${value}</strong><span>${label}</span></div></div>`;
}

function dashboard() {
  const admin = state.user?.capabilities?.admin === true;
  const totals = state.clusters.reduce((a, c) => {
    const s = c.snapshot;
    if (s) {
      a.hosts += s.nodes.length;
      const registered = registeredVmCount(s);
      if (registered == null) a.vmUnknown = true;
      else a.vms += registered;
      a.csv += s.csvs.length;
    }
    return a;
  }, {hosts: 0, vms: 0, csv: 0, vmUnknown: false});
  const crit = state.alerts.filter(a => a.severity === 'critical').length;
  const warn = state.alerts.filter(a => a.severity === 'warning').length;
  const healthUnknown = state.clusters.some(c => pollOutdated(c) || c.snapshot?.health?.evidenceComplete !== true);

  return `<main class="page">
    <div class="page-title">
      <div><h1>Dashboard</h1><p>Overview of your Hyper-V environment.</p></div>
      <div class="live"><span></span>Updated ${state.loadedAt ? ago(state.loadedAt.toISOString()) : 'now'}</div>
    </div>
    <section class="metrics">
      ${metric(icon('cluster'),'Environments',state.clusters.length)}
      ${metric(icon('host'),'Hosts',totals.hosts)}
      ${metric(icon('vm'),'Virtual Machines',totals.vmUnknown ? '—' : totals.vms)}
      ${state.monitoringCapabilities.includes('cluster') ? metric(icon('disk'),'Cluster CSVs',totals.csv) : ''}
      ${metric(icon('critical'),'Critical',crit,'critical')}
      ${metric(icon('warning'),'Warnings',warn,'warning')}
    </section>
    <div class="grid2 overview-panels">
      <section class="panel">
        <div class="panel-head"><div><h2>Hyper-V Environments</h2><p>${admin ? 'Add cluster or standalone Hyper-V environments once; HyperWatch rediscovers their monitored resources on every poll.' : 'Environment configuration is maintained by HyperWatch Admins.'}</p></div></div>
        <div class="cluster-list">${state.clusters.length ? state.clusters.map(clusterRow).join('') : `<div class="empty"><b>＋</b><strong>No Hyper-V environments configured</strong><span>${admin ? 'Add a cluster or standalone Hyper-V host to start monitoring.' : 'A HyperWatch Admin must add the first environment.'}</span></div>`}</div>
      </section>
      <section class="panel">
        <div class="panel-head"><div><h2>Active Alerts</h2><p>${state.alerts.length ? `${state.alerts.length} condition${state.alerts.length === 1 ? '' : 's'} need attention.` : healthUnknown ? 'No alerts, but the health of an environment is unknown.' : 'Everything is quiet.'}</p></div></div>
        <div class="alerts">${state.alerts.length ? state.alerts.slice(0, 10).map(alertRow).join('') : `<div class="empty"><b>${icon(healthUnknown ? 'warning' : 'check')}</b><strong>No active alerts</strong><span>${healthUnknown ? 'HyperWatch cannot currently check every environment.' : 'No active conditions require attention.'}</span></div>`}</div>
      </section>
    </div>
  </main>`;
}

function clusterRow(c) {
  const s = c.snapshot;
  const fresh = freshness(c);
  const currentAlerts = state.alerts.filter(alert => alert.clusterId === c.id);
  const outdated = Boolean(c.lastError) || fresh.state === 'stale' || fresh.state === 'unknown';
  const evidenceUnknown = s?.health?.evidenceComplete !== true;
  // Nothing is worse than critical, so missing evidence cannot change it.
  const critical = currentAlerts.some(a => a.severity === 'critical');
  const status = outdated || evidenceUnknown && !critical
    ? 'unknown'
    : s ? (critical ? 'critical' : currentAlerts.length ? 'warning' : 'ok') : 'unknown';
  const knownUsage = s ? s.csvs
    .filter(x => x.usedPercent != null && x.usedPercent !== '')
    .map(x => Number(x.usedPercent))
    .filter(Number.isFinite) : [];
  const max = knownUsage.length ? Math.max(...knownUsage) : null;
  const statusLabel = ({ok:'Healthy',warning:'Warning',critical:'Critical',unknown:'Unknown'})[status] || 'Unknown';
  return `<button class="cluster-row" data-cluster="${esc(c.id)}">
    <span class="status-dot ${status}" aria-hidden="true"></span>
    <span class="cluster-name"><strong>${esc(c.name)}<span class="tag">${c.targetType === 'standalone' ? 'Standalone' : 'Cluster'}</span><span class="cluster-status-label status-${status}">${statusLabel}</span>${maintenanceForCluster(c.id).length ? '<span class="tag maintenance">Maintenance</span>' : ''}</strong><small>${esc(c.endpoint)}<span class="cluster-freshness"> · ${esc(fresh.label)}</span></small></span>
    <span class="stack hosts-stack"><small>Hosts</small><strong>${s?.nodes.length ?? '—'}</strong></span>
    <span class="stack vm-stack"><small>VMs</small><strong>${s ? (registeredVmCount(s) ?? '—') : '—'}</strong></span>
    <span class="stack storage-stack"><small>Storage</small><strong>${c.targetType === 'standalone' ? (s ? `${s.storage?.length ?? 0} VHD${(s.storage?.length ?? 0) === 1 ? '' : 's'}` : '—') : (max == null ? '—' : `${max.toFixed(0)}% max`)}</strong></span>
    <span class="stack health-stack"><small>Health</small><strong>${outdated || evidenceUnknown ? '—' : healthScoreText(s.health.score)}</strong></span>
    <span class="poll"><small>${esc(fresh.label)}</small>${c.lastError ? `<em>Last attempt failed: ${esc(c.lastError)}</em>` : ''}</span>
  </button>`;
}

function alertRow(a) {
  return `<div class="alert-row">
    <div class="alert-icon ${alertTone(a)}">${icon(alertTone(a))}</div>
    <div><strong>${esc(a.title)}</strong>${a.observationState==='unverified'?'<span class="tag warn">Unverified: recovery not confirmed</span>':''}<span>${esc(a.clusterName)} · ${esc(a.resource)}</span><p>${esc(a.message)}</p></div>
    <time>${ago(a.lastSeenAt)}</time>
  </div>`;
}

// HW-35: a running refresh shows a spinner and a seconds counter next to
// "Collecting", kept across re-renders by the request's start time.
const refreshElapsed=startedAt=>`${Math.max(0,Math.floor((Date.now()-startedAt)/1000))}s`;
const refreshPendingLabel=startedAt=>`<span class="busy-spinner" aria-hidden="true"></span> Collecting <span data-refresh-elapsed="${Number(startedAt)}">${refreshElapsed(startedAt)}</span>`;
let refreshTicker=null;
const tickRefreshes=()=>{
  if(!clusterRefreshes.size){clearInterval(refreshTicker);refreshTicker=null;return;}
  document.querySelectorAll('[data-refresh-elapsed]').forEach(node=>{node.textContent=refreshElapsed(Number(node.dataset.refreshElapsed));});
};
function refreshAction(targetId) {
  const pending=clusterRefreshes.get(targetId);
  return `<button class="ghost" data-action="refresh"${pending?' disabled':''}>${pending?refreshPendingLabel(pending.startedAt):'Refresh now'}</button>`;
}

function refreshError(targetId) {
  const message=clusterRefreshErrors.get(targetId);
  return message ? `<p class="error" data-refresh-error role="alert">${esc(message)}</p>` : '';
}

function clusterView(c) {
  if (c.targetType === 'standalone') return standaloneView(c);
  const snapshot = c.snapshot;
  const activeAlerts = state.alerts.filter(alert => alert.clusterId === c.id);
  const s = snapshot ? {...snapshot, alerts: activeAlerts} : null;
  if (!s) return `<main class="page"><button class="back" data-action="back">${icon('back')} Overview</button><div class="panel">No snapshot available. ${esc(c.lastError || '')}</div></main>`;
  const admin = state.user?.capabilities?.admin === true;
  const operator = state.user?.capabilities?.operate === true;
  return `<main class="page">
    <div class="cluster-header">
      <button class="back" data-action="back">${icon('back')} Overview</button>
      <div class="cluster-title">
        <div><h1>${esc(c.name)}</h1><p>${esc(c.endpoint)} · Last successful poll ${ago(c.lastSuccessfulPollAt || c.lastPollAt)}${c.lastError ? ` · Last attempt failed` : ''}</p></div>
        <div class="cluster-actions">${admin ? '<button class="ghost" data-action="cluster-thresholds">Alert Policy</button>' : ''}${operator ? refreshAction(c.id) : ''}</div>
      </div>
      ${refreshError(c.id)}
    </div>
    ${maintenanceForCluster(c.id).length ? `<div class="cluster-maintenance"><strong>Maintenance active</strong><span>${esc(maintenanceForCluster(c.id).map(window => maintenanceScopeLabel(window) + ' · ' + window.reason).join(' · '))}</span></div>` : ''}
    <section class="cluster-top">${healthScore(s,c)}${capacity(s)}${currentState(s)}</section>
    ${patchingPanel(s)}
    ${placementPanel(s)}
    <section class="panel">
      <div class="panel-head"><div><h2>Cluster Shared Volumes</h2><p>Capacity, growth, latency and projected exhaustion.</p></div></div>
      <div class="csv-grid">${s.csvs.map(csv => csvCard(s, csv)).join('')}</div>
    </section>
    <div class="grid2">
      <section class="panel"><div class="panel-head"><div><h2>Hosts</h2><p>Compute pressure and workload distribution.</p></div></div>${hostsTable(s)}</section>
      <section class="panel"><div class="panel-head"><div><h2>Cluster Alerts</h2><p>Current active conditions; the health score reflects the last successful poll.</p></div></div><div class="alerts">${s.alerts.length ? s.alerts.map(alertRow).join('') : `<div class="empty compact-empty"><b>${icon('check')}</b><strong>Nothing active</strong></div>`}</div></section>
    </div>
    <section class="panel"><div class="panel-head"><div><h2>Virtual Machines</h2><p>Current owner, utilization, storage, checkpoint hygiene, and policy-controlled browser RDP readiness.</p></div><span class="count">${s.vmInventory?.complete === true ? `${registeredVmCount(s) ?? s.vms.length} VMs` : s.vmInventory ? `${registeredVmCount(s) ?? '—'} registered · ${s.vms.length} detailed` : `Inventory unverified · ${s.vms.length} detailed`}</span></div>${vmsTable(s, c)}</section>
  </main>`;
}

function standaloneView(c) {
  const snapshot=c.snapshot;
  const activeAlerts=state.alerts.filter(alert=>alert.clusterId===c.id);
  const s=snapshot ? {...snapshot,alerts:activeAlerts} : null;
  if(!s)return `<main class="page"><button class="back" data-action="back">${icon('back')} Overview</button><div class="panel">No snapshot available. ${esc(c.lastError || '')}</div></main>`;
  const admin=state.user?.capabilities?.admin===true;
  const operator=state.user?.capabilities?.operate===true;
  const host=s.nodes?.[0] || {};
  const checkpointUnknown=s.vmInventory?.complete!==true || (s.vms||[]).some(v=>v.checkpointStatusKnown===false);
  const stale=s.alerts.filter(a=>a.title==='Stale VM checkpoint').length;
  const storageUnknown=(s.vms||[]).some(v=>v.storageStatusKnown===false);
  const storageBytes=(s.storage||[]).reduce((sum,row)=>sum+(Number(row.fileSizeBytes)||0),0);
  const statePanel=`<div class="panel compact"><div class="panel-head"><div><h2>Current State</h2><p>Standalone host telemetry only; cluster resiliency is not inferred.</p></div></div><div class="state-list">
    ${stateLine('Host state',host.state || 'Unknown',String(host.state||'').toLowerCase()==='up')}
    ${stateLine('Pending reboot',host.pendingReboot==null?'Unknown':host.pendingReboot?'Pending':'No',host.pendingReboot===false)}
    ${stateLine('Stale checkpoints',checkpointUnknown?'Unknown':String(stale),!checkpointUnknown&&stale===0)}
    ${stateLine('VHD metadata',storageUnknown?'Unknown':`${s.storage?.length ?? 0} disks · ${bytes(storageBytes)} observed`,!storageUnknown)}
  </div></div>`;
  return `<main class="page">
    <div class="cluster-header">
      <button class="back" data-action="back">${icon('back')} Overview</button>
      <div class="cluster-title">
        <div><h1>${esc(c.name)} <span class="tag">Standalone</span></h1><p>${esc(c.endpoint)} · Last successful poll ${ago(c.lastSuccessfulPollAt || c.lastPollAt)}${c.lastError ? ' · Last attempt failed' : ''}</p></div>
        <div class="cluster-actions">${admin?'<button class="ghost" data-action="cluster-thresholds">Alert Policy</button>':''}${operator?refreshAction(c.id):''}</div>
      </div>
      ${refreshError(c.id)}
    </div>
    ${maintenanceForCluster(c.id).length?`<div class="cluster-maintenance"><strong>Maintenance active</strong><span>${esc(maintenanceForCluster(c.id).map(window=>maintenanceScopeLabel(window)+' · '+window.reason).join(' · '))}</span></div>`:''}
    <section class="cluster-top">${healthScore(s,c)}${statePanel}</section>
    <div class="grid2">
      <section class="panel"><div class="panel-head"><div><h2>Host</h2><p>CPU, memory, network and reboot telemetry from this Hyper-V server.</p></div></div>${hostsTable(s)}</section>
      <section class="panel"><div class="panel-head"><div><h2>Environment Alerts</h2><p>Standalone alerts omit quorum, CSV, CAU and N+ cluster semantics.</p></div></div><div class="alerts">${s.alerts.length?s.alerts.map(alertRow).join(''):`<div class="empty compact-empty"><b>${icon('check')}</b><strong>Nothing active</strong></div>`}</div></section>
    </div>
    <section class="panel"><div class="panel-head"><div><h2>Virtual Machines</h2><p>State, utilization, VHD metadata, checkpoint hygiene, guest addressing and browser RDP readiness.</p></div><span class="count">${s.vmInventory?.complete===true?`${registeredVmCount(s) ?? s.vms.length} VMs`:s.vmInventory?`${registeredVmCount(s) ?? '—'} registered · ${s.vms.length} detailed`:`Inventory unverified · ${s.vms.length} detailed`}</span></div>${standaloneVmsTable(s,c)}</section>
  </main>`;
}

function standaloneVmsTable(s,target){
  return `<div class="table-scroll tall"><table><thead><tr><th>VM</th><th>State</th><th>CPU</th><th>Assigned RAM</th><th>Checkpoints</th><th>VHD</th><th>Guest IPs</th><th>RDP target</th><th>RDP</th><th>Access</th></tr></thead><tbody>${(s.vms||[]).map(v=>{
    const staleCheckpoint=(s.alerts||[]).some(a=>a.resource===v.name&&a.title==='Stale VM checkpoint');
    const cpuValue=v.cpuPercent==null||v.cpuPercent===''?null:Number(v.cpuPercent);
    const cpu=cpuValue!=null&&Number.isFinite(cpuValue)&&cpuValue>=0&&cpuValue<=100?`${cpuValue.toFixed(0)}%`:'—';
    const checkpointCount=count(v.checkpointCount);
    const ips=Array.isArray(v.ipAddresses)&&v.ipAddresses.length?v.ipAddresses.join(', '):v.guestNetworkStatusKnown===false?'Unknown':'—';
    return `<tr><td><strong>${esc(v.name)}</strong></td><td class="${String(v.state).toLowerCase()==='running'?'good':''}">${esc(v.state)}</td><td>${cpu}</td><td>${bytes(v.memoryAssignedBytes)}</td><td>${checkpointCount}${staleCheckpoint&&v.oldestCheckpointAgeDays!=null?`<span class="tag warn">${Math.floor(v.oldestCheckpointAgeDays)}d</span>`:''}</td><td>${v.storageStatusKnown===false?'Unknown':bytes(v.vhdBytes)}</td><td>${esc(ips)}</td>${remoteAccessVmCells(v,{clusterId:target.id,user:state.user,esc})}</tr>`;
  }).join('')}</tbody></table></div>`;
}

function healthScore(s, c = null) {
  const outdated=c!=null&&pollOutdated(c);
  const lastScore=s?.health?.evidenceComplete===true?healthNumber(s.health.score):null;
  const score=outdated?null:lastScore;
  const tone = score==null ? 'unknown' : score >= 90 ? 'ok' : score >= 75 ? 'warning' : 'critical';
  const dims=s.health?.dimensions;
  const candidates = dims
    ? [['Storage',dims.storage?.score,dims.storage?.max],['Compute',dims.compute?.score,dims.compute?.max],['Operations',dims.operations?.score,dims.operations?.max]]
    : [['Storage',s.health?.storage,30],['Compute',s.health?.compute,30],['Resiliency',s.health?.resiliency,25],['Operations',s.health?.operations,15]];
  const rows=candidates.map(([label,value,maximum])=>{
    const max=healthNumber(maximum,{positive:true});
    const part=healthNumber(value,{max:max??0});
    return max!=null&&part!=null?[label,part,max]:null;
  }).filter(Boolean);
  const body=outdated
    ? `<div class="score unknown"><strong>—</strong><span>Unknown</span></div><div class="empty compact-empty"><strong>${c.lastError?'The latest poll failed.':'No poll has succeeded recently.'}</strong><span>The other values on this page are from the last successful poll, ${esc(ago(c.lastSuccessfulPollAt || c.lastPollAt))}.${lastScore==null?'':` The score was ${lastScore} then.`}</span></div>`
    : score==null
    ? '<div class="score unknown"><strong>—</strong><span>Unknown</span></div><div class="empty compact-empty"><strong>Required collection evidence is incomplete.</strong></div>'
    : `<div class="score ${tone}"><strong>${score}</strong><span>/ 100</span></div><div class="score-bars">${rows.map(([l,v,m]) => `<div><div><span>${l}</span><b>${v}/${m}</b></div><div class="bar"><i style="width:${v/m*100}%"></i></div></div>`).join('')}</div>`;
  return `<div class="panel compact"><div class="panel-head"><div><h2>Hyper-V Health Score</h2><p>Last successful poll · transparent and deterministic</p></div></div>${body}</div>`;
}


function capacity(s) {
  const model = s.capacity || {};
  const basis = model.modelVersion >= 2
    ? 'Modeled VM RAM + observed CPU load; CPU is not a scheduler guarantee'
    : 'Legacy memory-only failure-capacity model';
  if (s.vmInventory?.complete !== true) {
    return '<div class="panel compact"><div class="panel-head"><div><h2>Failure Capacity</h2><p>' + esc(basis) +
      '</p></div><div class="shield">◇</div></div><div class="nplus">—<span>Capacity model unavailable</span></div>' +
      '<div class="capacity-lines"><div><span>Reason</span><strong class="muted">' +
      esc(s.vmInventory ? 'Clustered VM inventory is incomplete' : 'Snapshot predates VM inventory completeness tracking') +
      '</strong></div></div></div>';
  }
  if (model.available === false) {
    const memoryState=model.memoryAvailable===true
      ? (model.currentMemoryHeadroomPercent == null ? 'Known' : model.currentMemoryHeadroomPercent.toFixed(1) + '%')
      : 'Unknown';
    const cpuState=model.cpuAvailable===true
      ? (model.currentCpuHeadroomPercent == null ? 'Known' : model.currentCpuHeadroomPercent.toFixed(1) + '%')
      : 'Unknown';
    return '<div class="panel compact"><div class="panel-head"><div><h2>Failure Capacity</h2><p>' + esc(basis) +
      '</p></div><div class="shield">◇</div></div><div class="nplus">—<span>Combined model unavailable</span></div>' +
      '<div class="capacity-lines"><div><span>Memory headroom</span><strong>' + esc(memoryState) + '</strong></div>' +
      '<div><span>CPU headroom</span><strong>' + esc(cpuState) + '</strong></div>' +
      '<div><span>Reason</span><strong class="muted">' + esc(model.reason || 'Required telemetry is incomplete') +
      '</strong></div></div></div>';
  }
  const currentMemory=model.currentMemoryHeadroomPercent ?? model.currentHeadroomPercent;
  const currentCpu=model.currentCpuHeadroomPercent;
  const rows=(model.scenarios || []).map(scenario => {
    const state=scenario.sufficient===true?'good':scenario.sufficient===false?'bad':'';
    const glyph=scenario.sufficient===true?'✓':scenario.sufficient===false?'✕':'?';
    const memory=scenario.memoryHeadroomPercent ?? scenario.headroomPercent;
    return '<div><span>Lose ' + count(scenario.failures) + ' host' + (scenario.failures > 1 ? 's' : '') +
      '</span><strong class="' + state + '">' + glyph + ' M ' +
      (memory == null ? '—' : memory.toFixed(1) + '%') + ' · CPU ' +
      (scenario.cpuHeadroomPercent == null ? '—' : scenario.cpuHeadroomPercent.toFixed(1) + '%') +
      '</strong></div>';
  }).join('');
  return '<div class="panel compact"><div class="panel-head"><div><h2>Failure Capacity</h2><p>' + esc(basis) +
    '</p></div><div class="shield">◇</div></div><div class="nplus">N+' + count(model.survivableNodeFailures) +
    '<span>Memory ' + (currentMemory == null ? '—' : currentMemory.toFixed(1) + '%') +
    ' · CPU ' + (currentCpu == null ? '—' : currentCpu.toFixed(1) + '%') +
    '</span></div><div class="capacity-lines">' + rows + '</div></div>';
}

function placementPanel(s) {
  const placement=s.placement;
  if (!placement) return '';
  if (placement.available === false) {
    return '<section class="panel"><div class="panel-head"><div><h2>Workload Placement</h2>' +
      '<p>Running VM distribution by current owner; no placement action is implied.</p></div></div>' +
      '<div class="patch-empty">Placement intelligence unavailable: ' +
      esc(placement.reason || 'required telemetry is incomplete') + '.</div></section>';
  }
  const rows=(placement.hosts || []).map(host =>
    '<tr><td><strong>' + esc(host.name) + '</strong></td><td>' + count(host.runningVmCount) +
    '</td><td>' + bytes(host.modeledVmMemoryBytes) + '</td><td>' +
    (host.modeledMemoryUtilizationPercent == null ? '—' : host.modeledMemoryUtilizationPercent.toFixed(1) + '%') +
    '</td><td>' + pct(host.cpuPercent) + '</td></tr>'
  ).join('');
  return '<section class="panel"><div class="panel-head"><div><h2>Workload Placement</h2>' +
    '<p>Transparent VM-count and modeled-memory spread by current owner; no placement recommendation is implied.</p></div></div>' +
    '<div class="patch-summary"><div><span>Running VMs</span><strong>' + count(placement.runningVmCount) +
    '</strong><small>Across ' + (placement.hosts?.length || 0) + ' eligible hosts</small></div>' +
    '<div><span>VM-count spread</span><strong>' + count(placement.vmCountSpread) +
    '</strong><small>Most minus least populated host</small></div>' +
    '<div><span>Memory-utilization spread</span><strong>' +
    (placement.modeledMemoryUtilizationSpreadPercent == null ? '—' : placement.modeledMemoryUtilizationSpreadPercent.toFixed(1) + '%') +
    '</strong><small>Modeled VM footprint / host RAM</small></div>' +
    '<div><span>Observed CPU spread</span><strong>' +
    (placement.cpuUtilizationSpreadPercent == null ? 'Unknown' : placement.cpuUtilizationSpreadPercent.toFixed(1) + '%') +
    '</strong><small>Current host CPU only</small></div></div>' +
    '<div class="table-scroll"><table><thead><tr><th>Host</th><th>Running VMs</th><th>Modeled VM RAM</th>' +
    '<th>Modeled RAM use</th><th>Observed CPU</th></tr></thead><tbody>' + rows + '</tbody></table></div></section>';
}

function currentState(s) {
  const checkpointUnknown = s.vmInventory?.complete !== true || s.vms.some(v => v.checkpointStatusKnown === false);
  const stale = s.alerts.filter(a => a.title === 'Stale VM checkpoint').length;
  const redirectedUnknown = s.csvs.some(c => c.redirected == null);
  const redirected = s.csvs.filter(c => c.redirected === true).length;
  const quorumKnown = s.quorum && typeof s.quorum.healthy === 'boolean';
  return `<div class="panel compact"><div class="panel-head"><div><h2>Current State</h2><p>Immediate operational picture</p></div></div><div class="state-list">${stateLine('Nodes Up',`${s.nodes.filter(n => String(n.state).toLowerCase() === 'up').length}/${s.nodes.length}`,s.nodes.every(n => String(n.state).toLowerCase() === 'up'))}${stateLine('Quorum',quorumKnown ? (s.quorum.healthy ? 'Healthy' : 'Check') : 'Unknown',quorumKnown && s.quorum.healthy)}${stateLine('CSVs redirected',redirectedUnknown ? 'Unknown' : String(redirected),!redirectedUnknown && redirected === 0)}${stateLine('Stale checkpoints',checkpointUnknown ? 'Unknown' : String(stale),!checkpointUnknown && stale === 0)}</div></div>`;
}

function stateLine(l, v, good) { return `<div><span>${l}</span><strong class="${good ? 'good' : 'bad'}">${esc(v)}</strong></div>`; }

function patchingPanel(s) {
  const c = s.cau;
  if (!c) {
    return `<section class="panel"><div class="panel-head"><div><h2>Cluster-Aware Updating</h2><p>Patch posture and CAU run status.</p></div></div><div class="patch-empty">CAU status has not been collected for this cluster yet.</div></section>`;
  }
  const patchingAlerts = (s.alerts || []).filter(a => a.category === 'patching');
  const patchingSeverity = patchingAlerts.some(a => a.severity === 'critical')
    ? 'critical'
    : patchingAlerts.some(a => a.severity === 'warning') ? 'warning' : null;
  const runTone = c.currentRun?.inProgress ? 'running' : c.collectionError ? 'warning' : patchingSeverity || (c.buildMismatch ? 'warning' : c.lastRun?.successful ? 'ok' : 'neutral');
  const runLabel = c.currentRun?.inProgress ? 'Updating' : patchingSeverity ? (patchingSeverity === 'critical' ? 'Critical' : 'Warning') : (c.lastRun?.result || (c.available ? 'No run data' : 'Unavailable'));
  const historyWindow = Number.isFinite(Number(c.historyLookbackDays)) && Number(c.historyLookbackDays) > 0 ? Math.floor(Number(c.historyLookbackDays)) : null;
  const lastSuccess = c.lastSuccessfulRunAt
    ? when(c.lastSuccessfulRunAt)
    : c.reportHistoryKnown && historyWindow ? `No successful run in collected ${historyWindow}d window` : 'Successful run history unknown';
  const successAge = c.lastSuccessfulRunAt ? ago(c.lastSuccessfulRunAt) : 'Unknown';
  const lastPatch = c.lastPatchedAt
    ? when(c.lastPatchedAt)
    : c.reportHistoryKnown && historyWindow ? `No installed updates in collected ${historyWindow}d window` : 'Patch activity unknown';
  const patchAge = c.lastPatchedAt ? ago(c.lastPatchedAt) : 'Unknown';
  const nodes = c.nodeBuilds || [];
  return `<section class="panel patch-panel">
    <div class="panel-head">
      <div><h2>Cluster-Aware Updating</h2><p>Read-only patch posture, current run state and node build consistency.</p></div>
      <span class="patch-status ${runTone}">${esc(runLabel)}</span>
    </div>
    <div class="patch-summary">
      <div><span>CAU mode</span><strong>${esc(c.mode || 'Unknown')}</strong><small>${c.configured === null ? 'Configuration status unavailable' : c.configured ? (c.enabled === false ? 'Self-updating disabled' : 'Configured') : 'No self-updating role detected'}</small></div>
      <div><span>Last CAU success</span><strong>${esc(lastSuccess)}</strong><small>${esc(successAge)}</small></div>
      <div><span>Last patch activity</span><strong>${esc(lastPatch)}</strong><small>${esc(patchAge)}</small></div>
      <div><span>Last CAU run</span><strong>${esc(c.lastRun?.result || 'Unknown')}</strong><small>${c.lastRun?.endedAt ? when(c.lastRun.endedAt) : 'No completed run found'}</small></div>
      <div><span>Nodes succeeded</span><strong>${c.lastRun?.nodesTotal ? `${count(c.lastRun.nodesSucceeded)}/${count(c.lastRun.nodesTotal)}` : '—'}</strong><small>${c.lastRun?.nodesTotal ? (c.lastRun.nodesFailed ? `${count(c.lastRun.nodesFailed)} failed` : '0 failed') : 'No node result data'}</small></div>
      <div><span>Current run</span><strong>${c.currentRun?.inProgress ? esc(c.currentRun.status || 'Running') : 'Idle'}</strong><small>${c.currentRun?.currentNode ? esc(c.currentRun.currentNode) : c.currentRun?.startedAt ? when(c.currentRun.startedAt) : 'No CAU run active'}</small></div>
      <div><span>Build consistency</span><strong class="${c.buildComparable ? (c.buildMismatch ? 'bad' : 'good') : ''}">${c.buildComparable ? (c.buildMismatch ? 'Mismatch' : 'Aligned') : 'Unknown'}</strong><small>${c.buildComparable ? (c.buildMismatch ? 'Nodes report different Windows builds' : 'Collected node builds match') : 'Build/UBR data is incomplete'}</small></div>
    </div>
    ${c.schedule ? `<div class="patch-schedule"><span>Schedule</span><strong>${esc(c.schedule)}</strong>${c.nextRunAt ? `<small>Next run ${when(c.nextRunAt)}</small>` : ''}</div>` : ''}
    <div class="table-scroll patch-table"><table><thead><tr><th>Node</th><th>Windows build</th><th>Pending reboot</th><th>State</th></tr></thead><tbody>
      ${nodes.length ? nodes.map(b => {
        const node=s.nodes.find(n=>n.name===b.node);
        const rebootKnown=node?.rebootStatusKnown !== false && node?.pendingReboot != null;
        return `<tr><td><strong>${esc(b.node)}</strong></td><td class="${c.buildComparable ? (c.buildMismatch ? '' : 'good') : ''}">${esc(b.build || 'Unknown')}</td><td class="${rebootKnown ? (node?.pendingReboot ? 'bad' : 'good') : ''}">${rebootKnown ? (node.pendingReboot ? 'Pending' : 'No') : 'Unknown'}</td><td class="${String(node?.state||'').toLowerCase()==='up'?'good':'bad'}">${esc(node?.state || 'Unknown')}</td></tr>`;
      }).join('') : '<tr><td colspan="4" class="muted">No node build data collected.</td></tr>'}
    </tbody></table></div>
  </section>`;
}


function csvCard(snapshot, csv) {
  const usedRaw = csv.usedPercent == null || csv.usedPercent === '' ? null : Number(csv.usedPercent);
  const used = usedRaw != null && Number.isFinite(usedRaw) && usedRaw >= 0 && usedRaw <= 100 ? usedRaw : null;
  const capacityAlert = (snapshot.alerts || []).find(alert => alert.resource === csv.name && ['CSV capacity warning','CSV capacity critical'].includes(alert.title));
  const tone = used == null || !Number.isFinite(used) ? 'unknown' : capacityAlert ? alertTone(capacityAlert) : 'ok';
  const projected = csv.forecastConfidence
    ? csv.projectedFullDays != null
      ? Math.max(0, Math.ceil(csv.projectedFullDays)) + 'd projected · ' + csv.forecastConfidence + ' confidence'
      : csv.forecastConfidence === 'insufficient'
        ? 'Forecast needs more history'
        : csv.forecastConfidence === 'low'
          ? 'Forecast withheld · low confidence'
          : 'No sustained positive growth'
    : csv.growthBytesPerDay == null
      ? 'Trend unavailable'
      : csv.projectedFullDays == null
        ? 'Stable'
        : Math.max(0, Math.ceil(csv.projectedFullDays)) + 'd projected';
  const latency = csv.latencyMs == null || csv.latencyMs === '' ? null : Number(csv.latencyMs);
  const ioState = csv.redirected === true
    ? 'Redirected I/O'
    : csv.redirected == null
      ? 'I/O state unknown'
      : latency == null || !Number.isFinite(latency) || latency < 0
        ? 'Latency unknown'
        : latency.toFixed(1) + ' ms';
  const coverage = csv.performanceExpectedNodeCount == null
    ? 'CSVFS coverage unknown'
    : String(csv.performanceSampledNodeCount || 0) + '/' + String(csv.performanceExpectedNodeCount) + ' nodes sampled';
  return '<div class="csv-card ' + tone + '"><div><strong>' + esc(csv.name) + '</strong><span>' +
    esc(csv.path || csv.ownerNode || '') + '</span></div><div class="csv-pct"><b>' +
    (used == null || !Number.isFinite(used) ? '—' : used.toFixed(1) + '%') + '</b><span>' +
    bytes(csv.freeBytes) + ' free</span></div><div class="bar storage"><i style="width:' +
    (used == null || !Number.isFinite(used) ? 0 : Math.min(100,used)) + '%"></i></div><div class="csv-meta"><span>' +
    bytes(csv.sizeBytes) + ' total</span><span>' + esc(projected) + '</span><span>' + esc(ioState) +
    '</span></div><div class="csv-perf"><span>R ' + compact(csv.readIops) + ' IOPS</span><span>W ' +
    compact(csv.writeIops) + ' IOPS</span><span>' + esc(coverage) + '</span></div></div>';
}

function hostsTable(s) {
  return '<div class="table-scroll"><table><thead><tr><th>Host</th><th>State</th><th>CPU</th><th>Logical CPUs</th>' +
    '<th>Memory free</th><th>VMs</th><th>Network</th></tr></thead><tbody>' +
    s.nodes.map(node => '<tr><td><strong>' + esc(node.name) + '</strong>' +
      (node.pendingReboot === true ? '<span class="tag warn">reboot</span>' : node.rebootStatusKnown === false ? '<span class="tag">reboot ?</span>' : '') +
      '<small class="host-os">' + esc(node.osVersion || '') + '</small></td><td class="' +
      (String(node.state).toLowerCase() === 'up' ? 'good' : 'bad') + '">' + esc(node.state) + '</td><td>' +
      pct(node.cpuPercent) + '</td><td>' + count(node.logicalProcessorCount) + '</td><td>' +
      bytes(node.memoryFreeBytes) + ' <span class="muted">/ ' + bytes(node.memoryTotalBytes) + '</span></td><td>' +
      count(node.vmCount) + '</td><td>' + bytes(node.networkBytesPerSec) + '/s</td></tr>').join('') +
    '</tbody></table></div>';
}

function vmsTable(s, cluster) {
  return `<div class="table-scroll tall"><table><thead><tr><th>VM</th><th>Host</th><th>State</th><th>CPU</th><th>Assigned RAM</th><th>CSV</th><th>Checkpoints</th><th>Observed moves</th><th>VHD</th><th>RDP target</th><th>RDP</th><th>Access</th></tr></thead><tbody>${s.vms.map(v => {
    const staleCheckpoint = (s.alerts || []).some(a => a.resource === v.name && a.title === 'Stale VM checkpoint');
    const cpuValue = v.cpuPercent == null || v.cpuPercent === '' ? null : Number(v.cpuPercent);
    const cpu = cpuValue != null && Number.isFinite(cpuValue) && cpuValue >= 0 && cpuValue <= 100 ? `${cpuValue.toFixed(0)}%` : '—';
    const checkpointCount = count(v.checkpointCount);
    const observedHours = v.hostMoveObservationHours == null || v.hostMoveObservationHours === '' ? null : Number(v.hostMoveObservationHours);
    const moveCount = v.recentHostMoves24h == null || v.recentHostMoves24h === '' ? null : Number(v.recentHostMoves24h);
    const moves = moveCount == null || observedHours == null || !Number.isFinite(moveCount) || moveCount < 0 || !Number.isFinite(observedHours) || observedHours < 0.25
      ? '—'
      : `<span title="Sampled lower bound, not a complete migration event count">${moveCount}+</span><span class="tag">${Math.min(24, observedHours).toFixed(1)}h observed${v.hostMoveObservationSampled ? ' / sampled' : v.hostMoveObservationGaps ? ' / gaps' : ''}</span>`;
    return `<tr><td><strong>${esc(v.name)}</strong></td><td>${esc(v.host)}</td><td class="${String(v.state).toLowerCase() === 'running' ? 'good' : ''}">${esc(v.state)}</td><td>${cpu}</td><td>${bytes(v.memoryAssignedBytes)}</td><td>${esc(v.csv || '—')}</td><td>${checkpointCount}${staleCheckpoint && v.oldestCheckpointAgeDays != null ? `<span class="tag warn">${Math.floor(v.oldestCheckpointAgeDays)}d</span>` : ''}</td><td>${moves}</td><td>${bytes(v.vhdBytes)}</td>${remoteAccessVmCells(v, {clusterId:cluster.id,user:state.user,esc})}</tr>`;
  }).join('')}</tbody></table></div>`;
}
function resetViewportAfterNavigation() {
  dialogs.cancel();
  globalThis.scrollTo?.({top:0,left:0,behavior:'auto'});
}

function bind() {
  document.querySelectorAll('.nav-item[data-action]').forEach(button => {
    button.addEventListener('click', () => {
      document.querySelectorAll('.nav-item.active').forEach(item => item.classList.remove('active'));
      button.classList.add('active');
    });
  });
  bindRemoteAccessActions({api,state,load,showModal,esc,openDialogSafely});
  disposeAccountMenu=bindAccountMenu($('[data-account-menu]'),{appearance:globalThis.HyperWatchAppearance,onSignOff:signOff,view:accountView});
  document.querySelectorAll('[data-action="history"]').forEach(button => button.addEventListener('click', () => openDialogSafely('History & Timeline', operation => openHistoryModal({...operation,state,esc,when}))));
  document.querySelectorAll('[data-action="system"]').forEach(button => button.addEventListener('click', () => openDialogSafely('System Administration', operation => openSystemModal({...operation,state,esc,when}))));
  document.querySelectorAll('[data-cluster]').forEach(b => b.onclick = () => { state.selected = b.dataset.cluster; history.replaceState(null, '', `?target=${encodeURIComponent(state.selected)}`); render(); resetViewportAfterNavigation(); });
  document.querySelector('[data-action="home"]')?.addEventListener('click', () => { state.selected = null; history.replaceState(null, '', location.pathname); render(); resetViewportAfterNavigation(); });
  document.querySelector('[data-action="maintenance"]')?.addEventListener('click', () => openDialogSafely('Maintenance', operation => openMaintenanceModal({...operation,state,esc,when})));
  document.querySelectorAll('[data-action="connections"]').forEach(button=>button.addEventListener('click', () => openDialogSafely('Connections', connectionsModal)));
  document.querySelector('[data-action="access"]')?.addEventListener('click', () => openDialogSafely('Access Control', accessModal));
  document.querySelectorAll('[data-action="add"]').forEach(button => button.addEventListener('click', () => openDialogSafely('Add Hyper-V Environment', addModal)));
  document.querySelector('[data-action="smtp"]')?.addEventListener('click', () => openDialogSafely('Email Alerting', smtpModal));
  document.querySelector('[data-action="thresholds"]')?.addEventListener('click', () => openDialogSafely('Alert Policy', operation => thresholdsModal(null, null, '', operation)));
  document.querySelector('[data-action="cluster-thresholds"]')?.addEventListener('click', () => openDialogSafely('Alert Policy', operation => thresholdsModal(state.selected, null, '', operation)));
  document.querySelector('[data-action="back"]')?.addEventListener('click', () => { state.selected = null; history.replaceState(null, '', location.pathname); render(); resetViewportAfterNavigation(); });
  document.querySelector('[data-action="refresh"]')?.addEventListener('click', async e => {
    const clusterId = state.selected;
    if (!clusterId || state.user?.capabilities?.operate !== true || clusterRefreshes.has(clusterId)) return;
    const request = {startedAt: Date.now()};
    const original = state.clusters.find(target => target.id === clusterId);
    if (!original) return;
    clusterRefreshes.set(clusterId, request);
    clusterRefreshErrors.delete(clusterId);
    $('[data-refresh-error]')?.remove();
    e.currentTarget.disabled = true;
    e.currentTarget.innerHTML = refreshPendingLabel(request.startedAt);
    if (!refreshTicker) refreshTicker = setInterval(tickRefreshes, 1000);
    try {
      const snapshot = await api(`/api/targets/${encodeURIComponent(clusterId)}/refresh`, {method: 'POST'});
      if (clusterRefreshes.get(clusterId) !== request) return;
      if (!snapshot?.collectedAt) throw new Error('No new snapshot was returned.');
      const target = state.clusters.find(item => item.id === clusterId);
      const revision = snapshot.collection?.configurationRevision ?? original.configurationRevision;
      if (target?.configurationRevision === revision && target?.targetType === original.targetType &&
          snapshot.collectedAt >= (target.lastAttemptAt || target.snapshot?.collectedAt || '')) {
        // This POST returns the committed poll. Show it while unrelated dashboard data reloads.
        Object.assign(target, {snapshot, lastPollAt: snapshot.collectedAt, lastSuccessfulPollAt: snapshot.collectedAt,
          lastAttemptAt: snapshot.collectedAt, lastError: null});
      }
    } catch (error) {
      if (clusterRefreshes.get(clusterId) === request && !isStaleUiError(error)) {
        clusterRefreshErrors.set(clusterId, `Could not refresh this environment. ${error.message || 'Request failed.'}`);
      }
    } finally {
      if (clusterRefreshes.get(clusterId) === request) {
        clusterRefreshes.delete(clusterId);
        if (state.selected === clusterId) render();
        load().catch(() => {});
      }
    }
  });
}

function showModal(title, body) {
  if(accountSession.signedOff())return;
  const existing = $('#modal');
  const previousFocus = existing?._hyperwatchPreviousFocus || document.activeElement;
  if (existing) { clearPasswordFields(existing);existing.remove(); }
  document.body.insertAdjacentHTML('beforeend', `<div class="modal-backdrop" id="modal"><div class="modal" role="dialog" aria-modal="true" aria-labelledby="modal-title" tabindex="-1"><div class="modal-head"><h2 id="modal-title">${esc(title)}</h2><div class="modal-tools"><button data-close aria-label="Close">×</button></div></div><div class="modal-body" data-modal-body>${body}</div></div></div>`);
  const backdrop = $('#modal');
  const dialog = backdrop?.querySelector('.modal');
  if (!backdrop || !dialog) return;
  backdrop.dataset.authSignature = userAccessSignature(state.user);
  backdrop._hyperwatchPreviousFocus = previousFocus;

  const close = ({restoreFocus=true} = {}) => {
    clearPasswordFields(backdrop);
    backdrop._hyperwatchOnClose?.();
    if (backdrop.isConnected) backdrop.remove();
    if (!restoreFocus) return;
    if (previousFocus?.matches?.('.nav-item')) {
      const action = previousFocus.dataset.action;
      render();
      document.querySelector(`.nav-item[data-action="${action}"]`)?.focus();
      return;
    }
    if (previousFocus?.isConnected && typeof previousFocus.focus === 'function') previousFocus.focus();
  };
  backdrop._hyperwatchClose = close;

  backdrop.addEventListener('click', event => {
    if (event.target === backdrop || event.target.closest?.('[data-close]')) close();
  });

  backdrop.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
      event.preventDefault();
      close();
      return;
    }
    if (event.key !== 'Tab') return;
    const focusable = [...dialog.querySelectorAll('button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [href], [tabindex]:not([tabindex="-1"])')]
      .filter(node => !node.hidden && node.getClientRects().length);
    if (!focusable.length) {
      event.preventDefault();
      dialog.focus();
      return;
    }
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  });

  const initialFocus = dialog.querySelector('input:not(:disabled), select:not(:disabled), textarea:not(:disabled), button:not([data-close]):not(:disabled)') || dialog.querySelector('[data-close]') || dialog;
  queueMicrotask(() => { if(initialFocus.isConnected)initialFocus.focus(); });
  return backdrop;
}

const passwordEyeIcon=()=>`<svg class="password-eye-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M2.5 12s3.4-6 9.5-6 9.5 6 9.5 6-3.4 6-9.5 6-9.5-6-9.5-6Z"/><circle cx="12" cy="12" r="2.8"/></svg>`;
const passwordInput=(id,{placeholder='',autocomplete='new-password'}={})=>`<div class="password-field"><input id="${esc(id)}" type="password" autocomplete="${esc(autocomplete)}" value="" placeholder="${esc(placeholder)}"><button type="button" class="password-toggle" data-password-target="${esc(id)}" aria-label="Show password" title="Show password">${passwordEyeIcon()}</button></div>`;

// Shows the same spinner and elapsed counter as Add Hyper-V Environment while a
// connection action runs. Returns a stop function that removes it.
const showOperationProgress=(container,title,detail)=>{
  container.innerHTML=`<div class="operation-progress connection-progress"><div role="status"><strong>${esc(title)}</strong><small>${esc(detail)}</small></div><span class="operation-meter" aria-hidden="true"><span class="busy-spinner"></span><span class="operation-elapsed">0s elapsed</span></span></div>`;
  const panel=container.firstElementChild;
  const elapsed=panel.querySelector('.operation-elapsed');
  const started=performance.now();
  const timer=setInterval(()=>{
    if(!panel.isConnected){clearInterval(timer);return;}
    elapsed.textContent=`${Math.floor((performance.now()-started)/1000)}s elapsed`;
  },1000);
  return ()=>{clearInterval(timer);if(panel.isConnected)panel.remove();};
};

const wirePasswordToggles=(root=document)=>{
  root.querySelectorAll?.('[data-password-target]').forEach(button=>{
    if(button.dataset.passwordBound==='true')return;
    button.dataset.passwordBound='true';
    button.addEventListener('click',()=>{
      const input=root.querySelector?.(`#${CSS.escape(button.dataset.passwordTarget)}`);
      if(!input)return;
      const reveal=input.type==='password';
      input.type=reveal?'text':'password';
      button.setAttribute('aria-label',reveal?'Hide password':'Show password');
      button.setAttribute('title',reveal?'Hide password':'Show password');
      button.classList.toggle('revealed',reveal);
    });
  });
};

const clearPasswordFields=(root=document)=>{
  root.querySelectorAll?.('input[type="password"],.password-field input[type="text"]').forEach(input=>{
    if(input.closest('.password-field'))input.value='';
  });
  root.querySelectorAll?.('[data-password-target]').forEach(button=>{
    const input=root.querySelector?.(`#${CSS.escape(button.dataset.passwordTarget)}`);
    if(input)input.type='password';
    button.setAttribute('aria-label','Show password');
    button.setAttribute('title','Show password');
    button.classList.remove('revealed');
  });
};

function addModal(operation) {
  const {api,load,showModal,query:$} = operation;
  const installed=state.monitoringCapabilities || ['cluster'];
  const options=[
    installed.includes('cluster')?'<option value="cluster">Failover Cluster</option>':'',
    installed.includes('standalone')?'<option value="standalone">Standalone Hyper-V</option>':''
  ].join('');
  showModal('Add Hyper-V Environment', `<p class="modal-intro">Choose the environment type installed on this HyperWatch management VM. HyperWatch proves access and environment identity before saving the connection.</p>
    <label>Environment type<select id="m-type">${options}</select></label>
    <label>Display name<input id="m-name" placeholder="HV-PROD-01"></label>
    <label>FQDN or management name<input id="m-endpoint" placeholder="hv-prod-01.contoso.local"></label>
    <label>Polling interval<select id="m-poll"><option value="30">30 seconds</option><option value="60" selected>1 minute</option><option value="300">5 minutes</option></select></label>
    <div id="m-auth-block">
      <label>Authentication<select id="m-auth"><option value="integrated">Primary collection identity</option><option value="stored">Stored Windows credential for this host</option></select></label>
      <div id="m-stored-auth" class="split even" hidden>
        <label>Username<input id="m-auth-user" autocomplete="username" placeholder="DOMAIN\\user"></label>
        <label>Password${passwordInput('m-auth-password',{placeholder:'Required for stored credential'})}</label>
      </div>
      <div class="identity-note">Stored credentials are available only for standalone Hyper-V and are committed to the Collector vault only after access and stable host identity are proven. The host needs WinRM over HTTPS (TCP 5986) with a certificate this server trusts.</div>
    </div>
    <div id="m-msg" role="status" aria-live="polite"></div>
    <div class="modal-actions"><button class="ghost" id="m-test">Test access</button><button class="primary" id="m-save">Add environment</button></div>`);
  $('#modal .modal').classList.add('add-cluster-modal');
  $('.modal-head').insertAdjacentHTML('beforeend', '<div id="m-progress" class="operation-progress" hidden></div>');
  wirePasswordToggles($('#modal'));

  const syncAuth=()=>{
    const standalone=$('#m-type').value==='standalone';
    $('#m-auth-block').hidden=!standalone;
    if(!standalone)$('#m-auth').value='integrated';
    const stored=standalone&&$('#m-auth').value==='stored';
    $('#m-stored-auth').hidden=!stored;
    if(!stored){
      $('#m-auth-user').value='';
      clearPasswordFields($('#m-stored-auth'));
    }
  };
  $('#m-type').addEventListener('change',syncAuth);
  $('#m-auth').addEventListener('change',syncAuth);
  syncAuth();
  let busy=false,uncertainAdd=false,progressTimer;
  const progress=$('#m-progress');
  const actions={
    test:{title:'Testing connection…',detail:'Checking Windows access, Hyper-V inventory and host identity.'},
    add:{title:'Adding environment…',detail:'Rechecking access, saving the environment and waiting for the first collection.'}
  };
  const setBusy=(action='')=>{
    busy=Boolean(action);
    $('.modal-body').setAttribute('aria-busy',String(busy));
    operation.queryAll('#m-type,#m-name,#m-endpoint,#m-poll,#m-auth,#m-auth-user,#m-auth-password,#m-test,#m-save').forEach(input=>input.disabled=busy||(input.id==='m-save'&&uncertainAdd));
    $('#m-test').textContent=action==='test'?'Testing…':'Test access';
    $('#m-save').textContent=action==='add'?'Adding…':'Add environment';
    clearInterval(progressTimer);
    progress.hidden=!busy;
    if(!busy){
      progress.replaceChildren();
      return;
    }
    $('#m-msg').textContent='';
    const {title,detail}=actions[action];
    progress.innerHTML=`
      <div role="status"><strong>${esc(title)}</strong><small>${esc(detail)}</small></div>
      <span class="operation-meter" aria-hidden="true"><span class="busy-spinner"></span><span class="operation-elapsed">0s elapsed</span></span>`;
    const elapsed=progress.querySelector('.operation-elapsed');
    const started=performance.now();
    progressTimer=setInterval(()=>{
      if(!operation.current()){
        clearInterval(progressTimer);
        return;
      }
      elapsed.textContent=`${Math.floor((performance.now()-started)/1000)}s elapsed`;
    },1000);
  };
  const errorText=error=>String(error.message||'Connection operation failed').split($('#m-auth-password')?.value||'\0').join('[redacted]');

  const payload=()=>{
    const targetType=$('#m-type').value;
    const data={targetType,endpoint:$('#m-endpoint').value.trim()};
    if(targetType==='standalone'){
      data.authenticationMode=$('#m-auth').value;
      if(data.authenticationMode==='stored'){
        data.credentialUsername=$('#m-auth-user').value.trim();
        data.password=$('#m-auth-password').value;
      }
    }
    return data;
  };

  $('#m-test').onclick=async e=>{
    const eventTarget=e.currentTarget;eventTarget.disabled=true;
    if(busy)return;
    setBusy('test');
    try{
      const r=await api('/api/targets/test',{method:'POST',body:JSON.stringify(payload()),timeoutMs:125000});
      if(r.ok){
        const detail=r.targetType==='standalone'
          ? `${r.hosts ?? 1} host, ${r.registeredVms ?? r.vms ?? 0} VMs; stable identity confirmed`
          : `${r.nodes} hosts, ${r.csvs} CSVs and ${r.registeredVms ?? r.vms} clustered VMs`;
        $('#m-msg').innerHTML=`<div class="test-ok">✓ Access confirmed: ${esc(detail)}.</div>`;
        const warnings=connectionFailureDetails(r,{password:$('#m-auth-password').value});
        if(warnings.length)$('#m-msg').innerHTML+=`<div class="test-warn"><strong>Access confirmed with warnings</strong><ul>${warnings.map(warning=>`<li>${esc(warning)}</li>`).join('')}</ul></div>`;
      }else{
        const details=connectionFailureDetails(r,{password:$('#m-auth-password').value});
        $('#m-msg').innerHTML=`<div class="test-warn"><strong>${esc(connectionFailureKind(details))}</strong>${details.length?`<ul>${details.map(detail=>`<li>${esc(detail)}</li>`).join('')}</ul>`:'<p>The host has not supplied enough verified monitoring data.</p>'}</div>`;
      }
    }catch(error){
      if(isStaleUiError(error))return;
      $('#m-msg').innerHTML=`<div class="error">${esc(error.name==='TimeoutError'?'Connection test timed out. Check connectivity and retry.':errorText(error))}</div>`;
    }finally{
      if(operation.current())setBusy();
    }
  };

  $('#m-save').onclick=async e=>{
    const eventTarget=e.currentTarget;eventTarget.disabled=true;
    if(busy||uncertainAdd)return;
    setBusy('add');
    const authPayload=payload();
    try{
      await api('/api/targets',{method:'POST',body:JSON.stringify({
        name:$('#m-name').value.trim()||$('#m-endpoint').value.trim(),
        endpoint:$('#m-endpoint').value.trim(),
        targetType:$('#m-type').value,
        pollIntervalSeconds:Number($('#m-poll').value),
        collectionProfileId:'primary',
        ...authPayload
      }),timeoutMs:240000});
      clearPasswordFields($('#modal'));
      await load();operation.close();
    }catch(error){
      if(isStaleUiError(error))return;
      uncertainAdd=error.outcomeIndeterminate===true||error.name==='TimeoutError'||error instanceof TypeError;
      const message=$('#m-msg');if(message)message.innerHTML=`<div class="error">${esc(uncertainAdd?'The response was interrupted. The environment may have been added. Close this form and check Connections before retrying.':errorText(error))}</div>`;
    }finally{
      authPayload.password=null;
      if(operation.current())setBusy();
    }
  };
}

function connectionDiagnostics(diagnostics) {
  const checks = diagnostics?.checks || [];
  if (!checks.length) return '<div class="connection-diagnostics muted">No permission test recorded yet.</div>';
  const identity = diagnostics?.identity ? `Tested as ${esc(diagnostics.identity)}` : 'Test identity unavailable';
  const checked = diagnostics?.checkedAt ? ` · ${esc(when(diagnostics.checkedAt))}` : '';
  const meta = `<div class="diag-meta">${identity}${checked}</div>`;
  return '<div class="connection-diagnostics">' + meta + checks.map(check => {
    const symbol = check.status === 'ok' ? '✓' : check.status === 'notApplicable' ? '—' : '✕';
    return `<div class="diag-row ${esc(check.status || 'unknown')}"><span>${symbol}</span><div><strong>${esc(check.label || check.id || 'Check')}</strong><small>${esc(check.detail || '')}</small></div></div>`;
  }).join('') + '</div>';
}

async function connectionsModal(operation) {
  const {api,load,showModal,query:$,queryAll} = operation;
  const identity = await api('/api/settings/collection-identity');
  const status = identity.status || {};
  const configuredAccount = status.configuredAccount || status.processAccount || '';
  let currentConfiguredKind=status.configuredKind||'built-in';
  const configuredKind=currentConfiguredKind==='gmsa'||configuredAccount.slice(-1)==='$'
    ?'gmsa'
    :currentConfiguredKind==='service-account'?'service-account':'gmsa';
  const collectorReady=status.serviceManaged===true&&status.running===true;
  const clusters = state.clusters;
  const installedTargetTypes = new Set(
    Array.isArray(state.monitoringCapabilities) && state.monitoringCapabilities.length
      ? state.monitoringCapabilities
      : ['cluster']
  );
  const targetTypeOptions = cluster => ['cluster','standalone']
    .filter(type => type === cluster.targetType || installedTargetTypes.has(type))
    .map(type =>
      `<option value="${type}" ${type === cluster.targetType ? 'selected' : ''}>${type === 'standalone' ? 'Standalone Hyper-V' : 'Failover Cluster'}</option>`
    ).join('');

  const clusterCards = clusters.length ? clusters.map(cluster => `
    <section class="connection-cluster" data-connection-cluster="${esc(cluster.id)}">
      <div class="connection-cluster-head">
        <div><strong><span data-connection-summary="name">${esc(cluster.name)}</span> <span data-connection-summary="type" class="tag">${cluster.targetType === 'standalone' ? 'Standalone' : 'Cluster'}</span></strong><span data-connection-summary="endpoint">${esc(cluster.endpoint)}</span></div>
        <span data-connection-summary="enabled" class="connection-enabled ${cluster.enabled ? 'on' : 'off'}">${cluster.enabled ? 'Enabled' : 'Disabled'}</span>
      </div>
      <div class="connection-grid">
        <label>Display name<input data-connection-field="name" value="${esc(cluster.name)}"></label>
        <label>Environment type<select data-connection-field="type">${targetTypeOptions(cluster)}</select></label>
        <label>Management FQDN / name<input data-connection-field="endpoint" value="${esc(cluster.endpoint)}"></label>
        <label>Poll interval (seconds)<input data-connection-field="poll" type="number" min="30" max="3600" value="${esc(cluster.pollIntervalSeconds)}"></label>
        <label>Collection identity<input value="Primary collection identity" disabled></label>
      </div>
      <label class="check connection-toggle"><input data-connection-field="enabled" type="checkbox" ${cluster.enabled ? 'checked' : ''}>Enable scheduled collection for this environment</label>
      <div class="connection-facts">
        <div><span>Last successful poll</span><strong data-connection-summary="success">${esc(cluster.lastSuccessfulPollAt ? when(cluster.lastSuccessfulPollAt) : 'Never')}</strong></div>
        <div><span>Last failed attempt</span><strong data-connection-summary="failure">${esc(cluster.lastError && cluster.lastAttemptAt ? when(cluster.lastAttemptAt) : 'None')}</strong></div>
        <div><span>Authentication</span><strong data-connection-summary="auth">${esc(cluster.targetType==='standalone'?(cluster.authenticationMode==='stored'?`Stored · ${cluster.credentialUsername||'configured user'}`:'Primary collection identity'):'Primary collection identity')}</strong></div>
      </div>
      <div class="connection-last-error" data-connection-summary="error" ${cluster.lastError ? '' : 'hidden'}>${esc(cluster.lastError || '')}</div>
      <div data-connection-diagnostics>${connectionDiagnostics(cluster.lastDiagnostics)}</div>
      ${cluster.targetType==='standalone'?`<section class="connection-auth-editor">
        <div class="connection-section-head"><div><h4>Authentication</h4><p>Change how HyperWatch authenticates to this standalone host.</p></div><span>${cluster.authenticationMode==='stored'&&cluster.credentialConfigured?'Credential configured':'Integrated'}</span></div>
        <div class="connection-grid">
          <label>Mode<select data-auth-field="mode"><option value="integrated" ${cluster.authenticationMode!=='stored'?'selected':''}>Primary collection identity</option><option value="stored" ${cluster.authenticationMode==='stored'?'selected':''}>Stored Windows credential</option></select></label>
          <label data-auth-user-wrap ${cluster.authenticationMode==='stored'?'':'hidden'}>Username<input data-auth-field="username" autocomplete="username" value="${esc(cluster.credentialUsername||'')}" placeholder="DOMAIN\\user"></label>
          <label data-auth-password-wrap ${cluster.authenticationMode==='stored'?'':'hidden'}>Password${passwordInput('auth-password-'+cluster.id,{placeholder:cluster.credentialConfigured?'Enter replacement password':'Required for stored credential'})}</label>
        </div>
        <div class="identity-note">HyperWatch never returns the stored password. A replacement credential is proven against this host before the Collector vault is changed. A stored credential needs WinRM over HTTPS (TCP 5986) with a certificate this server trusts.</div>
        <div class="connection-actions">
          <button class="ghost" data-auth-action="test">Test entered authentication</button>
          <button class="primary" data-auth-action="apply">Change authentication</button>
        </div>
      </section>`:''}
      <div data-connection-message></div>
      <div class="connection-actions">
        <button class="ghost" data-connection-action="test">Test permissions</button>
        <button class="ghost" data-connection-action="rediscover">Rediscover</button>
        <button class="primary" data-connection-action="save">Save connection</button>
      </div>
    </section>
  `).join('') : '<div class="empty compact-empty"><strong>No environments configured</strong><span>Add a Hyper-V environment to manage its connection.</span></div>';

  showModal('Connections', `
    <p class="modal-intro">Manage the Windows identity HyperWatch uses for collection and the connection settings for each Hyper-V environment.</p>
    <section class="collection-identity">
      <div class="connection-section-head">
        <div><h3>Primary collection identity</h3><p>gMSA is preferred. A conventional service account is supported when required.</p></div>
        <span class="identity-state ${collectorReady ? 'ready' : 'warn'}">${collectorReady ? 'Collector running' : 'Collector attention required'}</span>
      </div>
      <div class="identity-facts">
        <div><span>Collector service</span><strong>HyperWatchCollector</strong></div>
        <div><span>Configured account</span><strong id="ci-configured-account">${esc(configuredAccount || 'NT AUTHORITY\\LOCAL SERVICE')}</strong></div>
        <div><span>Service state</span><strong id="ci-state">${esc(status.running===true?'Running':status.state||'Unknown')}</strong></div>
        <div><span>Account SID</span><strong id="ci-sid">${esc(status.configuredSid||status.processSid||'Unknown')}</strong></div>
      </div>
      <div class="connection-grid identity-edit">
        <label>Identity type<select id="ci-kind"><option value="gmsa" ${configuredKind === 'gmsa' ? 'selected' : ''}>gMSA (preferred)</option><option value="service-account" ${configuredKind === 'service-account' ? 'selected' : ''}>Service account</option></select></label>
        <label>AD account<input id="ci-account" value="${esc(currentConfiguredKind==='built-in'?'':configuredAccount)}" placeholder="CONTOSO\\gmsa-hyperwatch$"></label>
        <label id="ci-current-password-wrap" ${currentConfiguredKind==='service-account'?'':'hidden'}>Current service-account password${passwordInput('ci-current-password',{placeholder:'Required to prove rollback'})}</label>
        <label id="ci-password-wrap">New service-account password${passwordInput('ci-password',{placeholder:'Required only for service account'})}</label>
      </div>
      <div class="identity-note">${currentConfiguredKind==='built-in'?'The built-in Collector identity is the installation bootstrap state. Configure a gMSA or conventional service account before Cluster/Both collection is considered ready.':'Changing the Collector identity affects only HyperWatchCollector. Passwords are transient and are never stored or returned by HyperWatch.'}</div>
      <div id="ci-msg"></div>
      <div class="connection-actions">
        <button class="ghost" id="ci-validate">Validate identity</button>
        <button class="ghost" id="ci-restart" ${status.restartRequired ? '' : 'hidden'}>Restart Collector</button>
        <button class="primary" id="ci-apply">Apply identity</button>
      </div>
    </section>
    <section class="connection-list">
      <div class="connection-section-head"><div><h3>Environment connections</h3><p>Connection changes preserve the monitored environment identity and historical data.</p></div><span>${clusters.length} configured</span></div>
      ${clusterCards}
    </section>
  `);
  $('#modal .modal').classList.add('connections-modal');

  wirePasswordToggles($('#modal'));

  const syncPassword = () => {
    const serviceAccount = $('#ci-kind').value === 'service-account';
    $('#ci-password-wrap').hidden = !serviceAccount;
    $('#ci-password').disabled = !serviceAccount;
    $('#ci-current-password-wrap').hidden = currentConfiguredKind !== 'service-account';
    $('#ci-current-password').disabled = currentConfiguredKind !== 'service-account';
    if (!serviceAccount) clearPasswordFields($('#ci-password-wrap'));
    if (currentConfiguredKind !== 'service-account') clearPasswordFields($('#ci-current-password-wrap'));
  };
  $('#ci-kind').addEventListener('change', syncPassword);
  syncPassword();

  const identityPayload = ({includeNewPassword=false,includePreviousPassword=false}={}) => {
    const payload = {kind: $('#ci-kind').value, account: $('#ci-account').value.trim()};
    if (includeNewPassword && payload.kind === 'service-account') payload.password = $('#ci-password').value;
    if (includePreviousPassword && currentConfiguredKind === 'service-account') {
      payload.previousPassword = $('#ci-current-password').value;
    }
    return payload;
  };
  const clearIdentityPasswords=()=>clearPasswordFields($('#modal .collection-identity'));
  // The open dialog follows the account that is configured now. The next change
  // may need a different current password, or a restart first.
  const showIdentityStatus=(next,restartRequired)=>{
    if(next.configuredKind)currentConfiguredKind=next.configuredKind;
    if(next.configuredAccount)$('#ci-configured-account').textContent=next.configuredAccount;
    if(next.configuredSid)$('#ci-sid').textContent=next.configuredSid;
    $('#ci-state').textContent=next.running===false?'Stopped':restartRequired?'Restart required':'Running';
    $('#ci-restart').hidden=!restartRequired;
    syncPassword();
  };
  const clearPermissionChecks=()=>{
    for(const cluster of clusters){
      // A stored credential does not use the Collector account.
      if(cluster.authenticationMode==='stored')continue;
      cluster.lastDiagnostics = null;
      cluster.lastDiagnosticsAt = null;
      const node=queryAll('[data-connection-cluster]').find(card=>card.dataset.connectionCluster===cluster.id)?.querySelector('[data-connection-diagnostics]');
      if(node)node.innerHTML=connectionDiagnostics(null);
    }
  };

  $('#ci-validate').onclick = async e => {
    const eventTarget = e.currentTarget;
    eventTarget.disabled = true;
    $('#ci-msg').innerHTML = '';
    const targetKind=$('#ci-kind').value;
    if(targetKind==='service-account'&&!$('#ci-password').value){
      $('#ci-msg').innerHTML='<div class="error">Enter the service-account password so HyperWatch can prove the Windows service logon.</div>';
      $('#ci-password').focus();
      eventTarget.disabled=false;
      return;
    }
    try {
      const result = await api('/api/settings/collection-identity/validate', {
        method:'POST',
        body:JSON.stringify(identityPayload({includeNewPassword:targetKind==='service-account'}))
      });
      const detail=result.credentialValidated===true
        ? 'Windows service logon was proven for this account.'
        : result.kind==='gmsa'
          ? 'gMSA service logon was proven for this host.'
          : 'Identity validation completed.';
      $('#ci-msg').innerHTML = result.ok === false ? `<div class="test-warn">${esc(detail)}</div>` : `<div class="test-ok">✓ ${esc(detail)}</div>`;
    } catch (error) {
      if(isStaleUiError(error))return;
      $('#ci-msg').innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      clearIdentityPasswords();
      eventTarget.disabled = false;
    }
  };

  $('#ci-apply').onclick = async e => {
    const eventTarget = e.currentTarget;
    eventTarget.disabled = true;
    $('#ci-msg').innerHTML = '';
    const targetKind=$('#ci-kind').value;
    if(targetKind==='service-account'&&!$('#ci-password').value){
      $('#ci-msg').innerHTML='<div class="error">Enter the new service-account password.</div>';
      $('#ci-password').focus();
      eventTarget.disabled=false;
      return;
    }
    if(currentConfiguredKind==='service-account'&&!$('#ci-current-password').value){
      $('#ci-msg').innerHTML='<div class="error">Re-enter the current Collector service-account password so rollback can be proven before the identity changes.</div>';
      $('#ci-current-password').focus();
      eventTarget.disabled=false;
      return;
    }
    try {
      const result = await api('/api/settings/collection-identity', {
        method:'PUT',
        body:JSON.stringify(identityPayload({
          includeNewPassword:targetKind==='service-account',
          includePreviousPassword:currentConfiguredKind==='service-account'
        }))
      });
      showIdentityStatus(result.status||{},result.restartRequired===true);
      if (result.permissionChecksCleared !== false) clearPermissionChecks();
      $('#ci-msg').innerHTML = `<div class="test-ok">✓ ${esc(result.note || (result.collectorRestarted===true?'Collector identity updated and HyperWatchCollector restarted.':'Collection identity updated.'))}</div>`;
    } catch (error) {
      if(isStaleUiError(error))return;
      $('#ci-msg').innerHTML = `<div class="error">${esc(error.message)}</div>`;
      // A failed change can still need a restart before the next attempt.
      try {
        const current = await api('/api/settings/collection-identity');
        const restartRequired = current.restartRequired===true||current.status?.restartRequired===true;
        showIdentityStatus(current.status||{},restartRequired);
        if (restartRequired) clearPermissionChecks();
      } catch (statusError) {
        if(isStaleUiError(statusError))return;
      }
    } finally {
      clearIdentityPasswords();
      eventTarget.disabled = false;
    }
  };

  $('#ci-restart').onclick = async e => {
    const eventTarget = e.currentTarget;
    eventTarget.disabled = true;
    $('#ci-msg').innerHTML = '';
    try {
      const result=await api('/api/settings/collection-identity/restart', {method:'POST'});
      showIdentityStatus(result.status||{},false);
      $('#ci-msg').innerHTML = '<div class="test-ok">✓ HyperWatchCollector restart completed.</div>';
    } catch (error) {
      if(isStaleUiError(error))return;
      $('#ci-msg').innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      eventTarget.disabled = false;
    }
  };

  queryAll('[data-connection-cluster]').forEach(card => {
    const id = card.dataset.connectionCluster;
    const cluster = clusters.find(item => item.id === id);
    const message = card.querySelector('[data-connection-message]');
    const diagnostics = card.querySelector('[data-connection-diagnostics]');
    const nameInput = card.querySelector('[data-connection-field="name"]');
    const typeInput = card.querySelector('[data-connection-field="type"]');
    const endpointInput = card.querySelector('[data-connection-field="endpoint"]');
    const pollInput = card.querySelector('[data-connection-field="poll"]');
    const enabledInput = card.querySelector('[data-connection-field="enabled"]');
    const saveButton = card.querySelector('[data-connection-action="save"]');
    const testButton = card.querySelector('[data-connection-action="test"]');
    const rediscoverButton = card.querySelector('[data-connection-action="rediscover"]');
    const summaryName = card.querySelector('[data-connection-summary="name"]');
    const summaryType = card.querySelector('[data-connection-summary="type"]');
    const summaryEndpoint = card.querySelector('[data-connection-summary="endpoint"]');
    const summaryEnabled = card.querySelector('[data-connection-summary="enabled"]');
    const summarySuccess = card.querySelector('[data-connection-summary="success"]');
    const summaryFailure = card.querySelector('[data-connection-summary="failure"]');
    const summaryAuth = card.querySelector('[data-connection-summary="auth"]');
    const authModeInput = card.querySelector('[data-auth-field="mode"]');
    const authUserInput = card.querySelector('[data-auth-field="username"]');
    const authPasswordInput = card.querySelector('[data-auth-password-wrap] input');
    const authUserWrap = card.querySelector('[data-auth-user-wrap]');
    const authPasswordWrap = card.querySelector('[data-auth-password-wrap]');
    const authTestButton = card.querySelector('[data-auth-action="test"]');
    const authApplyButton = card.querySelector('[data-auth-action="apply"]');
    const summaryError = card.querySelector('[data-connection-summary="error"]');

    const refreshSummary = updated => {
      summaryName.textContent = updated.name;
      summaryType.textContent = updated.targetType === 'standalone' ? 'Standalone' : 'Cluster';
      typeInput.value = updated.targetType || 'cluster';
      summaryEndpoint.textContent = updated.endpoint;
      summaryEnabled.textContent = updated.enabled ? 'Enabled' : 'Disabled';
      summaryEnabled.classList.toggle('on', updated.enabled === true);
      summaryEnabled.classList.toggle('off', updated.enabled !== true);
      summarySuccess.textContent = updated.lastSuccessfulPollAt ? when(updated.lastSuccessfulPollAt) : 'Never';
      summaryFailure.textContent = updated.lastError && updated.lastAttemptAt ? when(updated.lastAttemptAt) : 'None';
      if(summaryAuth)summaryAuth.textContent=updated.targetType==='standalone'
        ? updated.authenticationMode==='stored'
          ? `Stored · ${updated.credentialUsername||'configured user'}`
          : 'Primary collection identity'
        : 'Primary collection identity';
      summaryError.textContent = updated.lastError || '';
      summaryError.hidden = !updated.lastError;
    };

    let connectionDirty = false;
    const setConnectionDirty = dirty => {
      connectionDirty = dirty;
      testButton.disabled = dirty;
      rediscoverButton.disabled = dirty;
      card.classList.toggle('connection-dirty', dirty);
      if (dirty) {
        message.innerHTML = '<div class="test-warn">Unsaved changes. Save before testing or rediscovering.</div>';
      } else if (message.textContent.includes('Unsaved changes.')) {
        message.innerHTML = '';
      }
    };
    [nameInput, endpointInput, pollInput].forEach(input => input.addEventListener('input', () => setConnectionDirty(true)));
    typeInput.addEventListener('change', () => {
      setConnectionDirty(true);
      if (typeInput.value !== cluster.targetType) {
        message.innerHTML = '<div class="test-warn">Environment type change requires identity-proven transition. Update the management endpoint for the destination type if needed, then Save connection.</div>';
      }
    });
    enabledInput.addEventListener('change', () => setConnectionDirty(true));

    if(authModeInput){
      const syncAuthEditor=()=>{
        const stored=authModeInput.value==='stored';
        authUserWrap.hidden=!stored;
        authPasswordWrap.hidden=!stored;
        if(!stored){
          if(authUserInput)authUserInput.value='';
          if(authPasswordWrap)clearPasswordFields(authPasswordWrap);
        }
      };
      authModeInput.addEventListener('change',syncAuthEditor);
      syncAuthEditor();

      const enteredAuthPayload=()=>{
        const authenticationMode=authModeInput.value;
        const payload={targetType:'standalone',endpoint:endpointInput.value.trim(),authenticationMode};
        if(authenticationMode==='stored'){
          payload.credentialUsername=authUserInput.value.trim();
          payload.password=authPasswordInput.value;
        }
        return payload;
      };

      authTestButton.onclick=async e=>{
        const target=e.currentTarget;
        target.disabled=true;
        message.innerHTML='';
        if(authModeInput.value==='stored'&&!authPasswordInput.value){
          message.innerHTML='<div class="error">Enter the stored Windows credential password to test it.</div>';
          authPasswordInput.focus();
          target.disabled=false;
          return;
        }
        const stopProgress=showOperationProgress(message,'Testing authentication…','Signing in to this host with the entered credential and checking Hyper-V access.');
        try{
          const result=await api('/api/targets/test',{method:'POST',body:JSON.stringify(enteredAuthPayload())});
          stopProgress();
          const failed=(result.diagnostics?.checks||[]).filter(check=>check.status==='failed').length;
          message.innerHTML=result.ok
            ? '<div class="test-ok">✓ Entered authentication was proven against this standalone host.</div>'
            : `<div class="test-warn">Authentication test completed with ${failed} failed check${failed===1?'':'s'}.</div>`;
        }catch(error){
          stopProgress();
          if(isStaleUiError(error))return;
          message.innerHTML=`<div class="error">${esc(error.message)}</div>`;
        }finally{
          clearPasswordFields(card.querySelector('.connection-auth-editor'));
          target.disabled=false;
        }
      };

      authApplyButton.onclick=async e=>{
        const target=e.currentTarget;
        target.disabled=true;
        message.innerHTML='';
        if(authModeInput.value==='stored'&&!authPasswordInput.value){
          message.innerHTML='<div class="error">Enter the replacement Windows credential password.</div>';
          authPasswordInput.focus();
          target.disabled=false;
          return;
        }
        const stopProgress=showOperationProgress(message,'Changing authentication…','Proving the new credential against this host before the stored credential is replaced.');
        try{
          const payload=enteredAuthPayload();
          const result=await api(`/api/targets/${encodeURIComponent(id)}/auth`,{method:'PUT',body:JSON.stringify(payload)});
          stopProgress();
          const updated=result?.target||result;
          Object.assign(cluster,updated);
          if(summaryAuth)summaryAuth.textContent=updated.authenticationMode==='stored'
            ? `Stored · ${updated.credentialUsername||'configured user'}`
            : 'Primary collection identity';
          if(authUserInput)authUserInput.value=updated.credentialUsername||'';
          if(authPasswordInput){authPasswordInput.value='';authPasswordInput.type='password';}
          message.innerHTML=result?.cleanup?.pending
            ? '<div class="test-warn">Authentication changed, but retirement of the previous stored credential is still pending. Check System status before treating vault cleanup as complete.</div>'
            : '<div class="test-ok">✓ Authentication changed after access and host identity were proven.</div>';
        }catch(error){
          stopProgress();
          if(isStaleUiError(error))return;
          if(authPasswordInput){authPasswordInput.value='';authPasswordInput.type='password';}
          message.innerHTML=`<div class="error">${esc(error.message)}</div>`;
        }finally{target.disabled=false;}
      };
    }

    saveButton.onclick = async e => {
    const eventTarget = e.currentTarget;
      eventTarget.disabled = true;
      message.innerHTML = '';
      let stopProgress = () => {};
      try {
        const nextTargetType = typeInput.value;
        const transitioning = nextTargetType !== cluster.targetType;
        if (transitioning && !window.confirm(
          `Change ${cluster.name} from ${cluster.targetType === 'standalone' ? 'Standalone Hyper-V' : 'Failover Cluster'} to ${nextTargetType === 'standalone' ? 'Standalone Hyper-V' : 'Failover Cluster'}? HyperWatch will prove environment identity before preserving this environment and its history under the new type.`
        )) {
          eventTarget.disabled = false;
          return;
        }
        const payload = {
          name:nameInput.value.trim(),
          endpoint:endpointInput.value.trim(),
          pollIntervalSeconds:Number(pollInput.value),
          enabled:enabledInput.checked,
          collectionProfileId:'primary'
        };
        stopProgress = showOperationProgress(message, transitioning ? 'Changing environment type…' : 'Saving connection…', transitioning ? 'Proving environment continuity before the type changes.' : 'Checking and saving the connection settings.');
        const updated = await api(
          transitioning
            ? `/api/targets/${encodeURIComponent(id)}/transition`
            : `/api/targets/${encodeURIComponent(id)}`,
          {
            method:transitioning ? 'POST' : 'PUT',
            body:JSON.stringify(transitioning ? {...payload,targetType:nextTargetType} : payload)
          }
        );
        stopProgress();
        Object.assign(cluster, updated);
        refreshSummary(updated);
        setConnectionDirty(false);
        message.innerHTML = transitioning
          ? '<div class="test-ok">✓ Environment type transition completed. Environment continuity was proven and retained history remains attached.</div>'
          : '<div class="test-ok">✓ Connection saved.</div>';
      } catch (error) {
      stopProgress();
      if(isStaleUiError(error))return;
        message.innerHTML = `<div class="error">${esc(error.message)}</div>`;
      } finally {
        eventTarget.disabled = false;
      }
    };

    testButton.onclick = async e => {
    const eventTarget = e.currentTarget;
      eventTarget.disabled = true;
      message.innerHTML = '';
      const stopProgress = showOperationProgress(message,'Testing permissions…','Checking Windows access, Hyper-V inventory, performance data and VM metadata on this environment.');
      try {
        const result = await api(`/api/targets/${encodeURIComponent(id)}/test`, {method:'POST'});
        stopProgress();
        cluster.lastDiagnostics = result.diagnostics;
        cluster.lastDiagnosticsAt = result.diagnostics?.checkedAt || new Date().toISOString();
        diagnostics.innerHTML = connectionDiagnostics(result.diagnostics);
        const failed = (result.diagnostics?.checks || []).filter(check => check.status === 'failed').length;
        message.innerHTML = result.ok
          ? '<div class="test-ok">✓ Collection permissions validated.</div>'
          : `<div class="test-warn">Permission test completed with ${failed} failed check${failed === 1 ? '' : 's'}.</div>`;
      } catch (error) {
      stopProgress();
      if(isStaleUiError(error))return;
        message.innerHTML = `<div class="error">${esc(error.message)}</div>`;
      } finally {
        eventTarget.disabled = false;
      }
    };

    rediscoverButton.onclick = async e => {
    const eventTarget = e.currentTarget;
      eventTarget.disabled = true;
      message.innerHTML = '';
      const stopProgress = showOperationProgress(message,'Rediscovering…','Collecting hosts and virtual machines from this environment.');
      try {
        await api(`/api/targets/${encodeURIComponent(id)}/refresh`, {method:'POST'});
        const updated = await api(`/api/targets/${encodeURIComponent(id)}`);
        Object.assign(cluster, updated);
        refreshSummary(updated);
        stopProgress();
        message.innerHTML = '<div class="test-ok">✓ Rediscovery completed.</div>';
      } catch (error) {
      stopProgress();
      if(isStaleUiError(error))return;
        message.innerHTML = `<div class="error">${esc(error.message)}</div>`;
      } finally {
        eventTarget.disabled = false;
      }
    };
  });
}





function policyResourceOptions(cluster) {
  if (!cluster?.snapshot) return [];
  const seen = new Set();
  const items = [];
  const add = (kind, label, rows) => {
    for (const row of rows || []) {
      const name = String(row?.name || '').trim();
      const key = kind + '|' + name.toLowerCase();
      if (!name || seen.has(key)) continue;
      seen.add(key);
      items.push({kind, label, name});
    }
  };
  add('csv', 'CSV', cluster.snapshot.csvs);
  add('host', 'Host', cluster.snapshot.nodes);
  add('vm', 'VM', cluster.snapshot.vms);
  return items;
}

function thresholdFields(schema, baseValues, overrides = null, inheritedFrom = 'Global', currentSource = 'Global') {
  const groups = [...new Set(schema.map(item => item.group))];
  return groups.map(group => {
    const fields = schema.filter(item => item.group === group).map(item => {
      const overridden = overrides ? Object.prototype.hasOwnProperty.call(overrides, item.key) : true;
      const value = overridden ? (overrides?.[item.key] ?? baseValues[item.key]) : baseValues[item.key];
      const inherited = typeof inheritedFrom === 'function' ? inheritedFrom(item.key) : inheritedFrom;
      const source = overrides ? (overridden ? currentSource : `Inherited · ${inherited}`) : 'Global value';
      return `<div class="threshold-field">
        ${overrides ? `<label class="threshold-toggle"><input type="checkbox" data-threshold-enable="${esc(item.key)}" ${overridden ? 'checked' : ''}> Override</label>` : ''}
        <label>${esc(item.label)}
          <span class="threshold-input"><input type="number" data-threshold-key="${esc(item.key)}" min="${item.min}" max="${item.max}" step="${item.step}" value="${esc(value)}" ${overrides && !overridden ? 'disabled' : ''}><b>${esc(item.unit)}</b></span>
          <small class="policy-source" data-threshold-source="${esc(item.key)}">${esc(source)}</small>
        </label>
      </div>`;
    }).join('');
    return `<section class="threshold-group"><h3>${esc(group)}</h3><div class="threshold-grid">${fields}</div></section>`;
  }).join('');
}

function alertFamilyFields(schema, baseValues, overrides = null, inheritedFrom = 'Global', currentSource = 'Global') {
  if (!schema.length) return '';
  return `<section class="threshold-group alert-family-group"><h3>Alert families</h3><p>Disabled families stop creating those alerts. Collection continues.</p><div class="family-grid">${schema.map(item => {
    const overridden = overrides ? Object.prototype.hasOwnProperty.call(overrides, item.key) : true;
    const enabled = overridden ? (overrides?.[item.key] ?? baseValues[item.key] ?? item.defaultEnabled) : (baseValues[item.key] ?? item.defaultEnabled);
    const inherited = typeof inheritedFrom === 'function' ? inheritedFrom(item.key) : inheritedFrom;
    const source = overrides ? (overridden ? currentSource : `Inherited · ${inherited}`) : 'Global value';
    return `<div class="family-field">
      <div><strong>${esc(item.label)}</strong><small class="policy-source" data-family-source="${esc(item.key)}">${esc(source)}</small></div>
      <div class="family-controls">
        ${overrides ? `<label class="check compact-check"><input type="checkbox" data-family-override="${esc(item.key)}" ${overridden ? 'checked' : ''}>Override</label>` : ''}
        <label class="check compact-check"><input type="checkbox" data-family-key="${esc(item.key)}" ${enabled ? 'checked' : ''} ${overrides && !overridden ? 'disabled' : ''}>Enabled</label>
      </div>
    </div>`;
  }).join('')}</div></section>`;
}

function findNamedOverride(map, resourceName) {
  if (!map || !resourceName) return {};
  if (Object.prototype.hasOwnProperty.call(map, resourceName)) return map[resourceName] || {};
  const wanted = String(resourceName).toLowerCase();
  const key = Object.keys(map).find(item => item.toLowerCase() === wanted);
  return key ? (map[key] || {}) : {};
}

function deleteResourceOverride(root, clusterId, kind, resourceName) {
  const map = root?.[clusterId]?.[kind];
  if (!map) return;
  const wanted = String(resourceName).toLowerCase();
  const key = Object.keys(map).find(item => item.toLowerCase() === wanted);
  if (key) delete map[key];
  if (!Object.keys(map).length) delete root[clusterId][kind];
  if (!Object.keys(root[clusterId]).length) delete root[clusterId];
}

function setResourceOverride(root, clusterId, kind, resourceName, values) {
  deleteResourceOverride(root, clusterId, kind, resourceName);
  if (!Object.keys(values).length) return;
  root[clusterId] ||= {};
  root[clusterId][kind] ||= {};
  root[clusterId][kind][resourceName] = values;
}

async function thresholdsModal(clusterId = null, resourceKind = null, resourceName = '', operation) {
  const {api,load,showModal,query:$,queryAll} = operation;
  const data = await api('/api/settings/thresholds');
  const policy = data.policy;
  const schema = data.schema || [];
  const familySchema = data.familySchema || [];
  const cluster = clusterId ? state.clusters.find(c => c.id === clusterId) : null;
  if (clusterId && !cluster) throw new Error('Hyper-V environment is no longer available.');

  const isStandaloneEnvironment = cluster?.targetType === 'standalone';
  const installedCapabilities = Array.isArray(state.monitoringCapabilities) ? state.monitoringCapabilities : ['cluster'];
  const isStandaloneOnlyGlobal = !cluster &&
    installedCapabilities.includes('standalone') &&
    !installedCapabilities.includes('cluster');
  const environmentScopeLabel = isStandaloneEnvironment ? 'Standalone host' : 'Cluster';
  const isResource = !!(cluster && resourceKind && resourceName);
  const overridesIn = source => ({
    clusterThresholds: cluster ? (source.clusters?.[cluster.id] || {}) : {},
    clusterFamilies: cluster ? (source.families?.clusters?.[cluster.id] || {}) : {},
    resourceThresholds: isResource ? findNamedOverride(source.resources?.[cluster.id]?.[resourceKind], resourceName) : {},
    resourceFamilies: isResource ? findNamedOverride(source.families?.resources?.[cluster.id]?.[resourceKind], resourceName) : {}
  });
  const {clusterThresholds, clusterFamilies, resourceThresholds, resourceFamilies} = overridesIn(policy);
  // Another Admin may have saved a different scope since this dialog was opened.
  // A change is therefore made in the policy as it is now.
  const currentPolicy = async () => (await api('/api/settings/thresholds')).policy;

  const thresholdBase = isResource ? {...policy.global, ...clusterThresholds} : policy.global;
  const familyBase = isResource ? {...policy.families.global, ...clusterFamilies} : policy.families.global;
  const thresholdOverrides = isResource ? resourceThresholds : cluster ? clusterThresholds : null;
  const familyOverrides = isResource ? resourceFamilies : cluster ? clusterFamilies : null;
  const thresholdSchema = isResource
    ? schema.filter(item =>
        item.applies?.includes(resourceKind) &&
        (!isStandaloneEnvironment || item.applies?.includes('standalone'))
      )
    : (cluster && isStandaloneEnvironment) || isStandaloneOnlyGlobal
      ? schema.filter(item => item.applies?.includes('standalone'))
      : schema;
  const visibleFamilies = isResource
    ? familySchema.filter(item =>
        item.applies?.includes(resourceKind) &&
        (!isStandaloneEnvironment || item.applies?.includes('standalone'))
      )
    : (cluster && isStandaloneEnvironment) || isStandaloneOnlyGlobal
      ? familySchema.filter(item => item.applies?.includes('standalone'))
      : familySchema;
  const visibleThresholdKeys = new Set(thresholdSchema.map(item => item.key));
  const visibleFamilyKeys = new Set(visibleFamilies.map(item => item.key));
  const thresholdInheritedFrom = isResource
    ? key => Object.prototype.hasOwnProperty.call(clusterThresholds, key) ? environmentScopeLabel : 'Global'
    : () => 'Global';
  const familyInheritedFrom = isResource
    ? key => Object.prototype.hasOwnProperty.call(clusterFamilies, key) ? environmentScopeLabel : 'Global'
    : () => 'Global';
  const currentSource = isResource ? 'Resource override' : cluster ? `${environmentScopeLabel} override` : 'Global';
  const title = isResource ? `Alert Policy · ${resourceName}` : cluster ? `Alert Policy · ${cluster.name}` : 'Alert Policy';
  const intro = isResource
    ? `Resource-level values override ${cluster.name}. Leave Override unchecked to inherit the environment/global policy.`
    : cluster
      ? isStandaloneEnvironment
        ? 'Set standalone-host alert differences here, or choose a monitored host/VM resource for a narrower override.'
        : 'Set cluster-wide differences here, or choose a monitored resource for a narrower override.'
      : 'Global defaults apply across the estate unless an environment or resource explicitly overrides them.';

  const resources = cluster ? policyResourceOptions(cluster) : [];
  const resourceSelector = cluster ? `<label class="policy-scope-picker">Policy scope
    <select id="t-scope">
      <option value="" ${!isResource ? 'selected' : ''}>${esc(environmentScopeLabel)} · ${esc(cluster.name)}</option>
      ${resources.map(item => {
        const value = `${item.kind}|${encodeURIComponent(item.name)}`;
        return `<option value="${esc(value)}" ${isResource && item.kind === resourceKind && item.name === resourceName ? 'selected' : ''}>${esc(item.label)} · ${esc(item.name)}</option>`;
      }).join('')}
    </select>
  </label>` : '';

  showModal(title, `<p class="modal-intro">${esc(intro)}</p>
    ${resourceSelector}
    <div class="threshold-scope"><span>${esc(isResource ? `${resourceKind.toUpperCase()} resource override` : cluster ? `${environmentScopeLabel} policy` : 'Global defaults')}</span></div>
    ${alertFamilyFields(visibleFamilies, familyBase, familyOverrides, familyInheritedFrom, currentSource)}
    ${thresholdFields(thresholdSchema, thresholdBase, thresholdOverrides, thresholdInheritedFrom, currentSource)}
    <div id="t-msg"></div>
    <div class="modal-actions">
      <button class="ghost" id="t-reset">${isResource ? 'Reset resource to inherited' : cluster ? `Reset ${environmentScopeLabel.toLowerCase()} to inherited` : 'Reset global defaults'}</button>
      <button class="primary" id="t-save">Save alert policy</button>
    </div>`);
  $('#modal .modal').classList.add('threshold-modal');

  $('#t-scope')?.addEventListener('change', async event => {
    const eventTarget = event.currentTarget;
    const raw = eventTarget.value;
    if (!raw) return openDialogSafely('Alert Policy', next => thresholdsModal(cluster.id, null, '', next));
    const separator = raw.indexOf('|');
    const kind = raw.slice(0, separator);
    const name = decodeURIComponent(raw.slice(separator + 1));
    return openDialogSafely('Alert Policy', next => thresholdsModal(cluster.id, kind, name, next));
  });

  queryAll('[data-threshold-enable]').forEach(toggle => {
    toggle.addEventListener('change', () => {
      const key = toggle.dataset.thresholdEnable;
      const input = document.querySelector(`[data-threshold-key="${CSS.escape(key)}"]`);
      const source = document.querySelector(`[data-threshold-source="${CSS.escape(key)}"]`);
      if (input) {
        input.disabled = !toggle.checked;
        if (!toggle.checked) input.value = thresholdBase[key] ?? '';
      }
      if (source) source.textContent = toggle.checked ? currentSource : `Inherited · ${thresholdInheritedFrom(key)}`;
    });
  });

  queryAll('[data-family-override]').forEach(toggle => {
    toggle.addEventListener('change', () => {
      const key = toggle.dataset.familyOverride;
      const input = document.querySelector(`[data-family-key="${CSS.escape(key)}"]`);
      const source = document.querySelector(`[data-family-source="${CSS.escape(key)}"]`);
      if (input) {
        input.disabled = !toggle.checked;
        if (!toggle.checked) input.checked = familyBase[key] !== false;
      }
      if (source) source.textContent = toggle.checked ? currentSource : `Inherited · ${familyInheritedFrom(key)}`;
    });
  });

  const gatherThresholds = () => {
    const values = {};
    queryAll('[data-threshold-key]').forEach(input => {
      if (thresholdOverrides && input.disabled) return;
      const raw = input.value.trim();
      if (raw !== '') values[input.dataset.thresholdKey] = Number(raw);
    });
    return values;
  };

  const gatherFamilies = () => {
    const values = {};
    queryAll('[data-family-key]').forEach(input => {
      if (familyOverrides && input.disabled) return;
      values[input.dataset.familyKey] = input.checked;
    });
    return values;
  };

  $('#t-save').onclick = async e => {
    const eventTarget = e.currentTarget;
    eventTarget.disabled = true;
    try {
      const policy = await currentPolicy();
      const {clusterThresholds, clusterFamilies, resourceThresholds, resourceFamilies} = overridesIn(policy);
      const next = structuredClone(policy);
      const thresholds = gatherThresholds();
      const families = gatherFamilies();
      next.families ||= {global:{},clusters:{},resources:{}};
      next.families.clusters ||= {};
      next.families.resources ||= {};

      if (!cluster) {
        if (isStandaloneOnlyGlobal) {
          const preservedThresholds = Object.fromEntries(
            Object.entries(policy.global || {}).filter(([key]) => !visibleThresholdKeys.has(key))
          );
          const preservedFamilies = Object.fromEntries(
            Object.entries(policy.families?.global || {}).filter(([key]) => !visibleFamilyKeys.has(key))
          );
          next.global = {...preservedThresholds, ...thresholds};
          next.families.global = {...preservedFamilies, ...families};
        } else {
          next.global = thresholds;
          next.families.global = families;
        }
      } else if (!isResource) {
        next.clusters ||= {};
        const preservedThresholds = isStandaloneEnvironment
          ? Object.fromEntries(Object.entries(clusterThresholds).filter(([key]) => !visibleThresholdKeys.has(key)))
          : {};
        const preservedFamilies = isStandaloneEnvironment
          ? Object.fromEntries(Object.entries(clusterFamilies).filter(([key]) => !visibleFamilyKeys.has(key)))
          : {};
        const mergedThresholds = {...preservedThresholds, ...thresholds};
        const mergedFamilies = {...preservedFamilies, ...families};
        if (Object.keys(mergedThresholds).length) next.clusters[cluster.id] = mergedThresholds;
        else delete next.clusters[cluster.id];
        if (Object.keys(mergedFamilies).length) next.families.clusters[cluster.id] = mergedFamilies;
        else delete next.families.clusters[cluster.id];
      } else {
        next.resources ||= {};
        const preservedThresholds = isStandaloneEnvironment
          ? Object.fromEntries(Object.entries(resourceThresholds).filter(([key]) => !visibleThresholdKeys.has(key)))
          : {};
        const preservedFamilies = isStandaloneEnvironment
          ? Object.fromEntries(Object.entries(resourceFamilies).filter(([key]) => !visibleFamilyKeys.has(key)))
          : {};
        setResourceOverride(
          next.resources,
          cluster.id,
          resourceKind,
          resourceName,
          {...preservedThresholds, ...thresholds}
        );
        setResourceOverride(
          next.families.resources,
          cluster.id,
          resourceKind,
          resourceName,
          {...preservedFamilies, ...families}
        );
      }

      await api('/api/settings/thresholds', {method:'PUT', body:JSON.stringify({policy:next})});
      $('#t-msg').innerHTML = '<div class="test-ok">✓ Alert policy saved. Detection changes apply on the next poll.</div>';
    } catch (error) {
      if(isStaleUiError(error))return;
      $('#t-msg').innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      eventTarget.disabled = false;
    }
  };

  $('#t-reset').onclick = async e => {
    const eventTarget = e.currentTarget;
    const resetLabel = isResource ? resourceName : cluster ? cluster.name : 'global alert policy';
    if (!window.confirm(`Reset ${resetLabel} to inherited/default alert policy values?`)) return;
    eventTarget.disabled = true;
    try {
      const policy = await currentPolicy();
      const {clusterThresholds, clusterFamilies, resourceThresholds, resourceFamilies} = overridesIn(policy);
      const next = structuredClone(policy);
      next.families ||= {global:{},clusters:{},resources:{}};
      if (!cluster) {
        if (isStandaloneOnlyGlobal) {
          const preservedThresholds = Object.fromEntries(
            Object.entries(policy.global || {}).filter(([key]) => !visibleThresholdKeys.has(key))
          );
          const preservedFamilies = Object.fromEntries(
            Object.entries(policy.families?.global || {}).filter(([key]) => !visibleFamilyKeys.has(key))
          );
          next.global = {
            ...preservedThresholds,
            ...Object.fromEntries(thresholdSchema.map(item => [item.key, item.defaultValue]))
          };
          next.families.global = {
            ...preservedFamilies,
            ...Object.fromEntries(visibleFamilies.map(item => [item.key, item.defaultEnabled]))
          };
        } else {
          next.global = Object.fromEntries(schema.map(item => [item.key, item.defaultValue]));
          next.families.global = Object.fromEntries(familySchema.map(item => [item.key, item.defaultEnabled]));
        }
      } else if (!isResource) {
        if (isStandaloneEnvironment) {
          next.clusters ||= {};
          next.families.clusters ||= {};
          const preservedThresholds = Object.fromEntries(
            Object.entries(clusterThresholds).filter(([key]) => !visibleThresholdKeys.has(key))
          );
          const preservedFamilies = Object.fromEntries(
            Object.entries(clusterFamilies).filter(([key]) => !visibleFamilyKeys.has(key))
          );
          if (Object.keys(preservedThresholds).length) next.clusters[cluster.id] = preservedThresholds;
          else delete next.clusters[cluster.id];
          if (Object.keys(preservedFamilies).length) next.families.clusters[cluster.id] = preservedFamilies;
          else delete next.families.clusters[cluster.id];
        } else {
          if (next.clusters) delete next.clusters[cluster.id];
          if (next.families.clusters) delete next.families.clusters[cluster.id];
        }
      } else {
        if (isStandaloneEnvironment) {
          const preservedThresholds = Object.fromEntries(
            Object.entries(resourceThresholds).filter(([key]) => !visibleThresholdKeys.has(key))
          );
          const preservedFamilies = Object.fromEntries(
            Object.entries(resourceFamilies).filter(([key]) => !visibleFamilyKeys.has(key))
          );
          setResourceOverride(next.resources, cluster.id, resourceKind, resourceName, preservedThresholds);
          setResourceOverride(next.families.resources, cluster.id, resourceKind, resourceName, preservedFamilies);
        } else {
          deleteResourceOverride(next.resources, cluster.id, resourceKind, resourceName);
          deleteResourceOverride(next.families.resources, cluster.id, resourceKind, resourceName);
        }
      }
      await api('/api/settings/thresholds', {method:'PUT', body:JSON.stringify({policy:next})});
      await openDialogSafely('Alert Policy', next => thresholdsModal(cluster?.id || null, isResource ? resourceKind : null, isResource ? resourceName : '', next));
    } catch (error) {
      if(isStaleUiError(error))return;
      const message = $('#t-msg');
      if (message) message.innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      if (eventTarget.isConnected) eventTarget.disabled = false;
    }
  };
}


async function smtpModal(operation) {
  const {api,load,showModal,query:$,queryAll} = operation;
  const [f, notificationData] = await Promise.all([
    api('/api/settings/smtp'),
    api('/api/settings/notifications')
  ]);
  const notification = notificationData.policy || {};
  const notificationSchema = notificationData.schema || {events:[],categories:[]};
  const installedCapabilities = Array.isArray(state.monitoringCapabilities) ? state.monitoringCapabilities : ['cluster'];
  const standaloneOnly = installedCapabilities.includes('standalone') && !installedCapabilities.includes('cluster');
  const visibleNotificationCategories = standaloneOnly
    ? (notificationSchema.categories || []).filter(item => item.applies?.includes('standalone'))
    : (notificationSchema.categories || []);
  const delivery = f.deliveryStatus || {};
  const deliveryStatus = delivery.lastError
    ? `<div class="email-delivery-status bad"><strong>Delivery problem</strong><span>${esc(delivery.lastError)}${delivery.pending ? ` · ${delivery.pending} queued` : ''}${delivery.nextRetryAt ? ` · next try ${esc(when(delivery.nextRetryAt))}` : ''}</span></div>`
    : delivery.pending
      ? `<div class="email-delivery-status warn"><strong>${delivery.pending} alert email${delivery.pending === 1 ? '' : 's'} queued</strong><span>HyperWatch will deliver them in order.</span></div>`
      : `<div class="email-delivery-status good"><strong>Delivery queue clear</strong><span>${delivery.lastSuccessAt ? `Last successful delivery ${esc(ago(delivery.lastSuccessAt))}` : 'No delivery failures are pending.'}</span></div>`;

  const eventChecks = (notificationSchema.events || []).map(item =>
    `<label class="check"><input type="checkbox" data-notification-event="${esc(item.key)}" ${notification.events?.[item.key] !== false ? 'checked' : ''}>${esc(item.label)}</label>`
  ).join('');
  const categoryChecks = visibleNotificationCategories.map(item =>
    `<label class="check"><input type="checkbox" data-notification-category="${esc(item.key)}" ${notification.categories?.[item.key] !== false ? 'checked' : ''}>${esc(item.label)}</label>`
  ).join('');

  showModal('Email Alerting', `<p class="modal-intro">Choose which alerts are emailed, then configure the SMTP connection.</p>
    ${deliveryStatus}
    <section class="alerting-section">
      <div class="panel-head"><div><h3>Notification policy</h3><p>Choose the severities, alert states, categories, and recipients that receive email.</p></div></div>
      <div class="split even">
        <label>Minimum severity<select id="s-min"><option value="warning" ${notification.minSeverity === 'warning' ? 'selected' : ''}>Warning + Critical</option><option value="critical" ${notification.minSeverity === 'critical' ? 'selected' : ''}>Critical only</option></select></label>
        <label>Recipients<input id="s-to" value="${esc((notification.recipients || []).join(', '))}" placeholder="hyperv-ops@contoso.com"></label>
      </div>
      <div class="notification-policy-grid">
        <div><strong>Lifecycle</strong><div class="email-options">${eventChecks}</div></div>
        <div><strong>Categories</strong><div class="notification-categories">${categoryChecks}</div></div>
      </div>
    </section>

    <section class="alerting-section">
      <div class="panel-head"><div><h3>SMTP transport</h3><p>Connection, authentication, sender identity, and message presentation.</p></div></div>
      <label class="check"><input id="s-enabled" type="checkbox" ${f.enabled ? 'checked' : ''}>Enable email delivery</label>
      <div class="split"><label>SMTP server<input id="s-host" value="${esc(f.host)}" placeholder="smtp.contoso.com"></label><label>Port<input id="s-port" type="number" min="1" max="65535" value="${f.port}"></label></div>
      <div class="split even">
        <label>TLS mode<select id="s-security"><option value="none" ${f.security === 'none' ? 'selected' : ''}>None</option><option value="starttls" ${f.security === 'starttls' ? 'selected' : ''}>STARTTLS</option><option value="tls" ${f.security === 'tls' ? 'selected' : ''}>Implicit TLS</option></select></label>
        <label>Authentication<select id="s-auth"><option value="none" ${f.auth === 'none' ? 'selected' : ''}>None</option><option value="login" ${f.auth === 'login' ? 'selected' : ''}>Username / password</option></select></label>
      </div>
      <div class="split even" id="s-credentials"><label>Username<input id="s-user" value="${esc(f.username)}"></label><label>Password${passwordInput('s-pass',{placeholder:f.passwordConfigured?'Configured — leave blank to keep':'Required for LOGIN'})}</label></div>
      <div class="split even"><label>Sender name<input id="s-sender" value="${esc(f.senderName || 'HyperWatch')}" placeholder="HyperWatch"></label><label>From address<input id="s-from" value="${esc(f.from)}" placeholder="hyperwatch@contoso.com"></label></div>
      <div class="split even"><label>Subject prefix<input id="s-prefix" value="${esc(f.subjectPrefix || '[HyperWatch]')}" placeholder="[HyperWatch]"></label><label>HyperWatch URL<input id="s-url" value="${esc(f.dashboardUrl || '')}" placeholder="https://hyperwatch.company.local"></label></div>
      <label class="check"><input id="s-link" type="checkbox" ${f.includeDashboardLink !== false ? 'checked' : ''}>Include Open in HyperWatch link</label>
    </section>

    <div id="s-preview"></div>
    <div id="s-msg"></div>
    <div class="modal-actions email-actions">
      <button class="ghost" id="s-preview-btn">Preview</button>
      <button class="ghost" id="s-connection">Test connection</button>
      <button class="ghost" id="s-test">Send styled test</button>
      <button class="primary" id="s-save">Save email settings</button>
    </div>`);
  $('#modal .modal').classList.add('email-modal');
  wirePasswordToggles($('#modal'));

  let needsSmtpPassword = false;
  let hasSavedSmtpPassword = f.passwordConfigured;
  let activeControls = null;
  const beginSmtpAction = () => {
    if (activeControls) return false;
    activeControls = [...queryAll('input:enabled, select:enabled, textarea:enabled, #s-save, #s-connection, #s-test, #s-preview-btn')];
    for (const control of activeControls) control.disabled = true;
    return true;
  };
  const endSmtpAction = () => {
    for (const control of activeControls) control.disabled = false;
    activeControls = null;
    syncAuth();
  };
  const syncAuth = () => {
    const login = $('#s-auth').value === 'login';
    $('#s-credentials').hidden = !login;
    $('#s-user').disabled = !login;
    $('#s-pass').disabled = !login;
    if(!login){
      if ($('#s-pass').value) needsSmtpPassword=true;
      $('#s-pass').value='';
      $('#s-pass').type='password';
    }
    $('#s-pass').placeholder = needsSmtpPassword ? 'Re-enter the replacement password before saving'
      : hasSavedSmtpPassword ? 'Configured — leave blank to keep' : 'Required for LOGIN';
  };
  $('#s-auth').addEventListener('change', syncAuth);
  syncAuth();

  const gatherSmtp = () => {
    const payload={
      enabled: $('#s-enabled').checked,
      host: $('#s-host').value.trim(),
      port: Number($('#s-port').value),
      security: $('#s-security').value,
      auth: $('#s-auth').value,
      username: $('#s-user').value,
      senderName: $('#s-sender').value.trim() || 'HyperWatch',
      from: $('#s-from').value.trim(),
      to: $('#s-to').value.trim(),
      subjectPrefix: $('#s-prefix').value.trim(),
      minSeverity: $('#s-min').value,
      dashboardUrl: $('#s-url').value.trim(),
      sendResolved: document.querySelector('[data-notification-event="resolved"]')?.checked !== false,
      includeDashboardLink: $('#s-link').checked
    };
    const password=$('#s-pass').value;
    if(payload.auth==='login'&&password) {
      payload.password=password;
      needsSmtpPassword=true;
      $('#s-pass').placeholder='Re-enter the replacement password before saving';
    } else if(payload.auth==='login' && needsSmtpPassword) {
      throw new Error('Re-enter the replacement SMTP password to continue. Closing Email Alerting discards the unsaved change.');
    }
    return payload;
  };
  const clearSmtpPassword=()=>clearPasswordFields($('#s-credentials'));

  const gatherNotification = () => {
    const events = {};
    queryAll('[data-notification-event]').forEach(input => { events[input.dataset.notificationEvent] = input.checked; });
    // Hidden categories remain intact on standalone-only installs so a later
    // additive Cluster capability does not silently lose prior routing policy.
    const categories = {...(notification.categories || {})};
    queryAll('[data-notification-category]').forEach(input => { categories[input.dataset.notificationCategory] = input.checked; });
    return {
      ...notification,
      minSeverity: $('#s-min').value,
      recipients: $('#s-to').value.trim(),
      events,
      categories
    };
  };

  $('#s-save').onclick = async () => {
    if (!beginSmtpAction()) return;
    $('#s-msg').innerHTML = '';
    try {
      const policy = gatherNotification();
      const saved = await api('/api/settings/smtp', {
        method:'PUT',
        body:JSON.stringify({...gatherSmtp(), notificationPolicy:policy})
      });
      needsSmtpPassword=false;
      hasSavedSmtpPassword=saved.passwordConfigured;
      $('#s-auth').value = saved.auth;
      $('#s-user').value = saved.username || '';
      clearSmtpPassword();
      $('#s-to').value = saved.to || '';
      $('#s-min').value = saved.minSeverity || 'warning';
      syncAuth();
      $('#s-msg').innerHTML = '<div class="test-ok">✓ Email settings saved.</div>';
      clearSmtpPassword();
    } catch (error) {
      if(isStaleUiError(error))return;
      $('#s-msg').innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      clearSmtpPassword();
      endSmtpAction();
    }
  };

  $('#s-connection').onclick = async () => {
    if (!beginSmtpAction()) return;
    $('#s-msg').innerHTML = '';
    try {
      const result = await api('/api/settings/smtp/connection-test', {method:'POST', body:JSON.stringify(gatherSmtp())});
      $('#s-msg').innerHTML = `<div class="test-ok">✓ SMTP connection succeeded · ${esc(result.security.toUpperCase())} · ${esc(result.auth === 'login' ? 'authenticated' : 'no authentication')}</div>`;
      clearSmtpPassword();
    } catch (error) {
      if(isStaleUiError(error))return;
      $('#s-msg').innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      clearSmtpPassword();
      endSmtpAction();
    }
  };

  $('#s-test').onclick = async () => {
    if (!beginSmtpAction()) return;
    $('#s-msg').innerHTML = '';
    try {
      const result = await api('/api/settings/smtp/test', {method:'POST', body:JSON.stringify(gatherSmtp())});
      const refused = result.refusedRecipients || [];
      $('#s-msg').innerHTML = refused.length
        ? `<div class="error">Test email sent, but the mail server refused: ${esc(refused.join(', '))}. The other recipients were accepted.</div>`
        : '<div class="test-ok">✓ Styled test email sent.</div>';
      clearSmtpPassword();
    } catch (error) {
      if(isStaleUiError(error))return;
      $('#s-msg').innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      clearSmtpPassword();
      endSmtpAction();
    }
  };

  $('#s-preview-btn').onclick = async () => {
    if (!beginSmtpAction()) return;
    try {
      const preview = await api('/api/settings/smtp/preview', {method:'POST', body:JSON.stringify(gatherSmtp())});
      $('#s-preview').innerHTML = `<div class="email-preview"><div class="email-preview-head"><span>Preview</span><strong>${esc(preview.subject)}</strong></div><iframe id="email-preview-frame" title="HyperWatch email preview" sandbox=""></iframe></div>`;
      $('#email-preview-frame').srcdoc = preview.html;
      $('#s-msg').innerHTML = '';
    } catch (error) {
      if(isStaleUiError(error))return;
      $('#s-msg').innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      clearSmtpPassword();
      endSmtpAction();
    }
  };
}


const accessRoleCopy = {
  Admin:'Full HyperWatch configuration and privileged lifecycle actions.',
  Operator:'Read access plus approved operational actions such as refresh.',
  Reader:'Dashboard, alerts, history, and read-only views.'
};

const accessGroupByRole=(settings,role)=>(settings.groups||[]).find(group=>group.role===role)||{role,name:`HyperWatch ${role}s`,members:[]};

const accessMemberLabel=member=>member.resolved&&member.account?member.account:(member.account||member.sid||'Unknown principal');

async function accessModal(operation) {
  const {api,showModal,query:$,queryAll} = operation;
  // Membership and activity are separate reads. A failed activity read must not
  // hide the member list.
  const [settings,audit]=await Promise.all([
    api('/api/settings/access'),
    api('/api/audit?limit=25').catch(error=>{if(isStaleUiError(error))throw error;return {error};})
  ]);
  const auth=settings.authentication||{};
  const events=audit.events||[];
  const roles=['Admin','Operator','Reader'];
  const roleCards=roles.map(role=>{
    const group=accessGroupByRole(settings,role);
    const members=Array.isArray(group.members)?group.members:[];
    return `<section class="access-role-card" data-access-role="${esc(role)}">
      <div class="panel-head"><div><h3>${esc(group.name||role)}</h3><p>${esc(accessRoleCopy[role])}</p></div><span class="muted">${members.length} direct member${members.length===1?'':'s'}</span></div>
      <div class="access-member-list">
        ${members.length?members.map(member=>`<div class="access-member">
          <div class="access-member-main">
            <strong>${esc(accessMemberLabel(member))}</strong>
            <span>${esc(member.sid||'SID unavailable')}</span>
          </div>
          <div class="access-member-actions">
            ${member.resolved===false?'<span class="status-pill warning">Unresolved</span>':''}
            <button class="ghost compact access-remove" data-role="${esc(role)}" data-sid="${esc(member.sid||'')}" ${member.sid?'':'disabled'}>Remove</button>
          </div>
        </div>`).join(''):'<div class="muted access-empty">No direct members.</div>'}
      </div>
      <div class="access-add-row">
        <label><span>Add Windows user or group</span><input id="a-add-${role.toLowerCase()}" autocomplete="off" placeholder="DOMAIN\\user or DOMAIN\\group"></label>
        <button class="primary access-add" data-role="${esc(role)}">Add</button>
      </div>
    </section>`;
  }).join('');

  showModal('Access Control', `<p class="modal-intro">Manage the direct members of HyperWatch's owned local roles. These accounts authorize people to sign in to this application. Use an account local to the HyperWatch server or a reachable trusted domain. To connect a monitored host using its local account, choose Stored credential in Add Hyper-V Environment. Nested domain-group membership may also grant effective Windows access and is not expanded here.</p>
    <div class="access-posture">
      <div><span>Sign-in</span><strong>${esc(auth.mode==='windows-proxy'?'Windows Authentication':auth.mode||'Unknown')}</strong></div>
      <div><span>Authorization</span><strong>${esc(auth.groupSource==='bridge-role'?'HyperWatch local roles':auth.groupSource||'Unknown')}</strong></div>
      <div><span>Recovery</span><strong>Local administrator recovery</strong></div>
    </div>
    <div class="access-session-note">After a HyperWatch role membership change, sign out of Windows and sign back in to obtain a new logon token with the updated group SID. Then start a fresh Windows-authenticated browser session. Reopening the browser alone does not refresh an existing Windows logon token.</div>
    <div id="a-msg"></div>
    <div class="access-role-grid">${roleCards}</div>
    <section class="audit-section">
      <div class="panel-head"><div><h3>Recent security activity</h3><p>Authentication, authorization denials, and privileged actions.</p></div></div>
      <div class="audit-list">${audit.error?`<div class="error">Recent security activity could not be loaded: ${esc(audit.error.message)}</div>`:events.length?events.map(event=>`<div class="audit-row"><div><strong>${esc(event.actor||'Unknown')}</strong><span>${esc(event.role||event.eventType||'')}</span></div><div><strong>${esc(event.action||event.eventType||'event')}</strong><span>${esc(event.outcome||'')}${event.statusCode?` · HTTP ${esc(event.statusCode)}`:''}</span></div><time>${esc(when(event.occurredAt))}</time></div>`).join(''):'<div class="muted">No security events recorded yet.</div>'}</div>
    </section>`);
  $('#modal .modal').classList.add('access-modal');

  const showAccessMessage=(message,error=false)=>{
    $('#a-msg').innerHTML=error?`<div class="error">${esc(message)}</div>`:`<div class="test-ok">✓ ${esc(message)}</div>`;
  };

  // The change is saved by now. Redraw the lists first; the redraw clears the
  // message area. A failed redraw leaves the old list, so say that it is old.
  const showMembershipSaved=async message=>{
    try{await accessModal(operation);}
    catch(error){
      if(isStaleUiError(error))return;
      $('#a-msg').innerHTML=`<div class="test-ok">✓ ${esc(message)}</div><div class="test-warn">The member lists below are out of date because they could not be refreshed: ${esc(error.message)} Reopen Access Control to see the current members.</div>`;
      return;
    }
    showAccessMessage(message);
  };

  queryAll('.access-add').forEach(button=>button.onclick=async e=>{
    const target=e.currentTarget;
    const role=target.dataset.role;
    const input=$(`#a-add-${role.toLowerCase()}`);
    const principal=String(input?.value||'').trim();
    if(!principal){showAccessMessage('Enter a Windows user or group to add.',true);input?.focus();return;}
    target.disabled=true;
    try{
      const result=await api('/api/settings/access/members',{method:'POST',body:JSON.stringify({role,principal})});
      await showMembershipSaved(result.changed===false?`${result.principal||principal} is already a direct ${role} member.`:`${result.principal||principal} was added to ${role}.`);
    }catch(error){
      if(isStaleUiError(error))return;
      showAccessMessage(error.message,true);
    }finally{target.disabled=false;}
  });

  queryAll('.access-remove').forEach(button=>button.onclick=async e=>{
    const target=e.currentTarget;
    const role=target.dataset.role;
    const memberSid=target.dataset.sid;
    if(!memberSid)return;
    if(!globalThis.confirm(`Remove this direct ${role} member from HyperWatch access?`))return;
    target.disabled=true;
    try{
      const result=await api('/api/settings/access/members',{method:'DELETE',body:JSON.stringify({role,memberSid})});
      await showMembershipSaved(result.changed===false?'The member was already absent.':`The direct ${role} membership was removed.`);
    }catch(error){
      if(isStaleUiError(error))return;
      showAccessMessage(error.message,true);
    }finally{target.disabled=false;}
  });
}

globalThis.addEventListener?.('pagehide', () => {
  // Do not allow a back-forward cache snapshot to retain estate data after navigation.
  clearProtectedUiState({clearDom:true});
});
globalThis.addEventListener?.('pageshow', event => {
  if (!event.persisted) return;
  clearProtectedUiState({clearDom:true});
  load().catch(() => {});
});

load().catch(() => {});
setInterval(() => pollDashboard().catch(() => {}), 15000);
