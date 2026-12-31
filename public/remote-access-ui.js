// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {StaleUiOperation,isStaleUiError} from './dialog-lifetime.js';
import {launchManagedDesktop} from './managed-rdp-launch.js';
const remoteStateLabel = state => ({
  'ready':'Ready for launch',
  'vm-not-running':'VM not running',
  'broker-disabled':'Disabled by administrator',
  'broker-not-ready':'Gateway not configured or not ready',
  'guest-network-unknown':'Guest network evidence unavailable',
  'stale-snapshot':'Collection evidence is stale',
  'snapshot-unavailable':'Collection evidence unavailable',
  'inventory-incomplete':'VM inventory incomplete',
  'cluster-disabled':'Collection disabled',
  'collection-failed':'Collection failed',
  'connection-unverified':'Current connection unverified',
  'inventory-stale':'Collection evidence is stale',
  'inventory-unverified':'VM identity or inventory unverified',
  'no-address':'No address',
  'ambiguous-address':'Address selection required',
  'target-approval-required':'Admin target approval required',
  'invalid-target':'Target invalid',
  'certificate-unapproved':'RDP certificate not approved'
}[String(state || '')] || 'Unavailable');

const formatTime = value => {
  if (!value) return '—';
  const d = new Date(value);
  return Number.isFinite(d.getTime()) ? d.toLocaleString([], {dateStyle:'short',timeStyle:'short'}) : '—';
};

export function remoteAccessVmCells(vm, {clusterId, user, esc}) {
  const rdp = vm?.rdp || {available:false,state:'no-address',target:null,source:null,reason:'Remote access readiness is unavailable.'};
  const canOperate = user?.capabilities?.operate === true;
  const canAdmin = user?.capabilities?.admin === true;
  const roleAllowed = rdp.roleAllowed === true;
  const canLaunch = canOperate && roleAllowed;
  const preferred=rdp.preferredTarget||'';
  const target = preferred || rdp.target || (Array.isArray(vm?.ipAddresses) && vm.ipAddresses.length === 1 ? vm.ipAddresses[0] : '');
  const address = target
    ? `<strong>${esc(target)}</strong><small>${esc(preferred || rdp.source === 'override' || rdp.source === 'approved-certificate' ? 'Admin-approved target' : 'Discovery suggestion')}</small>`
    : `<strong>—</strong><small>${Array.isArray(vm?.ipAddresses) && vm.ipAddresses.length > 1 ? `${vm.ipAddresses.length} discovered addresses` : 'No proven endpoint'}</small>`;
  const tone = rdp.available ? 'ready' : ['broker-disabled','broker-not-ready','ambiguous-address','certificate-unapproved','target-approval-required'].includes(rdp.state) ? 'warn' : 'off';
  const status = `<span class="rdp-state ${tone}" title="${esc(rdp.reason || '')}">${esc(remoteStateLabel(rdp.state))}</span>`;
  const connect = canOperate
    ? `<button class="rdp-connect" data-rdp-connect data-rdp-managed="${rdp.gatewayMode==='local-wsl'?'true':'false'}" data-cluster-id="${esc(clusterId)}" data-vm-id="${esc(vm.id)}" data-rdp-endpoint="${esc(target)}" data-rdp-policy-fingerprint="${esc(rdp.launchPolicyFingerprint)}" ${rdp.available && canLaunch ? '' : 'disabled'}>Connect</button>${roleAllowed ? '' : '<small>Role not allowed by RDP policy</small>'}`
    : `<span class="rdp-readonly">No launch access</span>`;
  const configure = canAdmin
    ? `<button class="rdp-target" data-rdp-target data-cluster-id="${esc(clusterId)}" data-vm-id="${esc(vm.id)}">Configure RDP target</button>`
    : '';
  return `<td class="rdp-address">${address}</td><td>${status}</td><td class="rdp-actions">${connect}${configure}<small data-rdp-result="${esc(vm.id)}"></small></td>`;
}

const approvalCovers = (approval, target) => approval?.target?.toLowerCase() === String(target || '').toLowerCase();
const approvedText = (approval, target) => approval?.fingerprint
  ? `${approval.fingerprint} (for ${approval.target}, approved by ${approval.approvedBy || 'an Admin'} ${formatTime(approval.approvedAt)})${target && !approvalCovers(approval, target) ? `. This approval does not cover ${target}.` : ''}`
  : 'Not approved. Connect is unavailable until an Admin approves the certificate.';

// Prints the fingerprint in the same sha256:aa:bb:... form the panel shows.
export const guestFingerprintCommand = "$c=Get-ChildItem 'Cert:\\LocalMachine\\Remote Desktop'|Select-Object -First 1; 'sha256:'+(([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)|ForEach-Object {$_.ToString('x2')}) -join ':')";

function presentedCertificate(certificate, esc) {
  return `<div class="rdp-target-facts" data-rdp-presented-certificate>
    <div><span>Presented by</span><strong>${esc(certificate.target)}</strong></div>
    <div><span>SHA-256 fingerprint</span><strong class="mono">${esc(certificate.fingerprint)}</strong></div>
    <div><span>Subject</span><strong>${esc(certificate.subject || '—')}</strong></div>
    <div><span>Issuer</span><strong>${esc(certificate.issuer || '—')}${certificate.selfSigned ? ' (self-signed)' : ''}</strong></div>
    <div><span>Valid</span><strong>${esc(formatTime(certificate.validFrom))} to ${esc(formatTime(certificate.validTo))}</strong></div>
  </div>`;
}

function targetModal({api,state,load,showModal,query,queryAll,close,esc,clusterId,vmId}) {
  const cluster = state.clusters.find(item => item.id === clusterId);
  const vm = cluster?.snapshot?.vms?.find(item => String(item.id) === String(vmId));
  if (!cluster || !vm) return;
  const discovered = Array.isArray(vm.ipAddresses) ? vm.ipAddresses : [];
  const current = vm.rdp?.preferredTarget || (['override','approved-certificate'].includes(vm.rdp?.source) ? vm.rdp.target : '');
  showModal('Configure RDP target', `
    <p class="modal-intro">Approve this VM's guest DNS name or IP address. Discovered addresses are suggestions only and cannot authorize a connection until an Admin approves one. This does not enable RDP in the guest or enable browser RDP globally.</p>
    <div class="rdp-target-facts">
      <div><span>VM</span><strong>${esc(vm.name)}</strong></div>
      <div><span>Current readiness</span><strong data-rdp-readiness>${esc(remoteStateLabel(vm.rdp?.state))}</strong></div>
      <div><span>Discovered</span><strong>${discovered.length ? discovered.map(esc).join(', ') : 'None'}</strong></div>
      <div><span>Saved selection</span><strong data-rdp-saved-target>${esc(current||'None')}</strong><small data-rdp-saved-source>${current?'Admin-approved target':'No approved target'}</small></div>
    </div>
    ${discovered.length?`<label>Discovered guest addresses<select id="rdp-discovered-target"><option value="">Choose an address or enter a custom target</option>${discovered.map(address=>`<option value="${esc(address)}" ${address===current?'selected':''}>${esc(address)}${address===current?' (current selection)':''}</option>`).join('')}</select></label>`:''}
    <label>Preferred RDP target<input id="rdp-preferred-target" value="${esc(current)}" placeholder="vm01.contoso.local or 10.20.30.40" autocomplete="off"></label>
    <div id="rdp-target-message"></div>
    <div class="modal-actions"><button class="ghost" id="rdp-target-clear">Clear approved target</button><button class="primary" id="rdp-target-save">Approve target</button></div>
    <section class="rdp-certificate" data-rdp-certificate>
      <h3>RDP certificate</h3>
      <p class="modal-intro">The gateway connects only when the VM presents the certificate an Admin approved here. HyperWatch reads the certificate the VM presents when this dialog opens. Approve again whenever the guest's certificate is renewed or the RDP target changes.</p>
      <div class="rdp-certificate-steps" data-rdp-certificate-steps>
        <strong>Read the certificate before you approve it</strong>
        <ol>
          <li>Choose <b>Read certificate</b>. Check that <b>Presented by</b> is the address you expect for this VM, and that the subject, issuer and validity dates are what you expect.</li>
          <li>On the guest, run this in PowerShell to show its Remote Desktop certificate fingerprint:<code class="mono">${esc(guestFingerprintCommand)}</code></li>
          <li>Approve only if that value matches the <b>SHA-256 fingerprint</b> shown here exactly. If it does not match, do not approve: another machine may be answering on this address.</li>
        </ol>
      </div>
      <div class="rdp-target-facts">
        <div><span>Approved certificate</span><strong data-rdp-approved-fingerprint>${esc(approvedText(vm.rdp?.approvedCertificate, current))}</strong></div>
      </div>
      <div data-rdp-presented></div>
      <div id="rdp-certificate-message"></div>
      <div class="modal-actions"><button class="ghost" id="rdp-certificate-clear" ${vm.rdp?.approvedCertificate?'':'disabled'}>Remove approval</button><button class="ghost" id="rdp-certificate-read">Read certificate</button><button class="primary" id="rdp-certificate-approve" disabled>Approve this certificate</button></div>
    </section>
  `);
  query('#rdp-discovered-target')?.addEventListener('change',event=>{query('#rdp-preferred-target').value=event.currentTarget.value;});
  const certificateButtons = ['#rdp-certificate-read','#rdp-certificate-approve','#rdp-certificate-clear'];
  let presented = null, targetChanges = 0;
  const syncCertificateButtons = () => {
    const disabled = [false, !presented, !vm.rdp?.approvedCertificate];
    certificateButtons.forEach((selector, index) => {
      const button = query(selector);
      if (button?.isConnected && button.dataset.busy !== 'true') button.disabled = disabled[index];
    });
  };
  // Every saved target and approval field comes from the last saved result, so
  // no control can act on, or describe, an older target.
  const showSaved = (target, approval, readiness) => {
    vm.rdp = {...(vm.rdp || {}), ...(readiness || {}), preferredTarget:target, approvedCertificate:approval};
    query('[data-rdp-saved-target]').textContent = target || 'None';
    query('[data-rdp-saved-source]').textContent = target ? 'Admin-approved target' : 'No approved target';
    query('[data-rdp-readiness]').textContent = remoteStateLabel(readiness?.state);
    query('[data-rdp-approved-fingerprint]').textContent = approvedText(approval, target);
    query('#rdp-preferred-target').value = target;
    const suggestions = query('#rdp-discovered-target');
    if (suggestions) suggestions.value = discovered.includes(target) ? target : '';
  };
  const submit = async value => {
    const message = query('#rdp-target-message');
    const saveButton = query('#rdp-target-save');
    const clearButton = query('#rdp-target-clear');
    if (saveButton?.disabled || clearButton?.disabled) return;
    if (saveButton) saveButton.disabled = true;
    if (clearButton) clearButton.disabled = true;
    try {
      const result = await api(`/api/clusters/${encodeURIComponent(clusterId)}/vms/${encodeURIComponent(vmId)}/rdp`, {
        method:'PUT',
        body:JSON.stringify({preferredTarget:value})
      });
      const target = result.preferredTarget || '';
      // Another target leaves the saved approval in place for its own target.
      // Only clearing the target withdraws it, so it must stay removable here.
      showSaved(target, target ? vm.rdp?.approvedCertificate || null : null, result.rdp);
      targetChanges++;
      if (presented?.target?.toLowerCase() !== target.toLowerCase()) {
        presented = null;
        query('[data-rdp-presented]').innerHTML = '';
        query('#rdp-certificate-message').innerHTML = target ? '<div class="identity-note">Read the certificate this target presents before you approve it.</div>' : '';
      }
      syncCertificateButtons();
      if (message) message.innerHTML = `<div class="test-ok">Target setting updated. RDP state: ${esc(remoteStateLabel(result.rdp?.state))}.</div>`;
      await load().catch(() => {});
    } catch (error) {
      if(isStaleUiError(error))return;
      if (message) message.innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      if (saveButton?.isConnected) saveButton.disabled = false;
      if (clearButton?.isConnected) clearButton.disabled = false;
    }
  };
  query('#rdp-target-save').onclick = () => {
    const value = query('#rdp-preferred-target').value.trim();
    // A blank value clears both approvals, which only the clear button may do.
    if (value) return submit(value);
    query('#rdp-target-message').innerHTML = '<div class="error">Enter a target or choose a discovered address to approve. To withdraw the approval, use Clear approved target.</div>';
  };
  const certificatePath = `/api/clusters/${encodeURIComponent(clusterId)}/vms/${encodeURIComponent(vmId)}/rdp/certificate`;
  const certificateAction = async (work) => {
    const message = query('#rdp-certificate-message');
    const buttons = certificateButtons.map(selector => query(selector)).filter(Boolean);
    if (buttons.some(button => button.dataset.busy === 'true')) return;
    buttons.forEach(button => { button.dataset.busy = 'true'; button.disabled = true; });
    try { await work(message); }
    catch (error) {
      if (isStaleUiError(error)) return;
      if (message) message.innerHTML = `<div class="error">${esc(error.message)}</div>`;
    } finally {
      buttons.forEach(button => { button.dataset.busy = 'false'; });
      syncCertificateButtons();
    }
  };
  const readCertificate = () => certificateAction(async message => {
    if (message) message.innerHTML = '<div class="identity-note">Reading the certificate the VM presents…</div>';
    const change = targetChanges;
    const result = await api(certificatePath, {method:'POST', body:'{}'});
    if (change !== targetChanges) {
      if (message) message.innerHTML = '<div class="identity-note">The target changed while its certificate was being read. Read it again.</div>';
      return;
    }
    presented = result.certificate;
    query('[data-rdp-presented]').innerHTML = presentedCertificate(presented, esc);
    if (message) message.innerHTML = presented.fingerprint === vm.rdp?.approvedCertificate?.fingerprint && approvalCovers(vm.rdp?.approvedCertificate, presented.target)
      ? '<div class="test-ok">This certificate is already approved.</div>'
      : '<div class="identity-note">Compare this fingerprint with the guest before approving it.</div>';
  });
  query('#rdp-certificate-read').onclick = readCertificate;
  // Read the presented certificate as the dialog opens when an Admin already
  // approved the target. A discovered address is read only on request.
  if (String(vm.state || '').toLowerCase() === 'running') {
    if (current) readCertificate();
    else if (query('#rdp-certificate-message')) query('#rdp-certificate-message').innerHTML = discovered.length === 1
      ? `<div class="identity-note">No approved target yet. Read the certificate from the discovered address ${esc(discovered[0])}; approving it also approves that address as the target.</div>`
      : '<div class="identity-note">Approve a target above first, then read its certificate.</div>';
  }
  query('#rdp-certificate-approve').onclick = () => certificateAction(async message => {
    if (!presented) return;
    const result = await api(certificatePath, {method:'PUT', body:JSON.stringify({fingerprint:presented.fingerprint, target:presented.target})});
    // Approving a suggested address's certificate also approved that target.
    showSaved(result.approvedCertificate.target, result.approvedCertificate, result.rdp);
    if (message) message.innerHTML = `<div class="test-ok">Certificate approved for ${esc(result.approvedCertificate.target)}. RDP state: ${esc(remoteStateLabel(result.rdp?.state))}.</div>`;
    presented = null;
    await load().catch(() => {});
  });
  query('#rdp-certificate-clear').onclick = () => certificateAction(async message => {
    const result = await api(certificatePath, {method:'PUT', body:JSON.stringify({fingerprint:''})});
    showSaved(vm.rdp?.preferredTarget || '', null, result.rdp);
    if (message) message.innerHTML = `<div class="test-ok">Certificate approval removed. RDP state: ${esc(remoteStateLabel(result.rdp?.state))}.</div>`;
    await load().catch(() => {});
  });
  query('#rdp-target-clear').onclick = () => submit('');
}

async function remoteAccessSettings({api,state,load,showModal,query,queryAll,esc}) {
  showModal('Remote Access', '<p class="modal-intro">Loading remote access policy and recent session evidence…</p>');
  const modal = query('#modal .modal');
  const body = modal?.querySelector('[data-modal-body]');
  if (!modal || !body) return;
  try {
    const [settings,history] = await Promise.all([
      api('/api/settings/remote-access'),
      api('/api/remote-access/sessions?limit=50')
    ]);
    const p = settings.policy || {};
    let selection = settings.setupSelection;
    const r = p.redirection || {};
    const gatewayUrlLabel = policy => policy.gatewayMode==='local-wsl' ? 'Private managed gateway' : policy.baseUrl || 'Not configured';
    const operatorAccessLabel = policy => policy.allowOperator ? 'Allowed' : 'Admin only';
    // The API accepts any whole number of seconds from 10 to 120.
    const ttl = Number(p.tokenTtlSeconds);
    const lifetimes = [...new Set([15,30,60,90,120,...(Number.isInteger(ttl) && ttl >= 10 && ttl <= 120 ? [ttl] : [])])].sort((a,b) => a-b);
    const sessions = Array.isArray(history.sessions) ? history.sessions : [];
    modal.classList.add('remote-access-modal');
    body.innerHTML = `
      <p class="modal-intro">Browser RDP is brokered through Apache Guacamole. HyperWatch issues short-lived, signed launch data and never stores reusable guest credentials.</p>
      <div class="remote-access-posture">
        <div><span>Browser RDP status (saved policy)</span><strong data-ra-gateway-status>${esc(settings.gateway?.message || (!p.baseUrl||!settings.secretConfigured?'Not configured':!p.enabled?'Disabled by administrator':'Configured for launch; gateway availability unverified'))}</strong></div>
        <div><span>Effective gateway URL</span><strong data-ra-gateway-url>${esc(gatewayUrlLabel(p))}</strong></div>
        <div><span>Broker</span><strong>${esc(p.provider || 'guacamole')}</strong></div>
        <div><span>Launch secret</span><strong class="${p.gatewayMode==='local-wsl'||settings.secretConfigured ? 'good' : 'bad'}">${p.gatewayMode==='local-wsl'?'Managed by native owner':settings.secretConfigured ? 'Configured on host' : 'Not configured'}</strong></div>
        <div><span>Operator launch</span><strong data-ra-operator-access>${operatorAccessLabel(p)}</strong></div>
      </div>
      ${settings.policyError ? `<div class="error">Saved remote access policy is invalid: ${esc(settings.policyError)}</div>` : ''}
      ${selection?.pending ? `<div class="identity-note" data-ra-setup-selection><strong>Setup selected an existing external gateway:</strong> ${esc(selection.baseUrl)}. The saved policy is retained and browser RDP is disabled until you review this selection. <button class="ghost" id="ra-use-setup-selection">Use selected endpoint</button> Save it disabled, check the saved gateway, then explicitly enable browser RDP.</div>` : ''}
      ${settings.secretError && p.gatewayMode!=='local-wsl' ? `<div class="error">The gateway launch key is unavailable or invalid. Review the gateway host configuration.<details><summary>Technical details</summary>${esc(settings.secretError)}</details></div>` : ''}
      <label class="check"><input id="ra-enabled" type="checkbox" ${p.enabled ? 'checked' : ''}> Enable browser RDP</label>
      <small class="identity-note" data-ra-enabled-hint hidden></small>
      <label>Gateway deployment<select id="ra-gateway-mode">
        ${[['core-only','Monitoring only'],['external-linux','Existing external Linux gateway'],['local-wsl','Local managed WSL gateway']].map(([value,label])=>`<option value="${value}" ${(p.gatewayMode || (p.baseUrl?'external-linux':'core-only'))===value?'selected':''}>${label}</option>`).join('')}
      </select></label>
      <p class="identity-note">Changes take effect only after Save. Monitoring only and external gateways do not require local WSL. The external gateway must already be deployed and reachable over HTTPS. Local managed mode requires its installed native owner to be running. Each connection checks the current guest and access policy.</p>
      <details class="remote-access-advanced"><summary>Advanced gateway, launch and redirection settings</summary>
      <label>Guacamole base URL<input id="ra-base-url" value="${esc(p.baseUrl || '')}" placeholder="https://guacamole.example.com/guacamole/" autocomplete="off"></label>
      <div class="split even">
        <label>Launch-token lifetime (not session duration)<select id="ra-ttl">${lifetimes.map(v => `<option value="${v}" ${ttl === v ? 'selected' : ''}>${v} seconds</option>`).join('')}</select></label>
        <label class="check remote-operator-check"><input id="ra-operator" type="checkbox" ${p.allowOperator ? 'checked' : ''}> Allow Operator role to connect</label>
      </div>
      <div class="remote-redirection">
        <strong>Session redirection</strong>
        <p>Clipboard is on by default. Enable the others only where your environment permits them. Drive and printing are issued only to Admin sessions.</p>
        ${[
          ['clipboardCopy','Clipboard copy'],
          ['clipboardPaste','Clipboard paste'],
          ['printing','Printing (to a downloaded PDF)'],
          ['drive','File transfer drive (upload and download)'],
          ['audio','Audio output'],
          ['microphone','Microphone input']
        ].map(([key,label]) => `<label class="check"><input type="checkbox" data-ra-redirection="${key}" ${r[key] ? 'checked' : ''}> ${label}</label>`).join('')}
      </div>
      </details>
      <div id="ra-message"></div>
      <div class="modal-actions"><button class="ghost" id="ra-check-gateway">Check saved gateway</button><button class="primary" id="ra-save">Save remote access policy</button></div>
      <section class="remote-session-section">
        <div class="panel-head"><div><h3>Recent remote sessions</h3><p>Launch and failure metadata only. Screen content, keystrokes, and credentials are not recorded.</p></div></div>
        <div class="remote-session-list">${sessions.length ? sessions.map(session => `
          <div class="remote-session-row ${esc(session.state)}">
            <div><strong>${esc(session.vmName || session.vmId)}</strong><span>${esc(session.clusterName || session.clusterId)} · ${esc(session.target || 'No target resolved')}</span></div>
            <div><strong>${esc(session.actor)}</strong><span>${esc(session.role)} · ${esc(session.provider)}</span></div>
            <div><strong>${esc(session.state)}</strong><span>${esc(session.failure || (session.endedAt ? `Ended ${formatTime(session.endedAt)}` : 'Issued'))}</span></div>
            <time>${esc(formatTime(session.startedAt))}</time>
          </div>`).join('') : '<div class="empty compact-empty"><strong>No remote session history yet</strong></div>'}</div>
      </section>
    `;
    const modeControl = query('#ra-gateway-mode');
    const synchronizeMode = () => {
      const mode = modeControl.value;
      // HW-20: the installed runtime decides, not the saved mode, so switching to
      // local WSL and enabling browser RDP can happen in one save.
      const localReady=mode==='local-wsl' && (settings.localGatewayRuntimeAvailable===true ||
        (settings.gateway?.mode==='local-wsl' && settings.gateway?.installedRuntimeAvailable===true));
      query('#ra-enabled').disabled = selection?.pending === true || (mode !== 'external-linux' && !localReady);
      if (selection?.pending) query('#ra-enabled').checked = false;
      if (mode !== 'external-linux' && !localReady) query('#ra-enabled').checked = false;
      const hint = query('[data-ra-enabled-hint]');
      if (hint) {
        const text = selection?.pending ? 'Review the endpoint selected by Setup first.'
          : mode === 'core-only' ? 'Choose a gateway deployment to enable browser RDP.'
          : mode === 'local-wsl' && !localReady ? 'The local managed gateway is not installed or not running, so browser RDP cannot be enabled.'
          : '';
        hint.textContent = text;hint.hidden = !text;
      }
      query('#ra-base-url').disabled = mode !== 'external-linux';
    };
    modeControl.onchange = synchronizeMode;
    const useSelection = query('#ra-use-setup-selection');
    if (useSelection) useSelection.onclick = () => {
      modeControl.value = 'external-linux';
      query('#ra-base-url').value = selection.baseUrl;
      query('#ra-enabled').checked = false;
      synchronizeMode();
    };
    synchronizeMode();
    query('#ra-check-gateway').onclick = async event => {
      const button = event.currentTarget;
      button.disabled = true;
      try {
        const result = await api('/api/settings/remote-access/check-gateway', {method:'POST', body:'{}'});
        query('[data-ra-gateway-status]').textContent = result.gateway.message;
        query('#ra-message').innerHTML = '<div class="test-ok">Saved gateway checked. Guest RDP reachability still requires a guest session.</div>';
        await load();
      } catch (error) {
        if(isStaleUiError(error))return;
        query('[data-ra-gateway-status]').textContent = 'Gateway check did not pass.';
        query('#ra-message').innerHTML = `<div class="error">${esc(error.message)}</div>`;
      } finally { if(button.isConnected)button.disabled = false; }
    };
    query('#ra-save').onclick = async event => {
    const eventTarget = event.currentTarget;
      eventTarget.disabled = true;
      const message = query('#ra-message');
      const redirection = {};
      queryAll('[data-ra-redirection]').forEach(input => { redirection[input.dataset.raRedirection] = input.checked; });
      try {
        const saved = await api('/api/settings/remote-access', {
          method:'PUT',
          body:JSON.stringify({...(selection?.pending ? {setupSelectionId:selection.id} : {}), policy:{
            enabled:query('#ra-enabled').checked,
            gatewayMode:modeControl.value,
            provider:'guacamole',
            baseUrl:modeControl.value === 'external-linux' ? query('#ra-base-url').value.trim() : '',
            allowOperator:query('#ra-operator').checked,
            tokenTtlSeconds:Number(query('#ra-ttl').value),
            redirection
          }})
        });
        selection = saved.setupSelection;
        if (typeof saved.localGatewayRuntimeAvailable === 'boolean') settings.localGatewayRuntimeAvailable = saved.localGatewayRuntimeAvailable;
        settings.gateway = saved.gateway;
        if (!selection?.pending) query('[data-ra-setup-selection]')?.remove();
        synchronizeMode();
        if (message) message.innerHTML = `<div class="test-ok">Remote access policy saved. Browser RDP is ${saved.policy?.enabled ? 'enabled' : 'disabled'}.</div>`;
        query('[data-ra-gateway-status]').textContent = saved.gateway.message;
        query('[data-ra-gateway-url]').textContent = gatewayUrlLabel(saved.policy || {});
        query('[data-ra-operator-access]').textContent = operatorAccessLabel(saved.policy || {});
        await load().catch(() => {});
      } catch (error) {
      if(isStaleUiError(error))return;
        if (message) message.innerHTML = `<div class="error">${esc(error.message)}</div>`;
      } finally {
        eventTarget.disabled = false;
      }
    };
  } catch (error) {
      if(isStaleUiError(error))return;
    body.innerHTML = `<div class="error" role="alert">Remote access settings are unavailable: ${esc(error.message)}</div>`;
  }
}

function watchRemoteWindow(popup, sessionId, api, managedCleanup=null) {
  const timer = window.setInterval(async () => {
    if (!popup || popup.closed) {
      window.clearInterval(timer);managedWindows.delete(popup);
      try {
        if(managedCleanup)await managedCleanup();
        else await api(`/api/remote-access/sessions/${encodeURIComponent(sessionId)}/end`, {
          method:'POST',
          body:'{}'
        });
      } catch {
        // Session close evidence is best-effort because the browser window may outlive HyperWatch connectivity.
      }
    }
  }, 1000);
}

const remoteIdentity=state=>JSON.stringify([state.user?.name,state.user?.role,state.user?.capabilities]);
const pendingRemoteLaunches=new Set(),managedWindows=new Set();
const launchTarget=({dataset})=>JSON.stringify([dataset.clusterId,dataset.vmId,dataset.rdpManaged,dataset.rdpEndpoint,dataset.rdpPolicyFingerprint]);
const currentLaunchView=(launch,state)=>launch.signature===remoteIdentity(state)&&launch.view===state.selected;
const launchResult=button=>document.querySelector(`[data-rdp-result="${CSS.escape(button.dataset.vmId)}"]`);
// What a launch ended with stays readable for a minute, also when a dashboard
// refresh draws the page again.
const launchResults=new Map();
const launchKey=({dataset})=>JSON.stringify([dataset.clusterId,dataset.vmId]);
function showLaunchResult(launch,text){
  launchResults.set(launchKey(launch.button),{text,signature:launch.signature,until:Date.now()+60000});
  const node=launchResult(launch.button);if(node)node.textContent=text;
}
function restoreLaunchResult(button,state){
  const last=launchResults.get(launchKey(button)),node=last&&launchResult(button);
  if(!last||!node||node.textContent)return;
  if(last.signature!==remoteIdentity(state)||Date.now()>=last.until)launchResults.delete(launchKey(button));
  else node.textContent=last.text;
}
function markLaunchPending(launch,button){
  launch.button=button;
  launch.resultNode=launchResult(button);
  button.disabled=true;
  if(launch.resultNode)launch.resultNode.textContent='Requesting secure session…';
}
export function closeManagedRemoteWindows(){
  let owned=managedWindows.size>0;
  for(const launch of pendingRemoteLaunches)if(launch.managed){owned=true;launch.controller.abort();if(launch.popup)managedWindows.add(launch.popup);}
  for(const popup of [...managedWindows]){
    try{popup.postMessage({type:'hyperwatch-managed-signoff'},window.location.origin);}catch{}
    try{popup.close();}catch{}
    if(popup.closed)managedWindows.delete(popup);
  }
  return owned;
}
async function connectVm({api,state,button}) {
  if(button.disabled)return;
  const signature=remoteIdentity(state),controller=new AbortController();
  const managed=button.dataset.rdpManaged==='true';
  const launchOwner={button,signature,controller,managed,view:state.selected,target:launchTarget(button)};
  pendingRemoteLaunches.add(launchOwner);
  const clusterId = button.dataset.clusterId;
  const vmId = button.dataset.vmId;
  const popup = window.open('about:blank', '_blank');
  launchOwner.popup=popup;
  if (!popup) {
    pendingRemoteLaunches.delete(launchOwner);
    showLaunchResult(launchOwner,'Popup blocked. Allow popups for HyperWatch and try again.');
    return;
  }
  popup.opener = null;
  launchResults.delete(launchKey(button));
  markLaunchPending(launchOwner,button);
  const assertCurrent=()=>{
    if(!launchOwner.button.isConnected || !currentLaunchView(launchOwner,state) ||
       launchTarget(launchOwner.button)!==launchOwner.target || controller.signal.aborted || popup.closed)throw new StaleUiOperation();
  };
  let issuedSessionId = null,managedCleanup=null;
  try {
    if(managed){
      const result=await launchManagedDesktop({api,clusterId,vmId,signal:controller.signal,assertCurrent});
      managedCleanup=result.close;issuedSessionId=result.sessionId;assertCurrent();managedWindows.add(popup);popup.location.replace(result.launchUrl);
      showLaunchResult(launchOwner,'Managed session window opened');
      watchRemoteWindow(popup,issuedSessionId,api,managedCleanup);return;
    }
    const result = await api(`/api/clusters/${encodeURIComponent(clusterId)}/vms/${encodeURIComponent(vmId)}/rdp/sessions`, {
      method:'POST',
      body:'{}',signal:controller.signal
    });
    issuedSessionId = result.session.id;
    assertCurrent();
    popup.location.replace(result.launch.launchUrl);
    showLaunchResult(launchOwner,`Session issued · expires ${formatTime(result.launch.expiresAt)}`);
    watchRemoteWindow(popup, issuedSessionId, api);
  } catch (error) {

    if (issuedSessionId) {
      try {
        if(managedCleanup)await managedCleanup();
        else await api(`/api/remote-access/sessions/${encodeURIComponent(issuedSessionId)}/end`, {method:'POST',body:'{}'});
      } catch {}
    }
    try { popup.close(); } catch {}
    if(popup.closed)managedWindows.delete(popup);
    if(!isStaleUiError(error)&&launchOwner.resultNode?.isConnected)showLaunchResult(launchOwner,'Launch failed: '+error.message);
  } finally {
    pendingRemoteLaunches.delete(launchOwner);
    if(launchOwner.button.isConnected)launchOwner.button.disabled=false;
  }
}

export function bindRemoteAccessActions({api,state,load,showModal,esc,openDialogSafely}) {
  const connectButtons=Array.from(document.querySelectorAll('[data-rdp-connect]'));
  for(const launch of pendingRemoteLaunches){
    // A normal dashboard refresh replaces the DOM, including the clicked button.
    // Carry in-flight state only when the same ready action and policy are still rendered.
    const current=currentLaunchView(launch,state)&&connectButtons.find(button=>
      button.isConnected && (button===launch.button || (!button.disabled && button.dataset.rdpPolicyFingerprint)) &&
      launchTarget(button)===launch.target);
    if(!current){
      launch.controller.abort();try{launch.popup?.close();}catch{}
      pendingRemoteLaunches.delete(launch);
    }else if(current!==launch.button){
      markLaunchPending(launch,current);
    }
  }
  document.querySelector('[data-action="remote-access"]')?.addEventListener('click', () => {
    const open = operation => remoteAccessSettings({...operation,state,esc});
    return openDialogSafely ? openDialogSafely('Remote Access', open) : open();
  });
  document.querySelectorAll('[data-rdp-target]').forEach(button => {
    button.addEventListener('click', () => openDialogSafely('VM RDP target', operation => targetModal({
      ...operation,state,esc,clusterId:button.dataset.clusterId,vmId:button.dataset.vmId
    })));
  });
  connectButtons.forEach(button => {
    restoreLaunchResult(button,state);
    button.addEventListener('click', () => connectVm({api,state,button}));
  });
}
