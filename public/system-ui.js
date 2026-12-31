// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {isStaleUiError} from './dialog-lifetime.js';
// Closing a dialog cannot establish whether a dispatched server mutation ended.
// Keep only this nonsecret uncertainty flag in memory until a definite response.
let pendingBackupOutcome=false;
const humanBytes=value=>{
  const n=Number(value);
  if (value==null || !Number.isFinite(n) || n<0) return 'Unknown';
  if (n===0) return '0 B';
  const units=['B','KB','MB','GB','TB'];
  const index=Math.min(Math.floor(Math.log(n)/Math.log(1024)),units.length-1);
  return (n/1024**index).toFixed(index<2?0:1)+' '+units[index];
};

const known=value=>value==null || value==='' ? 'Unknown' : String(value);
const yesNo=value=>value===true?'Yes':value===false?'No':'Unknown';
const stateClass=value=>String(value||'unknown').toLowerCase().replace(/[^a-z0-9-]+/g,'-');

function checkList(diagnostics,esc) {
  if (!diagnostics?.checks?.length) return '<div class="system-unknown">No self-test has been recorded yet.</div>';
  return '<div class="system-checks">'+diagnostics.checks.map(check=>
    '<div class="system-check '+(check.ok===true?'ok':'failed')+'"><span>'+(check.ok===true?'✓':'✕')+'</span><div><strong>'+esc(check.label||check.id||'Check')+'</strong><small>'+esc(known(check.detail))+'</small></div></div>'
  ).join('')+'</div>';
}

function section(title,body) {
  return '<section class="system-section"><h3>'+title+'</h3>'+body+'</section>';
}

function row(label,value,esc,css='') {
  return '<div class="system-row"><span>'+esc(label)+'</span><strong class="'+css+'">'+esc(known(value))+'</strong></div>';
}

function renderSystem(status,user,esc,when,message='') {
  const admin=user?.capabilities?.admin===true;
  const runtime=status.runtime||{};
  const schema=status.schema||{};
  const storage=status.storage||{};
  const collector=status.collectorQueue||{};
  const smtp=status.smtpOutbox||{};
  const auth=status.authentication||{};
  const identity=status.collectionIdentity||{};
  const backup=status.backup||null;
  const migration=status.migration||null;
  const restore=status.restore||null;
  const backupState=backup
    ? (backup.completeForRestore===true
      ? 'Complete host recovery set'
      : backup.sameHostRollbackReady===true
        ? 'Validated for this server. A new server needs extra setup (see below).'
        : 'Recovery material incomplete')
    : 'No backup recorded';
  const requiredMaterial=Array.isArray(backup?.requiredExternalMaterial) ? backup.requiredExternalMaterial : [];
  // HW-30: the manifest records exact recovery terms; show them in plain words.
  const friendlyMaterial={
    'managed runtime service identity registration and gMSA host authorization or service-account credential':'The Collector service account (gMSA or domain service account), allowed to run on the new server',
    'IIS HTTPS binding and TLS certificate/private key for production publishing':'An HTTPS certificate, with its private key, bound to the HyperWatch site in IIS',
    'fresh managed gateway provisioning from a verified installed Windows package and source-matched Linux bundle; regenerated owner, distribution and runtime keys':'Browser RDP: install HyperWatch from the same package. The setup rebuilds the gateway and creates new keys automatically',
    'WinRM HTTPS trust for restored stored-credential endpoints, or one exact TrustedHosts entry for each endpoint using HTTP fallback':'Legacy backup record: current HyperWatch requires trusted WinRM HTTPS for every stored-credential host',
    'WinRM HTTPS certificate and hostname trust for restored stored-credential endpoints':'A trusted WinRM HTTPS certificate whose hostname matches each host that uses a stored credential',
    'local HyperWatch role groups and IIS bridge authorization mapping for the restore host':'The local HyperWatch Admin, Operator and Reader groups and their members',
    'Apache Guacamole broker configuration and the matching Guacamole JSON authentication secret':'Your external Guacamole server settings and its shared authentication secret',
    'HYPERWATCH_SECRET_KEY value from the host environment/configuration':'The HyperWatch secret key (HYPERWATCH_SECRET_KEY) from this server',
    'secret key required to decrypt stored credentials':'The secret key that unlocks stored credentials',
    'host configuration / bootstrap environment':'The HyperWatch configuration file from this server'
  };
  const backupRequirements=backup?.completeForRestore===false
    ? '<div class="system-warning restore-needs"><strong>This backup restores HyperWatch on this server. To restore it on a new or rebuilt server, you will also need:</strong>'+
      (requiredMaterial.length
        ? '<ul>'+requiredMaterial.map(item=>'<li>'+esc(friendlyMaterial[item]||item)+'</li>').join('')+'</ul>'
        : '<span>The recovery items listed in the backup manifest and the host rebuild guide.</span>')+
      '</div>'
    : '';

  return '<div class="system-admin">'+
    (message?'<div class="system-message">'+esc(message)+'</div>':'')+
    '<div class="system-summary">'+
      '<div><span>Application</span><strong>'+esc(known(status.version))+'</strong></div>'+
      '<div><span>Runtime</span><strong class="'+stateClass(runtime.health)+'">'+esc(known(runtime.health))+'</strong></div>'+
      '<div><span>Database</span><strong class="'+(status.database?.ok===true?'healthy':'unhealthy')+'">'+esc(status.database?.ok===true?'Healthy':known(status.database?.result))+'</strong></div>'+
      '<div><span>Schema</span><strong>'+esc(schema.current==null?'Unknown':schema.current+' / '+known(schema.target))+'</strong></div>'+
    '</div>'+
    section('Storage and retention',
      row('Data directory',storage.dataDirectory?.path,esc)+
      row('Data usage',humanBytes(storage.dataDirectory?.bytes),esc)+
      row('Log directory',storage.logDirectory?.path,esc)+
      row('Log usage',humanBytes(storage.logDirectory?.bytes),esc)+
      row('Snapshot retention',storage.snapshotRetention?.days==null?'Unknown':storage.snapshotRetention.days+' days'+(storage.snapshotRetention.budgetBytesPerEnvironment==null?'':', up to '+humanBytes(storage.snapshotRetention.budgetBytesPerEnvironment)+' per environment'),esc)+
      row('Log rotation',storage.logRetention?.maxBytesPerFile==null?'Unknown':humanBytes(storage.logRetention.maxBytesPerFile)+' × '+known(storage.logRetention.rotatedFiles)+' retained files',esc)
    )+
    section('Runtime and delivery',
      row('Collector concurrency',collector.maxConcurrent,esc)+
      row('Collectors active',collector.active,esc)+
      row('Collector queue',collector.queued,esc)+
      row('Collector sweep',runtime.collectorSweep?.status||'Not run',esc,stateClass(runtime.collectorSweep?.status))+
      row('Sweep results',runtime.collectorSweep?.total==null?'Not run':
        `${runtime.collectorSweep.succeeded} succeeded / ${runtime.collectorSweep.failed} failed / ${runtime.collectorSweep.cancelled} not committed / ${runtime.collectorSweep.total} due`,esc)+
      row('SMTP outbox queued',smtp.queued ?? smtp.pending ?? null,esc)+
      row('SMTP last success',smtp.lastSuccessAt?when(smtp.lastSuccessAt):'Never',esc)+
      row('SMTP last error',smtp.lastError||'None',esc)+
      row('Last background job',runtime.lastBackgroundJob?.name||'Not run',esc)+
      row('Background job state',runtime.lastBackgroundJob?.status||'Unknown',esc,stateClass(runtime.lastBackgroundJob?.status))
    )+
    section('Authentication and collection identity',
      row('Authentication',auth.mode,esc)+
      row('Authorization-group source',auth.groupSource,esc)+
      row('Collection identity',identity.state,esc,stateClass(identity.state))+
      row('Collection identity type',identity.kind,esc)+
      row('Runtime restart required',yesNo(identity.restartRequired),esc)+
      (identity.error?'<div class="system-warning"><strong>Collection identity status unavailable</strong><span>'+esc(identity.error)+'</span></div>':'')
    )+
    section('Lifecycle',
      row('Schema migration required',yesNo(schema.migrationRequired),esc)+
      row('Last migration',migration?.at?when(migration.at):'Never',esc)+
      row('Last restore',restore?.at?when(restore.at):'Never',esc)+
      row('Last restore state',restore?.status||(restore?.at?'Unknown':'Not performed'),esc,stateClass(restore?.status))+
      (restore?.error?'<div class="system-warning"><strong>Last restore requires attention</strong><span>'+esc(restore.error)+'</span></div>':'')+
      row('Last backup',backup?.at?when(backup.at):'Never',esc)+
      row('Backup status',backupState,esc)+
      backupRequirements
    )+
    section('Diagnostics',checkList(status.diagnostics,esc))+
    section('About HyperWatch',
      row('Original creator','Eric Black',esc)+
      row('License','GNU AGPL-3.0',esc)+
      row('Copyright','© 2026 Eric Black',esc)
    )+
    '<div class="system-actions">'+
      (admin?'<button class="ghost" data-system-export>Export safe configuration</button><button class="ghost" data-system-self-test>Run self-test</button><button class="primary" data-system-backup>Create validated backup</button>':'<span class="system-readonly">Lifecycle mutations require HyperWatch Admin.</span>')+
    '</div>'+
  '</div>';
}

function downloadJson(value,filename) {
  const blob=new Blob([JSON.stringify(value,null,2)],{type:'application/json'});
  const url=URL.createObjectURL(blob);
  const anchor=document.createElement('a');
  anchor.href=url;
  anchor.download=filename;
  anchor.click();
  URL.revokeObjectURL(url);
}

export async function openSystemModal({api,state,showModal,esc,when}) {
  showModal('System Administration','<div id="system-admin-root" class="system-loading">Loading system status…</div>');
  const root=document.querySelector('#system-admin-root');
  if (!root) return;
  root.closest('.modal')?.classList.add('system-modal');

  let status;
  let busy=false,backupIndeterminate=pendingBackupOutcome;
  const showMessage=message=>{
    if(!root.isConnected)return;
    let node=root.querySelector('[data-system-result]');
    if(!node){node=document.createElement('div');node.dataset.systemResult='';node.className='system-message';node.setAttribute('role','status');node.setAttribute('aria-live','polite');root.prepend(node);}
    node.textContent=message;
  };
  const refresh=async(message=pendingBackupOutcome?'The result of a backup is still unproven. Check Last backup, and reload this page before starting another backup.':'')=>{
    status=await api('/api/system');
    root.innerHTML=renderSystem(status,state.user,esc,when,message);
    bind();
  };

  const run=async(button,action,label='Working…')=>{
    if(busy)return;
    busy=true;
    const previous=button.textContent;
    root.setAttribute('aria-busy','true');
    root.querySelectorAll('.system-actions button').forEach(control=>control.disabled=true);
    button.innerHTML='<span class="busy-spinner" aria-hidden="true"></span> '+esc(label);
    showMessage(label);
    try { await action(); }
    catch(error) { if(!isStaleUiError(error)&&root.isConnected)root.innerHTML='<div class="error" role="alert">'+esc(error.message||'Operation failed')+'</div>'; }
    finally {
      busy=false;
      root.setAttribute('aria-busy','false');
      root.querySelectorAll('.system-actions button').forEach(control=>control.disabled=backupIndeterminate&&control.hasAttribute('data-system-backup'));
      if (button.isConnected) {
        button.disabled=backupIndeterminate&&button.hasAttribute('data-system-backup');
        button.textContent=previous;
      }
    }
  };

  const bind=()=>{
    root.querySelectorAll('.system-actions button').forEach(control=>control.disabled=busy||(pendingBackupOutcome&&control.hasAttribute('data-system-backup')));
    root.querySelector('[data-system-self-test]')?.addEventListener('click',event=>run(event.currentTarget,async()=>{
      try {
        const result=await api('/api/system/self-test',{method:'POST',body:'{}'});
        await refresh(result.ok?'Self-test passed.':'Self-test completed with failures.');
      } catch (error) {
    if(isStaleUiError(error))return;
        await refresh(error?.status===503
          ? 'Self-test completed with failures.'
          : error?.status===502||error?.status===504
            // IIS stopped waiting. The page could still be refreshed, so Core is running.
            ? 'The self-test is still checking the database. Open this page again later to see the result.'
            : 'Self-test failed: '+(error.message||'Unknown error'));
      }
    }));
    root.querySelector('[data-system-backup]')?.addEventListener('click',event=>run(event.currentTarget,async()=>{
      if(backupIndeterminate)return;
      pendingBackupOutcome=true;
      try {
        const result=await api('/api/system/backup',{method:'POST',body:'{}',timeoutMs:180000});
        pendingBackupOutcome=false;
        const note=result.validation==='passed'
          ? `Application backup validated. Stored on this server at ${result.backupPath||'the configured backup location'} (${result.createdAt?when(result.createdAt):'timestamp not supplied'}). No browser download was started. ${result.completeForRestore?'Recovery set is complete.':'Additional host configuration is required for a rebuilt server.'}`
          : 'The server returned an unproven backup validation result. Review the server backup evidence before relying on it.';
        // A failed follow-up status fetch must not relabel a completed backup.
        try{await refresh(note);}catch(error){if(isStaleUiError(error))return;showMessage(note+' Status refresh failed: '+error.message);}
      } catch (error) {
    if(isStaleUiError(error))return;
        backupIndeterminate=error.outcomeIndeterminate===true||error.name==='TimeoutError'||error instanceof TypeError;
        pendingBackupOutcome=backupIndeterminate;
        showMessage(backupIndeterminate
          ? 'HyperWatch did not get the result of the backup. It may have completed, and a large backup can still be running. Reload this page later and check Last backup before starting another backup.'
          : 'Backup failed: '+(error.message||'Unknown error'));
      }
    },'Creating and validating backup…'));
    root.querySelector('[data-system-export]')?.addEventListener('click',event=>run(event.currentTarget,async()=>{
      try {
        const exported=await api('/api/system/export');
        downloadJson(exported,'hyperwatch-configuration-'+new Date().toISOString().slice(0,10)+'.json');
      } catch (error) {
    if(isStaleUiError(error))return;
        await refresh('Configuration export failed: '+(error.message||'Unknown error'));
      }
    }));
  };

  try { await refresh(); }
  catch (error) {
    if(isStaleUiError(error))return;
    root.innerHTML='<div class="system-warning"><strong>System status unavailable</strong><span>'+esc(error.message||'Unknown error')+'</span></div>';
  }
}
