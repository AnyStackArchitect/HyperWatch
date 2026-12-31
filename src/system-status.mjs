// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {execFile} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {CURRENT_SCHEMA_VERSION, lifecycleStatus} from './lifecycle.mjs';
import {logFilePath} from './log.mjs';
import {SNAPSHOT_BUDGET_BYTES, SNAPSHOT_RETENTION_DAYS} from './telemetry-budget.mjs';

const dataDir=()=>process.env.HYPERWATCH_DATA_DIR || path.resolve('data');
const logDir=()=>process.env.HYPERWATCH_LOG_DIR || path.join(dataDir(),'logs');

function directoryBytes(root) {
  try {
    if (!fs.existsSync(root)) return {available:true,bytes:0,entriesScanned:0};
    const configured=Math.trunc(Number(process.env.HYPERWATCH_SYSTEM_USAGE_MAX_ENTRIES)||10000);
    const maxEntries=Math.max(100,Math.min(100000,configured));
    let bytes=0;
    let entriesScanned=0;
    const stack=[root];
    while (stack.length) {
      const current=stack.pop();
      for (const entry of fs.readdirSync(current,{withFileTypes:true})) {
        entriesScanned+=1;
        if (entriesScanned>maxEntries) {
          return {available:false,bytes:null,entriesScanned:maxEntries,error:`Directory usage scan exceeded ${maxEntries} entries; usage is unknown.`};
        }
        const full=path.join(current,entry.name);
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) stack.push(full);
        else if (entry.isFile()) bytes+=fs.statSync(full).size;
      }
    }
    return {available:true,bytes,entriesScanned};
  } catch (error) {
    return {available:false,bytes:null,entriesScanned:null,error:String(error?.message || error)};
  }
}

function safeLifecycleStatus(state = {}) {
  const backup=state.lastBackup && typeof state.lastBackup === 'object' ? {
    at:state.lastBackup.at || null,
    reason:state.lastBackup.reason || null,
    schemaVersion:state.lastBackup.schemaVersion ?? null,
    completeForRestore:state.lastBackup.completeForRestore ?? null,
    sameHostRollbackReady:state.lastBackup.sameHostRollbackReady ?? null,
    requiredExternalMaterial:Array.isArray(state.lastBackup.requiredExternalMaterial) ? state.lastBackup.requiredExternalMaterial.slice(0,20) : [],
    validation:state.lastBackup.validation || null
  } : null;
  const migration=state.lastMigration && typeof state.lastMigration === 'object' ? {
    at:state.lastMigration.at || null,
    from:state.lastMigration.from ?? null,
    to:state.lastMigration.to ?? null,
    status:state.lastMigration.status || null,
    error:state.lastMigration.error ? String(state.lastMigration.error).slice(0,500) : null
  } : null;
  const restore=state.lastRestore && typeof state.lastRestore === 'object' ? {
    at:state.lastRestore.at || null,
    sourceSchema:state.lastRestore.sourceSchema ?? null,
    completeForRestore:state.lastRestore.completeForRestore ?? null,
    externalBootstrapConfirmed:state.lastRestore.externalBootstrapConfirmed ?? null,
    status:state.lastRestore.status || null,
    error:state.lastRestore.error ? String(state.lastRestore.error).slice(0,500) : null,
    rollbackError:state.lastRestore.rollbackError ? String(state.lastRestore.rollbackError).slice(0,500) : null
  } : null;
  return {backup,migration,restore};
}

function writableProbe(root) {
  try {
    if (!fs.existsSync(root)) return {ok:false,detail:'Directory does not exist'};
    if (!fs.statSync(root).isDirectory()) return {ok:false,detail:'Path is not a directory'};
    const file=path.join(root,`.hyperwatch-selftest-${process.pid}-${Date.now()}`);
    fs.writeFileSync(file,'ok',{encoding:'utf8',mode:0o600});
    fs.rmSync(file,{force:true});
    return {ok:true,detail:'Writable'};
  } catch (error) {
    return {ok:false,detail:String(error?.message || error)};
  }
}

const lifecycleCommand=fileURLToPath(new URL('../scripts/hyperwatch-lifecycle.mjs',import.meta.url));

async function checkDatabase() {
  try {
    const {stdout}=await promisify(execFile)(process.execPath,[lifecycleCommand,'status'],{windowsHide:true,timeout:3600000});
    return JSON.parse(stdout);
  } catch (error) {
    const detail=String(error?.stderr || error?.message || error).trim().slice(0,500);
    return {...lifecycleStatus(undefined,{checkIntegrity:false}),database:{ok:false,result:'The database check did not finish: '+detail}};
  }
}

// A full check on Core's own thread would leave every request unanswered for as
// long as it reads, and browser RDP sessions would close. Requests at the same
// time share one check.
let databaseCheck=null;
export function readCheckedLifecycleStatus() {
  databaseCheck??=checkDatabase().finally(()=>{databaseCheck=null;});
  return databaseCheck;
}

export function getSystemStatus({
  version,
  runtimeStatus,
  smtpStatus,
  authConfig,
  collectionIdentity,
  serviceIpc=null,
  vaultStatus=null,
  vaultCleanup=null,
  lastSelfTest=null
} = {}) {
  // Any signed-in user can ask for the status, so it never reads the whole database.
  const lifecycle=lifecycleStatus(undefined,{checkIntegrity:false});
  const maxLogBytes=Math.max(1024*1024,Math.min(100*1024*1024,Number(process.env.HYPERWATCH_LOG_MAX_BYTES)||5*1024*1024));
  const keepLogFiles=Math.max(1,Math.min(10,Math.trunc(Number(process.env.HYPERWATCH_LOG_KEEP_FILES)||5)));
  const identity=collectionIdentity || {};
  const identityStatus=identity.status && typeof identity.status === 'object' ? identity.status : identity;
  const identityError=identity.error || identity.statusError || identityStatus.error || identityStatus.statusError || null;
  const lifecycleSafe=safeLifecycleStatus(lifecycle.lifecycle || {});
  return {
    version:String(version || 'unknown'),
    runtime:{
      health:lifecycle.database.ok && runtimeStatus?.pollingStarted ? 'healthy' : lifecycle.database.ok ? 'starting' : 'unhealthy',
      collector:runtimeStatus?.collector || {maxConcurrent:null,active:null,queued:null,inFlightClusterIds:[]},
      lastBackgroundJob:runtimeStatus?.lastBackgroundJob || {status:'unknown'},
      collectorSweep:runtimeStatus?.collectorSweep || {status:'not-run'},
      smtpDrainActive:runtimeStatus?.smtpDrainActive ?? null
    },
    database:lifecycle.database,
    schema:{
      current:lifecycle.schema.current,
      target:CURRENT_SCHEMA_VERSION,
      migrationRequired:lifecycle.schema.migrationRequired,
      source:lifecycle.schema.source || 'unknown',
      supported:lifecycle.schema.supported,
      newerThanSupported:lifecycle.schema.newerThanSupported
    },
    storage:{
      dataDirectory:{path:lifecycle.dataDir,...directoryBytes(lifecycle.dataDir)},
      logDirectory:{path:logDir(),...directoryBytes(logDir())},
      snapshotRetention:{days:SNAPSHOT_RETENTION_DAYS,budgetBytesPerEnvironment:SNAPSHOT_BUDGET_BYTES},
      logRetention:{maxBytesPerFile:maxLogBytes,rotatedFiles:keepLogFiles}
    },
    collectorQueue:runtimeStatus?.collector || null,
    smtpOutbox:smtpStatus || null,
    authentication:{
      mode:authConfig?.mode || 'unknown',
      groupSource:authConfig?.groupSource || 'unknown'
    },
    collectionIdentity:{
      state:identityError ? 'unavailable' : identityStatus.restartRequired === true || identity.restartRequired === true ? 'restart-required' : identityStatus.configuredAccount || identityStatus.processAccount ? 'configured' : 'unknown',
      kind:identityStatus.configuredKind || null,
      restartRequired:identityStatus.restartRequired ?? identity.restartRequired ?? null,
      error:identityError ? String(identityError).slice(0,500) : null
    },
    vault:serviceIpc?.mode === 'services' ? {
      state:vaultStatus?.ok === true && vaultCleanup?.ok !== false ? 'ready' : 'degraded',
      formatVersion:vaultStatus?.formatVersion ?? null,
      secretCount:vaultStatus?.secretCount ?? null,
      cleanupPending:vaultCleanup?.pendingCount ?? 0,
      cleanupUpdatedAt:vaultCleanup?.updatedAt ?? null,
      error:vaultStatus?.error ? String(vaultStatus.error).slice(0,500) : null
    } : null,
    services:serviceIpc?.mode === 'services' ? {
      mode:'services',
      core:{state:serviceIpc.core?.ok === true ? (serviceIpc.core.state || 'ready') : 'unavailable'},
      collector:{
        state:serviceIpc.collector?.ok === true ? (serviceIpc.collector.state || 'ready') : 'unavailable',
        account:serviceIpc.collector?.account || null,
        sid:serviceIpc.collector?.sid || null,
        error:serviceIpc.collector?.error || null
      },
      helper:{
        state:serviceIpc.helper?.ok === true ? (serviceIpc.helper.state || 'ready') : 'unavailable',
        account:serviceIpc.helper?.account || null,
        sid:serviceIpc.helper?.sid || null,
        error:serviceIpc.helper?.error || null
      }
    } : {mode:'legacy'},
    backup:lifecycleSafe.backup,
    migration:lifecycleSafe.migration,
    restore:lifecycleSafe.restore,
    diagnostics:lastSelfTest,
    logFile:logFilePath()
  };
}

export function systemStatusForRole(status, role = 'Reader') {
  if (role === 'Admin') return status;
  const collector = status?.collectorQueue || status?.runtime?.collector || {};
  const background = status?.runtime?.lastBackgroundJob || {};
  const outbox = status?.smtpOutbox || {};
  const identity = status?.collectionIdentity || {};
  const diagnostics = status?.diagnostics;
  const sanitizeLifecycle = value => value && typeof value === 'object' ? {
    ...value,
    ...(value.error ? {error:'Operation failed; an Admin can review the detailed error.'} : {}),
    ...(value.rollbackError ? {rollbackError:'Rollback failed; an Admin can review the detailed error.'} : {})
  } : value;
  const directory = value => ({
    available:value?.available ?? null,
    bytes:value?.bytes ?? null,
    entriesScanned:value?.entriesScanned ?? null
  });

  return {
    version:status?.version || 'unknown',
    runtime:{
      health:status?.runtime?.health || 'unknown',
      collector:{
        maxConcurrent:collector?.maxConcurrent ?? null,
        active:collector?.active ?? null,
        queued:collector?.queued ?? null,
        inFlightCount:Array.isArray(collector?.inFlightClusterIds) ? collector.inFlightClusterIds.length : null
      },
      lastBackgroundJob:{
        name:background?.name || null,
        status:background?.status || 'unknown',
        startedAt:background?.startedAt || null,
        completedAt:background?.completedAt || null,
        error:background?.error ? 'Background operation failed; an Admin can review the detailed error.' : null
      },
      collectorSweep:{
        status:status?.runtime?.collectorSweep?.status || 'not-run',
        startedAt:status?.runtime?.collectorSweep?.startedAt || null,
        completedAt:status?.runtime?.collectorSweep?.completedAt || null,
        total:status?.runtime?.collectorSweep?.total ?? 0,
        succeeded:status?.runtime?.collectorSweep?.succeeded ?? 0,
        failed:status?.runtime?.collectorSweep?.failed ?? 0,
        cancelled:status?.runtime?.collectorSweep?.cancelled ?? 0
      },
      smtpDrainActive:status?.runtime?.smtpDrainActive ?? null
    },
    database:{
      ok:status?.database?.ok === true,
      result:status?.database?.ok === true ? 'ready' : 'unavailable'
    },
    schema:{...(status?.schema || {})},
    storage:{
      dataDirectory:directory(status?.storage?.dataDirectory),
      logDirectory:directory(status?.storage?.logDirectory),
      snapshotRetention:{...(status?.storage?.snapshotRetention || {})},
      logRetention:{...(status?.storage?.logRetention || {})}
    },
    collectorQueue:{
      maxConcurrent:collector?.maxConcurrent ?? null,
      active:collector?.active ?? null,
      queued:collector?.queued ?? null,
      inFlightCount:Array.isArray(collector?.inFlightClusterIds) ? collector.inFlightClusterIds.length : null
    },
    smtpOutbox:{
      pending:outbox?.pending ?? outbox?.queued ?? null,
      queued:outbox?.queued ?? outbox?.pending ?? null,
      oldestCreatedAt:outbox?.oldestCreatedAt ?? null,
      lastSuccessAt:outbox?.lastSuccessAt ?? null,
      lastError:outbox?.lastError ? 'Email delivery has a recorded failure.' : null,
      lastErrorAt:outbox?.lastErrorAt ?? null,
      nextRetryAt:outbox?.nextRetryAt ?? null,
      attempts:outbox?.attempts ?? null
    },
    authentication:{
      mode:status?.authentication?.mode || 'unknown'
    },
    collectionIdentity:{
      state:identity?.state || 'unknown',
      kind:identity?.kind || null,
      restartRequired:identity?.restartRequired ?? null,
      error:identity?.error ? 'Collection identity status is unavailable.' : null
    },
    vault:status?.vault ? {
      state:status.vault.state || 'unknown',
      formatVersion:status.vault.formatVersion ?? null,
      secretCount:status.vault.secretCount ?? null,
      cleanupPending:status.vault.cleanupPending ?? null,
      cleanupUpdatedAt:status.vault.cleanupUpdatedAt ?? null,
      error:status.vault.error ? 'Collector credential vault is unavailable or invalid.' : null
    } : null,
    services:status?.services?.mode === 'services' ? {
      mode:'services',
      core:{state:status.services.core?.state || 'unknown'},
      collector:{state:status.services.collector?.state || 'unknown'},
      helper:{state:status.services.helper?.state || 'unknown'}
    } : {mode:'legacy'},
    backup:sanitizeLifecycle(status?.backup || null),
    migration:sanitizeLifecycle(status?.migration || null),
    restore:sanitizeLifecycle(status?.restore || null),
    diagnostics:diagnostics && typeof diagnostics === 'object' ? {
      at:diagnostics.at || null,
      ok:diagnostics.ok === true,
      checks:Array.isArray(diagnostics.checks) ? diagnostics.checks.map(check => ({
        id:check?.id || null,
        label:check?.label || check?.id || 'Check',
        ok:check?.ok === true
      })) : []
    } : null
  };
}

export function runSystemSelfTest({lifecycle=lifecycleStatus(),authConfig,runtimeStatus,collectionIdentity,serviceIpc=null,vaultStatus=null,vaultCleanup=null} = {}) {
  const identity=collectionIdentity || {};
  const identityStatus=identity.status && typeof identity.status === 'object' ? identity.status : identity;
  const identityError=identity.error || identity.statusError || identityStatus.error || identityStatus.statusError || null;
  const identityKnown=Boolean(identityStatus.configuredAccount || identityStatus.processAccount || identityStatus.configuredKind);
  const checks=[
    {
      id:'database',
      label:'Database integrity',
      ok:lifecycle.database.ok === true,
      detail:lifecycle.database.result || 'Unknown'
    },
    {
      id:'schema',
      label:'Schema version',
      ok:lifecycle.schema.current === CURRENT_SCHEMA_VERSION && lifecycle.schema.newerThanSupported !== true,
      detail:`Current ${lifecycle.schema.current ?? 'unknown'}; expected ${CURRENT_SCHEMA_VERSION}`
    },
    {
      id:'data-write',
      label:'Data directory',
      ...writableProbe(lifecycle.dataDir)
    },
    {
      id:'log-write',
      label:'Log directory',
      ...writableProbe(logDir())
    },
    {
      id:'listener-boundary',
      label:'Built-in listener boundary',
      ok:['127.0.0.1','::1','localhost'].includes(String(process.env.HYPERWATCH_BIND || '127.0.0.1').toLowerCase()),
      detail:String(process.env.HYPERWATCH_BIND || '127.0.0.1')
    },
    {
      id:'authentication',
      label:'Authentication configuration',
      ok:authConfig?.mode === 'windows-proxy' || (authConfig?.mode === 'disabled' && process.env.NODE_ENV === 'test'),
      detail:authConfig?.mode || 'unknown'
    },
    {
      id:'collector-runtime',
      label:'Collector scheduler',
      ok:runtimeStatus?.pollingStarted === true,
      detail:runtimeStatus?.pollingStarted === true ? 'Polling scheduler active' : 'Polling scheduler not active'
    },
    {
      id:'collection-identity',
        label:serviceIpc?.mode === 'services' ? 'Collector execution identity' : 'Collection identity helper',
      ok:!identityError && identityKnown,
      detail:identityError || (identityKnown ? (identityStatus.configuredKind || identityStatus.configuredAccount || identityStatus.processAccount) : 'Collection identity status is unknown')
    }
  ];
  if(serviceIpc?.mode === 'services'){
    checks.push(
      {
        id:'collector-service',
        label:'Collector service IPC',
        ok:serviceIpc.collector?.ok === true,
        detail:serviceIpc.collector?.ok === true ? (serviceIpc.collector.state || 'ready') : (serviceIpc.collector?.error || 'Collector service unavailable')
      },
      {
        id:'host-helper-service',
        label:'Host Helper service IPC',
        ok:serviceIpc.helper?.ok === true,
        detail:serviceIpc.helper?.ok === true ? (serviceIpc.helper.state || 'ready') : (serviceIpc.helper?.error || 'Host Helper service unavailable')
      },
      {
        id:'collector-vault',
        label:'Collector credential vault',
        ok:vaultStatus?.ok === true && vaultCleanup?.ok !== false,
        detail:vaultStatus?.ok !== true
          ? (vaultStatus?.error || 'Collector vault unavailable')
          : vaultCleanup?.ok === false
            ? `${vaultCleanup?.pendingCount ?? 0} credential cleanup operation(s) require remediation`
            : `Format ${vaultStatus?.formatVersion ?? 'unknown'}; ${vaultStatus?.secretCount ?? 0} stored credential(s)`
      }
    );
  }
  const result={
    at:new Date().toISOString(),
    ok:checks.every(check=>check.ok === true),
    checks
  };
  return result;
}
