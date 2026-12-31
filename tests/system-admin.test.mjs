// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {mkdir,mkdtemp,rm,writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';

const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-system-admin-'));
process.env.HYPERWATCH_DATA_DIR=temp;
process.env.HYPERWATCH_LOG_DIR=path.join(temp,'logs');
process.env.HYPERWATCH_BIND='127.0.0.1';

const lifecycle=await import('../src/lifecycle.mjs');
const system=await import('../src/system-status.mjs');
const {accessPolicy}=await import('../src/auth.mjs');

test.after(async()=>{
  await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
});

lifecycle.prepareLifecycle({dataDir:temp,configPath:path.join(temp,'missing-config.ps1'),appVersion:'0.7.0'});
await mkdir(process.env.HYPERWATCH_LOG_DIR,{recursive:true});

test('system status exposes operator-facing lifecycle truth without normalizing unavailable state',()=>{
  const status=system.getSystemStatus({
    version:'0.7.0',
    runtimeStatus:{
      pollingStarted:true,
      collector:{maxConcurrent:3,active:1,queued:2,inFlightClusterIds:['c1']},
      smtpDrainActive:false,
      lastBackgroundJob:{name:'collector-sweep',status:'succeeded',startedAt:'2026-09-27T20:00:00.000Z',completedAt:'2026-09-27T20:00:01.000Z',error:null}
    },
    smtpStatus:{queued:4,lastSuccessAt:null,lastError:null},
    authConfig:{mode:'windows-proxy',groupSource:'ad',breakglass:{enabled:false}},
    collectionIdentity:{error:'helper unavailable'},
    lastSelfTest:null
  });

  assert.equal(status.version,'0.7.0');
  assert.equal(status.database.ok,true);
  assert.equal(status.schema.current,lifecycle.CURRENT_SCHEMA_VERSION);
  assert.equal(status.schema.target,lifecycle.CURRENT_SCHEMA_VERSION);
  assert.equal(status.schema.migrationRequired,false);
  assert.equal(status.runtime.health,'healthy');
  assert.equal(status.collectorQueue.maxConcurrent,3);
  assert.equal(status.collectorQueue.active,1);
  assert.equal(status.collectorQueue.queued,2);
  assert.equal(status.smtpOutbox.queued,4);
  assert.equal(status.authentication.mode,'windows-proxy');
  assert.equal(status.collectionIdentity.state,'unavailable');
  assert.equal(status.collectionIdentity.error,'helper unavailable');
  assert.equal(status.backup,null);
  assert.equal(status.diagnostics,null);
  assert.equal(status.storage.snapshotRetention.days,30);
});

test('nested collection identity status is projected without exposing lifecycle backup paths',()=>{
  const status=system.getSystemStatus({
    version:'0.7.0',
    runtimeStatus:{
      pollingStarted:true,
      collector:{maxConcurrent:3,active:0,queued:0,inFlightClusterIds:[]},
      smtpDrainActive:false,
      lastBackgroundJob:{status:'not-run'}
    },
    smtpStatus:{queued:0},
    authConfig:{mode:'windows-proxy',groupSource:'ad',breakglass:{enabled:false}},
    collectionIdentity:{
      ok:true,
      status:{
        configuredAccount:'CONTOSO\\gmsa-hyperwatch$',
        processAccount:'CONTOSO\\gmsa-hyperwatch$',
        configuredKind:'gmsa',
        restartRequired:false
      }
    },
    lastSelfTest:null
  });

  assert.equal(status.collectionIdentity.state,'configured');
  assert.equal(status.collectionIdentity.kind,'gmsa');
  assert.equal(status.collectionIdentity.restartRequired,false);
  for(const lifecycleValue of [status.backup,status.migration,status.restore]) {
    if (!lifecycleValue) continue;
    assert.equal(Object.hasOwn(lifecycleValue,'path'),false);
    assert.equal(Object.hasOwn(lifecycleValue,'backupPath'),false);
    assert.equal(Object.hasOwn(lifecycleValue,'source'),false);
    assert.equal(Object.hasOwn(lifecycleValue,'rollbackBackupPath'),false);
  }
});

test('system status bounds directory usage scanning and reports unknown instead of partial usage',async()=>{
  const previous=process.env.HYPERWATCH_SYSTEM_USAGE_MAX_ENTRIES;
  process.env.HYPERWATCH_SYSTEM_USAGE_MAX_ENTRIES='100';
  try {
    const bulk=path.join(temp,'usage-bound-fixture');
    await mkdir(bulk,{recursive:true});
    for(let i=0;i<110;i+=1) await writeFile(path.join(bulk,'item-'+i+'.txt'),'x','utf8');
    const status=system.getSystemStatus({
      version:'0.7.0',
      runtimeStatus:{pollingStarted:true,collector:{maxConcurrent:3,active:0,queued:0,inFlightClusterIds:[]}},
      smtpStatus:{queued:0},
      authConfig:{mode:'windows-proxy',groupSource:'ad',breakglass:{enabled:false}},
      collectionIdentity:{status:{configuredKind:'gmsa',configuredAccount:'CONTOSO\\gmsa-hyperwatch$'}}
    });
    assert.equal(status.storage.dataDirectory.available,false);
    assert.equal(status.storage.dataDirectory.bytes,null);
    assert.match(status.storage.dataDirectory.error,/usage is unknown/);
  } finally {
    if(previous == null) delete process.env.HYPERWATCH_SYSTEM_USAGE_MAX_ENTRIES;
    else process.env.HYPERWATCH_SYSTEM_USAGE_MAX_ENTRIES=previous;
  }
});

test('non-Admin system status is least-privilege and Admin retains troubleshooting detail',()=>{
  const full=system.getSystemStatus({
    version:'1.0.0',
    runtimeStatus:{
      pollingStarted:true,
      collector:{maxConcurrent:3,active:1,queued:2,inFlightClusterIds:['cluster-secret-id']},
      smtpDrainActive:false,
      lastBackgroundJob:{name:'collector-sweep',status:'failed',startedAt:'2026-09-30T01:00:00.000Z',completedAt:'2026-09-30T01:00:01.000Z',error:'C:\\ProgramData\\HyperWatch\\sensitive-detail'}
    },
    smtpStatus:{pending:1,lastError:'SMTP connection to internal-host.contoso.local failed',attempts:2},
    authConfig:{mode:'windows-proxy',groupSource:'ad',breakglass:{enabled:false}},
    collectionIdentity:{error:'helper path C:\\Program Files\\HyperWatch\\helper failed'},
    lastSelfTest:{at:'2026-09-30T01:00:00.000Z',ok:false,checks:[{id:'data-write',label:'Data directory',ok:false,detail:'C:\\ProgramData\\HyperWatch denied'}]}
  });

  const reader=system.systemStatusForRole(full,'Reader');
  assert.equal(Object.hasOwn(reader.storage.dataDirectory,'path'),false);
  assert.equal(Object.hasOwn(reader.storage.logDirectory,'path'),false);
  assert.equal(Object.hasOwn(reader,'logFile'),false);
  assert.equal(Object.hasOwn(reader.authentication,'groupSource'),false);
  assert.equal(Object.hasOwn(reader.authentication,'breakglassEnabled'),false);
  assert.equal(Object.hasOwn(reader.runtime.collector,'inFlightClusterIds'),false);
  assert.equal(reader.runtime.collector.inFlightCount,1);
  assert.equal(reader.runtime.lastBackgroundJob.error,'Background operation failed; an Admin can review the detailed error.');
  assert.equal(reader.smtpOutbox.lastError,'Email delivery has a recorded failure.');
  assert.equal(reader.collectionIdentity.error,'Collection identity status is unavailable.');
  assert.equal(reader.diagnostics.checks[0].detail,undefined);
  assert.doesNotMatch(JSON.stringify(reader),/ProgramData|Program Files|internal-host|cluster-secret-id/);

  const admin=system.systemStatusForRole(full,'Admin');
  assert.equal(admin,full);
  assert.ok(admin.storage.dataDirectory.path);
  assert.ok(admin.logFile);
  assert.equal(admin.runtime.collector.inFlightClusterIds[0],'cluster-secret-id');
});

test('system self-test preserves dependency failures instead of reporting healthy',()=>{
  const result=system.runSystemSelfTest({
    authConfig:{mode:'windows-proxy'},
    runtimeStatus:{pollingStarted:false},
    collectionIdentity:{error:'identity helper unavailable'}
  });
  assert.equal(result.ok,false);
  assert.equal(result.checks.find(check=>check.id==='database').ok,true);
  assert.equal(result.checks.find(check=>check.id==='schema').ok,true);
  assert.equal(result.checks.find(check=>check.id==='collector-runtime').ok,false);
  assert.equal(result.checks.find(check=>check.id==='collection-identity').ok,false);
});

test('system self-test reports a missing log directory without creating it',()=>{
  const previous=process.env.HYPERWATCH_LOG_DIR;
  const missing=path.join(temp,'missing-log-directory');
  process.env.HYPERWATCH_LOG_DIR=missing;
  try {
    const result=system.runSystemSelfTest({
      authConfig:{mode:'windows-proxy'},
      runtimeStatus:{pollingStarted:true},
      collectionIdentity:{
        status:{
          configuredAccount:'CONTOSO\\gmsa-hyperwatch$',
          processAccount:'CONTOSO\\gmsa-hyperwatch$',
          configuredKind:'gmsa'
        }
      }
    });
    const check=result.checks.find(item=>item.id==='log-write');
    assert.equal(check.ok,false);
    assert.match(check.detail,/does not exist/i);
    assert.equal(fs.existsSync(missing),false);
    assert.equal(result.ok,false);
  } finally {
    if (previous == null) delete process.env.HYPERWATCH_LOG_DIR;
    else process.env.HYPERWATCH_LOG_DIR=previous;
  }
});

test('system self-test treats unknown collection identity as not healthy',()=>{
  const result=system.runSystemSelfTest({
    authConfig:{mode:'windows-proxy'},
    runtimeStatus:{pollingStarted:true},
    collectionIdentity:{}
  });
  const identity=result.checks.find(check=>check.id==='collection-identity');
  assert.equal(identity.ok,false);
  assert.match(identity.detail,/unknown/i);
  assert.equal(result.ok,false);
});

test('the status never reads the whole database, and the self-test does so in another process',async()=>{
  const previous=process.env.HYPERWATCH_DATA_DIR,damaged=path.join(temp,'damaged');
  const file=path.join(damaged,'hyperwatch.db');
  process.env.HYPERWATCH_DATA_DIR=damaged;
  try {
    lifecycle.prepareLifecycle({dataDir:damaged,configPath:path.join(temp,'missing-config.ps1'),appVersion:'0.7.0'});
    const db=new DatabaseSync(file);
    db.exec("INSERT INTO snapshots(cluster_id,collected_at,payload_json) SELECT 'c1','2026-12-01T00:00:00.000Z',hex(randomblob(3000)) FROM (WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<200) SELECT x FROM n)");
    const root=db.prepare("SELECT rootpage FROM sqlite_schema WHERE name='snapshots'").get().rootpage,size=db.prepare('PRAGMA page_size').get().page_size;
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');db.close();
    // Damage the snapshot table, which only the full check reads.
    const handle=fs.openSync(file,'r+');
    try { fs.writeSync(handle,Buffer.alloc(size,0xff),0,size,(root-1)*size); } finally { fs.closeSync(handle); }
    assert.equal(lifecycle.lifecycleStatus(damaged).database.ok,false);

    const status=system.getSystemStatus({version:'0.7.0',runtimeStatus:{pollingStarted:true},authConfig:{mode:'windows-proxy'},collectionIdentity:{}});
    assert.equal(status.database.ok,true);
    assert.equal(status.schema.current,lifecycle.CURRENT_SCHEMA_VERSION);

    // Core keeps answering while the check runs, and simultaneous requests share it.
    const check=system.readCheckedLifecycleStatus();
    assert.equal(system.readCheckedLifecycleStatus(),check);
    let turns=0,done=false;
    const count=()=>{turns+=1;if(!done)setImmediate(count);};
    count();
    const checked=await check;done=true;
    assert.ok(turns>10,`The event loop ran only ${turns} times during the check.`);
    assert.equal(checked.database.ok,false);
    const result=system.runSystemSelfTest({lifecycle:checked,authConfig:{mode:'windows-proxy'},runtimeStatus:{pollingStarted:true},collectionIdentity:{}});
    assert.equal(result.checks.find(item=>item.id==='database').ok,false);
    assert.equal(result.ok,false);

    // A check that cannot run is a failed check, not a healthy database.
    const execPath=process.execPath;
    process.execPath=path.join(temp,'missing-node.exe');
    try {
      const failed=await system.readCheckedLifecycleStatus();
      assert.equal(failed.database.ok,false);
      assert.match(failed.database.result,/did not finish/);
      assert.equal(failed.dataDir,checked.dataDir);
    } finally { process.execPath=execPath; }
  } finally { process.env.HYPERWATCH_DATA_DIR=previous; }
});

test('System Administration authorization keeps reads broad and lifecycle mutations Admin-only',()=>{
  assert.deepEqual(accessPolicy('GET','/api/system'),{requiredRole:'Reader',action:null});
  assert.deepEqual(accessPolicy('GET','/api/system/export'),{requiredRole:'Admin',action:null});
  assert.deepEqual(accessPolicy('POST','/api/system/backup'),{requiredRole:'Admin',action:'system.backup'});
  assert.deepEqual(accessPolicy('POST','/api/system/self-test'),{requiredRole:'Admin',action:'system.self-test'});
});
