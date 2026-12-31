// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import {mkdtemp,rm,mkdir,writeFile,readFile,copyFile,readdir,symlink,link} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
import {
  BACKUP_RESOURCE_LIMITS,
  CURRENT_SCHEMA_VERSION,
  clearRestoreHold,
  createBackup,
  lifecycleStatus,
  markRestoreValidationFailed,
  prepareLifecycle,
  readSchemaStatus,
  restoreBackup,
  validateBackup
} from '../src/lifecycle.mjs';
import {createCollectorVault} from '../src/collector-vault.mjs';
import {MAX_SNAPSHOT_BYTES} from '../src/telemetry-budget.mjs';
import {evaluateStandalone} from '../src/health.mjs';
import {mockSnapshot} from '../src/mock.mjs';

const roots=[];
const temp=async prefix=>{
  const value=await mkdtemp(path.join(os.tmpdir(),prefix));
  roots.push(value);
  return value;
};

const originalNodeEnv=process.env.NODE_ENV;
const originalVaultDir=process.env.HYPERWATCH_COLLECTOR_VAULT_DIR;
const isolatedVaultDir=path.join(await temp('hyperwatch-lifecycle-vault-'),'collector-vault');
test.before(()=>{
  process.env.NODE_ENV='test';
  process.env.HYPERWATCH_COLLECTOR_VAULT_DIR=isolatedVaultDir;
});

test.after(async()=>{
  if(originalNodeEnv==null) delete process.env.NODE_ENV; else process.env.NODE_ENV=originalNodeEnv;
  if(originalVaultDir==null) delete process.env.HYPERWATCH_COLLECTOR_VAULT_DIR; else process.env.HYPERWATCH_COLLECTOR_VAULT_DIR=originalVaultDir;
  for(const root of roots.reverse()) await rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});
});

const open=dir=>new DatabaseSync(path.join(dir,'hyperwatch.db'));
const sha=file=>crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');

async function makeLegacy06({withSecret=true,withConfig=true}={}) {
  const dataDir=await temp('hyperwatch-06-');
  const configPath=path.join(dataDir,'host','hyperwatch.env.ps1');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const db=open(dataDir);
  try {
    db.exec("DROP INDEX IF EXISTS ux_clusters_credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_username; ALTER TABLE clusters DROP COLUMN authentication_mode; DROP INDEX IF EXISTS ux_clusters_stable_identity_ci; ALTER TABLE clusters DROP COLUMN stable_identity; ALTER TABLE clusters DROP COLUMN target_type; DROP TABLE schema_migrations; PRAGMA user_version=0;");
    db.prepare('INSERT INTO clusters(id,name,endpoint,poll_interval_seconds,enabled,created_at,collection_profile_id,consecutive_failures) VALUES(?,?,?,?,?,?,?,?)')
      .run('legacy-cluster','Legacy HV','legacy-hv.contoso.local',60,1,'2026-09-27T00:00:00.000Z','primary',0);
    db.prepare('INSERT INTO settings(key,value_json) VALUES(?,?)').run('fixture',JSON.stringify({preserved:true}));
  } finally {
    db.close();
  }

  let encryptedToken=null;
  if (withSecret) {
    const previous=process.env.HYPERWATCH_DATA_DIR;
    process.env.HYPERWATCH_DATA_DIR=dataDir;
    try {
      const secrets=await import(`../src/secrets.mjs?legacy=${crypto.randomUUID()}`);
      encryptedToken=secrets.protect('smtp-fixture-secret');
    } finally {
      if (previous == null) delete process.env.HYPERWATCH_DATA_DIR;
      else process.env.HYPERWATCH_DATA_DIR=previous;
    }
    const db2=open(dataDir);
    try {
      db2.prepare('INSERT OR REPLACE INTO settings(key,value_json) VALUES(?,?)')
        .run('smtp',JSON.stringify({enabled:true,passwordEnc:encryptedToken}));
    } finally {
      db2.close();
    }
  }

  if (withConfig) {
    await mkdir(path.dirname(configPath),{recursive:true});
    await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  }
  return {dataDir,configPath,encryptedToken};
}

test('schema 9 backup format 2 binds stored target DB metadata to Collector vault and restores both together',async()=>{
  const sourceData=await temp('hyperwatch-format2-source-');
  const sourceConfig=path.join(sourceData,'config','hyperwatch.env.ps1');
  const sourceVault=await temp('hyperwatch-format2-vault-');
  const backupRoot=await temp('hyperwatch-format2-backups-');
  await mkdir(path.dirname(sourceConfig),{recursive:true});
  await writeFile(sourceConfig,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  await mkdir(path.join(sourceVault,'secrets'),{recursive:true});
  await writeFile(path.join(sourceVault,'vault.key'),crypto.randomBytes(32));

  const previousNodeEnv=process.env.NODE_ENV;
  const previousVault=process.env.HYPERWATCH_COLLECTOR_VAULT_DIR;
  const previousOffline=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  try{
    process.env.NODE_ENV='test';
    process.env.HYPERWATCH_COLLECTOR_VAULT_DIR=sourceVault;
    prepareLifecycle({dataDir:sourceData,configPath:sourceConfig,appVersion:'1.3.0'});
    const vault=createCollectorVault({root:sourceVault});
    const secret=vault.create({
      targetId:'standalone-format2',
      endpoint:'hv-format2.example.local',
      username:'HV-FORMAT2\\monitor',
      password:'format2-secret'
    });
    const db=open(sourceData);
    try{
      db.prepare(`INSERT INTO clusters(
        id,name,endpoint,poll_interval_seconds,enabled,created_at,collection_profile_id,target_type,stable_identity,
        authentication_mode,credential_username,credential_secret_ref,consecutive_failures
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        'standalone-format2','Standalone Format 2','hv-format2.example.local',60,1,'2026-10-07T00:00:00.000Z','primary',
        'standalone','host-guid-format2','stored','HV-FORMAT2\\monitor',secret.secretRef,0
      );
    }finally{db.close();}

    const backup=createBackup({dataDir:sourceData,configPath:sourceConfig,appVersion:'1.3.0',reason:'format2-test',backupRoot});
    assert.equal(backup.manifest.formatVersion,2);
    assert.equal(backup.manifest.storedCredentialCount,1);
    assert.equal(backup.manifest.collectorVaultPresent,true);
    assert.equal(backup.validation.ok,true);
    assert.equal(backup.validation.sameHostRollbackReady,true);
    assert.deepEqual(backup.validation.winRmRecoveryTargets,['hv-format2.example.local']);
    assert.ok(backup.manifest.requiredExternalMaterial.some(value=>value.includes('WinRM HTTPS certificate and hostname trust')));
    const assertCliWinRmRecovery=()=>{
      const result=spawnSync(process.execPath,['scripts/hyperwatch-lifecycle.mjs','validate-backup',backup.backupDir],{
        env:{...process.env,HYPERWATCH_DATA_DIR:sourceData,HYPERWATCH_CONFIG_PATH:sourceConfig},encoding:'utf8',timeout:5000
      });
      assert.equal(result.status,0,String(result.stderr||result.stdout));
      const validated=JSON.parse(result.stdout);
      assert.deepEqual(validated.winRmRecoveryTargets,['hv-format2.example.local']);
      assert.ok(validated.requiredExternalMaterial.some(value=>value.includes('WinRM HTTPS certificate and hostname trust')));
    };
    assertCliWinRmRecovery();
    const manifestPath=path.join(backup.backupDir,'manifest.json');
    const legacy=JSON.parse(await readFile(manifestPath,'utf8'));
    legacy.requiredExternalMaterial=legacy.requiredExternalMaterial.filter(value=>!value.includes('WinRM HTTPS certificate and hostname trust'));
    await writeFile(manifestPath,JSON.stringify(legacy),'utf8');
    const legacyValidation=validateBackup(backup.backupDir);
    assert.deepEqual(legacyValidation.winRmRecoveryTargets,['hv-format2.example.local']);
    assert.ok(legacyValidation.requiredExternalMaterial.some(value=>value.includes('WinRM HTTPS certificate and hostname trust')));
    assertCliWinRmRecovery();

    const targetData=await temp('hyperwatch-format2-target-');
    const targetConfig=path.join(targetData,'config','hyperwatch.env.ps1');
    const targetVault=await temp('hyperwatch-format2-target-vault-');
    await mkdir(path.join(targetVault,'secrets'),{recursive:true});
    await writeFile(path.join(targetVault,'vault.key'),crypto.randomBytes(32));
    process.env.HYPERWATCH_COLLECTOR_VAULT_DIR=targetVault;
    process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';

    const restored=restoreBackup({
      backupDir:backup.backupDir,
      dataDir:targetData,
      configPath:targetConfig,
      appVersion:'1.3.0',
      allowExternalBootstrap:true
    });
    assert.equal(restored.validation.manifest.formatVersion,2);
    const restoredDb=open(targetData);
    let row;
    try{
      row=restoredDb.prepare("SELECT id,endpoint,credential_username,credential_secret_ref FROM clusters WHERE id='standalone-format2'").get();
    }finally{restoredDb.close();}
    assert.equal(row.credential_secret_ref,secret.secretRef);
    const restoredSecret=createCollectorVault({root:targetVault}).read({
      secretRef:row.credential_secret_ref,
      targetId:row.id,
      endpoint:row.endpoint,
      username:row.credential_username
    });
    assert.equal(restoredSecret.password,'format2-secret');
  }finally{
    if(previousNodeEnv==null) delete process.env.NODE_ENV; else process.env.NODE_ENV=previousNodeEnv;
    if(previousVault==null) delete process.env.HYPERWATCH_COLLECTOR_VAULT_DIR; else process.env.HYPERWATCH_COLLECTOR_VAULT_DIR=previousVault;
    if(previousOffline==null) delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE; else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousOffline;
  }
});

test('schema 9 format 2 validation fails closed when DB and Collector vault binding disagree',async()=>{
  const dataDir=await temp('hyperwatch-format2-mismatch-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  const vaultRoot=await temp('hyperwatch-format2-mismatch-vault-');
  const backupRoot=await temp('hyperwatch-format2-mismatch-backup-');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  await mkdir(path.join(vaultRoot,'secrets'),{recursive:true});
  await writeFile(path.join(vaultRoot,'vault.key'),crypto.randomBytes(32));
  const previousNodeEnv=process.env.NODE_ENV;
  const previousVault=process.env.HYPERWATCH_COLLECTOR_VAULT_DIR;
  try{
    process.env.NODE_ENV='test';
    process.env.HYPERWATCH_COLLECTOR_VAULT_DIR=vaultRoot;
    prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
    const vault=createCollectorVault({root:vaultRoot});
    const secret=vault.create({targetId:'target-a',endpoint:'hv-a.example.local',username:'HV-A\\monitor',password:'secret'});
    const db=open(dataDir);
    try{
      db.prepare(`INSERT INTO clusters(
        id,name,endpoint,poll_interval_seconds,enabled,created_at,collection_profile_id,target_type,stable_identity,
        authentication_mode,credential_username,credential_secret_ref,consecutive_failures
      ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        'target-b','Target B','hv-a.example.local',60,1,'2026-10-07T00:00:00.000Z','primary',
        'standalone','host-guid-b','stored','HV-A\\monitor',secret.secretRef,0
      );
    }finally{db.close();}
    assert.throws(
      ()=>createBackup({dataDir,configPath,appVersion:'1.3.0',backupRoot}),
      /vault binding does not match database target|secrets that do not match stored target references/
    );
  }finally{
    if(previousNodeEnv==null) delete process.env.NODE_ENV; else process.env.NODE_ENV=previousNodeEnv;
    if(previousVault==null) delete process.env.HYPERWATCH_COLLECTOR_VAULT_DIR; else process.env.HYPERWATCH_COLLECTOR_VAULT_DIR=previousVault;
  }
});

for (const withBom of [false,true]) test(`schema 9 format 2 records bridge-role authorization state as evidence-only recovery metadata${withBom?' with Windows UTF-8 BOM':''}`,async()=>{
  const dataDir=await temp('hyperwatch-auth-recovery-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  const statePath=path.join(await temp('hyperwatch-auth-state-'),'access-groups.json');
  const backupRoot=await temp('hyperwatch-auth-backups-');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,
    "$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n$env:HYPERWATCH_GROUP_SOURCE='bridge-role'\n",
    'utf8'
  );
  await writeFile(statePath,(withBom?'\uFEFF':'')+JSON.stringify({
    formatVersion:1,
    createdAt:'2026-10-07T00:00:00.000Z',
    groups:[
      {role:'Admin',name:'HyperWatch Administrators',sid:'S-1-5-21-1-2-3-1001'},
      {role:'Operator',name:'HyperWatch Operators',sid:'S-1-5-21-1-2-3-1002'},
      {role:'Reader',name:'HyperWatch Readers',sid:'S-1-5-21-1-2-3-1003'}
    ],
    removedRoles:[],
    bootstrapPrincipal:{account:'CONTOSO\\admin',sid:'S-1-5-21-1-2-3-1100'}
  },null,2),'utf8');
  const previous=process.env.HYPERWATCH_ACCESS_GROUP_STATE_PATH;
  try{
    process.env.HYPERWATCH_ACCESS_GROUP_STATE_PATH=statePath;
    prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
    const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',backupRoot});
    assert.equal(backup.manifest.formatVersion,2);
    assert.equal(backup.manifest.authorizationRecovery.name,'authorization-recovery.json');
    assert.equal(backup.manifest.authorizationRecovery.restorePolicy,'evidence-only-host-bootstrap');
    assert.ok(backup.manifest.requiredExternalMaterial.some(item=>item.includes('local HyperWatch role groups')));
    const evidence=path.join(backup.backupDir,'authorization-recovery.json');
    await writeFile(evidence,(await readFile(evidence,'utf8'))+'\n ','utf8');
    assert.throws(()=>validateBackup(backup.backupDir),/authorization recovery hash does not match/);
  }finally{
    if(previous==null) delete process.env.HYPERWATCH_ACCESS_GROUP_STATE_PATH;
    else process.env.HYPERWATCH_ACCESS_GROUP_STATE_PATH=previous;
  }
});

test('schema 9 bridge-role backup refuses missing protected authorization ownership evidence without leaving a partial snapshot',async()=>{
  const dataDir=await temp('hyperwatch-missing-authorization-data-');
  const backupRoot=await temp('hyperwatch-missing-authorization-backups-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n$env:HYPERWATCH_GROUP_SOURCE='bridge-role'\n",'utf8');
  const previous=process.env.HYPERWATCH_ACCESS_GROUP_STATE_PATH;
  try{
    delete process.env.HYPERWATCH_ACCESS_GROUP_STATE_PATH;
    prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
    assert.throws(
      ()=>createBackup({dataDir,configPath,appVersion:'1.3.0',backupRoot}),
      /Bridge-role backup requires the protected HyperWatch access-group ownership ledger/
    );
    assert.deepEqual(await readdir(backupRoot),[]);
  }finally{
    if(previous==null) delete process.env.HYPERWATCH_ACCESS_GROUP_STATE_PATH;
    else process.env.HYPERWATCH_ACCESS_GROUP_STATE_PATH=previous;
  }
});

test('lifecycle CLI emits exactly one machine-readable JSON record',async()=>{
  const fixture=await makeLegacy06();
  const result=spawnSync(process.execPath,['scripts/hyperwatch-lifecycle.mjs','status'],{
    cwd:path.resolve('.'),
    env:{...process.env,HYPERWATCH_DATA_DIR:fixture.dataDir,HYPERWATCH_CONFIG_PATH:fixture.configPath},
    encoding:'utf8',
    timeout:5000
  });
  assert.equal(result.status,0);
  const lines=String(result.stdout || '').trim().split(/\r?\n/);
  assert.equal(lines.length,1);
  const parsed=JSON.parse(lines[0]);
  assert.equal(parsed.schema.current,6);
  assert.equal(parsed.database.ok,true);
});

test('lifecycle preparation rejects a broken database symlink without creating its target',{skip:process.platform==='win32'},async()=>{
  const dataDir=await temp('hyperwatch-broken-db-link-');
  const outside=await temp('hyperwatch-broken-db-target-parent-');
  const externalTarget=path.join(outside,'created-through-link.db');
  const databaseLink=path.join(dataDir,'hyperwatch.db');
  await symlink(externalTarget,databaseLink,'file');
  assert.throws(
    ()=>prepareLifecycle({dataDir,configPath:path.join(dataDir,'config','hyperwatch.env.ps1'),appVersion:'1.3.0'}),
    /cannot traverse a symbolic link or junction|single-link regular non-redirected file/
  );
  assert.equal(fs.existsSync(externalTarget),false);
});


test('Windows lifecycle state accepts normal canonical path aliases',{skip:process.platform!=='win32'},async()=>{
  const dataDir=await temp('hyperwatch-windows-canonical-state-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  const prepared=prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  assert.equal(prepared.schema.current,9);
  assert.equal(fs.existsSync(path.join(dataDir,'lifecycle-state.json')),true);
});


test('lifecycle preparation rejects a redirected data directory before mutation',async()=>{
  const parent=await temp('hyperwatch-data-link-parent-');
  const redirected=await temp('hyperwatch-data-link-target-');
  const dataDir=path.join(parent,'linked-data');
  await symlink(redirected,dataDir,process.platform==='win32'?'junction':'dir');
  assert.throws(
    ()=>prepareLifecycle({dataDir,configPath:path.join(dataDir,'config','hyperwatch.env.ps1'),appVersion:'1.3.0'}),
    /cannot traverse a symbolic link or junction|cannot traverse a redirected filesystem path/
  );
  assert.deepEqual(await readdir(redirected),[]);
});


test('lifecycle status rejects a redirected data directory before reading state',async()=>{
  const parent=await temp('hyperwatch-status-link-parent-');
  const redirected=await temp('hyperwatch-status-link-target-');
  const dataDir=path.join(parent,'linked-data');
  await symlink(redirected,dataDir,process.platform==='win32'?'junction':'dir');
  assert.throws(
    ()=>lifecycleStatus(dataDir),
    /cannot traverse a symbolic link or junction|cannot traverse a redirected filesystem path/
  );
  const result=spawnSync(process.execPath,['scripts/hyperwatch-lifecycle.mjs','status'],{
    cwd:process.cwd(),
    env:{...process.env,HYPERWATCH_DATA_DIR:dataDir},
    encoding:'utf8',
    timeout:5000
  });
  assert.equal(result.status,1);
  assert.match(String(result.stderr || result.stdout),/cannot traverse a symbolic link or junction|cannot traverse a redirected filesystem path/);
});


test('lifecycle rejects hard-linked managed database and state files',async()=>{
  const dbDir=await temp('hyperwatch-hardlink-db-');
  const externalDb=path.join(await temp('hyperwatch-hardlink-db-source-'),'outside.db');
  await writeFile(externalDb,'not-a-database','utf8');
  await link(externalDb,path.join(dbDir,'hyperwatch.db'));
  assert.throws(
    ()=>prepareLifecycle({dataDir:dbDir,configPath:path.join(dbDir,'config','hyperwatch.env.ps1'),appVersion:'1.3.0'}),
    /single-link regular non-redirected file/
  );

  const stateDir=await temp('hyperwatch-hardlink-state-');
  const externalState=path.join(await temp('hyperwatch-hardlink-state-source-'),'state.json');
  await writeFile(externalState,'{}','utf8');
  await link(externalState,path.join(stateDir,'lifecycle-state.json'));
  assert.throws(
    ()=>lifecycleStatus(stateDir),
    /single-link regular non-redirected file/
  );
});


test('clean lifecycle initializes explicit schema version 9',async()=>{
  const dataDir=await temp('hyperwatch-clean-');
  const result=prepareLifecycle({dataDir,configPath:path.join(dataDir,'config','hyperwatch.env.ps1'),appVersion:'1.3.0'});
  assert.equal(result.cleanInstall,true);
  assert.equal(result.migrated,false);
  assert.equal(result.schema.current,CURRENT_SCHEMA_VERSION);
  const db=open(dataDir);
  try {
    assert.equal(readSchemaStatus(db).current,CURRENT_SCHEMA_VERSION);
    const migration=db.prepare('SELECT version,app_version FROM schema_migrations WHERE version=?').get(CURRENT_SCHEMA_VERSION);
    assert.equal(migration.version,CURRENT_SCHEMA_VERSION);
    assert.equal(migration.app_version,'1.3.0');
    const columns=new Set(db.prepare('PRAGMA table_info(clusters)').all().map(row=>row.name));
    assert.ok(columns.has('target_type'));
    assert.ok(columns.has('stable_identity'));
    assert.ok(columns.has('authentication_mode'));
    assert.ok(columns.has('credential_username'));
    assert.ok(columns.has('credential_secret_ref'));
    const insert=db.prepare('INSERT INTO clusters(id,name,endpoint,poll_interval_seconds,enabled,created_at,collection_profile_id,target_type,stable_identity,consecutive_failures) VALUES(?,?,?,?,?,?,?,?,?,?)');
    insert.run('standalone-a','Standalone A','hv-standalone-a.contoso.local',60,1,'2026-10-02T00:00:00.000Z','primary','standalone','host-guid-a',0);
    assert.deepEqual(
      {...db.prepare("SELECT target_type,authentication_mode,credential_username,credential_secret_ref FROM clusters WHERE id='standalone-a'").get()},
      {target_type:'standalone',authentication_mode:'integrated',credential_username:null,credential_secret_ref:null}
    );
    assert.throws(()=>insert.run('invalid-a','Invalid','invalid.contoso.local',60,1,'2026-10-02T00:00:01.000Z','primary','not-a-target','bad',0),/CHECK constraint failed/);
    assert.throws(
      ()=>db.prepare("UPDATE clusters SET authentication_mode='invalid' WHERE id='standalone-a'").run(),
      /CHECK constraint failed/
    );
  } finally { db.close(); }
});

test('clean schema 9 enforces target and authentication constraints plus endpoint uniqueness',async()=>{
  const dataDir=await temp('hyperwatch-endpoint-uniqueness-');
  prepareLifecycle({dataDir,configPath:path.join(dataDir,'missing.ps1'),appVersion:'1.3.0'});
  const db=open(dataDir);
  try {
    const insert=db.prepare('INSERT INTO clusters(id,name,endpoint,poll_interval_seconds,enabled,created_at,collection_profile_id,consecutive_failures) VALUES(?,?,?,?,?,?,?,?)');
    insert.run('endpoint-a','A','HV-01.CONTOSO.LOCAL',60,1,'2026-09-27T00:00:00.000Z','primary',0);
    assert.throws(
      ()=>insert.run('endpoint-b','B','hv-01.contoso.local',60,1,'2026-09-27T00:00:01.000Z','primary',0),
      /UNIQUE constraint failed/
    );
  } finally { db.close(); }
});

test('normal 0.7 runtime startup refuses schema 6 without lifecycle mutation',async()=>{
  const fixture=await makeLegacy06();
  const databasePath=path.join(fixture.dataDir,'hyperwatch.db');
  const before=sha(databasePath);
  const result=spawnSync(process.execPath,['src/bootstrap.mjs'],{
    cwd:path.resolve('.'),
    env:{
      ...process.env,
      HYPERWATCH_DATA_DIR:fixture.dataDir,
      HYPERWATCH_CONFIG_PATH:fixture.configPath,
      NODE_ENV:'test',
      HYPERWATCH_AUTH_MODE:'disabled',
      HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true'
    },
    encoding:'utf8',
    timeout:5000
  });
  assert.equal(result.status,1);
  assert.match(String(result.stderr || '')+String(result.stdout || ''),/schema 6 requires lifecycle preparation before runtime startup/);
  assert.equal(sha(databasePath),before);
  const db=open(fixture.dataDir);
  try {
    const status=readSchemaStatus(db);
    assert.equal(status.current,6);
    assert.equal(status.rawVersion,0);
  } finally { db.close(); }
});

test('Step 1 schema 7 is backed up and migrated to schema 9 without losing cluster state',async()=>{
  const dataDir=await temp('hyperwatch-schema7-v13-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const prior=open(dataDir);
  try {
    prior.exec("DROP INDEX IF EXISTS ux_clusters_credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_username; ALTER TABLE clusters DROP COLUMN authentication_mode; DROP INDEX IF EXISTS ux_clusters_stable_identity_ci; ALTER TABLE clusters DROP COLUMN stable_identity; ALTER TABLE clusters DROP COLUMN target_type; DELETE FROM schema_migrations WHERE version=9; PRAGMA user_version=7;");
    prior.prepare('INSERT OR REPLACE INTO schema_migrations(version,applied_at,app_version,description) VALUES(?,?,?,?)')
      .run(7,'2026-10-02T00:00:00.000Z','1.1.0','Step 1 schema fixture');
    prior.prepare('INSERT INTO clusters(id,name,endpoint,poll_interval_seconds,enabled,created_at,collection_profile_id,consecutive_failures) VALUES(?,?,?,?,?,?,?,?)')
      .run('step1-cluster','Step 1 Cluster','step1-cluster.contoso.local',60,1,'2026-10-02T00:00:00.000Z','primary',0);
    prior.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)')
      .run('step1-cluster','2026-10-02T00:01:00.000Z',JSON.stringify({clusterId:'step1-cluster',clusterName:'Step 1 Cluster',health:{score:100}}));
  } finally { prior.close(); }

  const result=prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  assert.equal(result.migrated,true);
  assert.equal(result.schema.current,CURRENT_SCHEMA_VERSION);
  assert.ok(result.backup);
  const backup=validateBackup(result.backup);
  assert.equal(backup.schema.current,7);
  assert.equal(backup.manifest.appVersion,'1.1.0');

  const migrated=open(dataDir);
  try {
    const row=migrated.prepare("SELECT id,name,endpoint,target_type,stable_identity,authentication_mode,credential_username,credential_secret_ref FROM clusters WHERE id='step1-cluster'").get();
    assert.deepEqual({...row},{
      id:'step1-cluster',name:'Step 1 Cluster',endpoint:'step1-cluster.contoso.local',target_type:'cluster',stable_identity:null,
      authentication_mode:'integrated',credential_username:null,credential_secret_ref:null
    });
    assert.equal(migrated.prepare("SELECT COUNT(*) AS count FROM snapshots WHERE cluster_id='step1-cluster'").get().count,1);
    assert.equal(migrated.prepare('PRAGMA user_version').get().user_version,CURRENT_SCHEMA_VERSION);
  } finally { migrated.close(); }
});

test('0.6 database is backed up and validated before deterministic schema migration',async()=>{
  const fixture=await makeLegacy06();
  const result=prepareLifecycle({...fixture,appVersion:'1.3.0'});
  assert.equal(result.migrated,true);
  assert.equal(result.schema.current,CURRENT_SCHEMA_VERSION);
  assert.ok(result.backup);
  const backup=validateBackup(result.backup);
  assert.equal(backup.ok,true);
  assert.equal(backup.manifest.schemaVersion,6);
  assert.equal(backup.manifest.appVersion,'0.6.0');
  assert.equal(backup.completeForRestore,false);
  assert.equal(backup.sameHostRollbackReady,true);
  assert.ok(backup.manifest.requiredExternalMaterial.some(item=>item.includes('service identity')));
  assert.ok(backup.manifest.requiredExternalMaterial.some(item=>item.includes('IIS HTTPS')));

  const db=open(fixture.dataDir);
  try {
    assert.equal(readSchemaStatus(db).current,CURRENT_SCHEMA_VERSION);
    assert.deepEqual(JSON.parse(db.prepare("SELECT value_json FROM settings WHERE key='fixture'").get().value_json),{preserved:true});
    assert.equal(db.prepare("SELECT COUNT(*) AS count FROM clusters WHERE id='legacy-cluster'").get().count,1);
  } finally { db.close(); }
  const state=lifecycleStatus(fixture.dataDir);
  assert.equal(state.lifecycle.lastMigration.status,'succeeded');
  assert.equal(state.lifecycle.lastMigration.from,6);
  assert.equal(state.lifecycle.lastMigration.to,CURRENT_SCHEMA_VERSION);
  assert.equal(state.lifecycle.lastMigration.backupPath,result.backup);
});


test('0.6 migration is blocked before mutation when rollback material is incomplete',async()=>{
  const fixture=await makeLegacy06({withSecret:false,withConfig:false});
  const before=sha(path.join(fixture.dataDir,'hyperwatch.db'));
  assert.throws(
    ()=>prepareLifecycle({...fixture,appVersion:'1.3.0'}),
    /not sufficient for same-host rollback/
  );
  const after=open(fixture.dataDir);
  try {
    const status=readSchemaStatus(after);
    assert.equal(status.current,6);
    assert.equal(status.rawVersion,0);
    assert.equal(after.prepare("SELECT COUNT(*) AS count FROM clusters WHERE id='legacy-cluster'").get().count,1);
    assert.deepEqual(JSON.parse(after.prepare("SELECT value_json FROM settings WHERE key='fixture'").get().value_json),{preserved:true});
  } finally { after.close(); }
  assert.equal(sha(path.join(fixture.dataDir,'hyperwatch.db')),before);
});

test('incomplete 0.6 schema is rejected before migration mutation',async()=>{
  for (const missingTable of ['notification_state','suppressed_notifications']) {
    const fixture=await makeLegacy06();
    const db=open(fixture.dataDir);
    try { db.exec(`DROP TABLE ${missingTable};`); } finally { db.close(); }
    const before=sha(path.join(fixture.dataDir,'hyperwatch.db'));

    assert.throws(
      ()=>prepareLifecycle({...fixture,appVersion:'1.3.0'}),
      /not a supported upgrade source/
    );

    const after=open(fixture.dataDir);
    try {
      const status=readSchemaStatus(after);
      assert.equal(status.rawVersion,0);
      assert.equal(status.current,0);
      assert.equal(after.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type='table' AND name='schema_migrations'").get().count,0);
    } finally { after.close(); }
    assert.equal(sha(path.join(fixture.dataDir,'hyperwatch.db')),before);
  }
});

test('legacy 0.6 schema missing required suppressed-notification columns is rejected',async()=>{
  const fixture=await makeLegacy06();
  const db=open(fixture.dataDir);
  try { db.exec('ALTER TABLE suppressed_notifications DROP COLUMN release_action;'); } finally { db.close(); }
  const before=sha(path.join(fixture.dataDir,'hyperwatch.db'));

  assert.throws(
    ()=>prepareLifecycle({...fixture,appVersion:'1.3.0'}),
    /not a supported upgrade source/
  );

  const after=open(fixture.dataDir);
  try {
    const status=readSchemaStatus(after);
    assert.equal(status.rawVersion,0);
    assert.equal(status.current,0);
    assert.equal(after.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type='table' AND name='schema_migrations'").get().count,0);
  } finally { after.close(); }
  assert.equal(sha(path.join(fixture.dataDir,'hyperwatch.db')),before);
});

test('unsupported unversioned database fails without opportunistic mutation',async()=>{
  const dataDir=await temp('hyperwatch-unsupported-');
  const db=open(dataDir);
  try {
    db.exec('CREATE TABLE mystery(id INTEGER PRIMARY KEY); INSERT INTO mystery(id) VALUES(1);');
  } finally { db.close(); }
  assert.throws(
    ()=>prepareLifecycle({dataDir,configPath:path.join(dataDir,'missing.ps1'),appVersion:'1.3.0'}),
    /not a supported upgrade source/
  );
  const after=open(dataDir);
  try {
    assert.equal(readSchemaStatus(after).rawVersion,0);
    assert.equal(after.prepare("SELECT COUNT(*) AS count FROM mystery").get().count,1);
    assert.equal(after.prepare("SELECT COUNT(*) AS count FROM sqlite_master WHERE type='table' AND name='schema_migrations'").get().count,0);
  } finally { after.close(); }
});

test('newer schema is rejected without downgrade or erase',async()=>{
  const dataDir=await temp('hyperwatch-newer-');
  prepareLifecycle({dataDir,configPath:path.join(dataDir,'missing.ps1'),appVersion:'1.3.0'});
  const db=open(dataDir);
  try { db.exec(`PRAGMA user_version=${CURRENT_SCHEMA_VERSION+1};`); } finally { db.close(); }
  assert.throws(
    ()=>prepareLifecycle({dataDir,configPath:path.join(dataDir,'missing.ps1'),appVersion:'1.3.0'}),
    /newer than this application supports/
  );
  const after=open(dataDir);
  try { assert.equal(readSchemaStatus(after).rawVersion,CURRENT_SCHEMA_VERSION+1); } finally { after.close(); }
});

test('backup declares recovery completeness and never hides required host material',async()=>{
  const dataDir=await temp('hyperwatch-incomplete-');
  prepareLifecycle({dataDir,configPath:path.join(dataDir,'missing.ps1'),appVersion:'1.3.0'});
  const backup=createBackup({dataDir,configPath:path.join(dataDir,'missing.ps1'),appVersion:'1.3.0',reason:'test-incomplete'});
  const checked=validateBackup(backup.backupDir);
  assert.equal(checked.ok,true);
  assert.equal(checked.completeForRestore,false);
  assert.ok(checked.manifest.requiredExternalMaterial.includes('host configuration / bootstrap environment'));
  assert.equal(checked.sameHostRollbackReady,false);
  assert.match(checked.warning,/missing application secret\/config material/);
});

test('external encryption key counts as captured only when config contains the exact active literal',async()=>{
  const dataDir=await temp('hyperwatch-external-key-match-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});

  const previousData=process.env.HYPERWATCH_DATA_DIR;
  const previousSecret=process.env.HYPERWATCH_SECRET_KEY;
  process.env.HYPERWATCH_DATA_DIR=dataDir;
  process.env.HYPERWATCH_SECRET_KEY="active-external-key-with-'quote";
  try {
    const secrets=await import(`../src/secrets.mjs?external-match=${crypto.randomUUID()}`);
    const token=secrets.protect('exact-key-secret');
    const db=open(dataDir);
    try {
      db.prepare('INSERT OR REPLACE INTO settings(key,value_json) VALUES(?,?)')
        .run('smtp',JSON.stringify({enabled:true,passwordEnc:token}));
    } finally { db.close(); }

    await writeFile(configPath,"$env:HYPERWATCH_SECRET_KEY = 'different-key'\n",'utf8');
    const mismatched=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'mismatched-external-key'});
    assert.equal(mismatched.manifest.sameHostRollbackReady,false);
    assert.ok(mismatched.manifest.requiredExternalMaterial.includes('HYPERWATCH_SECRET_KEY value from the host environment/configuration'));

    await writeFile(configPath,"$env:HYPERWATCH_SECRET_KEY = 'active-external-key-with-''quote'\n",'utf8');
    const matched=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'matched-external-key'});
    assert.equal(matched.manifest.sameHostRollbackReady,true);
    assert.equal(matched.manifest.secretMaterial,'included-config-key');
    assert.equal(matched.manifest.requiredExternalMaterial.includes('HYPERWATCH_SECRET_KEY value from the host environment/configuration'),false);
  } finally {
    if (previousData == null) delete process.env.HYPERWATCH_DATA_DIR; else process.env.HYPERWATCH_DATA_DIR=previousData;
    if (previousSecret == null) delete process.env.HYPERWATCH_SECRET_KEY; else process.env.HYPERWATCH_SECRET_KEY=previousSecret;
  }
});

test('stale local key cannot make an uncaptured active external key look rollback-ready',async()=>{
  const dataDir=await temp('hyperwatch-stale-local-key-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  await writeFile(path.join(dataDir,'.secret-key'),crypto.randomBytes(32));

  const previousData=process.env.HYPERWATCH_DATA_DIR;
  const previousSecret=process.env.HYPERWATCH_SECRET_KEY;
  process.env.HYPERWATCH_DATA_DIR=dataDir;
  process.env.HYPERWATCH_SECRET_KEY='active-external-key-not-captured-in-config';
  try {
    const secrets=await import(`../src/secrets.mjs?external-active=${crypto.randomUUID()}`);
    const token=secrets.protect('external-key-secret');
    const db=open(dataDir);
    try {
      db.prepare('INSERT OR REPLACE INTO settings(key,value_json) VALUES(?,?)')
        .run('smtp',JSON.stringify({enabled:true,passwordEnc:token}));
    } finally { db.close(); }

    const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'active-external-key'});
    assert.equal(backup.manifest.sameHostRollbackReady,false);
    assert.equal(backup.manifest.secretMaterial,'external-environment-key');
    assert.equal(Object.hasOwn(backup.manifest.files,'secretKey'),false);
    assert.ok(backup.manifest.requiredExternalMaterial.includes('HYPERWATCH_SECRET_KEY value from the host environment/configuration'));
  } finally {
    if (previousData == null) delete process.env.HYPERWATCH_DATA_DIR; else process.env.HYPERWATCH_DATA_DIR=previousData;
    if (previousSecret == null) delete process.env.HYPERWATCH_SECRET_KEY; else process.env.HYPERWATCH_SECRET_KEY=previousSecret;
  }
});

test('commented secret-key examples never count as captured recovery material',async()=>{
  const dataDir=await temp('hyperwatch-external-secret-comment-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"# $env:HYPERWATCH_SECRET_KEY = 'example-only'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const db=open(dataDir);
  try {
    db.prepare('INSERT INTO settings(key,value_json) VALUES(?,?)')
      .run('smtp',JSON.stringify({enabled:true,passwordEnc:'synthetic-encrypted-secret-marker'}));
  } finally { db.close(); }

  const previous=process.env.HYPERWATCH_SECRET_KEY;
  process.env.HYPERWATCH_SECRET_KEY='externally-provided-secret-that-is-not-in-the-config';
  try {
    const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'commented-secret-test'});
    assert.equal(backup.manifest.sameHostRollbackReady,false);
    assert.ok(backup.manifest.requiredExternalMaterial.includes('HYPERWATCH_SECRET_KEY value from the host environment/configuration'));
  } finally {
    if (previous == null) delete process.env.HYPERWATCH_SECRET_KEY;
    else process.env.HYPERWATCH_SECRET_KEY=previous;
  }
});

test('backup validation rejects executable PowerShell config even when manifest hashes match',async()=>{
  const dataDir=await temp('hyperwatch-backup-config-code-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE = 'windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'config-code-proof'});

  const backedConfig=path.join(backup.backupDir,'hyperwatch.env.ps1');
  const malicious="$env:HYPERWATCH_AUTH_MODE = 'windows-proxy'\nWrite-Output 'owned'\n";
  await writeFile(backedConfig,malicious,'utf8');
  const manifestPath=path.join(backup.backupDir,'manifest.json');
  const manifest=JSON.parse(await readFile(manifestPath,'utf8'));
  manifest.files.config.sha256=crypto.createHash('sha256').update(await readFile(backedConfig)).digest('hex');
  await writeFile(manifestPath,JSON.stringify(manifest,null,2),'utf8');

  assert.throws(
    ()=>validateBackup(backup.backupDir),
    /not a safe literal environment assignment/
  );
});


test('backup supports an explicit trusted root outside the runtime data tree',async()=>{
  const dataDir=await temp('hyperwatch-backup-explicit-data-');
  const backupRoot=await temp('hyperwatch-backup-explicit-root-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE = 'windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});

  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'explicit-root',backupRoot});
  assert.equal(path.dirname(backup.backupDir),path.resolve(backupRoot));
  assert.equal(path.resolve(backup.backupDir).startsWith(path.resolve(path.join(dataDir,'backups'))+path.sep),false);
  assert.equal(backup.validation.ok,true);

  const cliRoot=await temp('hyperwatch-backup-cli-root-');
  const result=spawnSync(process.execPath,['scripts/hyperwatch-lifecycle.mjs','backup','explicit-cli','1.3.0',cliRoot],{
    cwd:path.resolve('.'),
    env:{...process.env,HYPERWATCH_DATA_DIR:dataDir,HYPERWATCH_CONFIG_PATH:configPath},
    encoding:'utf8',
    timeout:5000
  });
  assert.equal(result.status,0,String(result.stderr || result.stdout));
  const parsed=JSON.parse(String(result.stdout || '{}'));
  assert.equal(path.dirname(parsed.backupDir),path.resolve(cliRoot));
  assert.equal(parsed.validation.ok,true);
});


test('backup refuses a redirected backups directory before writing recovery material',async()=>{
  const dataDir=await temp('hyperwatch-backup-link-root-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');

  const redirected=await temp('hyperwatch-backup-link-target-');
  const backupRoot=path.join(dataDir,'backups');
  await symlink(redirected,backupRoot,process.platform==='win32'?'junction':'dir');

  assert.throws(
    ()=>createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'redirected-backup-root'}),
    /cannot traverse a symbolic link or junction|cannot traverse a redirected filesystem path/
  );
  assert.deepEqual(await readdir(redirected),[]);
});


test('failed backup validation removes the incomplete recovery artifact',async()=>{
  const dataDir=await temp('hyperwatch-backup-cleanup-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE = 'windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});

  const backupRoot=path.join(dataDir,'backups');
  let before=[];
  try { before=await readdir(backupRoot); } catch {}
  const previous=process.env.HYPERWATCH_TEST_CORRUPT_BACKUP_BEFORE_VALIDATE;
  const previousNodeEnv=process.env.NODE_ENV;
  const previousInstallTest=process.env.HYPERWATCH_INSTALL_TEST_MODE;
  process.env.HYPERWATCH_TEST_CORRUPT_BACKUP_BEFORE_VALIDATE='true';
  process.env.HYPERWATCH_INSTALL_TEST_MODE='true';
  process.env.NODE_ENV='test';
  try {
    assert.throws(
      ()=>createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'injected-corruption'}),
      /hash does not match/
    );
  } finally {
    if (previous == null) delete process.env.HYPERWATCH_TEST_CORRUPT_BACKUP_BEFORE_VALIDATE;
    else process.env.HYPERWATCH_TEST_CORRUPT_BACKUP_BEFORE_VALIDATE=previous;
    if (previousNodeEnv == null) delete process.env.NODE_ENV;
    else process.env.NODE_ENV=previousNodeEnv;
    if (previousInstallTest == null) delete process.env.HYPERWATCH_INSTALL_TEST_MODE;
    else process.env.HYPERWATCH_INSTALL_TEST_MODE=previousInstallTest;
  }
  let after=[];
  try { after=await readdir(backupRoot); } catch {}
  assert.deepEqual(new Set(after),new Set(before));
});

test('lifecycle CLI exposes top-level same-host rollback readiness for restore wrappers',async()=>{
  const dataDir=await temp('hyperwatch-lifecycle-cli-ready-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE = 'windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'cli-contract'});
  assert.equal(backup.manifest.sameHostRollbackReady,true);

  const result=spawnSync(process.execPath,['scripts/hyperwatch-lifecycle.mjs','validate-backup',backup.backupDir],{
    cwd:path.resolve('.'),
    env:{...process.env,HYPERWATCH_DATA_DIR:dataDir,HYPERWATCH_CONFIG_PATH:configPath},
    encoding:'utf8',
    timeout:5000
  });
  assert.equal(result.status,0,String(result.stderr || result.stdout));
  const parsed=JSON.parse(String(result.stdout || '{}'));
  assert.equal(parsed.ok,true);
  assert.equal(parsed.sameHostRollbackReady,true);
  assert.equal(parsed.manifest.sameHostRollbackReady,true);
});

test('backup validation cryptographically rejects a captured but wrong external encryption key',async()=>{
  const dataDir=await temp('hyperwatch-backup-wrong-key-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  const previousData=process.env.HYPERWATCH_DATA_DIR;
  const previousSecret=process.env.HYPERWATCH_SECRET_KEY;
  process.env.HYPERWATCH_DATA_DIR=dataDir;
  process.env.HYPERWATCH_SECRET_KEY='correct-backup-key';
  try {
    prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
    const secrets=await import(`../src/secrets.mjs?backup-key-proof=${crypto.randomUUID()}`);
    const token=secrets.protect('proof-secret');
    const db=open(dataDir);
    try {
      db.prepare('INSERT OR REPLACE INTO settings(key,value_json) VALUES(?,?)')
        .run('smtp',JSON.stringify({enabled:true,passwordEnc:token}));
    } finally { db.close(); }
    await writeFile(configPath,"$env:HYPERWATCH_SECRET_KEY = 'correct-backup-key'\n",'utf8');
    const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'key-proof'});
    assert.equal(backup.manifest.sameHostRollbackReady,true);

    const backedConfig=path.join(backup.backupDir,'hyperwatch.env.ps1');
    await writeFile(backedConfig,"$env:HYPERWATCH_SECRET_KEY = 'wrong-backup-key'\n",'utf8');
    const manifestPath=path.join(backup.backupDir,'manifest.json');
    const manifest=JSON.parse(await readFile(manifestPath,'utf8'));
    manifest.files.config.sha256=sha(backedConfig);
    await writeFile(manifestPath,JSON.stringify(manifest,null,2),'utf8');
    assert.throws(()=>validateBackup(backup.backupDir),/recovery-readiness claim does not match/);
  } finally {
    if (previousData == null) delete process.env.HYPERWATCH_DATA_DIR; else process.env.HYPERWATCH_DATA_DIR=previousData;
    if (previousSecret == null) delete process.env.HYPERWATCH_SECRET_KEY; else process.env.HYPERWATCH_SECRET_KEY=previousSecret;
  }
});

test('backup validation rejects forged recovery-readiness and encrypted-secret claims',async()=>{
  const dataDir=await temp('hyperwatch-backup-manifest-truth-');
  const configPath=path.join(dataDir,'missing-config.ps1');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'manifest-truth'});
  assert.equal(backup.manifest.sameHostRollbackReady,false);

  const manifestPath=path.join(backup.backupDir,'manifest.json');
  const forged=JSON.parse(await readFile(manifestPath,'utf8'));
  forged.sameHostRollbackReady=true;
  forged.applicationStateComplete=true;
  await writeFile(manifestPath,JSON.stringify(forged,null,2),'utf8');
  assert.throws(()=>validateBackup(backup.backupDir),/recovery-readiness claim does not match/);

  forged.sameHostRollbackReady=false;
  forged.applicationStateComplete=false;
  forged.encryptedSecretsPresent=true;
  await writeFile(manifestPath,JSON.stringify(forged,null,2),'utf8');
  assert.throws(()=>validateBackup(backup.backupDir),/encrypted-secret state does not match/);
});

test('backup validation rejects hard-linked restore payloads',async()=>{
  const dataDir=await temp('hyperwatch-backup-hardlink-payload-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'hardlink-payload'});
  const alternate=path.join(await temp('hyperwatch-backup-hardlink-alias-'),'database-alias.db');
  await link(path.join(backup.backupDir,'hyperwatch.db'),alternate);

  assert.throws(
    ()=>validateBackup(backup.backupDir),
    // The bounded tree walk now refuses the extra link before the payload check.
    /Backup entry must be a single-link regular file: hyperwatch\.db|database payload must be a single-link regular non-redirected file/
  );
});


test('backup validation rejects redirected backup source paths',async()=>{
  const dataDir=await temp('hyperwatch-backup-redirected-source-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'redirected-source'});
  const aliasRoot=await temp('hyperwatch-backup-redirected-alias-');
  const alias=path.join(aliasRoot,'backup-alias');
  await symlink(backup.backupDir,alias,process.platform==='win32'?'junction':'dir');

  assert.throws(
    ()=>validateBackup(alias),
    /cannot traverse a symbolic link or junction/
  );
});


test('backup validation is bound to the exact payload filenames restore will apply',async()=>{
  const dataDir=await temp('hyperwatch-backup-payload-binding-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'payload-binding'});
  const manifestPath=path.join(backup.backupDir,'manifest.json');
  const manifest=JSON.parse(await readFile(manifestPath,'utf8'));

  await copyFile(path.join(backup.backupDir,'hyperwatch.db'),path.join(backup.backupDir,'validated-other.db'));
  manifest.files.database={name:'validated-other.db',sha256:sha(path.join(backup.backupDir,'validated-other.db'))};
  await writeFile(manifestPath,JSON.stringify(manifest,null,2),'utf8');
  assert.throws(()=>validateBackup(backup.backupDir),/database payload name must be hyperwatch\.db/);
});

test('backup validation rejects undeclared optional payloads that restore could otherwise apply',async()=>{
  const dataDir=await temp('hyperwatch-backup-undeclared-payload-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'undeclared-payload'});
  const manifestPath=path.join(backup.backupDir,'manifest.json');
  const original=JSON.parse(await readFile(manifestPath,'utf8'));

  const withoutConfig=structuredClone(original);
  delete withoutConfig.files.config;
  await writeFile(manifestPath,JSON.stringify(withoutConfig,null,2),'utf8');
  assert.throws(()=>validateBackup(backup.backupDir),/config payload exists but is not declared/);

  await writeFile(manifestPath,JSON.stringify(original,null,2),'utf8');
  if (original.files.secretKey) {
    delete original.files.secretKey;
    await writeFile(manifestPath,JSON.stringify(original,null,2),'utf8');
  }
  await writeFile(path.join(backup.backupDir,'.secret-key'),Buffer.alloc(32,7));
  assert.throws(()=>validateBackup(backup.backupDir),/secretKey payload exists but is not declared/);
});

test('backup validation bounds imported artifacts before parsing while ordinary backups remain valid',async()=>{
  const dataDir=await temp('hyperwatch-backup-resource-limits-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.9'});
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.9',reason:'resource-limits'});
  const manifestPath=path.join(backup.backupDir,'manifest.json');
  const configBackupPath=path.join(backup.backupDir,'hyperwatch.env.ps1');
  const originalManifest=await readFile(manifestPath);
  const originalConfig=await readFile(configBackupPath);

  await writeFile(manifestPath,Buffer.alloc(BACKUP_RESOURCE_LIMITS.manifestBytes+1,0x20));
  assert.throws(()=>validateBackup(backup.backupDir),/manifest payload exceeds/);
  await writeFile(manifestPath,originalManifest);

  await writeFile(configBackupPath,Buffer.alloc(BACKUP_RESOURCE_LIMITS.configBytes+1,0x20));
  assert.throws(()=>validateBackup(backup.backupDir),/config payload exceeds/);
  await writeFile(configBackupPath,originalConfig);

  const vaultSecrets=path.join(backup.backupDir,'collector-vault','secrets');
  await mkdir(vaultSecrets,{recursive:true});
  await writeFile(path.join(vaultSecrets,`${crypto.randomUUID()}.json`),Buffer.alloc(BACKUP_RESOURCE_LIMITS.vaultRecordBytes+1,0x20));
  assert.throws(()=>validateBackup(backup.backupDir),/Collector vault secret payload exceeds/);
  await rm(path.join(backup.backupDir,'collector-vault'),{recursive:true,force:true});

  assert.equal(validateBackup(backup.backupDir).ok,true,'a repository-native backup within every budget remains valid');
});

test('restore keeps genuine history and drops only samples the dashboard cannot trust',async()=>{
  const dataDir=await temp('hyperwatch-backup-snapshots-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.9'});
  const id='snapshots',minutesAgo=value=>new Date(Date.now()-value*60000).toISOString();
  const cluster=mockSnapshot({id,name:'Snapshots',endpoint:'snapshots.example'});
  const evaluated=evaluateStandalone({targetId:id,targetName:'Snapshots',vms:[],nodes:[{name:'HOST',state:'Up',cpuPercent:null}],
    signals:[{severity:'warning',category:'collection',resource:'HOST',title:'Host CPU telemetry unavailable',message:'fixture'}]});
  assert.equal(evaluated.health.score,null);
  const standalone={...cluster,targetType:'standalone',csvs:[],quorum:null,cau:null,capacity:null,placement:null,...evaluated};
  const markup='<img src=x>';
  const genuine=[cluster,standalone,{...cluster,clusterName:'Name before a rename',futureField:{any:['value']}}];
  const unusable=[
    '{invalid-json','[]','"text"',JSON.stringify('x').padEnd(MAX_SNAPSHOT_BYTES+1),
    {...cluster,health:{...cluster.health,score:'<style>body{display:none}</style>'}},
    {...cluster,vms:[{...cluster.vms[0],checkpointCount:markup}]},
    {...cluster,vms:[null]},{...cluster,nodes:{length:1}},{...cluster,alerts:'none'},{...cluster,targetType:markup},
    {...cluster,vmInventory:{...cluster.vmInventory,expectedCount:markup}},
    {...cluster,capacity:{...cluster.capacity,survivableNodeFailures:markup}},
    {...standalone,health:{...standalone.health,dimensions:{storage:{score:markup,max:25}}}}
  ];
  const source=open(dataDir);
  try{
    source.prepare('INSERT INTO clusters(id,name,endpoint,created_at,target_type) VALUES(?,?,?,?,?)')
      .run(id,'Snapshots','snapshots.example',minutesAgo(100),'standalone');
    const insert=source.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)');
    [...genuine,...unusable].forEach((value,index)=>insert.run(id,minutesAgo(90-index),typeof value==='string'?value:JSON.stringify(value)));
    insert.run(id,minutesAgo(-24*60),JSON.stringify(cluster));
    insert.run(id,'not a date',JSON.stringify(cluster));
  }finally{source.close();}

  // A damaged sample must never make a backup, or a recovery from it, impossible.
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.9',reason:'snapshots'});
  assert.equal(backup.validation.ok,true);
  const target=await temp('hyperwatch-restore-snapshots-');
  const previousAllow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
  let restored;
  try{
    restored=restoreBackup({backupDir:backup.backupDir,dataDir:target,configPath:path.join(target,'config','hyperwatch.env.ps1'),appVersion:'1.3.9',allowExternalBootstrap:true});
  }finally{
    if(previousAllow==null)delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousAllow;
  }
  assert.equal(restored.removedSnapshots,unusable.length+2);
  assert.equal(JSON.parse(await readFile(path.join(target,'lifecycle-state.json'),'utf8')).lastRestore.removedSnapshots,unusable.length+2);
  const database=open(target);
  try{
    assert.deepEqual(database.prepare('SELECT payload_json FROM snapshots ORDER BY id').all().map(row=>row.payload_json),genuine.map(value=>JSON.stringify(value)));
  }finally{database.close();}
});

test('backup resource policy covers database, file-count and aggregate limits at the shared validator',async()=>{
  const lifecycleSource=await readFile(new URL('../src/lifecycle.mjs',import.meta.url),'utf8');
  assert.match(lifecycleSource,/databaseBytes:1024\*1024\*1024\*1024/);
  assert.match(lifecycleSource,/fileCount:10000/);
  assert.match(lifecycleSource,/aggregateBytes:\(1024\+16\)\*1024\*1024\*1024/);
  assert.match(lifecycleSource,/fileCount>BACKUP_RESOURCE_LIMITS\.fileCount/);
  assert.match(lifecycleSource,/aggregateBytes>BACKUP_RESOURCE_LIMITS\.aggregateBytes/);
  assert.match(lifecycleSource,/fileHash\(databasePath,\{maxBytes:BACKUP_RESOURCE_LIMITS\.databaseBytes/);
});


test('backup validation rejects forged complete-host and omitted external recovery claims',async()=>{
  const dataDir=await temp('hyperwatch-forged-host-recovery-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'forged-host-recovery'});
  const manifestPath=path.join(backup.backupDir,'manifest.json');
  const original=JSON.parse(await readFile(manifestPath,'utf8'));

  const forgedComplete={...original,completeForRestore:true,requiredExternalMaterial:[]};
  await writeFile(manifestPath,JSON.stringify(forgedComplete,null,2),'utf8');
  assert.throws(
    ()=>validateBackup(backup.backupDir),
    /cannot claim complete host recovery|omits required external host\/bootstrap recovery material/
  );

  const omitted={...original,completeForRestore:false,requiredExternalMaterial:[]};
  await writeFile(manifestPath,JSON.stringify(omitted,null,2),'utf8');
  assert.throws(
    ()=>validateBackup(backup.backupDir),
    /omits required external host\/bootstrap recovery material/
  );
});

test('backup declares external Guacamole state when browser RDP recovery depends on it',async()=>{
  const dataDir=await temp('hyperwatch-guac-backup-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const db=open(dataDir);
  try {
    db.prepare('INSERT INTO settings(key,value_json) VALUES(?,?)')
      .run('remote-access-policy',JSON.stringify({enabled:true,provider:'guacamole',baseUrl:'https://guac.example.local'}));
  } finally { db.close(); }
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'guacamole-recovery'});
  assert.equal(backup.manifest.sameHostRollbackReady,true);
  assert.ok(backup.manifest.requiredExternalMaterial.some(item=>/Guacamole broker configuration/.test(item)));
  assert.ok(backup.manifest.requiredExternalMaterial.some(item=>/JSON authentication secret/.test(item)));
});

test('atomic lifecycle state persists through one transient Windows-style rename lock',async()=>{
  const dataDir=await temp('hyperwatch-lifecycle-transient-lock-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const statePath=path.join(dataDir,'lifecycle-state.json');
  const rename=fs.renameSync;
  let attempts=0;
  fs.renameSync=(from,to)=>{
    if(to===statePath && ++attempts===1){
      throw Object.assign(new Error('injected transient sharing violation'),{code:'EPERM'});
    }
    return rename(from,to);
  };
  let backup;
  try{backup=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'locked-rename-recovered'});}
  finally{fs.renameSync=rename;}
  assert.equal(attempts,2,'one transient file lock must cause one bounded retry');
  assert.equal(backup.validation.sameHostRollbackReady,true);
  assert.equal(JSON.parse(await readFile(statePath,'utf8')).lastBackup.reason,'locked-rename-recovered');
  assert.deepEqual((await readdir(dataDir)).filter(name=>/^lifecycle-state\.json\..+\.tmp$/.test(name)),[]);
});

test('a restore waits for a brief lock on each restored file, and a lasting one fails and rolls back',async()=>{
  for(const lasting of [false,true]){
    const dataDir=await temp('hyperwatch-restore-lock-'),configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
    await mkdir(path.dirname(configPath),{recursive:true});
    await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
    prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
    const {backupDir}=createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'restore-lock'});
    const database=path.join(dataDir,'hyperwatch.db'),rename=fs.renameSync,allow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE,attempts=lasting?{[database]:0}:{[database]:0,[configPath]:0};
    process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
    fs.renameSync=(from,to)=>{
      // The rollback after a lasting lock comes later than these ten attempts.
      if(to in attempts && ++attempts[to]<=(lasting?10:2))throw Object.assign(new Error('injected sharing violation'),{code:'EPERM'});
      return rename(from,to);
    };
    try{
      const restore=()=>restoreBackup({backupDir,dataDir,configPath,appVersion:'1.3.0',allowExternalBootstrap:true});
      if(lasting)assert.throws(restore,error=>/injected sharing violation/.test(String(error?.message)));else restore();
    }finally{
      fs.renameSync=rename;if(allow==null)delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=allow;
    }
    assert.deepEqual(Object.values(attempts),lasting?[11]:[3,3]);assert.equal(lifecycleStatus(dataDir).lifecycle.lastRestore.status,lasting?'failed-rolled-back':'succeeded');
    assert.deepEqual((await readdir(dataDir)).filter(name=>/\.restore-.+\.tmp$/.test(name)),[]);
  }
});

test('permanent lifecycle rename denial fails closed without replacing previous state',async()=>{
  const dataDir=await temp('hyperwatch-lifecycle-permanent-lock-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const statePath=path.join(dataDir,'lifecycle-state.json');
  const before=await readFile(statePath,'utf8');
  const rename=fs.renameSync;
  let attempts=0;
  fs.renameSync=(from,to)=>{
    if(to===statePath){
      attempts++;
      throw Object.assign(new Error('injected persistent access denial'),{code:'EPERM'});
    }
    return rename(from,to);
  };
  const start=Date.now();
  try{
    assert.throws(()=>createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'permanent-lock'}),
      error=>error?.code==='EPERM');
  }finally{fs.renameSync=rename;}
  assert.ok(attempts>1 && attempts<=8,'permanent sharing violation must stop after bounded retries');
  assert.ok(Date.now()-start<5000,'rename retries must be bounded');
  assert.equal(await readFile(statePath,'utf8'),before,'previous committed state must remain unchanged');
  assert.deepEqual((await readdir(dataDir)).filter(name=>/^lifecycle-state\.json\..+\.tmp$/.test(name)),[]);
});

test('unrelated lifecycle rename failures are never retried',async()=>{
  const dataDir=await temp('hyperwatch-lifecycle-unsafe-rename-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const statePath=path.join(dataDir,'lifecycle-state.json');
  const before=await readFile(statePath,'utf8');
  const rename=fs.renameSync;
  let attempts=0;
  fs.renameSync=(from,to)=>{
    if(to===statePath){
      attempts++;
      throw Object.assign(new Error('unsafe destination'),{code:'EISDIR'});
    }
    return rename(from,to);
  };
  try{
    assert.throws(()=>createBackup({dataDir,configPath,appVersion:'1.3.0',reason:'unsafe-rename'}),
      error=>error?.code==='EISDIR');
  }finally{fs.renameSync=rename;}
  assert.equal(attempts,1,'unsafe error must fail immediately');
  assert.equal(await readFile(statePath,'utf8'),before);
});

test('application-state-complete backup restores after explicit external bootstrap and keeps encrypted secrets usable',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const backup=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'1.3.0',reason:'recovery-test'});
  assert.equal(backup.manifest.completeForRestore,false);
  assert.equal(backup.manifest.sameHostRollbackReady,true);

  const target=await temp('hyperwatch-restore-clean-');
  const targetConfig=path.join(target,'config','hyperwatch.env.ps1');
  const previousAllow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
  let restored;
  try {
    restored=restoreBackup({backupDir:backup.backupDir,dataDir:target,configPath:targetConfig,appVersion:'1.3.0',allowExternalBootstrap:true});
  } finally {
    if (previousAllow == null) delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
    else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousAllow;
  }
  assert.equal(restored.rollbackBackupPath,null);
  assert.equal(restored.prepared.schema.current,CURRENT_SCHEMA_VERSION);
  assert.equal(fs.existsSync(targetConfig),true);

  const db=open(target);
  let token;
  try {
    assert.deepEqual(JSON.parse(db.prepare("SELECT value_json FROM settings WHERE key='fixture'").get().value_json),{preserved:true});
    token=JSON.parse(db.prepare("SELECT value_json FROM settings WHERE key='smtp'").get().value_json).passwordEnc;
  } finally { db.close(); }

  const previousData=process.env.HYPERWATCH_DATA_DIR;
  process.env.HYPERWATCH_DATA_DIR=target;
  try {
    const secrets=await import(`../src/secrets.mjs?restore=${crypto.randomUUID()}`);
    assert.equal(secrets.unprotect(token),'smtp-fixture-secret');
  } finally {
    if (previousData == null) delete process.env.HYPERWATCH_DATA_DIR;
    else process.env.HYPERWATCH_DATA_DIR=previousData;
  }
});


test('failed post-restore validation replaces succeeded restore truth for the matching source',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const backup=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'1.3.0',reason:'post-restore-validation'});
  const target=await temp('hyperwatch-restore-validation-state-');
  const targetConfig=path.join(target,'config','hyperwatch.env.ps1');
  const previousAllow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
  let restored;
  try {
    restored=restoreBackup({
      backupDir:backup.backupDir,
      dataDir:target,
      configPath:targetConfig,
      appVersion:'1.3.0',
      allowExternalBootstrap:true
    });
  } finally {
    if (previousAllow == null) delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
    else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousAllow;
  }

  assert.match(restored.restoreId,/^[0-9a-f-]{36}$/i);
  const succeeded=lifecycleStatus(target).lifecycle.lastRestore;
  assert.equal(succeeded.status,'succeeded');
  assert.equal(succeeded.restoreId,restored.restoreId);
  assert.throws(
    ()=>markRestoreValidationFailed({backupDir:path.join(source.dataDir,'wrong-source'),restoreId:restored.restoreId,dataDir:target,error:'wrong source'}),
    /source does not match/
  );
  assert.throws(
    ()=>markRestoreValidationFailed({backupDir:backup.backupDir,restoreId:crypto.randomUUID(),dataDir:target,error:'stale attempt'}),
    /attempt does not match/
  );
  const marked=markRestoreValidationFailed({backupDir:backup.backupDir,restoreId:restored.restoreId,dataDir:target,error:'self-test failed'});
  assert.equal(marked.status,'failed-post-restore-validation');
  assert.equal(marked.restoreId,restored.restoreId);
  assert.equal(marked.error,'self-test failed');
  assert.ok(marked.validationFailedAt);
  assert.equal(lifecycleStatus(target).lifecycle.lastRestore.status,'failed-post-restore-validation');
  assert.throws(
    ()=>markRestoreValidationFailed({backupDir:backup.backupDir,restoreId:restored.restoreId,dataDir:target,error:'second failure'}),
    /only for the latest succeeded restore/
  );
});

function offlineRestore(options,env={}) {
  const values={HYPERWATCH_ALLOW_OFFLINE_RESTORE:'true',...env};
  const previous=Object.fromEntries(Object.keys(values).map(name=>[name,process.env[name]]));
  Object.assign(process.env,values);
  try { return restoreBackup({appVersion:'1.3.0',allowExternalBootstrap:true,...options}); }
  finally { for(const [name,value] of Object.entries(previous)) { if(value==null) delete process.env[name]; else process.env[name]=value; } }
}
const failAfterApply={HYPERWATCH_INSTALL_TEST_MODE:'true',NODE_ENV:'test',HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY:'true'};

test('the reason a failed restore stopped HyperWatch outlives a later restore that is refused or rolled back',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const {backupDir}=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'1.3.0',reason:'restore-hold'});
  const dataDir=await temp('hyperwatch-restore-hold-'),configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  const target={dataDir,configPath},state=()=>lifecycleStatus(dataDir).lifecycle;
  const restored=offlineRestore({backupDir,...target});
  assert.equal(state().restoreHold,null);
  assert.deepEqual(clearRestoreHold({dataDir}),{cleared:false});

  markRestoreValidationFailed({backupDir,restoreId:restored.restoreId,dataDir,error:'self-test failed'});
  const hold=state().restoreHold;
  assert.equal(hold.cause,'validation');
  assert.equal(hold.restoreId,restored.restoreId);
  assert.equal(hold.error,'self-test failed');
  assert.ok(hold.at);

  assert.throws(()=>offlineRestore({backupDir:path.join(source.dataDir,'missing-backup'),...target}));
  assert.equal(state().lastRestore.status,'failed-pre-apply');
  assert.deepEqual(state().restoreHold,hold);
  assert.throws(()=>offlineRestore({backupDir,...target},failAfterApply),/Injected restore failure/);
  assert.equal(state().lastRestore.status,'failed-rolled-back');
  assert.deepEqual(state().restoreHold,hold);
  createBackup({...target,appVersion:'1.3.0',reason:'while-held'});
  assert.deepEqual(state().restoreHold,hold);

  // A good restore replaces the failed one.
  const second=offlineRestore({backupDir,...target});
  assert.equal(state().restoreHold,null);
  markRestoreValidationFailed({backupDir,restoreId:second.restoreId,dataDir,error:'Host reconciliation failed before runtime restart: file in use'});
  assert.equal(state().restoreHold.cause,'host-settings');
  const kept=state().lastRestore;
  assert.deepEqual(clearRestoreHold({dataDir}),{cleared:true});
  assert.equal(state().restoreHold,null);
  assert.deepEqual(state().lastRestore,kept,'the record of the last restore stays');
});

test('a restore that cannot put the previous data back records why HyperWatch stays stopped',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const {backupDir}=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'1.3.0',reason:'rollback-hold'});
  const dataDir=await temp('hyperwatch-rollback-hold-'),configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  const copy=fs.copyFileSync;
  fs.copyFileSync=(from,...rest)=>{
    if(path.dirname(from)!==path.resolve(backupDir) && path.basename(from)==='hyperwatch.db' && String(rest[0]).includes('.restore-')) throw new Error('injected rollback failure');
    return copy(from,...rest);
  };
  try { assert.throws(()=>offlineRestore({backupDir,dataDir,configPath},failAfterApply),/rollback could not be proven: injected rollback failure/); }
  finally { fs.copyFileSync=copy; }
  const {lastRestore,restoreHold}=lifecycleStatus(dataDir).lifecycle;
  assert.equal(lastRestore.status,'rollback-failed');
  assert.equal(restoreHold.cause,'rollback');
  assert.equal(restoreHold.restoreId,lastRestore.restoreId);
  assert.equal(restoreHold.error,'injected rollback failure');
});

test('Setup clears the reason of a failed restore through the lifecycle command',async()=>{
  const dataDir=await temp('hyperwatch-clear-hold-'),file=path.join(dataDir,'lifecycle-state.json');
  const run=()=>{
    const result=spawnSync(process.execPath,[path.resolve('scripts/hyperwatch-lifecycle.mjs'),'clear-restore-hold'],
      {encoding:'utf8',windowsHide:true,env:{...process.env,HYPERWATCH_DATA_DIR:dataDir}});
    assert.equal(result.status,0,result.stderr);
    return JSON.parse(result.stdout);
  };
  assert.deepEqual(run(),{cleared:false});
  assert.equal(fs.existsSync(file),false,'a host without a failed restore is left unchanged');
  // HyperWatch 1.3.7 recorded only the last restore.
  await writeFile(file,JSON.stringify({lastBackup:{status:'validated'},lastRestore:{status:'failed-post-restore-validation',error:'self-test failed'}}));
  assert.deepEqual(run(),{cleared:true});
  const cleared=JSON.parse(await readFile(file,'utf8'));
  assert.equal(cleared.restoreHold,null);
  assert.equal(cleared.lastRestore.status,'failed-post-restore-validation');
  assert.deepEqual(cleared.lastBackup,{status:'validated'});
  assert.deepEqual(run(),{cleared:false});
});

test('restore rejects an aliased mutable database target before any payload replacement',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const backup=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'1.3.0',reason:'restore-alias-source'});

  const target=await temp('hyperwatch-restore-alias-target-');
  const targetConfig=path.join(target,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(targetConfig),{recursive:true});
  await writeFile(targetConfig,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir:target,configPath:targetConfig,appVersion:'1.3.0'});
  const targetDatabase=path.join(target,'hyperwatch.db');
  const alias=path.join(target,'hyperwatch-db-alias.db');
  await link(targetDatabase,alias);
  const before=sha(alias);

  const previousAllow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
  try {
    assert.throws(
      ()=>restoreBackup({backupDir:backup.backupDir,dataDir:target,configPath:targetConfig,appVersion:'1.3.0',allowExternalBootstrap:true}),
      /Restore database target must be a single-link regular file/
    );
  } finally {
    if (previousAllow == null) delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
    else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousAllow;
  }
  assert.equal(sha(alias),before);
});


test('restore file cleanup fails closed instead of swallowing database-state deletion errors',async()=>{
  const lifecycleSource=await readFile(new URL('../src/lifecycle.mjs',import.meta.url),'utf8');
  const helper=lifecycleSource.match(/function removeManagedFileIfPresent\(value,label\) \{[\s\S]*?\n\}/)?.[0] || '';
  assert.match(helper,/assertManagedRegularFileIfPresent\(value,label\)/);
  assert.match(helper,/fs\.rmSync\(full,\{force:true\}\)/);
  assert.match(helper,/could not be removed/);
  assert.doesNotMatch(helper,/catch\s*\{\s*\}/);

  const applyBlock=lifecycleSource.match(/const applyPayload = \(payloadRoot,payloadValidation\) => \{[\s\S]*?\n  \};/)?.[0] || '';
  assert.match(applyBlock,/removeManagedFileIfPresent\(targetDatabase\+suffix,/);

  const rollbackStart=lifecycleSource.indexOf('// The initial restore proof is not enough for rollback mutation.');
  const rollbackEnd=lifecycleSource.indexOf('if (!rootExisted)',rollbackStart);
  const rollbackBlock=lifecycleSource.slice(rollbackStart,rollbackEnd);
  assert.match(rollbackBlock,/removeManagedFileIfPresent\(targetDatabase,'Restore rollback database target'\)/);
  assert.match(rollbackBlock,/removeManagedFileIfPresent\(targetDatabase\+suffix,/);
  assert.match(rollbackBlock,/removeManagedFileIfPresent\(rollbackSecret,'Restore rollback secret target'\)/);
  assert.match(rollbackBlock,/removeManagedFileIfPresent\(configPath,'Restore rollback configuration target'\)/);
  assert.doesNotMatch(rollbackBlock,/try \{ fs\.rmSync\([^\n]+\); \} catch \{\}/);
});

test('restore rollback re-proves mutable targets after a failed first restore',async()=>{
  const lifecycleSource=await readFile(new URL('../src/lifecycle.mjs',import.meta.url),'utf8');
  const start=lifecycleSource.indexOf('// The initial restore proof is not enough for rollback mutation.');
  const end=lifecycleSource.indexOf('writeLifecycleState(root,{',start);
  assert.ok(start>=0 && end>start,'no-database rollback safety block must exist');
  const block=lifecycleSource.slice(start,end);
  assert.match(block,/removeManagedFileIfPresent\(targetDatabase,'Restore rollback database target'\)/);
  assert.match(block,/removeManagedFileIfPresent\(targetDatabase\+suffix/);
  const removeHelper=lifecycleSource.match(/function removeManagedFileIfPresent\(value,label\) \{[\s\S]*?\n\}/)?.[0] || '';
  assert.match(removeHelper,/assertManagedRegularFileIfPresent\(value,label\)/);
  assert.match(block,/assertSafeMutableTarget\(targetSecret,'Restore rollback secret target'\)/);
  assert.match(block,/ensureSafeManagedDir\(path\.dirname\(rollbackSecret\),'Restore rollback secret directory'\)/);
  assert.match(block,/ensureSafeManagedDir\(path\.dirname\(configPath\),'Restore rollback configuration directory'\)/);
  assert.match(block,/assertSafeMutableTarget\(rollbackConfig,'Restore rollback configuration target'\)/);
  assert.match(block,/assertNoRedirectedExistingPath\(root,'Restore rollback data directory'\)/);
});

test('mutable restore target validation does not treat normal Windows canonical aliases as redirects',async()=>{
  const lifecycleSource=await readFile(new URL('../src/lifecycle.mjs',import.meta.url),'utf8');
  const block=lifecycleSource.match(/function assertSafeMutableTarget\(file,label\) \{[\s\S]*?\n\}/)?.[0] || '';
  assert.match(block,/assertNoRedirectedExistingPath\(file,label\)/);
  assert.match(block,/if \(process\.platform !== 'win32'\) \{/);
  assert.match(block,/realpathSync/);
});

test('restore refuses to mutate an existing target when rollback backup cannot recover encrypted state',async()=>{
  const source=await temp('hyperwatch-restore-source-ready-');
  const sourceConfig=path.join(source,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(sourceConfig),{recursive:true});
  await writeFile(sourceConfig,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir:source,configPath:sourceConfig,appVersion:'1.3.0'});
  const sourceBackup=createBackup({dataDir:source,configPath:sourceConfig,appVersion:'1.3.0',reason:'restore-source-ready'});
  assert.equal(sourceBackup.validation.sameHostRollbackReady,true);

  const target=await temp('hyperwatch-restore-target-incomplete-');
  const targetConfig=path.join(target,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(targetConfig),{recursive:true});
  await writeFile(targetConfig,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir:target,configPath:targetConfig,appVersion:'1.3.0'});
  const targetDb=open(target);
  try {
    targetDb.prepare('INSERT INTO settings(key,value_json) VALUES(?,?)').run('fixture',JSON.stringify({target:true}));
  } finally { targetDb.close(); }

  const previousData=process.env.HYPERWATCH_DATA_DIR;
  const previousSecret=process.env.HYPERWATCH_SECRET_KEY;
  const previousAllow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  process.env.HYPERWATCH_DATA_DIR=target;
  process.env.HYPERWATCH_SECRET_KEY='external-target-secret-not-captured-in-config';
  process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
  try {
    const secrets=await import(`../src/secrets.mjs?restoreRollback=${crypto.randomUUID()}`);
    const token=secrets.protect('target-smtp-secret');
    const db=open(target);
    try {
      db.prepare('INSERT OR REPLACE INTO settings(key,value_json) VALUES(?,?)').run('smtp',JSON.stringify({enabled:true,passwordEnc:token}));
    } finally { db.close(); }

    const before=sha(path.join(target,'hyperwatch.db'));
    assert.throws(
      ()=>restoreBackup({
        backupDir:sourceBackup.backupDir,
        dataDir:target,
        configPath:targetConfig,
        appVersion:'1.3.0',
        allowExternalBootstrap:true
      }),
      /pre-restore rollback backup is not application-state complete/
    );
    assert.equal(sha(path.join(target,'hyperwatch.db')),before);
    const verify=open(target);
    try {
      assert.equal(JSON.parse(verify.prepare("SELECT value_json FROM settings WHERE key='fixture'").get().value_json).target,true);
    } finally { verify.close(); }
  } finally {
    if (previousData == null) delete process.env.HYPERWATCH_DATA_DIR; else process.env.HYPERWATCH_DATA_DIR=previousData;
    if (previousSecret == null) delete process.env.HYPERWATCH_SECRET_KEY; else process.env.HYPERWATCH_SECRET_KEY=previousSecret;
    if (previousAllow == null) delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE; else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousAllow;
  }
});

test('restore migration failure rolls an existing target back to its prior usable state',async()=>{
  const source=await makeLegacy06();
  const sourceBackup=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'0.6.0',reason:'schema6-restore-failure'});
  assert.equal(sourceBackup.manifest.schemaVersion,6);
  assert.equal(sourceBackup.manifest.sameHostRollbackReady,true);

  const target=await temp('hyperwatch-restore-rollback-');
  const targetConfig=path.join(target,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(targetConfig),{recursive:true});
  await writeFile(targetConfig,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n# target-original\n",'utf8');
  prepareLifecycle({dataDir:target,configPath:targetConfig,appVersion:'1.3.0'});
  const targetDb=open(target);
  try {
    targetDb.prepare('INSERT INTO settings(key,value_json) VALUES(?,?)').run('target-fixture',JSON.stringify({kept:true}));
  } finally { targetDb.close(); }

  const previousAllow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  const previousNodeEnv=process.env.NODE_ENV;
  const previousInstallTest=process.env.HYPERWATCH_INSTALL_TEST_MODE;
  const previousFail=process.env.HYPERWATCH_TEST_FAIL_MIGRATION;
  process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
  process.env.HYPERWATCH_INSTALL_TEST_MODE='true';
  process.env.NODE_ENV='test';
  process.env.HYPERWATCH_TEST_FAIL_MIGRATION='true';
  try {
    assert.throws(
      ()=>restoreBackup({
        backupDir:sourceBackup.backupDir,
        dataDir:target,
        configPath:targetConfig,
        appVersion:'1.3.0',
        allowExternalBootstrap:true
      }),
      /Injected migration failure/
    );
  } finally {
    if (previousAllow == null) delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE; else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousAllow;
    if (previousNodeEnv == null) delete process.env.NODE_ENV; else process.env.NODE_ENV=previousNodeEnv;
    if (previousInstallTest == null) delete process.env.HYPERWATCH_INSTALL_TEST_MODE; else process.env.HYPERWATCH_INSTALL_TEST_MODE=previousInstallTest;
    if (previousFail == null) delete process.env.HYPERWATCH_TEST_FAIL_MIGRATION; else process.env.HYPERWATCH_TEST_FAIL_MIGRATION=previousFail;
  }

  const after=open(target);
  try {
    assert.equal(readSchemaStatus(after).current,CURRENT_SCHEMA_VERSION);
    assert.deepEqual(JSON.parse(after.prepare("SELECT value_json FROM settings WHERE key='target-fixture'").get().value_json),{kept:true});
    assert.equal(after.prepare("SELECT COUNT(*) AS count FROM clusters WHERE id='legacy-cluster'").get().count,0);
  } finally { after.close(); }
  assert.match(await readFile(targetConfig,'utf8'),/target-original/);
  const state=lifecycleStatus(target);
  assert.equal(state.lifecycle.lastRestore.status,'failed-rolled-back');
  assert.ok(state.lifecycle.lastRestore.rollbackBackupPath);
});

test('failed restore rollback removes a secret key that did not exist in the prior target state',async()=>{
  const source=await makeLegacy06();
  const sourceBackup=createBackup({
    dataDir:source.dataDir,
    configPath:source.configPath,
    appVersion:'0.6.0',
    reason:'rollback-secret-absence'
  });
  assert.ok(sourceBackup.manifest.files.secretKey,'source backup must introduce a local secret key');

  const target=await temp('hyperwatch-restore-secret-absence-');
  const targetConfig=path.join(target,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(targetConfig),{recursive:true});
  await writeFile(targetConfig,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n# target-before-secret\n",'utf8');
  prepareLifecycle({dataDir:target,configPath:targetConfig,appVersion:'1.3.0'});
  const targetSecret=path.join(target,'.secret-key');
  assert.equal(fs.existsSync(targetSecret),false,'target precondition must have no local secret key');

  const targetDb=open(target);
  try {
    targetDb.prepare('INSERT INTO settings(key,value_json) VALUES(?,?)')
      .run('target-before-secret',JSON.stringify({kept:true}));
  } finally { targetDb.close(); }

  const previousAllow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  const previousNodeEnv=process.env.NODE_ENV;
  const previousInstallTest=process.env.HYPERWATCH_INSTALL_TEST_MODE;
  const previousFail=process.env.HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY;
  process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
  process.env.HYPERWATCH_INSTALL_TEST_MODE='true';
  process.env.NODE_ENV='test';
  process.env.HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY='true';
  try {
    assert.throws(
      ()=>restoreBackup({
        backupDir:sourceBackup.backupDir,
        dataDir:target,
        configPath:targetConfig,
        appVersion:'1.3.0',
        allowExternalBootstrap:true
      }),
      /Injected restore failure after payload apply/
    );
  } finally {
    if(previousAllow==null) delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE; else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousAllow;
    if(previousNodeEnv==null) delete process.env.NODE_ENV; else process.env.NODE_ENV=previousNodeEnv;
    if(previousInstallTest==null) delete process.env.HYPERWATCH_INSTALL_TEST_MODE; else process.env.HYPERWATCH_INSTALL_TEST_MODE=previousInstallTest;
    if(previousFail==null) delete process.env.HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY; else process.env.HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY=previousFail;
  }

  assert.equal(fs.existsSync(targetSecret),false,'rollback must restore prior secret-key absence');
  assert.match(await readFile(targetConfig,'utf8'),/target-before-secret/);
  const after=open(target);
  try {
    assert.deepEqual(
      JSON.parse(after.prepare("SELECT value_json FROM settings WHERE key='target-before-secret'").get().value_json),
      {kept:true}
    );
    assert.equal(after.prepare("SELECT COUNT(*) AS count FROM clusters WHERE id='legacy-cluster'").get().count,0);
  } finally { after.close(); }
  assert.equal(lifecycleStatus(target).lifecycle.lastRestore.status,'failed-rolled-back');
});

test('restore of corrupt backup fails before modifying an existing target',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const backup=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'1.3.0',reason:'corrupt-test'});
  fs.appendFileSync(path.join(backup.backupDir,'hyperwatch.db'),'corruption');

  const target=await temp('hyperwatch-restore-target-');
  prepareLifecycle({dataDir:target,configPath:path.join(target,'missing.ps1'),appVersion:'1.3.0'});
  const before=sha(path.join(target,'hyperwatch.db'));
  const previousAllow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
  try {
    assert.throws(
      ()=>restoreBackup({backupDir:backup.backupDir,dataDir:target,configPath:path.join(target,'config','hyperwatch.env.ps1'),appVersion:'1.3.0'}),
      /hash does not match/
    );
  } finally {
    if (previousAllow == null) delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
    else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousAllow;
  }
  assert.equal(sha(path.join(target,'hyperwatch.db')),before);
  const rejected=lifecycleStatus(target).lifecycle.lastRestore;
  assert.equal(rejected.status,'failed-pre-apply');
  assert.equal(rejected.source,path.resolve(backup.backupDir));
  assert.equal(rejected.snapshotSource,path.resolve(backup.backupDir));
  assert.equal(rejected.rollbackBackupPath,null);
});

test('a restore that cannot make its rollback backup records that nothing was applied',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const backup=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'1.3.0',reason:'rollback-blocked-test'});
  const target=await temp('hyperwatch-restore-target-');
  prepareLifecycle({dataDir:target,configPath:path.join(target,'missing.ps1'),appVersion:'1.3.0'});
  const before=sha(path.join(target,'hyperwatch.db'));
  // A file in place of the backup folder stops the rollback backup, as a full disk would.
  fs.rmSync(path.join(target,'backups'),{recursive:true,force:true});
  fs.writeFileSync(path.join(target,'backups'),'blocked');
  const previousAllow=process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
  process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE='true';
  try {
    assert.throws(()=>restoreBackup({backupDir:backup.backupDir,dataDir:target,configPath:path.join(target,'config','hyperwatch.env.ps1'),appVersion:'1.3.0',allowExternalBootstrap:true}));
  } finally {
    if (previousAllow == null) delete process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE;
    else process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE=previousAllow;
  }
  assert.equal(sha(path.join(target,'hyperwatch.db')),before);
  const lifecycle=JSON.parse(fs.readFileSync(path.join(target,'lifecycle-state.json'),'utf8'));
  assert.equal(lifecycle.lastRestore.status,'failed-pre-apply');
  assert.equal(lifecycle.lastRestore.rollbackBackupPath,null);
});

test('backup with future incompatible application version is rejected even when schema and hashes are valid',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const original=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'1.3.0',reason:'wrong-app-version'});
  const clone=await temp('hyperwatch-wrong-app-version-backup-');
  for(const file of fs.readdirSync(original.backupDir)) await copyFile(path.join(original.backupDir,file),path.join(clone,file));
  const manifest=JSON.parse(await readFile(path.join(clone,'manifest.json'),'utf8'));
  manifest.appVersion='2.0.0';
  await writeFile(path.join(clone,'manifest.json'),JSON.stringify(manifest,null,2),'utf8');
  assert.throws(()=>validateBackup(clone),/application version 2\.0\.0 is not compatible with schema 9/);
});

test('backup with unsupported newer schema is rejected even when manifest hashes are internally consistent',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const original=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion:'1.3.0',reason:'wrong-version'});
  const clone=await temp('hyperwatch-wrong-version-backup-');
  for(const file of fs.readdirSync(original.backupDir)) await copyFile(path.join(original.backupDir,file),path.join(clone,file));
  const db=new DatabaseSync(path.join(clone,'hyperwatch.db'));
  try { db.exec(`PRAGMA user_version=${CURRENT_SCHEMA_VERSION+1};`); } finally { db.close(); }
  const manifest=JSON.parse(await readFile(path.join(clone,'manifest.json'),'utf8'));
  manifest.schemaVersion=CURRENT_SCHEMA_VERSION+1;
  manifest.files.database.sha256=sha(path.join(clone,'hyperwatch.db'));
  await writeFile(path.join(clone,'manifest.json'),JSON.stringify(manifest,null,2),'utf8');
  assert.throws(()=>validateBackup(clone),/not supported for restore/);
});


test('schema 7 backup compatibility accepts supported 0.7 through 1.1 application provenance',async()=>{
  const source=await makeLegacy06();
  prepareLifecycle({...source,appVersion:'1.3.0'});
  const db=open(source.dataDir);
  try {
    db.exec("DROP INDEX IF EXISTS ux_clusters_credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_username; ALTER TABLE clusters DROP COLUMN authentication_mode; DROP INDEX IF EXISTS ux_clusters_stable_identity_ci; ALTER TABLE clusters DROP COLUMN stable_identity; ALTER TABLE clusters DROP COLUMN target_type; DELETE FROM schema_migrations WHERE version=9; PRAGMA user_version=7;");
    db.prepare('INSERT OR REPLACE INTO schema_migrations(version,applied_at,app_version,description) VALUES(?,?,?,?)')
      .run(7,new Date().toISOString(),'1.1.0','Step 1 schema fixture');
  } finally { db.close(); }
  for (const appVersion of ['0.7.0','0.8.0','0.9.0','1.0.0','1.0.1','1.1.0']) {
    const backup=createBackup({dataDir:source.dataDir,configPath:source.configPath,appVersion,reason:'schema7-compat-'+appVersion});
    assert.equal(validateBackup(backup.backupDir).ok,true);
    assert.equal(validateBackup(backup.backupDir).schema.current,7);
  }
});

test('published 1.2.0 schema 8 is backed up and migrated to schema 9 with integrated authentication defaults',async()=>{
  const dataDir=await temp('hyperwatch-schema8-v13-');
  const configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});

  const prior=open(dataDir);
  try {
    prior.prepare("INSERT INTO clusters(id,name,endpoint,target_type,stable_identity,created_at) VALUES(?,?,?,?,?,?)")
      .run('schema8-host','Schema 8 host','schema8.example','standalone','schema8-host-guid','2026-10-06T00:00:00.000Z');
    prior.exec("DROP INDEX IF EXISTS ux_clusters_credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_username; ALTER TABLE clusters DROP COLUMN authentication_mode; DELETE FROM schema_migrations WHERE version=9; PRAGMA user_version=8;");
    prior.prepare('INSERT OR REPLACE INTO schema_migrations(version,applied_at,app_version,description) VALUES(?,?,?,?)')
      .run(8,'2026-10-06T00:01:00.000Z','1.2.0','published 1.2.0 schema 8 fixture');
  } finally { prior.close(); }

  const result=prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
  assert.equal(result.migrated,true);
  assert.equal(result.schema.current,9);
  const backup=validateBackup(result.backup);
  assert.equal(backup.schema.current,8);
  assert.equal(backup.manifest.appVersion,'1.2.0');

  const migrated=open(dataDir);
  try {
    const row=migrated.prepare("SELECT target_type,stable_identity,authentication_mode,credential_username,credential_secret_ref FROM clusters WHERE id='schema8-host'").get();
    assert.deepEqual({...row},{
      target_type:'standalone',
      stable_identity:'schema8-host-guid',
      authentication_mode:'integrated',
      credential_username:null,
      credential_secret_ref:null
    });
    assert.equal(migrated.prepare('PRAGMA user_version').get().user_version,9);
    assert.equal(migrated.prepare("SELECT app_version FROM schema_migrations WHERE version=9").get().app_version,'1.3.0');
  } finally { migrated.close(); }
});

test('restoring a backup without stored credentials clears the vault so later backups and restores work',async()=>{
  const create=async name=>{
    const dataDir=await temp(name),configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
    await mkdir(path.dirname(configPath),{recursive:true});
    await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
    prepareLifecycle({dataDir,configPath,appVersion:'1.3.0'});
    return {dataDir,configPath};
  };
  const vaultRoot=await temp('hyperwatch-format1-vault-');
  await mkdir(path.join(vaultRoot,'secrets'),{recursive:true});
  await writeFile(path.join(vaultRoot,'vault.key'),crypto.randomBytes(32));
  const keys=['NODE_ENV','HYPERWATCH_COLLECTOR_VAULT_DIR','HYPERWATCH_ALLOW_OFFLINE_RESTORE'],saved=keys.map(key=>process.env[key]);
  try{
    Object.assign(process.env,{NODE_ENV:'test',HYPERWATCH_COLLECTOR_VAULT_DIR:vaultRoot,HYPERWATCH_ALLOW_OFFLINE_RESTORE:'true'});
    const source=await create('hyperwatch-format1-source-');
    const old=open(source.dataDir);
    try{
      old.exec("DROP INDEX IF EXISTS ux_clusters_credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_username; ALTER TABLE clusters DROP COLUMN authentication_mode; DELETE FROM schema_migrations WHERE version=9; PRAGMA user_version=8;");
      old.prepare('INSERT OR REPLACE INTO schema_migrations(version,applied_at,app_version,description) VALUES(?,?,?,?)').run(8,'2026-10-06T00:01:00.000Z','1.2.0','schema 8 fixture');
    }finally{old.close();}
    const legacy=createBackup({...source,appVersion:'1.2.0',reason:'legacy'});
    assert.equal(legacy.manifest.formatVersion,1);

    const target=await create('hyperwatch-format1-target-');
    const vault=createCollectorVault({root:vaultRoot});
    const secret=vault.create({targetId:'stored',endpoint:'hv.example',username:'reader',password:'fixture-secret'});
    const db=open(target.dataDir);
    try{db.prepare(`INSERT INTO clusters(id,name,endpoint,created_at,target_type,stable_identity,authentication_mode,credential_username,credential_secret_ref)
      VALUES('stored','Stored','hv.example','2026-10-07T00:00:00.000Z','standalone','guid','stored','reader',?)`).run(secret.secretRef);}finally{db.close();}
    const previous=createBackup({...target,appVersion:'1.3.0',reason:'previous'});
    const apply=backup=>restoreBackup({...target,backupDir:backup.backupDir,appVersion:'1.3.0',allowExternalBootstrap:true});

    apply(legacy);
    assert.equal(vault.status().secretCount,0,'credentials of the replaced database must not stay behind');
    assert.equal(createBackup({...target,appVersion:'1.3.0',reason:'after-legacy'}).validation.sameHostRollbackReady,true);
    apply(previous);
    assert.equal(vault.status().secretCount,1);
    assert.equal(lifecycleStatus(target.dataDir).lifecycle.lastRestore.status,'succeeded');
  }finally{keys.forEach((key,i)=>{if(saved[i]===undefined)delete process.env[key];else process.env[key]=saved[i];});}
});

test('managed gateway backup records fresh provisioning intent without owner, distro or key replay',async()=>{
  const dataDir=await temp('hyperwatch-managed-gateway-backup-'),configPath=path.join(dataDir,'config','hyperwatch.env.ps1');
  await mkdir(path.dirname(configPath),{recursive:true});
  await writeFile(configPath,`$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n$env:hyperwatch_gateway_mode='LocalManagedWsl'\n$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='${'d'.repeat(64)}'\n$env:HYPERWATCH_GATEWAY_STARTUP='open'\n$env:HYPERWATCH_PUBLIC_ORIGIN='https://hyperwatch.test'\n`,'utf8');
  prepareLifecycle({dataDir,configPath,appVersion:'1.3.9'});
  const db=open(dataDir);try{db.prepare('INSERT INTO settings(key,value_json) VALUES(?,?)').run('remote-access-policy',JSON.stringify({enabled:true,gatewayMode:'local-wsl',provider:'guacamole',baseUrl:''}));}finally{db.close();}
  const backup=createBackup({dataDir,configPath,appVersion:'1.3.9',reason:'managed-gateway-reprovisioning'});
  const expected={formatVersion:1,mode:'LocalManagedWsl',strategy:'fresh-native-provisioning',bundleManifestSha256:'d'.repeat(64),publicOrigin:'https://hyperwatch.test',ephemeralStateIncluded:false,nativeCredentialsRestorable:false};
  assert.deepEqual(backup.manifest.gatewayRecovery,expected);assert.deepEqual(backup.validation.gatewayRecovery,expected);
  const assertCliRecovery=()=>{
    const result=spawnSync(process.execPath,['scripts/hyperwatch-lifecycle.mjs','validate-backup',backup.backupDir],{
      env:{...process.env,HYPERWATCH_DATA_DIR:dataDir,HYPERWATCH_CONFIG_PATH:configPath},encoding:'utf8',timeout:5000
    });
    assert.equal(result.status,0,String(result.stderr||result.stdout));
    const parsed=JSON.parse(result.stdout);assert.deepEqual(parsed.gatewayRecovery,expected);
    assert.deepEqual(parsed.requiredExternalMaterial,validateBackup(backup.backupDir).requiredExternalMaterial);
  };
  assertCliRecovery();
  assert.equal(backup.manifest.completeForRestore,false);assert.equal(backup.manifest.sameHostRollbackReady,true);
  assert.ok(backup.validation.requiredExternalMaterial.some(value=>value.includes('fresh managed gateway provisioning')));
  assert.ok(!backup.manifest.requiredExternalMaterial.some(value=>value.includes('matching Guacamole JSON authentication secret')));
  const manifestPath=path.join(backup.backupDir,'manifest.json');
  for(const change of [value=>{value.nativeCredentialsRestorable=true;},value=>{value.ephemeralStateIncluded=true;},value=>{value.strategy='replay-owned-profile';},value=>{value.nativeQualified=true;},value=>{value.bundleManifestSha256='e'.repeat(64);},value=>{value.publicOrigin='https://different.test';}]){
    const altered=structuredClone(backup.manifest);change(altered.gatewayRecovery);await writeFile(manifestPath,JSON.stringify(altered));
    assert.throws(()=>validateBackup(backup.backupDir),/gateway recovery declaration does not match/);
  }
  await writeFile(manifestPath,JSON.stringify(backup.manifest));
  const injected=path.join(backup.backupDir,'gateway-owner.state');await writeFile(injected,'not a restorable native credential');
  assert.throws(()=>validateBackup(backup.backupDir),/undeclared managed gateway or other payloads/);fs.unlinkSync(injected);
  const legacy=structuredClone(backup.manifest);delete legacy.gatewayRecovery;legacy.requiredExternalMaterial=legacy.requiredExternalMaterial.filter(value=>!value.includes('fresh managed gateway provisioning'));
  await writeFile(manifestPath,JSON.stringify(legacy));const derived=validateBackup(backup.backupDir);
  assert.deepEqual(derived.gatewayRecovery,expected);assert.ok(derived.requiredExternalMaterial.some(value=>value.includes('fresh managed gateway provisioning')));
  assertCliRecovery(); // Derived legacy intent must also survive the CLI boundary.
  const hidden=structuredClone(legacy);hidden.files.gatewayOwner={name:'gateway-owner.state',sha256:'f'.repeat(64)};await writeFile(manifestPath,JSON.stringify(hidden));
  assert.throws(()=>validateBackup(backup.backupDir),/cannot declare managed gateway ephemeral payloads/);
  // A backup made by 1.3.7 restores into this release. Older ones have no managed gateway to rebuild.
  for(const version of ['1.3.7','1.3.8','1.3.9']){
    await writeFile(manifestPath,JSON.stringify({...backup.manifest,appVersion:version}));assert.deepEqual(validateBackup(backup.backupDir).gatewayRecovery,expected);
  }
  await writeFile(manifestPath,JSON.stringify({...backup.manifest,appVersion:'1.3.6'}));
  assert.throws(()=>validateBackup(backup.backupDir),/requires a schema-9 application backup of version 1\.3\.7, 1\.3\.8 or 1\.3\.9/);
});

test('gateway backup refuses maintenance, incomplete selection and malformed public origins',async()=>{
  const dataDir=await temp('hyperwatch-managed-backup-invalid-'),configPath=path.join(dataDir,'config','hyperwatch.env.ps1');await mkdir(path.dirname(configPath),{recursive:true});
  const valid=`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'\n$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='${'d'.repeat(64)}'\n$env:HYPERWATCH_GATEWAY_STARTUP='install'\n$env:HYPERWATCH_PUBLIC_ORIGIN='https://hyperwatch.test'\n`;
  await writeFile(configPath,valid);prepareLifecycle({dataDir,configPath,appVersion:'1.3.9'});
  for(const invalid of [valid.replace("'install'","'remove'"),valid.replace("'install'","'auto'"),valid.replace('d'.repeat(64),'D'.repeat(64)),valid.replace('https://hyperwatch.test','http://hyperwatch.test'),valid.replace('https://hyperwatch.test','https://user@hyperwatch.test'),valid.replace('https://hyperwatch.test','https://localhost'),valid.replace("'LocalManagedWsl'","'CoreOnly'")]){
    await writeFile(configPath,invalid);assert.throws(()=>createBackup({dataDir,configPath,appVersion:'1.3.9',reason:'invalid-managed-intent'}),/Backup gateway selection|Backup managed gateway origin/);
  }
});

test('backup hashes and validates a populated SQLite database in bounded chunks',async t=>{
  const dataDir=await temp('hyperwatch-chunked-backup-');
  const backupRoot=await temp('hyperwatch-chunked-destination-');
  const configPath=path.join(dataDir,'missing.ps1');
  prepareLifecycle({dataDir,configPath});
  const db=open(dataDir);
  try { db.exec('CREATE TABLE backup_fixture(payload BLOB); INSERT INTO backup_fixture VALUES(zeroblob(3145728));'); }
  finally { db.close(); }
  const readWhole=fs.readFileSync;
  t.mock.method(fs,'readFileSync',function(file,...args){
    assert.notEqual(path.basename(String(file)),'hyperwatch.db','database reads must be bounded');
    return readWhole.call(this,file,...args);
  });
  const {backupDir,manifest}=createBackup({dataDir,configPath,backupRoot});
  const expected=crypto.createHash('sha256');
  for await(const block of fs.createReadStream(path.join(backupDir,'hyperwatch.db')))expected.update(block);
  assert.equal(manifest.files.database.sha256,expected.digest('hex'));
  assert.equal(validateBackup(backupDir).ok,true);
});

test('a failed manifest write removes only the incomplete backup',async t=>{
  const dataDir=await temp('hyperwatch-backup-manifest-');
  const backupRoot=await temp('hyperwatch-backup-results-');
  const configPath=path.join(dataDir,'missing.ps1');
  prepareLifecycle({dataDir,configPath});
  const earlier=createBackup({dataDir,configPath,backupRoot});
  const original=fs.writeFileSync;
  t.mock.method(fs,'writeFileSync',function(file,...args){
    if(path.basename(String(file))==='manifest.json')throw new Error('fixture manifest destination unavailable');
    return original.call(this,file,...args);
  });
  assert.throws(()=>createBackup({dataDir,configPath,backupRoot}),/fixture manifest destination unavailable/);
  assert.deepEqual(await readdir(backupRoot),[path.basename(earlier.backupDir)]);
  assert.equal(validateBackup(earlier.backupDir).ok,true);
});
