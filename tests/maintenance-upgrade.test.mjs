// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdir, mkdtemp, rm, writeFile} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {prepareLifecycle, readSchemaStatus} from '../src/lifecycle.mjs';

const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-maint-upgrade-'));
const configPath=path.join(temp,'host','hyperwatch.env.ps1');
await mkdir(path.dirname(configPath),{recursive:true});
await writeFile(configPath,"$env:HYPERWATCH_AUTH_MODE='windows-proxy'\n",'utf8');
process.env.HYPERWATCH_DATA_DIR=temp;

prepareLifecycle({dataDir:temp,configPath,appVersion:'1.3.0'});
const legacy=new DatabaseSync(path.join(temp,'hyperwatch.db'));
legacy.exec("DROP INDEX IF EXISTS ux_clusters_credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_secret_ref; ALTER TABLE clusters DROP COLUMN credential_username; ALTER TABLE clusters DROP COLUMN authentication_mode; DROP INDEX IF EXISTS ux_clusters_stable_identity_ci; ALTER TABLE clusters DROP COLUMN stable_identity; ALTER TABLE clusters DROP COLUMN target_type; DROP TABLE schema_migrations; PRAGMA user_version=0;");

const now=new Date().toISOString();
legacy.prepare('INSERT INTO clusters(id,name,endpoint,poll_interval_seconds,enabled,created_at,last_poll_at,last_error,last_attempt_at,last_success_at,collection_profile_id,consecutive_failures) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)')
  .run('c1','HV-UPGRADE','hv-upgrade.local',60,1,now,now,null,now,now,'primary',0);
legacy.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)').run(
  'c1',
  now,
  JSON.stringify({
    clusterId:'c1',
    clusterName:'HV-UPGRADE',
    collectedAt:now,
    csvs:[{name:'CSV01'}],
    nodes:[{name:'NODE01'},{name:'SHARED'}],
    vms:[{name:'APP01'},{name:'SHARED'}]
  })
);

const insertAlert=legacy.prepare(`
  INSERT INTO alerts(id,cluster_id,cluster_name,severity,category,resource_kind,resource,title,message,first_seen_at,last_seen_at,active,fingerprint)
  VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?)
`);
insertAlert.run('a-vm','c1','HV-UPGRADE','warning','operations','vm','APP01','Repaired VM alert','test',now,now,'legacy-vm');
insertAlert.run('a-host','c1','HV-UPGRADE','warning','compute','host','NODE01','Repaired host alert','test',now,now,'legacy-host');
insertAlert.run('a-csv','c1','HV-UPGRADE','warning','storage','csv','CSV01','Repaired CSV alert','test',now,now,'legacy-csv');
insertAlert.run('a-ambiguous','c1','HV-UPGRADE','warning','operations','cluster','SHARED','Ambiguous alert remains cluster scoped','test',now,now,'legacy-ambiguous');

legacy.prepare(`
  INSERT INTO notification_outbox(event_key,cluster_id,fingerprint,transition_type,payload_json,created_at,attempts,next_attempt_at,last_attempt_at,last_error)
  VALUES(?,?,?,?,?,?,0,?,NULL,NULL)
`).run(
  'legacy-outbox-event',
  'c1',
  'legacy-vm-queued',
  'new',
  JSON.stringify({
    transition:{
      type:'new',
      alert:{
        id:'legacy-vm-queued',
        clusterId:'c1',
        clusterName:'HV-UPGRADE',
        severity:'warning',
        category:'operations',
        resourceKind:'vm',
        resource:'APP01',
        title:'Repaired queued VM alert',
        message:'test',
        firstSeenAt:now,
        lastSeenAt:now,
        active:true,
        fingerprint:'legacy-vm-queued'
      }
    },
    snapshotCollectedAt:now
  }),
  now,
  now
);
legacy.close();

const migrated=prepareLifecycle({dataDir:temp,configPath,appVersion:'1.3.0'});
assert.equal(migrated.migrated,true);
assert.equal(migrated.schema.current,9);

const db=await import('../src/db.mjs');

after(async()=>{
  db.db.close();
  await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
});

test('legacy schema migration to schema 9 preserves repaired resource kinds and queued payload semantics',()=>{
  assert.equal(readSchemaStatus(db.db).current,9);
  const byFingerprint=new Map(db.listActiveAlerts().map(alert=>[alert.fingerprint,alert]));
  assert.equal(byFingerprint.get('legacy-vm')?.resourceKind,'vm');
  assert.equal(byFingerprint.get('legacy-host')?.resourceKind,'host');
  assert.equal(byFingerprint.get('legacy-csv')?.resourceKind,'csv');
  assert.equal(byFingerprint.get('legacy-ambiguous')?.resourceKind,'cluster');

  const queued=db.listDueNotificationEvents();
  assert.equal(queued.length,1);
  assert.equal(queued[0].transition?.alert?.resourceKind,'vm');
});
