// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mkdtemp, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {prepareLifecycle} from '../src/lifecycle.mjs';

const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-maint-restart-'));
process.env.HYPERWATCH_DATA_DIR=temp;
prepareLifecycle({dataDir:temp,configPath:path.join(temp,'missing.ps1'),appVersion:'0.7.0'});

const seeded=new DatabaseSync(path.join(temp,'hyperwatch.db'));
const now=new Date().toISOString();
seeded.prepare('INSERT INTO clusters(id,name,endpoint,poll_interval_seconds,enabled,created_at,last_poll_at,last_error,last_attempt_at,last_success_at,collection_profile_id,consecutive_failures) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)')
  .run('c1','HV-RESTART','hv-restart.local',60,1,now,now,null,now,now,'primary',0);
seeded.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)').run(
  'c1',
  now,
  JSON.stringify({
    clusterId:'c1',
    clusterName:'HV-RESTART',
    collectedAt:now,
    csvs:[],
    nodes:[],
    vms:[{name:'APP01'}]
  })
);
seeded.prepare(`
  INSERT INTO alerts(id,cluster_id,cluster_name,severity,category,resource_kind,resource,title,message,first_seen_at,last_seen_at,active,fingerprint,resolved_at)
  VALUES(?,?,?,?,?,?,?,?,?,?,?,1,?,NULL)
`).run(
  'cluster-scoped-alert','c1','HV-RESTART','warning','operations','cluster','APP01',
  'Intentionally cluster scoped','test',now,now,'restart-cluster-alert'
);
seeded.prepare(`
  INSERT INTO notification_outbox(event_key,cluster_id,fingerprint,transition_type,payload_json,created_at,attempts,next_attempt_at,last_attempt_at,last_error)
  VALUES(?,?,?,?,?,?,0,?,NULL,NULL)
`).run(
  'cluster-scoped-outbox',
  'c1',
  'restart-cluster-outbox',
  'new',
  JSON.stringify({
    transition:{
      type:'new',
      alert:{
        id:'restart-cluster-outbox',
        clusterId:'c1',
        clusterName:'HV-RESTART',
        severity:'warning',
        category:'operations',
        resourceKind:'cluster',
        resource:'APP01',
        title:'Intentionally cluster scoped queued event',
        message:'test',
        firstSeenAt:now,
        lastSeenAt:now,
        active:true,
        fingerprint:'restart-cluster-outbox'
      }
    },
    snapshotCollectedAt:now
  }),
  now,
  now
);
seeded.close();

const db=await import('../src/db.mjs');

after(async()=>{
  db.db.close();
  await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
});

test('schema-7 startup does not reinterpret intentional cluster-scoped alerts',()=>{
  const alert=db.listActiveAlerts().find(item=>item.fingerprint==='restart-cluster-alert');
  assert.ok(alert);
  assert.equal(alert.resourceKind,'cluster');

  const queued=db.listDueNotificationEvents(100).find(item=>item.fingerprint==='restart-cluster-outbox');
  assert.ok(queued);
  assert.equal(queued.transition?.alert?.resourceKind,'cluster');
});
