// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {mkdtemp, rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const temp = await mkdtemp(path.join(os.tmpdir(), 'hyperwatch-notify-'));
process.env.HYPERWATCH_DATA_DIR = temp;
process.env.HYPERWATCH_SMTP_RETRY_BASE_MS = '1000';

const db = await import('../src/db.mjs');
const runtime = await import('../src/runtime.mjs');

let failFirst = true;
let connections = 0;
const server = net.createServer(socket => {
  connections++;
  socket.write('220 test.local ESMTP\r\n');
  let dataMode = false;
  let buffer = '';
  socket.on('data', chunk => {
    buffer += chunk.toString();
    while (buffer.includes('\r\n')) {
      const index = buffer.indexOf('\r\n');
      const line = buffer.slice(0, index);
      buffer = buffer.slice(index + 2);

      if (dataMode) {
        if (line === '.') {
          dataMode = false;
          socket.write('250 queued\r\n');
        }
        continue;
      }

      if (/^EHLO /.test(line)) socket.write('250 test.local\r\n');
      else if (/^MAIL FROM:/.test(line)) {
        if (failFirst) socket.write('451 temporary failure\r\n');
        else socket.write('250 ok\r\n');
      } else if (/^RCPT TO:/.test(line)) socket.write('250 ok\r\n');
      else if (line === 'DATA') {
        dataMode = true;
        socket.write('354 continue\r\n');
      } else if (line === 'QUIT') {
        socket.write('221 bye\r\n');
        socket.end();
      }
    }
  });
});

await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
const port = server.address().port;
process.env.HYPERWATCH_SMTP_ALLOWLIST=JSON.stringify([{host:'127.0.0.1',port,addresses:['127.0.0.1'],tlsServername:'127.0.0.1'}]);

after(async () => {
  await new Promise(resolve => server.close(resolve));
  db.db.close();
  await rm(temp, {recursive:true, force:true, maxRetries:5, retryDelay:100});
});

const makeTransition = (fingerprint, title) => {
  const now = new Date().toISOString();
  return {
    type:'new',
    alert:{
      id:fingerprint,
      clusterId:'notify-cluster',
      clusterName:'HV-NOTIFY',
      severity:'critical',
      category:'storage',
      resource:'CSV01',
      title,
      message:title,
      firstSeenAt:now,
      lastSeenAt:now,
      active:true,
      fingerprint
    }
  };
};

test('SMTP settings never expose encrypted credential material',()=>{
  runtime.saveSmtp({
    enabled:true,
    host:'127.0.0.1',
    port,
    security:'none',
    username:'',
    password:'super-secret',
    from:'hyperwatch@test.local',
    to:'ops@test.local',
    minSeverity:'warning',
    sendResolved:true,
    timeoutMs:2000,
    senderName:'HyperWatch',
    subjectPrefix:'[HyperWatch]',
    dashboardUrl:'',
    includeDashboardLink:false
  });
  const loaded=runtime.loadSmtp();
  assert.equal(loaded.password,'super-secret');
  assert.equal(Object.prototype.hasOwnProperty.call(loaded,'passwordEnc'),false);
  const migratedPolicy=runtime.loadNotificationPolicy();
  assert.equal(migratedPolicy.minSeverity,'warning');
  assert.deepEqual(migratedPolicy.recipients,['ops@test.local']);
});

test('failed SMTP alert delivery is durable, ordered, retried, and clears after recovery',async()=>{
  const first=makeTransition('notify-fp-1','First critical');
  const second=makeTransition('notify-fp-2','Second critical');
  assert.equal(db.queueNotificationEvents([first,second]),2);

  await runtime.drainNotificationOutbox();
  let queued=db.listDueNotificationEvents();
  assert.equal(queued.length,2);
  assert.equal(queued[0].attempts,1);
  assert.equal(queued[1].attempts,0);
  assert.equal(connections,1);
  assert.ok(db.listActiveAlerts().some(a=>a.title==='SMTP delivery failed'));

  failFirst=false;
  db.db.prepare("UPDATE notification_outbox SET next_attempt_at=? WHERE id=?").run(
    new Date(Date.now()-1000).toISOString(),
    queued[0].id
  );

  await runtime.drainNotificationOutbox();
  queued=db.listDueNotificationEvents();
  assert.equal(queued.length,0);
  assert.equal(connections,3);
  assert.equal(db.listActiveAlerts().some(a=>a.title==='SMTP delivery failed'),false);
  const status=runtime.loadSmtpDeliveryStatus();
  assert.equal(status.pending,0);
  assert.ok(status.lastSuccessAt);
});


test('corrupt pinned snapshot context cannot block queued alert delivery',async()=>{
  failFirst=false;
  const c={
    id:'notify-corrupt-context',
    name:'HV-CONTEXT',
    endpoint:'hv-context.local',
    pollIntervalSeconds:60,
    enabled:true,
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);
  const now=new Date().toISOString();
  db.commitSuccessfulPoll({
    clusterId:c.id,
    clusterName:c.name,
    collectedAt:now,
    nodes:[],
    csvs:[],
    vms:[],
    alerts:[{
      id:'context-alert',
      clusterId:c.id,
      clusterName:c.name,
      severity:'critical',
      category:'storage',
      resource:'CSV01',
      title:'Context alert',
      message:'deliver even if context is corrupt',
      firstSeenAt:now,
      lastSeenAt:now,
      active:true,
      fingerprint:'context-alert-fingerprint'
    }],
    health:{score:50}
  });

  db.db.prepare('UPDATE snapshots SET payload_json=? WHERE cluster_id=? AND collected_at=?')
    .run('{broken-json',c.id,now);

  const before=db.listDueNotificationEvents().length;
  assert.equal(before,1);
  await runtime.drainNotificationOutbox();
  assert.equal(db.listDueNotificationEvents().length,0);
});


test('notification policy filters transitions before they enter the durable outbox',()=>{
  runtime.saveNotificationPolicy({
    name:'Default email policy',
    minSeverity:'critical',
    events:{new:true,escalated:false,resolved:false},
    categories:{storage:false,compute:true},
    recipients:['routing@test.local']
  });

  const c={
    id:'notify-policy-filter',
    name:'HV-POLICY',
    endpoint:'hv-policy.local',
    pollIntervalSeconds:60,
    enabled:true,
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertCluster(c);

  const alert=(fingerprint,severity,category,title)=>({
    id:fingerprint,
    clusterId:c.id,
    clusterName:c.name,
    severity,
    category,
    resource:'RESOURCE01',
    title,
    message:title,
    firstSeenAt:new Date().toISOString(),
    lastSeenAt:new Date().toISOString(),
    active:true,
    fingerprint
  });
  let sequence=0;
  const baseTime=Date.now();
  const commit=alerts=>db.commitSuccessfulPoll({
    clusterId:c.id,
    clusterName:c.name,
    collectedAt:new Date(baseTime+(++sequence)*1000).toISOString(),
    nodes:[],csvs:[],vms:[],alerts,health:{score:50}
  });

  commit([alert('cpu-a','warning','compute','CPU warning')]);
  assert.equal(db.listDueNotificationEvents().length,0);

  commit([alert('cpu-a','critical','compute','CPU critical')]);
  assert.equal(db.listDueNotificationEvents().length,0);

  commit([alert('storage-a','critical','storage','Storage critical')]);
  assert.equal(db.listDueNotificationEvents().length,0);

  commit([alert('cpu-b','critical','compute','New CPU critical')]);
  const queued=db.listDueNotificationEvents();
  assert.equal(queued.length,1);
  assert.equal(queued[0].transition.type,'new');
  assert.equal(queued[0].transition.alert.title,'New CPU critical');
  assert.deepEqual(runtime.loadNotificationPolicy().recipients,['routing@test.local']);

  db.completeNotificationEvent(queued[0].id);
});


test('queued notifications are rechecked against the current routing policy before retry delivery', async () => {
  runtime.saveNotificationPolicy({
    name:'Default email policy',
    minSeverity:'warning',
    events:{new:true,escalated:true,resolved:true},
    categories:{storage:true},
    recipients:['routing@test.local']
  });

  const queuedTransition=makeTransition('notify-policy-recheck','Queued before exclusion');
  assert.equal(db.queueNotificationEvents([queuedTransition]),1);
  assert.equal(db.listDueNotificationEvents().length,1);

  runtime.saveNotificationPolicy({
    name:'Default email policy',
    minSeverity:'warning',
    events:{new:true,escalated:true,resolved:true},
    categories:{storage:false},
    recipients:['routing@test.local']
  });

  const beforeConnections=connections;
  await runtime.drainNotificationOutbox();
  assert.equal(db.listDueNotificationEvents().length,0);
  assert.equal(connections,beforeConnections);
});


test('future retry backoff cannot starve a newer due notification beyond the delivery batch size',async()=>{
  failFirst=false;
  runtime.saveNotificationPolicy({
    name:'Default email policy',
    minSeverity:'warning',
    events:{new:true,escalated:true,resolved:true},
    categories:{storage:true},
    recipients:['routing@test.local']
  });

  const backedOff=Array.from({length:25},(_,i)=>
    makeTransition('notify-backed-off-'+i,'Backed off critical '+i)
  );
  const dueNow=makeTransition('notify-due-now','Due now critical');
  assert.equal(db.queueNotificationEvents([...backedOff,dueNow]),26);

  const queued=db.listDueNotificationEvents(100);
  const futureAt=new Date(Date.now()+60000).toISOString();
  for(const item of queued.filter(item=>item.fingerprint.startsWith('notify-backed-off-'))){
    db.db.prepare('UPDATE notification_outbox SET next_attempt_at=? WHERE id=?').run(futureAt,item.id);
  }

  const beforeConnections=connections;
  await runtime.drainNotificationOutbox();

  const remaining=db.listDueNotificationEvents(100);
  assert.equal(remaining.length,25);
  assert.ok(remaining.every(item=>item.fingerprint.startsWith('notify-backed-off-')));
  assert.equal(remaining.some(item=>item.fingerprint==='notify-due-now'),false);
  assert.equal(connections,beforeConnections+1);

  for(const item of remaining) db.completeNotificationEvent(item.id);
});


test('corrupt retry timestamp is treated as immediately deliverable instead of stranding mail',async()=>{
  failFirst=false;
  runtime.saveNotificationPolicy({
    name:'Default email policy',
    minSeverity:'warning',
    events:{new:true,escalated:true,resolved:true},
    categories:{storage:true},
    recipients:['routing@test.local']
  });

  const transition=makeTransition('notify-corrupt-retry-at','Corrupt retry timestamp');
  assert.equal(db.queueNotificationEvents([transition]),1);
  const queued=db.listDueNotificationEvents().find(item=>item.fingerprint==='notify-corrupt-retry-at');
  assert.ok(queued);
  db.db.prepare('UPDATE notification_outbox SET next_attempt_at=? WHERE id=?').run('not-a-timestamp',queued.id);

  const beforeConnections=connections;
  await runtime.drainNotificationOutbox();

  assert.equal(db.listDueNotificationEvents().some(item=>item.fingerprint==='notify-corrupt-retry-at'),false);
  assert.equal(connections,beforeConnections+1);
});


test('notification lifecycle remains ordered per alert fingerprint while unrelated retries can be bypassed',async()=>{
  failFirst=false;
  runtime.saveNotificationPolicy({
    name:'Default email policy',
    minSeverity:'warning',
    events:{new:true,escalated:true,resolved:true},
    categories:{storage:true},
    recipients:['routing@test.local']
  });

  const first=makeTransition('notify-ordered-lifecycle','Ordered lifecycle');
  const resolved={
    type:'resolved',
    alert:{
      ...first.alert,
      active:false,
      resolvedAt:new Date().toISOString(),
      lastSeenAt:new Date().toISOString()
    }
  };
  assert.equal(db.queueNotificationEvents([first,resolved]),2);

  const queued=db.listDueNotificationEvents(100).filter(item=>item.fingerprint==='notify-ordered-lifecycle');
  assert.equal(queued.length,2);
  db.db.prepare('UPDATE notification_outbox SET next_attempt_at=? WHERE id=?').run(
    new Date(Date.now()+60000).toISOString(),
    queued[0].id
  );

  const beforeBlocked=connections;
  await runtime.drainNotificationOutbox();
  assert.equal(connections,beforeBlocked);
  assert.equal(db.listDueNotificationEvents(100).filter(item=>item.fingerprint==='notify-ordered-lifecycle').length,2);

  db.db.prepare('UPDATE notification_outbox SET next_attempt_at=? WHERE id=?').run(
    new Date(Date.now()-1000).toISOString(),
    queued[0].id
  );
  await runtime.drainNotificationOutbox();

  const afterFirst=db.listDueNotificationEvents(100).filter(item=>item.fingerprint==='notify-ordered-lifecycle');
  assert.equal(afterFirst.length,1);
  assert.equal(afterFirst[0].transition.type,'resolved');

  await runtime.drainNotificationOutbox();
  assert.equal(db.listDueNotificationEvents(100).some(item=>item.fingerprint==='notify-ordered-lifecycle'),false);
});


test('Step 2 queued standalone notifications retain target type even if snapshot context later disappears',()=>{
  runtime.saveNotificationPolicy({
    name:'Default email policy',
    minSeverity:'warning',
    events:{new:true,escalated:true,resolved:true},
    categories:{compute:true,collection:true,operations:true,notification:true},
    recipients:['routing@test.local']
  });
  const target={
    id:'notify-standalone-target',
    name:'HV-STANDALONE-NOTIFY',
    endpoint:'hv-standalone-notify.local',
    targetType:'standalone',
    stableIdentity:'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString(),
    lastError:null
  };
  db.insertTarget(target);
  const now=new Date().toISOString();
  const fingerprint='notify-standalone-host-cpu';
  db.commitSuccessfulPoll({
    clusterId:target.id,
    clusterName:target.name,
    targetType:'standalone',
    stableIdentity:target.stableIdentity,
    collectedAt:now,
    nodes:[{name:target.name,state:'Up'}],
    csvs:[],
    vms:[],
    alerts:[{
      id:fingerprint,
      clusterId:target.id,
      clusterName:target.name,
      severity:'warning',
      category:'compute',
      resourceKind:'host',
      resource:target.name,
      title:'Host CPU high',
      message:'Host CPU is high.',
      firstSeenAt:now,
      lastSeenAt:now,
      active:true,
      fingerprint
    }],
    health:{score:90,model:'standalone'}
  });
  const queued=db.listDueNotificationEvents().find(item=>item.transition?.alert?.fingerprint===fingerprint);
  assert.ok(queued);
  assert.equal(queued.transition.alert.targetType,'standalone');
  db.completeNotificationEvent(queued.id);
  db.deleteCluster(target.id);
});
