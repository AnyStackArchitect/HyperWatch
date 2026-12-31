// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {dueMaintenanceNotices, markNoticeFailed, markNoticeSent, pruneNoticeState} from '../src/maintenance-notices.mjs';
import {renderMaintenanceEmail} from '../src/email.mjs';

const window=(over={})=>({id:'mw1',scopeType:'cluster',clusterId:'c1',clusterName:'HV-PROD',resources:[],startsAt:'2026-12-20T10:00:00Z',endsAt:'2026-12-20T12:00:00Z',
  endedAt:null,reason:'Host patching',description:'Monthly updates\nReboot each node',createdBy:'LAB\\eric',endedBy:null,...over});

test('a maintenance window is announced once when it starts and once when it ends (HW-36)',()=>{
  assert.deepEqual(dueMaintenanceNotices([window()],{},'2026-12-20T09:59:00Z'),[],'upcoming window announced early');
  const start=dueMaintenanceNotices([window()],{},'2026-12-20T10:00:30Z');
  assert.deepEqual(start.map(n=>n.kind),['started']);
  let state=markNoticeSent({},start[0],'2026-12-20T10:00:31Z');
  assert.deepEqual(dueMaintenanceNotices([window()],state,'2026-12-20T11:00:00Z'),[],'start announced twice');
  const end=dueMaintenanceNotices([window()],state,'2026-12-20T12:00:05Z');
  assert.deepEqual(end.map(n=>n.kind),['ended']);
  state=markNoticeSent(state,end[0],'2026-12-20T12:00:06Z');
  assert.deepEqual(dueMaintenanceNotices([window()],state,'2026-12-20T13:00:00Z'),[]);
  // Manual end, and a window that disappears after starting, are announced as ended.
  const manual=window({endsAt:null,endedAt:'2026-12-20T10:30:00Z',endedBy:'LAB\\eric'});
  const started=markNoticeSent({},{kind:'started',window:window({endsAt:null})},'2026-12-20T10:00:31Z');
  assert.deepEqual(dueMaintenanceNotices([manual],started,'2026-12-20T10:30:10Z').map(n=>n.kind),['ended']);
  assert.deepEqual(dueMaintenanceNotices([],started,'2026-12-20T10:30:10Z').map(n=>n.kind),['ended']);
  // A window that was created already ended is never announced.
  assert.deepEqual(dueMaintenanceNotices([window({endsAt:'2026-12-20T10:10:00Z'})],{},'2026-12-20T11:00:00Z'),[]);
});

test('failed maintenance notices back off and old state is pruned',()=>{
  const notice={kind:'started',window:window()};
  const failed=markNoticeFailed({},notice,new Error('SMTP 451'),'2026-12-20T10:00:30Z',30000);
  assert.deepEqual(dueMaintenanceNotices([window()],failed,'2026-12-20T10:00:45Z'),[],'retried before backoff');
  assert.deepEqual(dueMaintenanceNotices([window()],failed,'2026-12-20T10:01:01Z').map(n=>n.kind),['started']);
  const again=markNoticeFailed(failed,notice,new Error('SMTP 451'),'2026-12-20T10:01:01Z',30000);
  assert.equal(again.mw1.retry.attempts,2);
  const old=pruneNoticeState({mw1:{startedAt:'2026-10-01T00:00:00Z',endedAt:'2026-10-01T01:00:00Z'}},'2026-12-20T00:00:00Z');
  assert.deepEqual(old,{});
});

test('maintenance emails say what started or ended, for what scope, and escape content',()=>{
  const started=renderMaintenanceEmail({kind:'started',window:window({reason:'Patch <night>'}),settings:{subjectPrefix:'[HyperWatch]'}});
  assert.equal(started.subject,'[HyperWatch] [MAINTENANCE STARTED] Patch <night> — HV-PROD');
  assert.match(started.text,/Alert emails for this scope are held until maintenance ends/);
  assert.match(started.text,/Scheduled end: Dec 20, 2026, 12:00 PM UTC/);
  assert.match(started.html,/Patch &lt;night&gt;/);assert.doesNotMatch(started.html,/<night>/);
  const ended=renderMaintenanceEmail({kind:'ended',window:window({endedAt:'2026-12-20T11:15:00Z',endedBy:'LAB\\eric'})});
  assert.match(ended.subject,/\[MAINTENANCE ENDED\] Host patching — HV-PROD/);
  assert.match(ended.text,/Ended: Dec 20, 2026, 11:15 AM UTC/);assert.match(ended.text,/Ended by: LAB\\eric/);
  const global=renderMaintenanceEmail({kind:'started',window:window({scopeType:'global',clusterName:''})});
  assert.match(global.subject,/Entire estate/);
  const resources=renderMaintenanceEmail({kind:'started',window:window({scopeType:'resource',resources:[{kind:'vm',name:'APP01'},{kind:'host',name:'HV1'}]})});
  assert.match(resources.subject,/HV-PROD · VM APP01, HOST HV1/);
});
