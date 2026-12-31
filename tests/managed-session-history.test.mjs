// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createManagedSessionHistory,managedSessionProvider} from '../src/managed-session-history.mjs';

test('sessions of the local gateway appear in the remote session history with their end',async t=>{
  const data=fs.mkdtempSync(path.join(os.tmpdir(),'hw-session-history-'));
  const previous=process.env.HYPERWATCH_DATA_DIR;process.env.HYPERWATCH_DATA_DIR=data;
  const db=await import('../src/db.mjs');
  t.after(()=>{db.closeDatabase?.();if(previous===undefined)delete process.env.HYPERWATCH_DATA_DIR;else process.env.HYPERWATCH_DATA_DIR=previous;
    try{fs.rmSync(data,{recursive:true,force:true});}catch{}});
  const errors=[];
  const history=createManagedSessionHistory({create:db.createRemoteAccessSession,end:db.endRemoteAccessSession,
    endInterrupted:db.endInterruptedRemoteAccessSessions,log:{error:message=>errors.push(message)}});
  const session={actor:'LAB\\operator',role:'Operator',clusterId:'c1',clusterName:'Cluster',vmId:'v1',vmName:'VM',target:'10.0.0.5'};
  history.record({event:'started',id:'one',...session});
  history.record({event:'started',id:'two',...session});
  history.record({event:'failed',id:'three',...session});
  history.record({event:'ended',id:'one',...session});
  const external=db.createRemoteAccessSession({id:'external',...session,provider:'guacamole'});
  const read=id=>db.getRemoteAccessSession(id);
  assert.equal(read('one').state,'ended');assert.ok(read('one').endedAt);
  assert.equal(read('two').state,'issued');assert.equal(read('two').provider,managedSessionProvider);
  assert.equal(read('three').state,'failed');assert.ok(read('three').endedAt);assert.match(read('three').failure,/could not be started/);
  // After a restart no session of the local gateway is still open.
  history.recover();
  assert.equal(read('two').state,'ended');assert.match(read('two').failure,/restarted/);
  assert.equal(read('one').failure,null);assert.deepEqual(read('external'),external);
  // A session is never refused because its history could not be written.
  history.record({event:'started',id:'one',...session});assert.equal(errors.length,1);
});
