// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {createPrivilegedActionAudit} from '../src/privileged-action-audit.mjs';

const identity={actor:'CONTOSO\\admin',role:'Admin',authType:'windows',action:'system.backup',method:'POST',path:'/api/system/backup',remoteAddress:'127.0.0.1'};

test('privileged action completion updates its durable attributed attempt exactly once',()=>{
  const writes=[],updates=[],times=['2026-12-14T10:00:00.000Z','2026-12-14T10:00:02.000Z'];
  const action=createPrivilegedActionAudit({...identity,operationId:'action-1',now:()=>times.shift(),
    audit:event=>{writes.push(event);return 17;},completeAudit:(id,event)=>{updates.push({id,event});return true;}});
  assert.equal(writes.length,1);
  assert.deepEqual(writes[0],{...identity,eventType:'privileged.action',occurredAt:'2026-12-14T10:00:00.000Z',outcome:'attempted',
    details:{operationId:'action-1',phase:'attempt',startedAt:'2026-12-14T10:00:00.000Z'}});
  assert.equal(action.complete({outcome:'success',statusCode:201,details:{schemaVersion:9,operationId:'spoofed',phase:'spoofed'}}),true);
  assert.equal(action.complete({outcome:'failed',statusCode:500}),false);
  assert.deepEqual(updates,[{id:17,event:{outcome:'success',statusCode:201,
    details:{operationId:'action-1',phase:'complete',startedAt:'2026-12-14T10:00:00.000Z',completedAt:'2026-12-14T10:00:02.000Z',schemaVersion:9}}}]);
  assert.equal(writes.length,1);
});

test('client disconnect remains transport evidence while later operation failure completes the attempt',()=>{
  const writes=[],updates=[],times=['2026-12-14T11:00:00.000Z','2026-12-14T11:00:01.000Z','2026-12-14T11:00:03.000Z'];
  const action=createPrivilegedActionAudit({...identity,operationId:'action-2',now:()=>times.shift(),
    audit:event=>{writes.push(event);return 23;},completeAudit:(id,event)=>{updates.push({id,event});return true;}});
  assert.equal(action.transportClosed({statusCode:201}),true);
  assert.equal(action.transportClosed({statusCode:201}),false);
  assert.equal(action.complete({outcome:'failed',statusCode:502,details:{error:'bounded failure'}}),true);
  assert.equal(writes.length,2);
  assert.deepEqual(writes[1],{...identity,eventType:'privileged.action.transport',occurredAt:'2026-12-14T11:00:01.000Z',outcome:'disconnected',statusCode:201,
    details:{operationId:'action-2',phase:'transport',startedAt:'2026-12-14T11:00:00.000Z',disconnectedAt:'2026-12-14T11:00:01.000Z'}});
  assert.deepEqual(updates,[{id:23,event:{outcome:'failed',statusCode:502,
    details:{error:'bounded failure',operationId:'action-2',phase:'complete',startedAt:'2026-12-14T11:00:00.000Z',completedAt:'2026-12-14T11:00:03.000Z'}}}]);
});

test('completion falls back to a final record when the attempt id is unavailable',()=>{
  const writes=[],times=['2026-12-14T12:00:00.000Z','2026-12-14T12:00:04.000Z'];
  const action=createPrivilegedActionAudit({...identity,operationId:'action-3',now:()=>times.shift(),
    audit:event=>{writes.push(event);return writes.length===1?null:31;},completeAudit:()=>{throw new Error('No attempt id may be updated.');}});
  assert.equal(action.complete({outcome:'indeterminate',statusCode:502}),true);
  assert.equal(writes.length,2);
  assert.equal(writes[1].outcome,'indeterminate');
  assert.equal(writes[1].details.operationId,'action-3');
  assert.equal(writes[1].details.phase,'complete');
});

test('server dispatch and backup completion use the operation lifecycle boundary',()=>{
  const server=fs.readFileSync(new URL('../src/server.mjs',import.meta.url),'utf8');
  const routes=fs.readFileSync(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.match(server,/createPrivilegedActionAudit\(\{[\s\S]*?Object\.defineProperty\(req,'hyperwatchPrivilegedAction'/);
  assert.match(server,/res\.once\('close',responseClosed\)[\s\S]*?res\.once\('finish',[\s\S]*?completePrivilegedAction\(\)/);
  assert.match(server,/const handled = await api\(req, res, url\);[\s\S]*?completePrivilegedAction\(\);[\s\S]*?return;/);
  const start=routes.indexOf("if (req.method === 'POST' && url.pathname === '/api/system/backup')");
  const end=routes.indexOf("if (req.method === 'GET' && url.pathname === '/api/system/export')",start);
  const backup=routes.slice(start,end);
  assert.match(backup,/catch \(error\) \{[\s\S]*?hyperwatchPrivilegedAction\?\.complete\(\{[\s\S]*?throw failure/);
  assert.match(backup,/hyperwatchPrivilegedAction\?\.complete\(\{outcome:'success',statusCode:201[\s\S]*?return json\(res,201/);
});
