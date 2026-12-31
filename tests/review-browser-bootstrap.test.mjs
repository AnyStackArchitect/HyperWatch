// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {readDevToolsActivePort} from './browser/devtools-port.mjs';

const reviewSource=await readFile('./tests/browser/review.mjs','utf8');

test('browser bootstrap retries while DevToolsActivePort is transiently locked',()=>{
  let reads=0;
  const fsApi={
    existsSync:()=>true,
    readFileSync:()=>{
      reads++;
      if(reads===1){const error=new Error('locked');error.code='EBUSY';throw error;}
      return '9222\n/devtools/browser/abc\n';
    }
  };
  assert.equal(readDevToolsActivePort(fsApi,'DevToolsActivePort'),null);
  assert.deepEqual(readDevToolsActivePort(fsApi,'DevToolsActivePort'),['9222','/devtools/browser/abc']);
});

test('browser bootstrap waits for a complete endpoint file and surfaces unexpected errors',()=>{
  const incomplete={existsSync:()=>true,readFileSync:()=> '9222\n'};
  assert.equal(readDevToolsActivePort(incomplete,'DevToolsActivePort'),null);
  const unexpected={existsSync:()=>true,readFileSync:()=>{const error=new Error('boom');error.code='EIO';throw error;}};
  assert.throws(()=>readDevToolsActivePort(unexpected,'DevToolsActivePort'),/boom/);
});


test('browser regression teardown is deterministic after durable evidence',()=>{
  assert.match(reviewSource,/fs\.writeFileSync\(path\.join\(output,'results\.json'\),JSON\.stringify\(report,null,2\)\)/);
  const evidenceIndex=reviewSource.indexOf("fs.writeFileSync(path.join(output,'results.json')");
  const exitIndex=reviewSource.indexOf('process.exit(finalExitCode)');
  assert.ok(evidenceIndex>=0 && exitIndex>evidenceIndex,'browser harness must persist evidence before explicit exit');
});


// Execute the actual bounded listener teardown with synthetic listeners. This
// checks both owned HTTP servers and fault isolation, rather than pinning an
// obsolete spelling of the previous single-server implementation.
const teardownStart=reviewSource.indexOf(' for(const listener of [splashServer,publicationServer])if(listener){');
const teardownEnd=reviewSource.indexOf(" fs.writeFileSync(path.join(output,'app.log')",teardownStart);
assert.ok(teardownStart>=0 && teardownEnd>teardownStart);
const teardown=new (Object.getPrototypeOf(async function(){}).constructor)('splashServer','publicationServer','sleep',reviewSource.slice(teardownStart,teardownEnd));
test('actual browser teardown closes both splash and publication listeners with bounded waits',async()=>{
  const calls=[];
  const server=name=>({closeAllConnections(){calls.push(name+':connections');},close(done){calls.push(name+':close');done();}});
  await teardown(server('splash'),server('publication'),async milliseconds=>{assert.equal(milliseconds,1000);});
  assert.deepEqual(calls,['splash:connections','splash:close','publication:connections','publication:close']);
});
test('actual listener teardown isolates close faults and does not await an unconfirmed close forever',async()=>{
  const calls=[];
  await teardown({closeAllConnections(){throw new Error('FAKE_CLOSE_ALL');},close(){calls.push('hanging-close');}},
    {closeAllConnections(){calls.push('publication-connections');},close(){calls.push('publication-close');throw new Error('FAKE_CLOSE');}},
    async milliseconds=>{assert.equal(milliseconds,1000);calls.push('bounded-wait');});
  assert.deepEqual(calls,['hanging-close','bounded-wait','publication-connections','publication-close','bounded-wait']);
  await teardown(null,null,()=>{throw new Error('No listener should need a wait');});
});
