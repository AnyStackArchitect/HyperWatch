// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {DatabaseSync} from 'node:sqlite';

const runtimeModule=fileURLToPath(new URL('../src/runtime-lease.mjs',import.meta.url));
const dbModule=fileURLToPath(new URL('../src/db.mjs',import.meta.url));
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));

const attemptCode=`
  import {pathToFileURL} from 'node:url';
  const {acquireRuntimeLease}=await import(pathToFileURL(process.argv[1]).href);
  try {
    acquireRuntimeLease(process.argv[2]);
    process.stdout.write('ACQUIRED');
    process.exit(0);
  } catch (error) {
    process.stdout.write('BLOCKED:'+error.message);
    process.exit(23);
  }
`;

test('runtime lease is process-exclusive and crash-safe for one data directory',{timeout:20000},async()=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-runtime-singleton-'));
  const holderCode=`
    import {pathToFileURL} from 'node:url';
    const {acquireRuntimeLease}=await import(pathToFileURL(process.argv[1]).href);
    acquireRuntimeLease(process.argv[2]);
    process.stdout.write('READY\\n');
    setTimeout(()=>process.exit(0),15000);
  `;
  const holder=spawn(process.execPath,['--input-type=module','-e',holderCode,runtimeModule,dir],{
    stdio:['ignore','pipe','pipe']
  });
  let stdout='',stderr='';
  holder.stdout.on('data',d=>stdout+=d);
  holder.stderr.on('data',d=>stderr+=d);

  try{
    for(let i=0;i<50&&!stdout.includes('READY')&&holder.exitCode==null;i++) await sleep(100);
    assert.match(stdout,/READY/,stderr||'first runtime never acquired the lease');

    const second=spawnSync(process.execPath,['--input-type=module','-e',attemptCode,runtimeModule,dir],{
      encoding:'utf8',
      timeout:5000
    });
    assert.equal(
      second.status,
      23,
      `second runtime was not blocked: status=${second.status} stdout=${second.stdout} stderr=${second.stderr}`
    );
    assert.match(second.stdout,/BLOCKED:Another HyperWatch runtime already owns this data directory/);

    // Force termination proves ownership is an OS lock, not a stale PID/file
    // convention. A replacement runtime must acquire immediately after the owner dies.
    holder.kill();
    await Promise.race([new Promise(resolve=>holder.once('exit',resolve)),sleep(3000)]);
    assert.ok(holder.exitCode != null || holder.signalCode != null,'runtime owner did not exit after forced termination');

    const replacement=spawnSync(process.execPath,['--input-type=module','-e',attemptCode,runtimeModule,dir],{
      encoding:'utf8',
      timeout:5000
    });
    assert.equal(
      replacement.status,
      0,
      `runtime lease stayed stale after owner exit: status=${replacement.status} stdout=${replacement.stdout} stderr=${replacement.stderr}`
    );
    assert.equal(replacement.stdout,'ACQUIRED');
  }finally{
    if(holder.exitCode==null) holder.kill();
    await Promise.race([new Promise(resolve=>holder.once('exit',resolve)),sleep(1500)]);
    await rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});


test('explicit runtime lease release permits controlled same-process teardown', async()=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-runtime-release-'));
  try{
    const moduleUrl=pathToFileURL(runtimeModule).href+'?release='+Date.now();
    const {acquireRuntimeLease}=await import(moduleUrl);
    const lease=acquireRuntimeLease(dir);

    const blocked=spawnSync(process.execPath,['--input-type=module','-e',attemptCode,runtimeModule,dir],{
      encoding:'utf8',
      timeout:5000
    });
    assert.equal(blocked.status,23,`second runtime was not blocked before release: ${blocked.stdout} ${blocked.stderr}`);

    assert.equal(lease.release(),true);
    assert.equal(lease.release(),false);

    const replacement=spawnSync(process.execPath,['--input-type=module','-e',attemptCode,runtimeModule,dir],{
      encoding:'utf8',
      timeout:5000
    });
    assert.equal(
      replacement.status,
      0,
      `replacement runtime could not acquire after explicit release: status=${replacement.status} stdout=${replacement.stdout} stderr=${replacement.stderr}`
    );
    assert.equal(replacement.stdout,'ACQUIRED');
  }finally{
    await rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});


test('a stale release handle cannot unlock a later acquisition', async()=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-runtime-generation-'));
  const moduleUrl=pathToFileURL(runtimeModule).href+'?generation='+Date.now();
  const {acquireRuntimeLease}=await import(moduleUrl);
  try{
    const first=acquireRuntimeLease(dir);
    assert.equal(first.release(),true);
    const second=acquireRuntimeLease(dir);
    assert.equal(first.release(),false,'stale release handle must not release the replacement lease');

    const blocked=spawnSync(process.execPath,['--input-type=module','-e',attemptCode,runtimeModule,dir],{
      encoding:'utf8',
      timeout:5000
    });
    assert.equal(blocked.status,23,`stale release unlocked replacement lease: ${blocked.stdout} ${blocked.stderr}`);
    assert.equal(second.release(),true);
  }finally{
    await rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});


test('failed database initialization releases singleton ownership before the process exits',{timeout:15000},async()=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-runtime-startup-failure-'));
  const brokenPath=path.join(dir,'hyperwatch.db');
  const fixture=new DatabaseSync(brokenPath);
  fixture.exec('CREATE TABLE unrelated_fixture(id INTEGER PRIMARY KEY);');
  fixture.close();

  const failedImporterCode=`
    import {pathToFileURL} from 'node:url';
    process.env.HYPERWATCH_DATA_DIR=process.argv[2];
    try {
      await import(pathToFileURL(process.argv[1]).href);
      process.stdout.write('UNEXPECTED_SUCCESS\\n');
      process.exit(9);
    } catch (error) {
      process.stdout.write('FAILED_AND_ALIVE\\n');
      setTimeout(()=>process.exit(0),10000);
    }
  `;
  const holder=spawn(process.execPath,['--input-type=module','-e',failedImporterCode,dbModule,dir],{
    stdio:['ignore','pipe','pipe']
  });
  let stdout='',stderr='';
  holder.stdout.on('data',d=>stdout+=d);
  holder.stderr.on('data',d=>stderr+=d);

  try{
    for(let i=0;i<50&&!stdout.includes('FAILED_AND_ALIVE')&&holder.exitCode==null;i++) await sleep(100);
    assert.match(stdout,/FAILED_AND_ALIVE/,stderr||'database startup failure fixture did not reach the held-open state');

    const replacement=spawnSync(process.execPath,['--input-type=module','-e',attemptCode,runtimeModule,dir],{
      encoding:'utf8',
      timeout:5000
    });
    assert.equal(
      replacement.status,
      0,
      `failed database initialization stranded runtime ownership: status=${replacement.status} stdout=${replacement.stdout} stderr=${replacement.stderr}`
    );
    assert.equal(replacement.stdout,'ACQUIRED');
  }finally{
    if(holder.exitCode==null) holder.kill();
    await Promise.race([new Promise(resolve=>holder.once('exit',resolve)),sleep(1500)]);
    await rm(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});
