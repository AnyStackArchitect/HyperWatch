// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {collectionIdentityFromServiceStatus,getServiceIpcStatus,shareBriefly} from '../src/service-health.mjs';

test('legacy runtime does not probe new service pipes',async()=>{
  let calls=0;
  const result=await getServiceIpcStatus({coreService:false,call:async()=>{calls++;}});
  assert.equal(result.mode,'legacy');
  assert.equal(calls,0);
});

test('Core service health probes Collector and Host Helper independently',async()=>{
  const calls=[];
  const result=await getServiceIpcStatus({
    coreService:true,
    call:async service=>{
      calls.push(service);
      if(service==='helper')throw new Error('helper failed\ninternal detail');
      return {result:{state:'ready',account:'NT AUTHORITY\\LOCAL SERVICE',sid:'S-1-5-19'}};
    }
  });
  assert.deepEqual(calls.sort(),['collector','helper']);
  assert.equal(result.mode,'services');
  assert.equal(result.collector.ok,true);
  assert.equal(result.helper.ok,false);
  assert.equal(result.helper.error,'helper failed internal detail');
});

test('any number of status requests make one service call, and a later one reads again',async()=>{
  let calls=0,time=0,answer;
  const read=shareBriefly(()=>{calls++;return new Promise(resolve=>{answer=resolve;});},{reuseMs:2000,now:()=>time});
  const waiting=Array.from({length:200},()=>read());
  await Promise.resolve();
  time=60000;
  waiting.push(read());
  assert.equal(calls,1,'a slow answer is still shared');
  answer('ready');
  assert.deepEqual([...new Set(await Promise.all(waiting))],['ready']);
  time+=1999;assert.equal(await read(),'ready');assert.equal(calls,1);
  time+=1;const later=read();await Promise.resolve();assert.equal(calls,2);
  answer('changed');assert.equal(await later,'changed');
});

test('a failed shared status read is reported to every caller and then tried again',async()=>{
  let calls=0,time=0;
  const read=shareBriefly(async()=>{if(++calls===1)throw new Error('unavailable');return 'ready';},{reuseMs:10,now:()=>time});
  const results=await Promise.allSettled([read(),read()]);
  assert.deepEqual(results.map(item=>item.reason?.message),['unavailable','unavailable']);
  time=10;assert.equal(await read(),'ready');assert.equal(calls,2);
});

test('system status routes read the services only through the shared request',async()=>{
  const routes=await readFile(new URL('../src/routes.mjs',import.meta.url),'utf8');
  assert.equal(routes.match(/getServiceIpcStatus\(/g).length,1);
  assert.equal(routes.match(/getCollectorVaultStatus\(/g).length,1);
});

test('Collector service status projects collection identity without secrets',()=>{
  const identity=collectionIdentityFromServiceStatus({
    mode:'services',
    collector:{ok:true,account:'CONTOSO\\gmsa-hw$',sid:'S-1-5-21-1-2-3-1001'}
  });
  assert.equal(identity.status.configuredAccount,'CONTOSO\\gmsa-hw$');
  assert.equal(identity.status.configuredSid,'S-1-5-21-1-2-3-1001');
  assert.equal(identity.status.serviceManaged,true);
  assert.equal(Object.hasOwn(identity.status,'password'),false);

  const failed=collectionIdentityFromServiceStatus({mode:'services',collector:{ok:false,error:'collector unavailable'}});
  assert.equal(failed.error,'collector unavailable');
});
