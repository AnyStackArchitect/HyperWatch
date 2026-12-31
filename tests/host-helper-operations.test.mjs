// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {callHostHelperOperation} from '../src/host-helper-operations.mjs';
import {HYPERWATCH_IPC_SERVICES,isHyperWatchMutation} from '../src/service-ipc.mjs';

const uncertain=error=>error.code==='HYPERWATCH_IPC_OUTCOME_INDETERMINATE';
const running={operationId:'o1',state:'running'};
const fixture=(operation,replies,starts=[running])=>{
  const calls=[];
  const call=async(role,name,payload,options)=>{
    calls.push({role,operation:name,payload,options});
    const queue=name==='OperationStatus'?replies:starts;
    const reply=queue.length>1?queue.shift():queue[0];
    if(reply instanceof Error)throw reply;
    return {result:reply};
  };
  return {calls,run:(options={})=>callHostHelperOperation(operation,{role:'Admin'},{call,firstPollMs:1,maxPollMs:1,...options})};
};

test('an operation starts once and is followed by short status requests',async()=>{
  const {calls,run}=fixture('CreateBackup',[running,Object.assign(new Error('pipe busy'),{code:'EBUSY'}),running,{state:'completed',result:{backupDir:'D'}}]);
  assert.deepEqual(await run(),{ok:true,result:{backupDir:'D'}});
  assert.equal(calls.filter(call=>call.operation==='CreateBackup').length,1);
  assert.deepEqual(calls.filter(call=>call.operation==='OperationStatus').map(call=>call.payload),Array(4).fill({operationId:'o1'}));
  // No request may hold the helper's single pipe for the whole operation.
  assert.ok(calls.every(call=>call.role==='helper'&&call.options.timeoutMs<=15000));
});

test('a busy helper is asked again, and a request it never accepted has a known outcome',async()=>{
  const busy={state:'busy',operation:'ApplyCollectorIdentity'};
  const later=fixture('RestartCollector',[{state:'completed',result:1}],[busy,busy,running]);
  assert.equal((await later.run()).result,1);
  assert.equal(later.calls.filter(call=>call.operation==='RestartCollector').length,3);
  await assert.rejects(fixture('RestartCollector',[],[busy]).run({timeoutMs:30}),error=>/not started/.test(error.message)&&!uncertain(error));
  // A lost start is never sent again.
  const lost=fixture('RestartCollector',[],[Object.assign(new Error('lost'),{code:'HYPERWATCH_IPC_OUTCOME_INDETERMINATE'})]);
  await assert.rejects(lost.run(),uncertain);assert.equal(lost.calls.length,1);
});

test('a failed change is reported as failed, and an unproven one as indeterminate',async()=>{
  await assert.rejects(fixture('AddAccessMember',[{state:'failed',error:'disk full',outcomeIndeterminate:false}]).run(),error=>error.message==='disk full'&&!uncertain(error));
  await assert.rejects(fixture('AddAccessMember',[{state:'failed',error:'timed out',outcomeIndeterminate:true}]).run(),uncertain);
  for(const [replies,options] of [[[{state:'unknown'}],{}],[[running],{timeoutMs:30}],[[new Error('helper stopped')],{timeoutMs:30}]]){
    await assert.rejects(fixture('AddAccessMember',[...replies]).run(options),uncertain);
    // A read changes nothing, so losing it never blocks collection.
    await assert.rejects(fixture('CollectorIdentityStatus',[...replies]).run(options),error=>!uncertain(error));
  }
  await assert.rejects(fixture('AddAccessMember',[],[{state:'running'}]).run(),uncertain);
  await assert.rejects(fixture('CollectorIdentityStatus',[{state:'failed',error:'x',outcomeIndeterminate:true}]).run(),error=>!uncertain(error));
});

test('OperationStatus is a read-only helper operation and every slow operation is started beside the loop',()=>{
  assert.ok(HYPERWATCH_IPC_SERVICES.helper.operations.has('OperationStatus'));
  assert.equal(isHyperWatchMutation('OperationStatus'),false);assert.equal(isHyperWatchMutation('CreateBackup'),true);
  const read=name=>readFileSync(new URL(name,import.meta.url),'utf8');
  const helper=read('../scripts/Start-HyperWatchHostHelper.ps1');
  assert.match(helper,/WaitOne\(250\)[\s\S]{0,400}Update-HyperWatchHostHelperOperations/);
  // The loop holds no command that waits on an account, a service, WinRM or a child.
  assert.doesNotMatch(helper,/CollectorIdentityStatus -InstallPath|WaitForExit|WaitForStatus|WSMan|-HyperWatchTrustedHost\b|Start-Sleep/);
  for(const name of ['access-groups','collection-identity','workgroup-trust','backup-service-client'])assert.doesNotMatch(read('../src/'+name+'.mjs'),/callHyperWatchService/,name);
});
