// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {EventEmitter} from 'node:events';
import {readFile} from 'node:fs/promises';
import {callHyperWatchService} from '../src/service-ipc.mjs';

test('only Collector read-only probes select the separate authenticated control pipe',async()=>{
  const key=Buffer.alloc(32,27);
  for(const [service,operation,expected] of [
    ['collector','Status','HyperWatchCollectorControl'],
    ['collector','VaultStatus','HyperWatchCollectorControl'],
    ['collector','CollectTarget','HyperWatchCollector'],
    ['collector','StoreCredential','HyperWatchCollector'],
    ['collector','DeleteCredential','HyperWatchCollector'],
    ['helper','Status','HyperWatchHostHelper']
  ]){
    const response=await callHyperWatchService(service,operation,{}, {authenticationKey:key,connect:definition=>{
      assert.equal(definition.pipeName,expected);
      const socket=new EventEmitter();socket.connecting=true;socket.destroy=()=>{};
      socket.write=bytes=>{
        const message=JSON.parse(bytes.toString());
        const frame=message.kind==='server-auth'
          ? {kind:'server-auth',nonce:message.nonce,proof:crypto.createHmac('sha256',key).update(`HyperWatch-ServiceIpc-auth-v1|${service}|${message.packageVersion}|${message.nonce}`).digest('base64')}
          : {protocolVersion:message.protocolVersion,packageVersion:message.packageVersion,requestId:message.requestId,ok:true,result:{observed:true}};
        queueMicrotask(()=>socket.emit('data',Buffer.from(JSON.stringify(frame)+'\n')));
        return true;
      };
      queueMicrotask(()=>{socket.connecting=false;socket.emit('connect');});
      return socket;
    }});
    assert.equal(response.result.observed,true);
  }
});

test('Collector control endpoint retains protected authentication and rejects mutation operations',async()=>{
  const control=await readFile('scripts/Start-HyperWatchCollectorControl.ps1','utf8');
  assert.match(control,/New-HyperWatchServicePipe -Name 'HyperWatchCollectorControl'/);
  assert.match(control,/Assert-HyperWatchManagedCorePipeClient/);
  assert.match(control,/Confirm-HyperWatchIpcHandshake.*-Service collector/);
  assert.match(control,/-AllowedOperations @\('Status','VaultStatus'\)/);
  assert.doesNotMatch(control,/AllowedOperations[^\r\n]*(StoreCredential|DeleteCredential|CollectTarget)/);
  assert.match(control,/Activity.ContainsKey\('operation'\).*'busy'.*'ready'/);
});
