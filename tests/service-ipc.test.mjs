// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {EventEmitter} from 'node:events';
import {
  callHyperWatchService,
  HYPERWATCH_IPC_PACKAGE_VERSION,
  HYPERWATCH_IPC_PROTOCOL_VERSION,
  HYPERWATCH_IPC_SERVICES
} from './helpers/authenticated-ipc.mjs';

async function withServer(handler,run){
  const sockets=new Set();
  const server=net.createServer(socket=>{
    sockets.add(socket);
    socket.once('close',()=>sockets.delete(socket));
    return handler(socket);
  });
  await new Promise((resolve,reject)=>server.once('error',reject).listen(0,'127.0.0.1',resolve));
  const address=server.address();
  try{
    return await run(()=>net.createConnection({host:'127.0.0.1',port:address.port}));
  }finally{
    for(const socket of sockets)socket.destroy();
    await new Promise(resolve=>server.close(resolve));
  }
}
const readRequest=socket=>new Promise((resolve,reject)=>{
  let text='';
  socket.on('data',chunk=>{
    text+=chunk.toString('utf8');
    const index=text.indexOf('\n');
    if(index>=0){
      try{resolve(JSON.parse(text.slice(0,index)));}catch(error){reject(error);}
    }
  });
  socket.on('error',reject);
});

const failedConnection=(code,afterWrite=false)=>{
  const socket=new EventEmitter();socket.connecting=!afterWrite;
  socket.destroy=()=>{};
  const fail=()=>queueMicrotask(()=>socket.emit('error',Object.assign(new Error('fixture connection error'),{code})));
  socket.write=()=>fail();
  if(!afterWrite)fail();
  return socket;
};

test('IPC retries unavailable pipe before sending a mutation, within one deadline',async()=>{
  let attempts=0,requests=0;
  await withServer(async socket=>{
    const request=await readRequest(socket);requests++;
    socket.end(JSON.stringify({protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:request.requestId,ok:true,result:{applied:true}})+'\n');
  },async connect=>{
    const response=await callHyperWatchService('helper','ApplyCollectorIdentity',{}, {timeoutMs:2000,connect:()=>{
      attempts++;return attempts<=2?failedConnection(attempts===1?'ENOENT':'EBUSY'):connect();
    }});
    assert.equal(response.result.applied,true);
  });
  assert.equal(attempts,3);assert.equal(requests,1);
});

test('a request for the full time never asks for more than the service allows, whichever clock is ahead',async()=>{
  let request;
  await withServer(async socket=>{
    request=await readRequest(socket);
    socket.end(JSON.stringify({protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:request.requestId,ok:true,result:{validated:true}})+'\n');
  },async connect=>{
    const before=Date.now();await callHyperWatchService('helper','GatewayTransportValidate',{}, {timeoutMs:5000,connect});
    const asked=Date.parse(request.deadline)-Date.now();assert.ok(asked<=4900 && Date.parse(request.deadline)-before>=4900,String(asked));
  });
});

test('IPC never replays a written mutation or retries denied connections',async()=>{
  for(const [code,afterWrite] of [['ENOENT',true],['EBUSY',true],['EACCES',false]]){
    let attempts=0;
    await assert.rejects(()=>callHyperWatchService('helper','ApplyCollectorIdentity',{}, {timeoutMs:500,connect:()=>{
      attempts++;return failedConnection(code,afterWrite);
    }}),/connection failed/);
    assert.equal(attempts,1);
  }
});

test('private native gateway mutations retain indeterminate outcomes and are never replayed after submission',async()=>{
  for(const operation of ['GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeClose','GatewayRuntimeRecover','GatewayRuntimeReconcile','GatewayTransportIssue']){
    let attempts=0;
    await assert.rejects(()=>callHyperWatchService('helper',operation,{}, {timeoutMs:500,connect:()=>{
      attempts++;return failedConnection('ENOENT',true);
    }}),{code:'HYPERWATCH_IPC_OUTCOME_INDETERMINATE'});
    assert.equal(attempts,1,operation);
  }
  for(const operation of ['GatewayRuntimeInspect','GatewayRuntimeDescribe','GatewayTransportValidate']){
    let attempts=0;
    await assert.rejects(()=>callHyperWatchService('helper',operation,{}, {timeoutMs:500,connect:()=>{
      attempts++;return failedConnection('EBUSY',true);
    }}),error=>error.code!=='HYPERWATCH_IPC_OUTCOME_INDETERMINATE');
    assert.equal(attempts,1,operation);
  }
});

test('IPC unavailable pipe exhausts the original deadline without sending a request',async t=>{
  // Each attempt takes 40 of the 100 seconds on this clock, however busy the PC is.
  let attempts=0,now=0;
  t.mock.method(performance,'now',()=>now);
  await assert.rejects(()=>callHyperWatchService('helper','ApplyCollectorIdentity',{}, {timeoutMs:100000,connect:()=>{
    attempts++;now+=40000;return failedConnection('ENOENT');
  }}),/timed out/);
  assert.equal(attempts,3);
});

test('Host Helper uses one pipe connection at a time and queued requests keep their original deadlines',async()=>{
  let releaseFirst,receiveFirst;
  const firstReceived=new Promise(resolve=>{receiveFirst=resolve;});
  const finishFirst=new Promise(resolve=>{releaseFirst=resolve;});
  const connections=[];
  await withServer(async socket=>{
    const request=await readRequest(socket);
    if(request.payload.label==='first'){
      receiveFirst();
      await finishFirst;
    }
    socket.end(JSON.stringify({
      protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:request.requestId,ok:true,
      result:{label:request.payload.label}
    })+'\n');
  },async connect=>{
    const request=(label,timeoutMs)=>callHyperWatchService('helper','GatewayTransportValidate',{label},{
      timeoutMs,connect:()=>{connections.push(label);return connect();}
    });
    const first=request('first',2500);
    await firstReceived;
    const expired=assert.rejects(request('expired',100),{code:'HW_IPC_TIMEOUT'});
    const second=request('second',2500);
    const third=request('third',2500);
    const delivered=Promise.all([first,second,third]);
    try{
      await expired;
      assert.deepEqual(connections,['first']);
    }finally{
      releaseFirst();
      await delivered;
    }
    assert.deepEqual(connections,['first','second','third']);
    assert.deepEqual((await delivered).map(response=>response.result.label),connections);
  });
});

test('a full queue of other Host Helper requests cannot refuse or starve a session check',async()=>{
  let releaseFirst,receiveFirst;
  const firstReceived=new Promise(resolve=>{receiveFirst=resolve;});
  const finishFirst=new Promise(resolve=>{releaseFirst=resolve;});
  const served=[];
  await withServer(async socket=>{
    const request=await readRequest(socket);
    served.push(request.operation);
    if(served.length===1){receiveFirst();await finishFirst;}
    socket.end(JSON.stringify({
      protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:request.requestId,ok:true,result:{}
    })+'\n');
  },async connect=>{
    const request=operation=>callHyperWatchService('helper',operation,{},{timeoutMs:10000,connect});
    const first=request('Status');
    await firstReceived;
    const others=Array.from({length:64},()=>request('Status'));
    await assert.rejects(request('Status'),/queue is full/);
    const checks=Array.from({length:3},()=>request('GatewayTransportValidate'));
    releaseFirst();
    await Promise.all([first,...others,...checks]);
  });
  // Taking turns: a check waits for at most one other request, and both kinds move on.
  assert.deepEqual(served.slice(0,7),['Status','GatewayTransportValidate','Status','GatewayTransportValidate','Status','GatewayTransportValidate','Status']);
  assert.equal(served.length,68);
});

test('IPC cannot write a mutation after a delayed connect overruns its deadline',async()=>{
  let writes=0;
  const socket=new EventEmitter();socket.connecting=true;socket.destroy=()=>{};socket.write=()=>writes++;
  await assert.rejects(()=>callHyperWatchService('helper','ApplyCollectorIdentity',{}, {timeoutMs:100,connect:()=>{
    queueMicrotask(()=>{
      // Delay timer dispatch as well as connect: the absolute monotonic bound
      // must still prevent sending a mutation when connect finally arrives.
      const end=performance.now()+130;while(performance.now()<end){}
      socket.emit('connect');
    });
    return socket;
  }}),/timed out/);
  assert.equal(writes,0);
});

test('IPC rejects a late successful mutation response without replaying its request',async()=>{
  let attempts=0,writes=0;
  const socket=new EventEmitter();socket.connecting=false;socket.destroy=()=>{};
  socket.write=bytes=>{
    writes++;const request=JSON.parse(bytes.toString('utf8'));
    queueMicrotask(()=>{
      const end=performance.now()+130;while(performance.now()<end){}
      socket.emit('data',Buffer.from(JSON.stringify({protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:request.requestId,ok:true,result:{}})+'\n'));
    });
  };
  await assert.rejects(()=>callHyperWatchService('helper','ApplyCollectorIdentity',{}, {timeoutMs:100,connect:()=>{attempts++;return socket;}}),/timed out/);
  assert.equal(attempts,1);assert.equal(writes,1);
});

test('IPC client sends a versioned bounded request and accepts matching response',async()=>{
  await withServer(async socket=>{
    const request=await readRequest(socket);
    socket.end(JSON.stringify({
      protocolVersion:HYPERWATCH_IPC_PROTOCOL_VERSION,
      packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,
      requestId:request.requestId,
      ok:true,
      result:{service:'collector',state:'ready'}
    })+'\n');
  },async connect=>{
    const response=await callHyperWatchService('collector','Status',{}, {connect,timeoutMs:2000});
    assert.equal(response.result.state,'ready');
  });
});

test('IPC client rejects package/protocol/request identity mismatch',async()=>{
  for(const mutate of [
    response=>({...response,protocolVersion:99}),
    response=>({...response,packageVersion:'0.0.0'}),
    response=>({...response,requestId:'00000000-0000-0000-0000-000000000000'})
  ]){
    await withServer(async socket=>{
      const request=await readRequest(socket);
      const response=mutate({
        protocolVersion:HYPERWATCH_IPC_PROTOCOL_VERSION,
        packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,
        requestId:request.requestId,
        ok:true,
        result:{}
      });
      socket.end(JSON.stringify(response)+'\n');
    },async connect=>{
      await assert.rejects(()=>callHyperWatchService('helper','Status',{}, {connect,timeoutMs:2000}),/identity\/version mismatch/);
    });
  }
});

test('IPC client rejects unknown operations, oversized request, timeout and malformed response',async()=>{
  await assert.rejects(()=>callHyperWatchService('collector','PowerShell',{}),/Unsupported collector IPC operation/);
  await assert.rejects(
    ()=>callHyperWatchService('collector','Status',{data:'x'.repeat(5000)},{requestLimitBytes:1024,connect:()=>{throw new Error('must not connect')}}),
    /request is too large/
  );
  await withServer(()=>{},async connect=>{
    await assert.rejects(()=>callHyperWatchService('collector','Status',{}, {connect,timeoutMs:100}),/timed out/);
  });
  await withServer(socket=>socket.end('not-json\n'),async connect=>{
    await assert.rejects(()=>callHyperWatchService('collector','Status',{}, {connect,timeoutMs:2000}),/not valid JSON/);
  });
});

test('IPC client surfaces bounded service errors without trusting extra frames',async()=>{
  await withServer(async socket=>{
    const request=await readRequest(socket);
    socket.end(JSON.stringify({
      protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:request.requestId,ok:false,error:'denied\ninternal'
    })+'\n');
  },async connect=>{
    await assert.rejects(()=>callHyperWatchService('helper','Status',{}, {connect,timeoutMs:2000}),/denied internal/);
  });
  await withServer(async socket=>{
    const request=await readRequest(socket);
    socket.end(JSON.stringify({
      protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:request.requestId,ok:true,result:{}
    })+'\ntrailing');
  },async connect=>{
    await assert.rejects(()=>callHyperWatchService('collector','Status',{}, {connect,timeoutMs:2000}),/unexpected trailing data/);
  });
});

test('Collector IPC exposes only the explicit collection and credential-vault operation allowlist',async()=>{
  assert.deepEqual(
    [...HYPERWATCH_IPC_SERVICES.collector.operations].sort(),
    ['Status','CollectTarget','TestTarget','TestStoredTarget','TestConfiguredTarget','StoreCredential','DeleteCredential','VaultStatus'].sort()
  );
  await assert.rejects(()=>callHyperWatchService('collector','PowerShell',{}),/Unsupported collector IPC operation/);
});

test('gateway inspection is a bounded read-only helper operation with no lifecycle command surface',async()=>{
  for(const operation of ['GatewayStart','GatewayInstall','GatewayRemove','GatewayCommand']){
    await assert.rejects(()=>callHyperWatchService('helper',operation,{}),/Unsupported helper IPC operation/);
  }
  await withServer(async socket=>{
    const request=await readRequest(socket);
    assert.equal(request.operation,'GatewayStatus');
    assert.deepEqual(request.payload,{});
    socket.end(JSON.stringify({protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:request.requestId,ok:true,
      result:{state:'reconciliation-required',possiblyRunning:true,nativeQualified:false,lifecycleIntegrated:false}})+'\n');
  },async connect=>{
    const response=await callHyperWatchService('helper','GatewayStatus',{}, {connect,timeoutMs:2000});
    assert.equal(response.result.nativeQualified,false);
    assert.equal(response.result.lifecycleIntegrated,false);
    assert.equal(response.result.possiblyRunning,true);
  });
  await withServer(()=>{},async connect=>{
    await assert.rejects(()=>callHyperWatchService('helper','GatewayStatus',{}, {connect,timeoutMs:100}),error=>
      /timed out/.test(error.message) && error.code==='HW_IPC_TIMEOUT');
  });
});
