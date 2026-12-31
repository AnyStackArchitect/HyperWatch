// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {randomUUID} from 'node:crypto';
import {once} from 'node:events';
import http from 'node:http';
import net from 'node:net';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

async function runWith(envOverrides){
  const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-startup-'));
  try{
    const child=spawn(process.execPath,['src/bootstrap.mjs'],{
      cwd:process.cwd(),
      env:{
        ...process.env,
        HYPERWATCH_DATA_DIR:temp,
        HYPERWATCH_COLLECTOR_MODE:'mock',
        HYPERWATCH_SEED_DEMO:'false',
        NODE_ENV:'test',
        HYPERWATCH_AUTH_MODE:'disabled',
        HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true',
        HYPERWATCH_BIND:'127.0.0.1',
        ...envOverrides
      },
      stdio:['ignore','pipe','pipe']
    });
    let output='';
    child.stdout.on('data',d=>output+=d);
    child.stderr.on('data',d=>output+=d);
    const code=await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{child.kill('SIGTERM');reject(new Error('server did not exit'));},5000);
      child.once('error',reject);
      child.once('exit',code=>{clearTimeout(timer);resolve(code);});
    });
    return {code,output};
  } finally {
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
}

const productionAuth = {
  HYPERWATCH_AUTH_MODE:'windows-proxy',
  HYPERWATCH_GROUP_SOURCE:'bridge-role',
  HYPERWATCH_PROXY_SECRET:'86f5f84851a24e5db7379178f4bcd0aa',
  HYPERWATCH_AD_ADMIN_GROUPS:'CONTOSO\\HyperWatch Admins'
};

test('server rejects an invalid TCP port before listening',async()=>{
  const result=await runWith({PORT:'99999'});
  assert.notEqual(result.code,0);
  assert.match(result.output,/PORT must be an integer/);
});

test('server rejects missing or weak reverse-proxy trust secrets',async()=>{
  let result=await runWith({
    ...productionAuth,
    PORT:'18798',
    HYPERWATCH_PROXY_SECRET:''
  });
  assert.notEqual(result.code,0);
  assert.match(result.output,/HYPERWATCH_PROXY_SECRET/);

  result=await runWith({
    ...productionAuth,
    PORT:'18799',
    HYPERWATCH_PROXY_SECRET:'replace-with-proxy-secret'
  });
  assert.notEqual(result.code,0);
  assert.match(result.output,/HYPERWATCH_PROXY_SECRET/);
});

test('server production authorization refuses legacy AD-group mode',async()=>{
  const result=await runWith({
    ...productionAuth,
    PORT:'18800',
    HYPERWATCH_GROUP_SOURCE:'ad'
  });
  assert.notEqual(result.code,0);
  assert.match(result.output,/requires HYPERWATCH_GROUP_SOURCE=bridge-role/);
});

test('server refuses non-loopback binding for the authenticated web listener',async()=>{
  const result=await runWith({
    ...productionAuth,
    PORT:'18801',
    HYPERWATCH_BIND:'0.0.0.0'
  });
  assert.notEqual(result.code,0);
  assert.match(result.output,/loopback/);
});

test('disabled authentication requires explicit development or test mode plus loopback override',async()=>{
  let result=await runWith({PORT:'18802',NODE_ENV:'production',HYPERWATCH_AUTH_MODE:'disabled',HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true'});
  assert.notEqual(result.code,0);
  assert.match(result.output,/NODE_ENV=development\|test/);
  result=await runWith({PORT:'18802',NODE_ENV:'test',HYPERWATCH_AUTH_MODE:'disabled',HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'false'});
  assert.notEqual(result.code,0);
  assert.match(result.output,/HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK/);
});

test('server rejects weak or placeholder break-glass credentials',async()=>{
  const result=await runWith({
    ...productionAuth,
    PORT:'18803',
    HYPERWATCH_BREAKGLASS_ENABLED:'true',
    HYPERWATCH_BREAKGLASS_USER:'hyperwatch-breakglass',
    HYPERWATCH_BREAKGLASS_PASSWORD:'password123'
  });
  assert.notEqual(result.code,0);
  assert.match(result.output,/HYPERWATCH_BREAKGLASS_PASSWORD/);
});

test('server rejects weak or placeholder encryption secrets',async()=>{
  const result=await runWith({
    PORT:'18804',
    HYPERWATCH_SECRET_KEY:'replace-with-a-long-random-secret'
  });
  assert.notEqual(result.code,0);
  assert.match(result.output,/HYPERWATCH_SECRET_KEY/);
});

test('server exits non-zero when the listener cannot bind',async()=>{
  const blocker=net.createServer();
  await new Promise(resolve=>blocker.listen(0,'127.0.0.1',resolve));
  const port=blocker.address().port;
  try{
    const result=await runWith({PORT:String(port),HYPERWATCH_BIND:'127.0.0.1'});
    assert.notEqual(result.code,0);
    assert.match(result.output,/EADDRINUSE|HTTP server error/);
  } finally {
    await new Promise(resolve=>blocker.close(resolve));
  }
});

test('Windows service stop signals the normal Core shutdown path', {skip:process.platform!=='win32'}, async()=>{
  // IIS reuses an idle connection for about two minutes. It must be IIS that
  // closes it, but no idle connection may keep the service from stopping.
  const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-service-stop-'));
  const pipeName=`HyperWatchCoreStop-${randomUUID().replaceAll('-','')}`;
  const control=net.createServer();
  const portReservation=net.createServer();
  const deadline=AbortSignal.timeout(10000);
  const agent=new http.Agent({keepAlive:true,maxSockets:1});
  let child, socket, late;
  try{
    portReservation.listen(0,'127.0.0.1');
    await once(portReservation,'listening',{signal:deadline});
    const port=portReservation.address().port;
    await new Promise(resolve=>portReservation.close(resolve));
    control.listen(`\\\\.\\pipe\\${pipeName}`);
    await once(control,'listening',{signal:deadline});
    const connection=once(control,'connection',{signal:deadline});
    child=spawn(process.execPath,['src/bootstrap.mjs'],{env:{
      ...process.env, PORT:String(port), NODE_ENV:'test', HYPERWATCH_BIND:'127.0.0.1',
      HYPERWATCH_DATA_DIR:temp, HYPERWATCH_COLLECTOR_MODE:'mock', HYPERWATCH_SEED_DEMO:'false',
      HYPERWATCH_AUTH_MODE:'disabled', HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true',
      HYPERWATCH_CORE_SERVICE:'true', HYPERWATCH_CORE_STOP_PIPE:pipeName
    },stdio:['ignore','pipe','pipe']});
    let output='';
    child.stdout.on('data',bytes=>output+=bytes);
    child.stderr.on('data',bytes=>output+=bytes);
    const exited=once(child,'exit');
    const [peer]=await Promise.race([connection,exited.then(()=>{throw new Error(`Core exited before opening its stop channel. ${output}`);})]);
    socket=peer;
    const ask=()=>new Promise((resolve,reject)=>{
      const request=http.get({host:'127.0.0.1',port,path:'/api/health',agent},response=>{
        const used=request.socket;response.resume();response.once('end',()=>resolve({kept:response.headers['keep-alive'],used}));
      });request.once('error',reject);
    });
    let first;while(!first){deadline.throwIfAborted();first=await ask().catch(()=>new Promise(resolve=>setTimeout(resolve,50)));}
    assert.match(first.kept,/^timeout=180\b/);
    const second=await ask();assert.equal(second.used,first.used,'the idle connection was not used again');assert.equal(second.used.destroyed,false);
    assert.equal(os.getPriority(child.pid),os.constants.priority.PRIORITY_ABOVE_NORMAL);
    // This request is still arriving when the service is told to stop.
    late=net.connect(port,'127.0.0.1');late.on('error',()=>{});let answer='';late.on('data',bytes=>{answer+=bytes;});
    await once(late,'connect',{signal:deadline});late.write('GET /api/health HTTP/1.1\r\nHost: localhost\r\n');await new Promise(resolve=>setTimeout(resolve,250));
    const stopped=once(child,'exit',{signal:deadline});socket.write(Buffer.from([0x53]));
    await new Promise(resolve=>setTimeout(resolve,250));late.write('\r\n');
    assert.deepEqual(await stopped,[0,null],output);assert.match(answer,/^HTTP\/1\.1 \d{3} [\s\S]*"version":/);
  }finally{
    if(child && child.exitCode===null && child.signalCode===null){
      const closed=once(child,'exit');
      child.kill();
      await closed;
    }
    socket?.destroy();late?.destroy();agent.destroy();
    if(control.listening)await new Promise(resolve=>control.close(resolve));
    if(portReservation.listening)await new Promise(resolve=>portReservation.close(resolve));
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});
