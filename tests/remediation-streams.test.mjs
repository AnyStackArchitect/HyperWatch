// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {callHyperWatchService,HYPERWATCH_IPC_PACKAGE_VERSION} from './helpers/authenticated-ipc.mjs';
import {execPowerShellWithInput} from '../src/collector.mjs';
const fixture=(onWrite)=>{
  const socket=new EventEmitter();socket.connecting=false;socket.destroyed=false;
  socket.destroy=()=>{socket.destroyed=true;};
  socket.write=bytes=>onWrite(socket,JSON.parse(bytes.toString()));
  return socket;
};
const response=req=>({ok:true,protocolVersion:1,packageVersion:HYPERWATCH_IPC_PACKAGE_VERSION,requestId:req.requestId,result:{text:'é😀'.repeat(5000)}});

test('IPC byte fragmentation performs a single full-response concatenation and preserves UTF8',async()=>{
  let joins=0;const original=Buffer.concat;
  const socket=fixture((s,req)=>queueMicrotask(()=>{
    const bytes=Buffer.from(JSON.stringify(response(req))+'\r\n');
    for(let i=0;i<bytes.length&&!s.destroyed;i++)s.emit('data',bytes.subarray(i,i+1));
  }));
  Buffer.concat=(...args)=>{joins++;return original(...args);};
  try{
    const value=await callHyperWatchService('collector','Status',{}, {connect:()=>socket,timeoutMs:2000});
    assert.equal(value.result.text,'é😀'.repeat(5000));assert.equal(joins,2,'one concatenation for authentication, one for the fragmented response');
  }finally{Buffer.concat=original;}
});

test('IPC bounds unterminated and oversized input, rejects truncated data and survives broken pipes after settlement',async()=>{
  for(const [write,match] of [
    [(s)=>{s.emit('data',Buffer.alloc(256*1024+1,65));},/too large/],
    [(s)=>{s.emit('data',Buffer.from('{'));s.emit('end');},/complete response/],
    [(s)=>{s.emit('data',Buffer.from('{'));s.emit('close');},/complete response/],
    [(s)=>s.emit('error',Object.assign(new Error('broken pipe'),{code:'EPIPE'})),/connection failed/],
    [()=>{throw new Error('write failed');},/write failed/],
    [(s)=>s.emit('data',Buffer.alloc(200,65)),/timed out/]
  ]){
    const socket=fixture((s,r)=>queueMicrotask(()=>{try{write(s,r);}catch(e){s.emit('error',e);}}));
    await assert.rejects(callHyperWatchService('helper','Status',{}, {connect:()=>socket,timeoutMs:100}),match);
    assert.equal(socket.destroyed,true);
    assert.doesNotThrow(()=>socket.emit('error',new Error('late EPIPE')));
  }
  const good=fixture((s,req)=>queueMicrotask(()=>s.emit('data',Buffer.from(JSON.stringify(response(req))+'\n'))));
  await callHyperWatchService('helper','Status',{}, {connect:()=>good,timeoutMs:1000});
  assert.doesNotThrow(()=>good.emit('error',new Error('late EPIPE after response')));
});

const childFixture=(action)=>{
  const child=new EventEmitter();child.stdin=new PassThrough();child.stdout=new PassThrough();child.stderr=new PassThrough();
  child.killed=false;child.kill=()=>{child.killed=true;};
  child.stdin.end=payload=>action(child,payload);
  return child;
};
test('PowerShell stdin stream failures reject safely, kill child, and never disclose credentials',async()=>{
  for(const mode of ['EPIPE','ERR_STREAM_DESTROYED','sync','nonzero','early-close','timeout','success']){
    let submitted='',child;
    child=childFixture((c,payload)=>{
      submitted=payload;
      if(mode==='sync')throw new Error('input secret-password');
      queueMicrotask(()=>{
        if(['EPIPE','ERR_STREAM_DESTROYED'].includes(mode))c.stdin.emit('error',Object.assign(new Error('secret-password'),{code:mode}));
        if(mode==='nonzero'){c.stderr.write('native failure');c.emit('close',1);}
        if(mode==='early-close'){c.emit('close',0);c.stdin.emit('error',new Error('late pipe'));}
        if(mode==='success'){c.stdout.write('{}');c.emit('close',0);}
      });
    });
    // Ref'ed timer keeps this synthetic timeout fixture alive like a real child.
    const keepAlive=setTimeout(()=>{},100);
    try{
      const run=execPowerShellWithInput('fixture.ps1',[],{username:'HOST\\user',password:'secret-password'},
        {spawnProcess:()=>child,timeout:20});
      if(['success','early-close'].includes(mode))await run;
      else await assert.rejects(run,error=>{
        assert.doesNotMatch(error.message,/secret-password/);
        assert.match(error.message,mode==='nonzero'?/native failure/:mode==='timeout'?/timed out/:/input stream failed/);return true;
      });
      assert.equal(JSON.parse(submitted).password,'secret-password');
      assert.doesNotThrow(()=>child.stdin.emit('error',new Error('late failure')));
      if(['EPIPE','ERR_STREAM_DESTROYED','sync','timeout'].includes(mode))assert.equal(child.killed,true);
    }finally{clearTimeout(keepAlive);}
  }
});

test('native Windows PowerShell receives credentials only through stdin and handles premature exit',{
  skip:process.platform!=='win32'?'Windows-native execution required':false
},async()=>{
  const original=process.env.HYPERWATCH_POWERSHELL;process.env.HYPERWATCH_POWERSHELL='powershell.exe';
  const fs=await import('node:fs'),os=await import('node:os'),path=await import('node:path');
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-stdin-native-'));
  try{
    const script=path.join(dir,'exit.ps1');fs.writeFileSync(script,"param([switch]$CredentialFromStdin)\nexit 7\n");
    await assert.rejects(execPowerShellWithInput(script,[],{username:'HOST\\fixture',password:'x'.repeat(1024*1024)},{timeout:5000}),
      /input stream failed|exited with code 7/);
    fs.writeFileSync(script,"param([switch]$CredentialFromStdin)\n$inputJson=[Console]::In.ReadToEnd()|ConvertFrom-Json\nif($inputJson.password -ne 'stdin-only'){exit 8}\n'{}'\n");
    assert.equal((await execPowerShellWithInput(script,[],{username:'HOST\\fixture',password:'stdin-only'},{timeout:5000})).stdout.trim(),'{}');
  }finally{fs.rmSync(dir,{recursive:true,force:true});if(original==null)delete process.env.HYPERWATCH_POWERSHELL;else process.env.HYPERWATCH_POWERSHELL=original;}
});
