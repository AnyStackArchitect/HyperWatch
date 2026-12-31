// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import {createGatewayCoreLifetimePeer} from '../src/gateway-core-lifetime-peer.mjs';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {execFile,spawn} from 'node:child_process';
import {promisify} from 'node:util';
import {createInterface} from 'node:readline';

const binding=Object.freeze({sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40),coreNonce:'d'.repeat(64),helperEpoch:'e'.repeat(64)});
const prefix=`HWGCL1|1.3.7|9|${binding.sourceCommit}|${binding.sourceTree}|${binding.coreNonce}|${binding.helperEpoch}|`;
const frame=(sequence=0,nonce='f'.repeat(64),kind='CHALLENGE')=>Buffer.from(`${prefix}${nonce}|${sequence}|${kind}`,'ascii');
const fixture=()=>{let at=0;const peer=createGatewayCoreLifetimePeer(binding,{now:()=>at});return {peer,set(value){at=value;}};};
const deny=action=>assert.throws(action,{code:'GW_CORE_LIFETIME_PEER_REJECTED'});

test('private Core peer is inert and confirms only exact source-bound challenge ACKs',()=>{
  const f=fixture();assert.equal(f.peer.revoked,false);
  assert.deepEqual(f.peer.challenge(frame()),frame(0,'f'.repeat(64),'ACK'));
  f.peer.confirmAckSent();f.peer.assertLive();f.set(2000);
  assert.deepEqual(f.peer.challenge(frame(1,'1'.repeat(64))),frame(1,'1'.repeat(64),'ACK'));
  f.set(4000);f.peer.confirmAckSent();f.set(11999);f.peer.assertLive();f.set(12000);deny(()=>f.peer.assertLive());
  f.set(2001);deny(()=>f.peer.challenge(frame(2,'2'.repeat(64))));assert.equal(f.peer.revoked,true);
});

test('a later ACK may take what is left of the lease, and never more',()=>{
  for(const [at,late,valid] of [[500,8499,true],[500,8500,false],[2000,9999,true],[2000,10000,false],[4000,9999,true],[4000,10000,false]]){
    const f=fixture();f.peer.challenge(frame());f.peer.confirmAckSent();f.set(at);f.peer.challenge(frame(1,'1'.repeat(64)));f.set(late);
    if(valid){f.peer.confirmAckSent();f.set(at+9999);f.peer.assertLive();f.set(at+10000);deny(()=>f.peer.assertLive());}
    else {deny(()=>f.peer.confirmAckSent());assert.equal(f.peer.revoked,true);}
  }
});

test('malformed, wrong-build, wrong-epoch, binary and prequeued challenges permanently revoke',()=>{
  const valid=frame();const invalid=[null,Buffer.alloc(0),Buffer.alloc(513),Buffer.from(valid.toString()+'\n'),frame(1),frame('00'),frame(0,'g'.repeat(64)),frame(0,'f'.repeat(64),'ACK')];
  for(let i=0;i<valid.length;i++){const changed=Buffer.from(valid);changed[i]^=0x80;invalid.push(changed);}
  for(const bytes of invalid){const {peer}=fixture();deny(()=>peer.challenge(bytes));assert.equal(peer.revoked,true);deny(()=>peer.challenge(valid));}
  const {peer}=fixture();peer.challenge(valid);deny(()=>peer.challenge(frame(1,'1'.repeat(64))));assert.equal(peer.revoked,true);
});

test('unconfirmed or late ACKs, duplicate confirmations, replay and invalid clocks cannot revive',()=>{
  for(const fault of ['unstarted','confirm-first','late-ack','duplicate-confirm','replay','nonce-reuse','expired-pending','backward','nonfinite','overflow','revoked']){
    const f=fixture(),p=f.peer;
    if(fault==='unstarted')deny(()=>p.assertLive());
    else if(fault==='confirm-first')deny(()=>p.confirmAckSent());
    else {
      p.challenge(frame());
      if(fault==='late-ack'){f.set(5000);deny(()=>p.confirmAckSent());}
      else {
        p.confirmAckSent();
        if(fault==='duplicate-confirm')deny(()=>p.confirmAckSent());
        else if(fault==='replay')deny(()=>p.challenge(frame()));
        else if(fault==='nonce-reuse')deny(()=>p.challenge(frame(1)));
        else if(fault==='expired-pending'){f.set(9999);p.challenge(frame(1,'1'.repeat(64)));f.set(10000);deny(()=>p.confirmAckSent());}
        else if(fault==='backward'){f.set(1);p.assertLive();f.set(0);deny(()=>p.assertLive());}
        else if(fault==='nonfinite'){f.set(NaN);deny(()=>p.assertLive());}
        else if(fault==='overflow'){f.set(Number.MAX_SAFE_INTEGER);deny(()=>p.assertLive());}
        else {assert.equal(p.revoke(),true);assert.equal(p.revoke(),false);deny(()=>p.assertLive());}
      }
    }
    f.set(0);assert.equal(p.revoked,true,fault);deny(()=>p.challenge(frame()));
  }
});

test('every binding field is required in full canonical form and callback latency is fenced',()=>{
  for(const value of [null,[],{}, {...binding,unexpected:true}])deny(()=>createGatewayCoreLifetimePeer(value));
  for(const key of Object.keys(binding))for(const value of [undefined,'',binding[key].toUpperCase(),binding[key]+'\n'])deny(()=>createGatewayCoreLifetimePeer({...binding,[key]:value}));
  let calls=0;const peer=createGatewayCoreLifetimePeer(binding,{now:()=>calls++?5000:0});
  deny(()=>peer.challenge(frame()));assert.equal(peer.revoked,true);
  const broken=createGatewayCoreLifetimePeer(binding,{now:()=>{throw new Error('SYNTHETIC_PRIVATE');}});deny(()=>broken.challenge(frame()));
  for(const operation of ['confirm','live']){
    let samples=null;const value=createGatewayCoreLifetimePeer(binding,{now:()=>samples?samples.shift():0});
    value.challenge(frame());
    if(operation==='live'){value.confirmAckSent();samples=[9999,10000];deny(()=>value.assertLive());}
    else{samples=[4999,5000];deny(()=>value.confirmAckSent());}
    assert.equal(value.revoked,true);
  }
});

test('actual C# helper protocol and actual Node peer exchange two bound synthetic lease frames',{
  skip:process.platform!=='win32',timeout:20000,
},async()=>{
  const root=path.resolve('.'),temporaryRoot=path.resolve(os.tmpdir());
  const directory=await fs.mkdtemp(path.join(temporaryRoot,'hw-core-wire-'));
  try{
    const compiler=path.join(process.env.SystemRoot,'Microsoft.NET','Framework64','v4.0.30319','csc.exe');
    const sources=(await fs.readdir(path.join(root,'services'))).filter(name=>/^GatewayOwner\..+\.cs$/.test(name)).sort().map(name=>path.join(root,'services',name));
    const executable=path.join(directory,'GatewayCoreLifetimeWire.exe');
    await promisify(execFile)(compiler,['/nologo','/target:exe','/main:GatewayCoreLifetimeWireFixture','/platform:x64','/optimize+','/warnaserror+',
      '/reference:System.dll','/reference:System.Core.dll','/reference:System.Security.dll',`/out:${executable}`,...sources,path.join(root,'tests','GatewayOwner.CoreLifetimeWire.cs')],{timeout:10000,maxBuffer:1048576});
    for(const authenticated of [false,true]){
    let phase=0,receipt=null,failure=null,errors='',bytes=0,handling=Promise.resolve(),proofSeen=!authenticated;
    const peer=createGatewayCoreLifetimePeer(binding,{now:()=>phase*2000});
    const child=spawn(executable,[authenticated?'--authenticated-offline':'--offline'],{stdio:['pipe','pipe','pipe'],windowsHide:true});
    child.stdin.on('error',error=>{failure??=error;});
    child.stderr.on('data',data=>{errors+=data;if(errors.length>4096){failure??=new Error('Fixture error output exceeded limit');child.kill();}});
    child.stdout.on('data',data=>{bytes+=data.length;if(bytes>4096){failure??=new Error('Fixture output exceeded limit');child.kill();}});
    if(authenticated)child.stdin.write(`HWGCLAUTH1|1.3.7|9|${binding.sourceCommit}|${binding.sourceTree}|${binding.coreNonce}\n`);
    const lines=createInterface({input:child.stdout,crlfDelay:Infinity});
    lines.on('line',line=>{
      handling=handling.then(async()=>{
        if(!proofSeen){
          const expected=crypto.createHmac('sha256',Buffer.alloc(32,7)).update(`HyperWatch-Gateway-CoreLifetime-auth-v1|1.3.7|9|${binding.sourceCommit}|${binding.sourceTree}|${binding.coreNonce}|${binding.helperEpoch}`).digest('base64');
          assert.equal(line,`HWGCLAUTH1|${binding.helperEpoch}|${expected}`);proofSeen=true;return;
        }
        if(line.startsWith('{')){assert.equal(receipt,null);receipt=JSON.parse(line);child.stdin.end();return;}
        assert.ok(phase<2 && receipt===null);const ack=peer.challenge(Buffer.from(line,'ascii'));
        await new Promise((resolve,reject)=>child.stdin.write(Buffer.concat([ack,Buffer.from('\n')]),error=>error?reject(error):resolve()));
        peer.confirmAckSent();phase++;
      }).catch(error=>{failure??=error;child.kill();});
    });
    const code=await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>{failure??=new Error('Fixture exchange timed out');child.kill();},5000);
      child.once('error',error=>{clearTimeout(timer);reject(error);});
      child.once('close',code=>{clearTimeout(timer);resolve(code);});
    });
    await handling;lines.close();if(failure)throw failure;assert.equal(code,0,errors);assert.equal(errors,'');assert.equal(phase,2);
    assert.deepEqual(receipt,{verdict:'PASS_OFFLINE_CORE_LIFETIME_WIRE',nativeFactoryInvoked:false,namedPipeOpened:false,installed:false,authenticatedFixture:authenticated});
    peer.assertLive();assert.equal(proofSeen,true);
    }
  }finally{
    assert.equal(path.dirname(directory),temporaryRoot);assert.ok(path.basename(directory).startsWith('hw-core-wire-'));
    await fs.rm(directory,{recursive:true,force:true});
  }
});
