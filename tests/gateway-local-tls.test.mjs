// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import crypto from 'node:crypto';
import {withLocalGatewayTls} from '../src/gateway-local-tls.mjs';

const leaf=Buffer.from('SYNTHETIC_DER_NEVER_A_REAL_CERTIFICATE');
const pin=crypto.createHash('sha256').update(leaf).digest('hex');
test('missing malformed noncanonical pins deny before authorization or socket creation',async()=>{
  for(const webCertificateSha256 of [null,undefined,{},'',pin+'\n',pin.toUpperCase(),pin.slice(1),'g'.repeat(64)]) {
    let called=false;
    await assert.rejects(withLocalGatewayTls({webCertificateSha256,authorize:()=>{called=true;}},()=>{called=true;},{connect:()=>{called=true;}}),{code:'GW_LOCAL_TLS_ARGUMENT'});
    assert.equal(called,false);
  }
});
function fixture({raw=leaf,protocol='TLSv1.3',handshake=true}={}) {
  const events=[];const socket=new EventEmitter();socket.destroyed=false;
  socket.destroy=()=>{events.push('destroy');socket.destroyed=true;};
  socket.getProtocol=()=>protocol;socket.getPeerCertificate=()=>({raw});
  let clock=0,timer;
  const deps={now:()=>clock,setTimer:fn=>{timer=fn;return 1;},clearTimer:()=>events.push('clear-timer'),
    connect:options=>{events.push(['connect',options]);if(handshake)queueMicrotask(()=>socket.emit('secureConnect'));return socket;}};
  const authorize=async()=>{events.push('authorize');};
  const exchange=async(actual,fence)=>{assert.equal(actual,socket);fence();events.push('private-bytes');return 'synthetic-response';};
  return {events,socket,deps,authorize,exchange,advance:value=>{clock=value;},expire:()=>timer()};
}
test('shortened caller budget fences native wait, handshake and timer without resetting five seconds',async()=>{
  for(const stage of ['native','handshake','output']){
    const f=fixture(),connect=f.deps.connect;let bytes=0;const timers=[];
    f.deps.setTimer=(callback,milliseconds)=>{timers.push(milliseconds);return 1;};
    if(stage==='handshake')f.deps.connect=options=>{f.advance(1000);return connect(options);};
    const authorize=async()=>{if(stage==='native')f.advance(1000);};
    await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize,remainingMilliseconds:1000},async(socket,fence)=>{
      if(stage==='output')f.advance(15000);fence();bytes++;
    },f.deps),{code:'GW_LOCAL_TLS_DEADLINE'});
    // Only what follows the request has a time of its own.
    assert.equal(bytes,0);assert.deepEqual(timers,stage==='output'?[1000,15000]:[1000]);
  }
  for(const remainingMilliseconds of [NaN,Infinity,0,99,45001,'1000',null]){
    const f=fixture();await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize:f.authorize,remainingMilliseconds},f.exchange,f.deps),{code:'GW_LOCAL_TLS_ARGUMENT'});
    assert.equal(f.events.length,0);
  }
});
test('fixed connector pins before private bytes and revalidates current native grant',async()=>{
  const f=fixture();assert.equal(await withLocalGatewayTls({webCertificateSha256:pin,authorize:f.authorize},f.exchange,f.deps),'synthetic-response');
  assert.deepEqual(f.events.filter(x=>typeof x==='string'),['authorize','authorize','clear-timer','private-bytes','clear-timer','authorize','destroy','clear-timer']);
  assert.deepEqual(f.events.find(Array.isArray)[1],{host:'127.0.0.1',port:8080,rejectUnauthorized:false,minVersion:'TLSv1.2',maxVersion:'TLSv1.3',ALPNProtocols:['http/1.1']});
});
test('absent malformed and foreign leaves cannot receive any private bytes',async()=>{
  for(const raw of [null,Buffer.alloc(0),Buffer.alloc(16385),Buffer.from('FOREIGN'), 'not-a-buffer']) {
    const f=fixture({raw});await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize:f.authorize},f.exchange,f.deps),{code:'GW_LOCAL_TLS_PIN'});
    assert.ok(!f.events.includes('private-bytes'));assert.ok(f.socket.destroyed);
  }
});
test('only TLS1.2 and TLS1.3 can enter private exchange',async()=>{
  for(const protocol of ['TLSv1','TLSv1.1',null,'unknown']) {
    const f=fixture({protocol});await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize:f.authorize},f.exchange,f.deps),{code:'GW_LOCAL_TLS_PROTOCOL'});
    assert.ok(!f.events.includes('private-bytes'));
  }
});
test('native denial before connect or after handshake prevents private bytes',async()=>{
  for(const deniedAt of [1,2]) {
    const f=fixture();let calls=0;
    const authorize=async()=>{if(++calls===deniedAt)throw new Error('SYNTHETIC_NATIVE_REVOKED');};
    await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize},f.exchange,f.deps),/SYNTHETIC_NATIVE_REVOKED/);
    assert.ok(!f.events.includes('private-bytes'));if(deniedAt===1)assert.equal(f.events.filter(Array.isArray).length,0);
  }
});
test('original budget includes native wait handshake and output; clock reversal denies',async()=>{
  for(const stage of ['native','handshake','output','reversal']) {
    const f=fixture();
    const authorize=async()=>{if(stage==='native')f.advance(5000);};
    const connect=f.deps.connect;
    if(stage==='handshake')f.deps.connect=options=>{f.advance(5000);return connect(options);};
    const exchange=async()=>{f.advance(stage==='reversal'?-1:15000);};
    await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize},exchange,f.deps),{code:'GW_LOCAL_TLS_DEADLINE'});
    assert.ok(!f.events.includes('private-bytes'));
  }
});
test('the answer of the gateway and the check after it each have their own time',async()=>{
  for(const [answered,checked,accepted] of [[4900,35800,true],[4900,35900,false],[14900,45800,true],[15000,15000,false]]){
    const f=fixture();let checks=0;const authorize=async()=>{if(++checks===3)f.advance(checked);};
    const running=withLocalGatewayTls({webCertificateSha256:pin,authorize,originalFence:()=>checks<3?100:0},async()=>{f.advance(answered);return 'answer';},f.deps);
    if(accepted)assert.equal(await running,'answer');else await assert.rejects(running,{code:'GW_LOCAL_TLS_DEADLINE'});
    assert.equal(checks,answered<15000?3:2);assert.ok(f.socket.destroyed);
  }
});
test('timeout during native wait never connects after late native completion',async()=>{
  const f=fixture();let release;
  const running=withLocalGatewayTls({webCertificateSha256:pin,authorize:()=>new Promise(resolve=>{release=resolve;})},f.exchange,f.deps);
  f.expire();await assert.rejects(running,{code:'GW_LOCAL_TLS_DEADLINE'});release();await new Promise(resolve=>setImmediate(resolve));
  assert.equal(f.events.filter(Array.isArray).length,0);assert.ok(!f.events.includes('private-bytes'));
});
test('peer close during TLS handshake denies and destroys only owned socket',async()=>{
  const f=fixture({handshake:false});const running=withLocalGatewayTls({webCertificateSha256:pin,authorize:f.authorize},f.exchange,f.deps);
  await new Promise(resolve=>setImmediate(resolve));f.socket.emit('close');
  await assert.rejects(running,{code:'GW_LOCAL_TLS_CONNECTION'});assert.ok(f.socket.destroyed);assert.ok(!f.events.includes('private-bytes'));
});
test('post-pin connection errors and peer close cannot publish an exchange result',async()=>{
  for(const event of ['error','close']) {
    const f=fixture();
    const exchange=async()=>{if(event==='close')f.socket.destroyed=true;f.socket.emit(event,new Error('SYNTHETIC'));return 'MUST_NOT_PUBLISH';};
    await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize:f.authorize},exchange,f.deps),{code:'GW_LOCAL_TLS_CONNECTION'});
    assert.ok(f.socket.destroyed);
  }
});
test('failed socket cleanup retains an exact close-only capability without automatic retry',async()=>{
  for(const afterEffect of [false,true]) {
    const f=fixture();let calls=0;
    f.socket.destroy=()=>{calls++;if(afterEffect)f.socket.destroyed=true;throw new Error('SYNTHETIC_DESTROY');};
    let retained;
    try {await withLocalGatewayTls({webCertificateSha256:pin,authorize:f.authorize},f.exchange,f.deps);assert.fail('cleanup succeeded');}
    catch(error){assert.equal(error.code,'GW_LOCAL_TLS_CLEANUP_UNCONFIRMED');retained=error;}
    assert.equal(calls,1);assert.equal(typeof retained.recoverCleanup,'function');
    assert.ok(!Object.keys(retained).includes('recoverCleanup'));
    f.socket.destroy=()=>{calls++;f.socket.destroyed=true;};
    retained.recoverCleanup();retained.recoverCleanup();assert.ok(f.socket.destroyed);assert.equal(calls,afterEffect?1:2);
  }
});
test('late timer cleanup blocks final publication; a negative initial clock blocks all effects',async()=>{
  const f=fixture();let timers=0;f.deps.clearTimer=()=>{if(++timers===3)f.advance(31000);};
  await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize:f.authorize},f.exchange,f.deps),{code:'GW_LOCAL_TLS_DEADLINE'});
  const negative=fixture();negative.advance(-1);
  await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize:negative.authorize},negative.exchange,negative.deps),{code:'GW_LOCAL_TLS_DEADLINE'});
  assert.equal(negative.events.length,0);
});

test('HTTP cleanup is inside the original deadline and retained after uncertain release',async()=>{
  const f=fixture();let calls=0;
  f.deps.afterClose=()=>{calls++;assert.ok(f.socket.destroyed);throw new Error('SYNTHETIC_HTTP_RELEASE');};
  let retained;try {await withLocalGatewayTls({webCertificateSha256:pin,authorize:f.authorize},f.exchange,f.deps);assert.fail('released');}
  catch(error){assert.equal(error.code,'GW_LOCAL_TLS_CLEANUP_UNCONFIRMED');retained=error;}
  assert.equal(calls,1);assert.throws(()=>retained.recoverCleanup(),{code:'GW_LOCAL_TLS_CLEANUP_UNCONFIRMED'});assert.equal(calls,2);
  f.deps.afterClose=()=>{}; // The captured callback still fails; recovery must retain the exact operation.
  assert.throws(()=>retained.recoverCleanup(),{code:'GW_LOCAL_TLS_CLEANUP_UNCONFIRMED'});assert.equal(calls,3);
  const late=fixture();late.deps.afterClose=()=>late.advance(31000);
  await assert.rejects(withLocalGatewayTls({webCertificateSha256:pin,authorize:late.authorize},late.exchange,late.deps),{code:'GW_LOCAL_TLS_DEADLINE'});
});
