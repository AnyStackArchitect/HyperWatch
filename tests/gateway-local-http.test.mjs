// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {Duplex} from 'node:stream';
import crypto from 'node:crypto';
import http from 'node:http';
import {createLocalGatewayTransport} from '../src/gateway-local-http.mjs';
const leaf=Buffer.from('SYNTHETIC_ONLY_NOT_CERTIFICATE');
const pin=crypto.createHash('sha256').update(leaf).digest('hex');
const grant={webCertificateSha256:pin,webAdmission:'a'.repeat(64),encryptedToken:Buffer.alloc(48,3).toString('base64')};
function fixture({status=200,contentType='application/json',body=JSON.stringify({authToken:'synthetic_private_token',username:'TEST\\user',dataSource:'json'}),rawLeaf=leaf,extraHeaders='',close=false,lost=false}={}) {
  let bytes=Buffer.alloc(0),sent=false,calls=0,clock=0;const events=[];
  class Socket extends Duplex {
    _read(){}
    _write(chunk,encoding,callback){
      bytes=Buffer.concat([bytes,chunk]);events.push('write');callback();
      if(!sent && bytes.includes(Buffer.from('\r\n\r\n'))){
        const text=bytes.toString();const size=Number(/content-length: (\d+)/i.exec(text)?.[1]??0);
        if(bytes.length>=bytes.indexOf(Buffer.from('\r\n\r\n'))+4+size){sent=true;queueMicrotask(()=>{
          if(lost){this.destroy(new Error('SYNTHETIC_RESPONSE_LOSS'));return;}
          this.push(Buffer.from(`HTTP/1.1 ${status} Test\r\nContent-Type: ${contentType}\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: ${close?'close':'keep-alive'}\r\n${extraHeaders}\r\n${body}`));
        });}
      }
    }
    setKeepAlive(){return this;}setTimeout(){return this;}ref(){return this;}unref(){return this;}
    getProtocol(){return 'TLSv1.3';}getPeerCertificate(){return {raw:rawLeaf};}
  }
  const socket=new Socket();socket.remoteAddress='127.0.0.1';
  const deps={connect:options=>{events.push(['connect',options]);queueMicrotask(()=>socket.emit('secureConnect'));return socket;},now:()=>clock};
  const authorize=async()=>{calls++;events.push('authorize');};
  return {socket,deps,authorize,events,get bytes(){return bytes;},get calls(){return calls;},get clock(){return clock;},advance:value=>{clock=value;}};
}
const owner=(f,value=grant,authorize=f.authorize)=>createLocalGatewayTransport(value,{expectedUsername:'TEST\\user',authorize,authorizeCleanup:f.authorize},f.deps);
test('original shortened admission budget forbids private POST bytes after native revalidation exhausts it',async()=>{
  const f=fixture();let calls=0;
  const transport=owner(f,grant,async()=>{if(++calls===2)f.advance(1000);});
  await assert.rejects(transport.issue(1000),{code:'GW_LOCAL_TLS_DEADLINE'});
  assert.equal(f.bytes.length,0);assert.equal(transport.state,'FAILED_BEFORE_ISSUE');assert.equal(f.socket.destroyed,true);
});
test('no private output follows once HTTP construction has used up the time for the answer',async()=>{
  const f=fixture();f.advance(50);let calls=0;
  const held=owner(f,grant,async()=>{if(++calls===2)f.advance(4890);});
  const original=http.request;
  http.request=(...args)=>{const result=original(...args);f.advance(19890);return result;};
  try{
    await assert.rejects(held.issue(5000,()=>{if(f.clock>=5000)throw new Error('ORIGINAL_PARENT_EXPIRED');return 5000-f.clock;}));
    assert.equal(f.bytes.length,0);assert.equal(f.socket.destroyed,true);assert.equal(held.state,'ISSUE_UNCONFIRMED');
  }finally{http.request=original;}
});

test('admission must match the exact Core policy user and never activates a foreign or normalized identity',async()=>{
  for(const username of ['OTHER\\user','test\\user','TEST\\USER','TEST\\user ',' TEST\\user','TEST\\user\t','TEST\\user\x7f']){
    const f=fixture({body:JSON.stringify({authToken:'synthetic_foreign_token',username,dataSource:'json'})});
    const held=owner(f);await assert.rejects(held.issue(),{code:'GW_LOCAL_HTTP_REJECTED'});
    assert.equal(held.state,'ISSUE_UNCONFIRMED');assert.ok(held.requiresWorkerStop);assert.ok(f.socket.destroyed);
    await assert.rejects(held.issue());await assert.rejects(held.revoke());assert.equal(f.events.filter(Array.isArray).length,1);
  }
});

test('absent or malformed expected policy users reject before connection or authorization',()=>{
  for(const expectedUsername of [undefined,null,{},'',true,'x'.repeat(257),' user','user ','user\n','user\t','user\x7f']){
    const f=fixture();assert.throws(()=>createLocalGatewayTransport(grant,{expectedUsername,authorize:f.authorize,authorizeCleanup:f.authorize},f.deps),{code:'GW_LOCAL_HTTP_REJECTED'});
    assert.deepEqual(f.events,[]);
  }
});
test('actual Node HTTP serializer writes one fixed POST only after pin and revalidation',async()=>{
  const f=fixture();const result=await owner(f).issue();
  assert.deepEqual(result,{authToken:'synthetic_private_token',username:'TEST\\user',dataSource:'json'});assert.ok(Object.isFrozen(result));
  const raw=f.bytes.toString();assert.match(raw,/^POST \/guacamole\/api\/tokens HTTP\/1.1\r\n/);assert.ok(raw.includes('X-HyperWatch-Gateway-Admission: '+grant.webAdmission));
  assert.ok(raw.endsWith(new URLSearchParams({data:grant.encryptedToken}).toString()));assert.equal(f.calls,3);assert.ok(f.socket.destroyed);
  assert.equal(f.events.filter(x=>x==='authorize').length,3);assert.ok(f.events.indexOf('write')>f.events.lastIndexOf('authorize',f.events.indexOf('write')));
});
test('fixed DELETE uses only its exact retained issued token',async()=>{
  const issued=fixture();const transport=owner(issued);await transport.issue();
  const f=fixture({status:204,body:''});issued.deps.connect=f.deps.connect;
  await transport.revoke();assert.equal(transport.state,'REVOKED');
  assert.match(f.bytes.toString(),/^DELETE \/guacamole\/api\/tokens\/synthetic_private_token HTTP\/1.1/);assert.ok(f.socket.destroyed);
});
test('invalid input never authorizes or connects',async()=>{
  for(const encryptedToken of [null,'A','a'.repeat(63),'x'.repeat(16388),'a'.repeat(64)+'\n','!'.repeat(64)]){
    const f=fixture();await assert.rejects(owner(f,{...grant,encryptedToken}).issue());assert.equal(f.events.length,0);
  }

});
test('foreign certificate cannot receive private HTTP bytes',async()=>{
  const f=fixture({rawLeaf:Buffer.from('FOREIGN')});await assert.rejects(owner(f).issue(),{code:'GW_LOCAL_TLS_PIN'});assert.equal(f.bytes.length,0);
});
test('HTTP redirects errors malformed and wrong-source replies fail closed',async()=>{
  for(const config of [{status:302},{status:401},{contentType:'text/html'},{body:'not json'},{body:'null'},{body:'[]'},
    {body:JSON.stringify({authToken:'../bad',username:'u',dataSource:'json'})},{body:JSON.stringify({authToken:'ok',username:'u',dataSource:'mysql'})},
    {body:JSON.stringify({authToken:'ok',username:'bad\r\n',dataSource:'json'})},{body:'x'.repeat(65537)}]) {
    const f=fixture(config);await assert.rejects(owner(f).issue());assert.ok(f.socket.destroyed);assert.equal(f.events.filter(Array.isArray).length,1);
  }
});
test('late grant revalidation cannot publish private HTTP result',async()=>{
  const f=fixture();let calls=0;
  await assert.rejects(owner(f,grant,async()=>{if(++calls===3)throw new Error('SYNTHETIC_REVOKED');}).issue(),/SYNTHETIC_REVOKED/);assert.ok(f.socket.destroyed);
});

test('known issuance followed by final native denial retains permanent hold and forbids a second POST',async()=>{
  const f=fixture();let calls=0;
  const transport=owner(f,grant,async()=>{if(++calls===3)throw new Error('SYNTHETIC_REVOKED');});
  await assert.rejects(transport.issue(),/SYNTHETIC_REVOKED/);assert.equal(transport.state,'ISSUE_UNCONFIRMED');assert.ok(transport.requiresWorkerStop);
  const count=f.events.filter(Array.isArray).length;transport.recoverManagedCleanup();await assert.rejects(transport.issue());await assert.rejects(transport.revoke());assert.equal(f.events.filter(Array.isArray).length,count);
  assert.equal(transport.state,'ISSUE_UNCONFIRMED');
});
test('uncertain DELETE preserves hold and never retries the request',async()=>{
  const f=fixture();const transport=owner(f);await transport.issue();
  const removal=fixture({status:500,body:''});f.deps.connect=removal.deps.connect;
  await assert.rejects(transport.revoke());assert.equal(transport.state,'REVOCATION_UNCONFIRMED');assert.ok(transport.requiresWorkerStop);
  transport.recoverManagedCleanup();await assert.rejects(transport.revoke());await assert.rejects(transport.issue());assert.equal(removal.events.filter(Array.isArray).length,1);
});

test('a revocation that stops before its DELETE keeps the token and can be tried again',async()=>{
  const f=fixture();let calls=0,stop=0;const transport=createLocalGatewayTransport(grant,{expectedUsername:'TEST\\user',authorize:f.authorize,
    authorizeCleanup:async()=>{if(++calls===stop)throw new Error('SYNTHETIC_TOO_LATE');}},f.deps);await transport.issue();
  for(stop of [1,2]){
    const removal=fixture({status:204,body:''});f.deps.connect=removal.deps.connect;calls=0;
    await assert.rejects(transport.revoke(),/SYNTHETIC_TOO_LATE/);assert.equal(removal.bytes.length,0);assert.equal(transport.state,'ACTIVE');assert.equal(transport.requiresWorkerStop,false);
  }
  const removal=fixture({status:204,body:''});f.deps.connect=removal.deps.connect;calls=0;stop=0;
  await transport.revoke();assert.equal(transport.state,'REVOKED');assert.match(removal.bytes.toString(),/^DELETE /);
});
test('a revocation whose connection could not be closed is not tried again even without a DELETE',async()=>{
  const f=fixture();let calls=0;const transport=createLocalGatewayTransport(grant,{expectedUsername:'TEST\\user',authorize:f.authorize,
    authorizeCleanup:async()=>{if(++calls===2)throw new Error('SYNTHETIC_TOO_LATE');}},f.deps);await transport.issue();
  const removal=fixture({status:204,body:''}),original=removal.socket.destroy;let blocked=true;
  removal.socket.destroy=function(...args){if(blocked)throw new Error('SYNTHETIC_DESTROY_FAILURE');return original.apply(this,args);};f.deps.connect=removal.deps.connect;
  await assert.rejects(transport.revoke());assert.equal(removal.bytes.length,0);assert.equal(transport.state,'REVOCATION_UNCONFIRMED');assert.ok(transport.requiresWorkerStop);
  blocked=false;transport.recoverManagedCleanup();assert.ok(removal.socket.destroyed);await assert.rejects(transport.revoke());
});

test('failed socket cleanup retains exact HTTP resources until explicit close-only recovery',async()=>{
  const f=fixture();const original=f.socket.destroy;let blocked=true,calls=0;
  f.socket.destroy=function(...args){calls++;if(blocked)throw new Error('SYNTHETIC_DESTROY_FAILURE');return original.apply(this,args);};
  const transport=owner(f);
  await assert.rejects(transport.issue(),{code:'GW_LOCAL_TLS_CLEANUP_UNCONFIRMED'});assert.equal(calls,1);assert.equal(transport.state,'ISSUE_UNCONFIRMED');
  assert.throws(()=>transport.recoverManagedCleanup(),{code:'GW_LOCAL_TLS_CLEANUP_UNCONFIRMED'});assert.equal(calls,2);
  await assert.rejects(transport.issue());assert.equal(calls,2);blocked=false;transport.recoverManagedCleanup();assert.ok(f.socket.destroyed);
  transport.recoverManagedCleanup();assert.equal(transport.state,'ISSUE_UNCONFIRMED');assert.ok(transport.requiresWorkerStop);assert.equal(f.events.filter(Array.isArray).length,1);
});
test('response loss after submitted POST remains held without another connection',async()=>{
  const f=fixture({lost:true});
  const transport=owner(f);await assert.rejects(transport.issue());assert.equal(transport.state,'ISSUE_UNCONFIRMED');assert.ok(transport.requiresWorkerStop);
  await assert.rejects(transport.issue());assert.equal(f.events.filter(Array.isArray).length,1);transport.recoverManagedCleanup();assert.equal(transport.state,'ISSUE_UNCONFIRMED');
});
