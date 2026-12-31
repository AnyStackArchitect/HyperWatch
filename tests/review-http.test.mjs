// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {EventEmitter,once} from 'node:events';
import {readBody} from '../src/http-utils.mjs';

async function fixture() {
 const failures=[];
 const server=http.createServer(async(req,res)=>{
  try {await readBody(req);res.writeHead(200);res.end('accepted');}
  catch(error){failures.push(error);if(!res.destroyed){res.writeHead(error.statusCode||500);res.end(error.message);}}
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');
 const port=server.address().port;
 const send=body=>new Promise((resolve,reject)=>{
  const req=http.request({host:'127.0.0.1',port,method:'POST',headers:{'content-type':'application/json','content-length':body.length}},res=>{
   let data='';res.setEncoding('utf8');res.on('data',chunk=>data+=chunk);res.on('end',()=>resolve({status:res.statusCode,data}));
  });
  req.on('error',reject);req.end(body);
 });
 return {server,port,send,failures,close:()=>new Promise(resolve=>server.close(resolve))};
}

test('HW-10 actual HTTP enforces the raw byte boundary and rejects malformed UTF-8',async()=>{
 const f=await fixture();
 try {
  const limit=Buffer.from(JSON.stringify({x:'a'.repeat(1000000-8)}));
  assert.equal(limit.length,1000000);
  assert.equal((await f.send(limit)).status,200);
  assert.equal((await f.send(Buffer.concat([limit,Buffer.from(' ')]))).status,413);
  assert.equal((await f.send(Buffer.from('{"x":'))).status,400);
  const malformed=Buffer.concat([Buffer.from('{"x":"'),Buffer.from([0xc3,0x28]),Buffer.from('"}')]);
  assert.equal((await f.send(malformed)).status,400);
  assert.equal((await f.send(Buffer.from('{}'))).status,200);
 } finally {await f.close();}
});

test('HW-10 late request errors stay handled after the parser has already rejected the body',async()=>{
 const req=new EventEmitter();
 req.resume=()=>{};
 const pending=readBody(req);
 req.emit('data',Buffer.alloc(1000001));
 await assert.rejects(pending,error=>error?.statusCode===413);
 assert.doesNotThrow(()=>req.emit('error',new Error('late stream error')));
 req.emit('close');
 assert.equal(req.listenerCount('error'),0);
});

test('HW-10 malformed JSON rejection also keeps late request errors handled until close',async()=>{
 const req=new EventEmitter();
 req.resume=()=>{};
 const pending=readBody(req);
 req.emit('data',Buffer.from('{"x":'));
 req.emit('end');
 await assert.rejects(pending,error=>error?.statusCode===400);
 assert.doesNotThrow(()=>req.emit('error',new Error('late parse-path stream error')));
 req.emit('close');
 assert.equal(req.listenerCount('error'),0);
});

test('HW-10 an interrupted real HTTP request settles without stopping later requests',async()=>{
 const f=await fixture();
 try {
  const started=once(f.server,'request');
  const req=http.request({host:'127.0.0.1',port:f.port,method:'POST',headers:{'content-type':'application/json','content-length':100}},res=>res.resume());
  req.on('error',()=>{});req.write('{"x":"partial');
  await started;req.destroy();
  const end=Date.now()+3000;
  while(!f.failures.length&&Date.now()<end)await new Promise(resolve=>setTimeout(resolve,10));
  assert.equal(f.failures.length,1);
  assert.match(f.failures[0].message,/interrupted/);
  assert.equal((await f.send(Buffer.from('{}'))).status,200);
 } finally {await f.close();}
});
