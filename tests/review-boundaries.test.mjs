// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {once} from 'node:events';
import {readBody} from '../src/http-utils.mjs';
import {evidenceJson} from '../src/evidence-json.mjs';
import {capacityModel} from '../src/health.mjs';

async function request(port,body){
 return new Promise((resolve,reject)=>{
  const req=http.request({hostname:'127.0.0.1',port,method:'POST',headers:{'content-type':'application/json'}},res=>{
   let text='';res.setEncoding('utf8');res.on('data',chunk=>text+=chunk);res.on('end',()=>resolve({status:res.statusCode,text}));
  });req.on('error',reject);req.end(body);
 });
}

test('HW-10 actual HTTP preserves byte limits and rejects malformed UTF-8 and JSON',async()=>{
 const server=http.createServer(async(req,res)=>{try{await readBody(req);res.writeHead(200).end('ok');}catch(e){res.writeHead(e.statusCode||500).end(e.message);}});
 server.listen(0,'127.0.0.1');await once(server,'listening');const port=server.address().port;
 try{
  const exact='{"x":"'+'a'.repeat(1000000-8)+'"}';assert.equal(Buffer.byteLength(exact),1000000);
  assert.equal((await request(port,exact)).status,200);
  assert.equal((await request(port,exact+' ')).status,413);
  assert.equal((await request(port,Buffer.from([123,34,120,34,58,34,0xc3,0x28,34,125]))).status,400);
  assert.equal((await request(port,'{"x":')).status,400);
  assert.equal((await request(port,JSON.stringify({x:'\u00e9\u4e2d\ud83d\udcbb'}))).status,200);
 }finally{await new Promise(resolve=>server.close(resolve));}
});

test('HW-10 aborted request settles once and does not impair later HTTP requests',async()=>{
 let arrived,settled;
 const received=new Promise(resolve=>arrived=resolve),done=new Promise(resolve=>settled=resolve);
 let aborted=0;
 const server=http.createServer(async(req,res)=>{
  if(req.url==='/abort')arrived();
  try{await readBody(req);res.end('ok');}catch(error){aborted++;settled(error);if(!res.destroyed)res.destroy();}
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');const port=server.address().port;
 try{
  const req=http.request({hostname:'127.0.0.1',port,path:'/abort',method:'POST',headers:{'content-length':100}});
  req.on('error',()=>{});req.write('{"incomplete":');await received;req.destroy();
  const error=await Promise.race([done,new Promise((_,reject)=>setTimeout(()=>reject(Error('Abort did not settle')),1500))]);
  assert.equal(error.statusCode,400);assert.equal(aborted,1);
  assert.equal((await request(port,'{}')).status,200);
 }finally{await new Promise(resolve=>server.close(resolve));}
});

test('HW-11 both evidence budgets preserve exact small objects and parseable large Unicode arrays',()=>{
 const small={kind:'relocation',id:'VM-1',note:'\u00e9\ud83d\udcbb'};
 for(const budget of [4000,8000]){
  assert.equal(evidenceJson(small,budget),JSON.stringify(small));
  const text=evidenceJson({kind:'relocation',moves:Array.from({length:500},(_,i)=>({id:i,note:'\u4e2d\ud83d\udcbb'.repeat(300)}))},budget);
  assert.ok(Buffer.byteLength(text)<=budget);const value=JSON.parse(text);
  assert.equal(value.kind,'relocation');assert.equal(value._truncation.truncated,true);assert.ok(value._truncation.omittedItems>0);
 }
});

test('HW-08 dimensions remain independent at unknown and exact-capacity boundaries',()=>{
 const nodes=['A','B','C'].map(name=>({name,state:'Up',logicalProcessorCount:16,cpuPercent:20,memoryTotalBytes:100}));
 const vm={id:'v',name:'VM',state:'Running',host:'A',memoryAssignedBytes:100,memoryStartupBytes:100};
 const full=capacityModel(nodes,[vm]);assert.equal(full.cpuSurvivableNodeFailures,2);assert.equal(full.memorySurvivableNodeFailures,2);assert.equal(full.scenarios[1].memoryHeadroomPercent,0);
 const cpuMissing=capacityModel(nodes.map(n=>({...n,cpuPercent:null})),[vm]);assert.equal(cpuMissing.cpuSurvivableNodeFailures,null);assert.equal(cpuMissing.memorySurvivableNodeFailures,2);assert.equal(cpuMissing.survivableNodeFailures,null);
 const both=capacityModel(nodes.map(n=>({...n,cpuPercent:null})),[{...vm,memoryStartupBytes:null}]);assert.equal(both.currentCpuHeadroomPercent,null);assert.equal(both.currentMemoryHeadroomPercent,null);assert.equal(both.available,false);
 const empty=capacityModel([],[]);assert.equal(empty.available,false);assert.equal(empty.survivableNodeFailures,null);
 const unknownOwner=capacityModel(nodes,[{...vm,host:'missing'}]);assert.equal(unknownOwner.cpuAvailable,false);
 const legacy=capacityModel(nodes.map(({logicalProcessorCount,cpuPercent,...n})=>n),[vm]);assert.equal(legacy.modelVersion,1);assert.equal(legacy.memorySurvivableNodeFailures,2);
});
