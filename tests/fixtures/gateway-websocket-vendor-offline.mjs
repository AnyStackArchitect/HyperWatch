// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {createRequire,builtinModules} from 'node:module';
import Module from 'node:module';
import {readFileSync,readdirSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
const root=process.argv[2]?path.resolve(process.argv[2]):fileURLToPath(new URL('../../src/vendor/ws/',import.meta.url));
assert.equal(createHash('sha256').update(readFileSync(path.join(root,'SOURCE-MANIFEST.json'))).digest('hex'),'a3c703c740551861963b571dc103256c7fdf4afa25232f8741deb481480fc1a3');
const manifest=JSON.parse(readFileSync(path.join(root,'SOURCE-MANIFEST.json')));
for(const entry of manifest.files)assert.equal(createHash('sha256').update(readFileSync(path.join(root,entry.path))).digest('hex'),entry.sha256);
const actual=[];const walk=directory=>{for(const entry of readdirSync(directory,{withFileTypes:true})){const name=path.join(directory,entry.name);if(entry.isDirectory())walk(name);else actual.push(path.relative(root,name).replaceAll('\\','/'));}};
walk(root);assert.deepEqual(actual.sort(),[...manifest.files.map(entry=>entry.path),'SOURCE-MANIFEST.json'].sort());
const loads=[],original=Module._load,builtins=new Set(builtinModules.flatMap(name=>[name,'node:'+name]));
Module._load=function(request,parent,isMain){
  loads.push(request);
  assert.ok(builtins.has(request) || request.startsWith('./') || request===path.join(root,'index.js'),`unexpected dependency ${request}`);
  const result=original.apply(this,arguments);return result;
};
const require=createRequire(import.meta.url),{Receiver}=require(path.join(root,'index.js'));
function frame(payload,{fin=true,opcode=1,masked=true}={}){
  const data=Buffer.from(payload),mask=Buffer.from([1,2,3,4]);assert.ok(data.length<126);
  const header=Buffer.from([(fin?128:0)|opcode,(masked?128:0)|data.length]);
  if(!masked)return Buffer.concat([header,data]);
  const encoded=Buffer.from(data);for(let i=0;i<encoded.length;i++)encoded[i]^=mask[i%4];
  return Buffer.concat([header,mask,encoded]);
}
async function receive(frames,options={}){
  const receiver=new Receiver({isServer:true,maxPayload:64,maxFragments:4,maxBufferedChunks:4,skipUTF8Validation:false,...options});
  const messages=[];let error;
  receiver.on('message',(data,binary)=>messages.push({text:data.toString(),binary}));receiver.on('error',value=>{error=value;});
  for(const bytes of frames){if(receiver.destroyed)break;await new Promise(resolve=>receiver.write(bytes,()=>resolve()));}
  await new Promise(resolve=>setImmediate(resolve));receiver.destroy();return {messages,error};
}
let checks=0;
const positive=await receive([frame('hello')]);assert.equal(positive.error,undefined);assert.deepEqual(positive.messages,[{text:'hello',binary:false}]);checks++;
const fragmented=await receive([frame('hello',{fin:false}),frame(' world',{opcode:0})]);assert.equal(fragmented.error,undefined);assert.equal(fragmented.messages[0].text,'hello world');checks++;
for(const frames of [
  [frame('unmasked',{masked:false})],
  [frame(Buffer.from([0xc0,0xaf]))],
  [frame('x'.repeat(65))],
  [frame('1',{fin:false}),frame('2',{fin:false,opcode:0}),frame('3',{fin:false,opcode:0}),frame('4',{fin:false,opcode:0}),frame('5',{opcode:0})],
  [frame(Buffer.from([0x03,0xed]),{opcode:8})],
]){const result=await receive(frames);assert.ok(result.error);assert.equal(result.messages.length,0);checks++;}
// A message arriving as many tiny socket chunks is independently bounded.
const long=frame('x'.repeat(60));const chunks=[long.subarray(0,7),...Array.from(long.subarray(7),byte=>Buffer.from([byte]))];
const chunked=await receive(chunks);assert.ok(chunked.error);assert.equal(chunked.messages.length,0);checks++;
assert.ok(!loads.some(name=>name==='bufferutil'||name==='utf-8-validate'||name.endsWith('.node')));checks++;
Module._load=original;
console.log(JSON.stringify({status:'PASS',checks,node:process.version,files:manifest.files.length,manifestSha256:createHash('sha256').update(readFileSync(path.join(root,'SOURCE-MANIFEST.json'))).digest('hex'),optionalNativeAddonLoads:0,networkSockets:0,nativeEffects:false,productionActivated:false}));
