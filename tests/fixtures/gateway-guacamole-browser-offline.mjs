// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
const root=process.argv[2]??fileURLToPath(new URL('../../public/vendor/guacamole/',import.meta.url));
const pins=[['guacamole-common-js/all.min.js','guacamole-common-1.6.0.min.js',78778,'cc89f710ecc544477dbe6bfea453fab752dafa1b1ab9770f523676e7b744b44a'],
  ['META-INF/LICENSE','UPSTREAM-WAR-LICENSE.txt',63773,'f6744ab1e4977d9a1849688dd7c437c59afc69502498851866fd76b5382a5e36'],
  ['META-INF/NOTICE','UPSTREAM-WAR-NOTICE.txt',1088,'a3f3e4add6c16deb79802bdb10fdf552f5b727557023656915a37c5aa48b1a66']];
assert.deepEqual(fs.readdirSync(root).sort(),[...pins.map(value=>value[1]),'SOURCE-MANIFEST.json'].sort());
const manifest=JSON.parse(fs.readFileSync(path.join(root,'SOURCE-MANIFEST.json'),'utf8'));
assert.deepEqual(manifest,{component:'guacamole-common-js',version:'1.6.0',upstream:'https://guacamole.apache.org/releases/1.6.0/',sourceArchive:'guacamole-1.6.0.war',
  sourceArchiveSha256:'b41ceb1e2df010b54db563e0b00edb8d5fe9f073c6168462e4c978df0fc6e716',files:pins.map(([sourceMember,path,bytes,sha256])=>({sourceMember,path,bytes,sha256,...(path==='UPSTREAM-WAR-LICENSE.txt'?{sourceBytes:63823,sourceSha256:'d617dfd25c416cb9a7532be2f014270566681a8c6a0cd6b5cf98a8e7166a1df5',transform:'strip-trailing-ascii-space-tab-preserve-lf'}:{})}))});
for(const [,name,size,digest] of pins){const bytes=fs.readFileSync(path.join(root,name));assert.equal(bytes.length,size);assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'),digest);}
const forbidden=()=>{throw new Error('UNEXPECTED_EXTERNAL_EFFECT');};
const context=vm.createContext({window:{},navigator:{},document:new Proxy({},{get:forbidden}),WebSocket:forbidden,XMLHttpRequest:forbidden,fetch:forbidden});
vm.runInContext(fs.readFileSync(path.join(root,pins[0][1]),'utf8'),context,{timeout:1000});
assert.equal(typeof context.Guacamole.Client,'function');assert.equal(typeof context.Guacamole.Keyboard,'function');assert.equal(typeof context.Guacamole.Mouse,'function');
const parser=new context.Guacamole.Parser(),received=[];parser.oninstruction=(opcode,args)=>received.push([opcode,Array.from(args)]);
const emoji=String.fromCodePoint(0x1f600),encoded=context.Guacamole.Parser.toInstruction(['text',emoji]);assert.equal(encoded,'4.text,1.'+emoji+';');
for(let index=0;index<encoded.length;index++)parser.receive(encoded[index]);parser.receive('3.nop;');
assert.deepEqual(received,[['text',[emoji]],['nop',[]]]);assert.throws(()=>new context.Guacamole.Parser().receive('x.invalid;'));
console.log(JSON.stringify({status:'PASS_PINNED_BROWSER_BYTES_PARSER_ONLY',assets:3,instructions:2,network:false,dom:false,native:false}));
