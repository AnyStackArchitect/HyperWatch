// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {inspectGatewayInstalledAdmission} from '../src/gateway-installed-admission.mjs';
import {createGatewayServerBinding} from '../src/gateway-server-binding.mjs';
import {managedGatewayUpgradeMilliseconds} from '../src/gateway-tunnel-boundary.mjs';
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const source={sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40)};
const encode=value=>Buffer.from(JSON.stringify(value));
function fixture(){
  const names=['runtime/service/HyperWatch.GatewayOwner.dll','runtime/service/HyperWatch.GatewayConfigurationHelper.exe','src/gateway-linux-supervisor.py'];
  const payload=new Map(names.map(name=>[name,Buffer.from('SYNTHETIC-NOT-EXECUTABLE:'+name)])),supervisorSha256=digest(payload.get(names[2]));
  const entry=(path,flags)=>({version:'1.3.9.0',...source,supervisorSha256,path,sha256:digest(payload.get(path)),prebuilt:true,architecture:'x64',...flags});
  const manifest={formatVersion:1,packageVersion:'1.3.9',sourceCommit:source.sourceCommit,schemaVersion:9,nodeEngine:'>=22.23.5 <23 || >=24.24.0 <25',
    privateNodeRuntime:{},authBridge:{},serviceHost:{},collectorProcess:{signatureStatus:'NotSigned',version:'1.3.9.0',path:'runtime/service/HyperWatch.CollectorProcess.dll',sha256:'c'.repeat(64),prebuilt:true},gatewayOwner:entry(names[0],{hostHelperIntegrated:false,nativeQualified:false}),
    gatewayConfigurationHelper:entry(names[1],{parentIntegrated:false,nativeQualified:false,requiresAdministrator:false}),setupBootstrapper:{},signing:{},offlinePrerequisites:[],
    releaseVersionResolved:true,upgradeBaselineVersion:'1.3.0',supportedSchemaUpgradeFrom:[],supportedUpgradeFrom:[],createdAt:'2026-10-21T00:00:00Z',
    files:[...payload].map(([path,bytes])=>({path,bytes:bytes.length,sha256:digest(bytes)}))};
  return {manifest,payload,options:()=>({manifestBytes:encode(manifest),payloadBytes:payload,publicOrigin:'https://hyperwatch.test'})};
}
const unavailable=value=>{assert.equal(value.admitted,false);assert.equal(value.state,'UNAVAILABLE');assert.equal(value.nativeQualified,false);assert.equal(value.windowsPathCustodyVerified,false);assert.equal(value.publisherAuthenticated,false);};
const blocked=value=>{assert.equal(value.admitted,false);assert.equal(value.state,'BLOCKED');assert.equal(value.source,null);};

test('package producer metadata includes Collector and optional reproducible provenance without granting authority',()=>{
  const f=fixture();
  unavailable(inspectGatewayInstalledAdmission(f.options()));
  f.manifest.reproducibleBuild={profile:'WindowsPowerShell5-NETFramework48-pinnedRoslyn-CSharp5-unsigned',signed:false};
  unavailable(inspectGatewayInstalledAdmission(f.options()));
  f.manifest.reproducibleBuild.nativeQualified=true;f.manifest.reproducibleBuild.publisherAuthenticated=true;
  unavailable(inspectGatewayInstalledAdmission(f.options()));
  for(const name of ['collectorProcess','reproducibleBuild']){
    const saved=f.manifest[name];
    for(const value of [null,false,'metadata',[]]){f.manifest[name]=value;blocked(inspectGatewayInstalledAdmission(f.options()));}
    f.manifest[name]=saved;
  }
  delete f.manifest.collectorProcess;blocked(inspectGatewayInstalledAdmission(f.options()));
  f.manifest.collectorProcess={};f.manifest.unknownProvenance={};blocked(inspectGatewayInstalledAdmission(f.options()));
});

test('build consumer checks generated package data with source-owned code and rejects unknown metadata',async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-packaged-admission-')),f=fixture();
  const checker=fileURLToPath(new URL('verify-packaged-gateway-metadata.mjs',import.meta.url));
  try{
    for(const [name,bytes] of f.payload){const target=path.join(root,...name.split('/'));await fs.mkdir(path.dirname(target),{recursive:true});await fs.writeFile(target,bytes);}
    f.manifest.reproducibleBuild={profile:'WindowsPowerShell5-NETFramework48-pinnedRoslyn-CSharp5-unsigned',signed:false};
    for(const extra of [false,true]){
      if(extra)f.manifest.unknownProvenance={};
      await fs.writeFile(path.join(root,'PACKAGE-MANIFEST.json'),encode(f.manifest));
      const result=spawnSync(process.execPath,[checker,root],{encoding:'utf8',timeout:10000,maxBuffer:4096});
      assert.equal(result.status,extra?1:0);assert.equal(result.signal,null);
      const value=JSON.parse(result.stdout);assert.equal(value.ok,!extra);
      assert.equal(value.code,extra?'INSTALLED_GATEWAY_METADATA_REJECTED':'NATIVE_QUALIFICATION_AUTHORITY_UNAVAILABLE');
      assert.equal(value.nativeQualified,false);assert.equal(value.windowsPathCustodyVerified,false);assert.equal(value.publisherAuthenticated,false);
    }
  }finally{
    if(path.dirname(path.resolve(root))!==path.resolve(os.tmpdir()) || !path.basename(root).startsWith('hw-packaged-admission-'))throw new Error('Unsafe package-test cleanup path');
    await fs.rm(root,{recursive:true,force:true});
  }
});

test('consistent source-only bytes yield immutable unavailable diagnostics, never native or publisher authority',async()=>{
  const f=fixture(),receipt=inspectGatewayInstalledAdmission(f.options());unavailable(receipt);assert.equal(receipt.code,'NATIVE_QUALIFICATION_AUTHORITY_UNAVAILABLE');assert.deepEqual(receipt.source,source);assert.ok(Object.isFrozen(receipt));assert.ok(Object.isFrozen(receipt.source));
  const binding=createGatewayServerBinding({admission:receipt});await binding.start();assert.equal(binding.state,'UNAVAILABLE');await binding.stop();
  assert.throws(()=>createGatewayServerBinding({admission:{...receipt,admitted:true}}));assert.throws(()=>createGatewayServerBinding({admission:receipt,owner:{}}));
});

test('true, missing, malformed and extra qualification flags never create an admitted result',()=>{
  for(const [component,key] of [['gatewayOwner','hostHelperIntegrated'],['gatewayOwner','nativeQualified'],['gatewayConfigurationHelper','parentIntegrated'],['gatewayConfigurationHelper','nativeQualified']]){
    for(const value of [true,'false',0,null,undefined]){const f=fixture();if(value===undefined)delete f.manifest[component][key];else f.manifest[component][key]=value;blocked(inspectGatewayInstalledAdmission(f.options()));}
  }
  const f=fixture();f.manifest.gatewayOwner.nativeQualified=true;f.manifest.gatewayOwner.hostHelperIntegrated=true;f.manifest.gatewayConfigurationHelper.parentIntegrated=true;f.manifest.gatewayConfigurationHelper.nativeQualified=true;blocked(inspectGatewayInstalledAdmission(f.options()));
});

test('strict manifest rejects stale identity unsafe inventory duplicate paths invalid sizes and false digests',()=>{
  for(const change of [m=>{m.sourceCommit='x';},m=>{m.schemaVersion=10;},m=>{m.packageVersion='1.3.5';},m=>{m.gatewayOwner.sourceTree='B'.repeat(40);},m=>{m.gatewayConfigurationHelper.sourceTree='c'.repeat(40);},
    m=>{m.gatewayOwner.sourceCommit='c'.repeat(40);},m=>{m.gatewayOwner.supervisorSha256='c'.repeat(64);},m=>{m.gatewayOwner.extra=true;},m=>{m.extra=true;},m=>{m.supportedUpgradeFrom=['1.3.0'];},m=>{m.files[0].bytes=0;},m=>{m.files[0].bytes=Infinity;},m=>{m.files[0].sha256='c'.repeat(63);},m=>{m.files[0].sha256='c'.repeat(64);},m=>{m.files.push({...m.files[0]});},m=>{m.files.push({...m.files[0],path:m.files[0].path.toUpperCase()});},m=>{m.files.pop();}]){
    const f=fixture();change(f.manifest);blocked(inspectGatewayInstalledAdmission(f.options()));
  }
  for(const path of ['../evil','/absolute','C:/stream','relative\\path','a//b','a/./b','a/../b','a/con.txt','a/file.','a/evil%2fpath','a/\u0000x']){const f=fixture();f.manifest.files.push({path,bytes:1,sha256:'c'.repeat(64)});blocked(inspectGatewayInstalledAdmission(f.options()));}
});

test('fixed payload substitution absence extra payload and malformed bytes reject without running anything',()=>{
  for(const change of [p=>{p.delete('src/gateway-linux-supervisor.py');},p=>{p.set('extra',Buffer.from('x'));},p=>{p.set('src/gateway-linux-supervisor.py',Buffer.from('substitute'));}]){const f=fixture();change(f.payload);blocked(inspectGatewayInstalledAdmission(f.options()));}
  const f=fixture();for(const bytes of [Buffer.alloc(0),Buffer.alloc(1048577),Buffer.from([0xc0,0xaf]),Buffer.from('{} trailing'),Buffer.from('{"x":1,"x":2}'),Buffer.from('{"x":1,"\\u0078":2}'),Buffer.from('['.repeat(18)+']'.repeat(18)),Buffer.concat([Buffer.from([0xef,0xbb,0xbf,0xef,0xbb,0xbf]),encode(f.manifest)])])blocked(inspectGatewayInstalledAdmission({...f.options(),manifestBytes:bytes}));
  const duplicate=encode(f.manifest).toString().replace('"nativeQualified":false','"nativeQualified":true,"nativeQualified":false');blocked(inspectGatewayInstalledAdmission({...f.options(),manifestBytes:Buffer.from(duplicate)}));
  unavailable(inspectGatewayInstalledAdmission({...f.options(),manifestBytes:Buffer.concat([Buffer.from([0xef,0xbb,0xbf]),encode(f.manifest)])}));
});

test('missing publication or monitoring localhost stays unavailable, while malformed public origins block',()=>{
  const f=fixture();for(const publicOrigin of [undefined,'','https://localhost'])unavailable(inspectGatewayInstalledAdmission({...f.options(),publicOrigin}));
  for(const publicOrigin of ['http://hyperwatch.test','https://hyperwatch.test/','https://hyperwatch.test:444','https://user:password@hyperwatch.test','https://hyperwatch.test?secret=x','https://a..test','https://hyperwatch.test/#x'])blocked(inspectGatewayInstalledAdmission({...f.options(),publicOrigin}));
});

test('optional bundle metadata must match exact package source and supervisor but can never admit activation',()=>{
  const f=fixture(),versions={distribution:'ubuntu-22.04.5',java:'17.0.16+8',tomcat:'9.0.123',guacamole:'1.6.0',jsonAuth:'1.6.0',guacd:'1.6.0',python:'3.13.12'};
  const bundle={formatVersion:1,packageVersion:'1.3.7',schemaVersion:9,...source,architecture:'linux-x64',components:Object.fromEntries(Object.entries(versions).map(([name,version])=>[name,{version,sourceUrl:'https://fixtures.example.test/'+name,sourceSha256:'d'.repeat(64)}])),
    files:[['rootfs','rootfs.tar'],['supervisor','supervisor.py'],['licenses','licenses.txt'],['inventory','inventory.json']].map(([role,path])=>({role,path,bytes:10,sha256:role==='supervisor'?f.manifest.gatewayOwner.supervisorSha256:'d'.repeat(64)}))};
  unavailable(inspectGatewayInstalledAdmission({...f.options(),bundleManifestBytes:encode(bundle)}));
  for(const change of [b=>{b.sourceTree='e'.repeat(40);},b=>{b.files[1].sha256='f'.repeat(64);},b=>{b.files[0].path='../rootfs.tar';}]){const b=structuredClone(bundle);change(b);blocked(inspectGatewayInstalledAdmission({...f.options(),bundleManifestBytes:encode(b)}));}
});


test('actual reader stays bound to executing package and reads only synthetic fixed payloads without caller root selection',async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-admission-fixture-')),f=fixture(),prior=process.env.HYPERWATCH_PUBLIC_ORIGIN;
  try{
    await fs.mkdir(path.join(root,'src'));await fs.mkdir(path.join(root,'runtime/service'),{recursive:true});
    for(const name of ['gateway-installed-admission.mjs','gateway-bundle.mjs','gateway-server-binding.mjs','auth.mjs','http-utils.mjs'])await fs.copyFile(new URL('../src/'+name,import.meta.url),path.join(root,'src',name));
    // The binding only needs the timing constant from the transport module.
    await fs.writeFile(path.join(root,'src/gateway-tunnel-boundary.mjs'),
      `export const managedGatewayUpgradeMilliseconds=${managedGatewayUpgradeMilliseconds};`);
    // Exercise reader and binding composition with a synthetic native coordinator.
    await fs.writeFile(path.join(root,'src/gateway-core-owner.mjs'),`
export const selections=[];
export function createGatewayCoreOwner(options){selections.push(options);return {async start(){},async stop(){},observeAuthenticated(){},async handleHttp(){return true;},async handleUpgrade(){return false;}};}
`);
    await fs.writeFile(path.join(root,'src/service-ipc.mjs'),`
let mode='reject';export function setMode(value){mode=value;}
export async function callHyperWatchService(service,operation,payload,options){
  if(options?.timeoutMs!==30000)throw new Error('Startup admission must use its bounded cold-start budget');
  if(service!=='helper' || operation!=='GatewayInstalledAdmission' || Object.keys(payload).sort().join(',')!=='manifestSha256,sourceCommit,sourceTree')throw new Error('Unexpected fixture boundary');
  if(mode==='reject')throw new Error('SYNTHETIC_HELPER_UNAVAILABLE_NO_HOST_QUERY');
  if(mode==='sensitive-error')throw new Error('SECRET_LEAK_PRIVATE_PATH GW_STATE_CUSTODY SECRET_LEAK_CREDENTIAL');
  if(mode==='timeout')throw Object.assign(new Error('SECRET_LEAK_TIMEOUT'),{code:'HW_IPC_TIMEOUT'});
  const view={...payload,approvedOrigin:'https://hyperwatch.test',filesChecked:6,windowsPathCustodyVerified:true,nativeQualified:false,publisherAuthenticated:false};
  return {ok:true,result:{...view,...mode}};
}
`);
    for(const [name,bytes] of f.payload)await fs.writeFile(path.join(root,...name.split('/')),bytes);
    const reader=await import(pathToFileURL(path.join(root,'src/gateway-installed-admission.mjs')).href);
    assert.equal((await reader.readGatewayInstalledAdmission()).code,'PACKAGE_METADATA_ABSENT');
    await fs.writeFile(path.join(root,'PACKAGE-MANIFEST.json'),encode(f.manifest));process.env.HYPERWATCH_PUBLIC_ORIGIN='https://hyperwatch.test';
    const receipt=await reader.readGatewayInstalledAdmission({root:'C:\\DO-NOT-READ',qualified:true});
    assert.equal(receipt.admitted,false);assert.equal(receipt.state,process.platform==='win32'?'BLOCKED':'UNAVAILABLE');assert.deepEqual(receipt.source,source);
    if(process.platform==='win32'){
      assert.equal(receipt.code,'INSTALLED_GATEWAY_CUSTODY_UNVERIFIED');
      const helper=await import(pathToFileURL(path.join(root,'src/service-ipc.mjs')).href);
      helper.setMode('sensitive-error');const failure=await reader.readGatewayInstalledAdmission();
      assert.equal(failure.nativeReason,'GW_STATE_CUSTODY');assert.doesNotMatch(JSON.stringify(failure),/SECRET_LEAK/);
      helper.setMode('timeout');const timeout=await reader.readGatewayInstalledAdmission();
      assert.equal(timeout.admitted,false);assert.equal(timeout.nativeReason,'GW_INSTALLED_ADMISSION_TIMEOUT');assert.doesNotMatch(JSON.stringify(timeout),/SECRET_LEAK/);
      helper.setMode({});const synthetic=await reader.readGatewayInstalledAdmission();
      assert.equal(synthetic.admitted,false);assert.equal(synthetic.state,'UNAVAILABLE');assert.equal(synthetic.nativeQualified,false);assert.equal(synthetic.publisherAuthenticated,false);
      assert.equal(synthetic.windowsPathCustodyVerified,true,'Synthetic reply parser only; no Windows effect executed');
      for(const altered of [{sourceCommit:'c'.repeat(40)},{sourceTree:'d'.repeat(40)},{manifestSha256:'e'.repeat(64)},{approvedOrigin:'https://wrong.invalid'},
        {nativeQualified:true},{publisherAuthenticated:true},{windowsPathCustodyVerified:false},{filesChecked:2049},{filesChecked:0},{extra:true}]){
        helper.setMode(altered);const denied=await reader.readGatewayInstalledAdmission();assert.equal(denied.admitted,false);assert.equal(denied.state,'BLOCKED');
      }
      helper.setMode({gatewayMode:'CoreOnly',bundleManifestSha256:null,startupOperation:null});
      assert.equal((await reader.readGatewayInstalledAdmission()).admitted,false);
      const bindingModule=await import(pathToFileURL(path.join(root,'src/gateway-server-binding.mjs')).href);
      const coordinator=await import(pathToFileURL(path.join(root,'src/gateway-core-owner.mjs')).href);
      const currentState={getCluster:()=>null,getLatestSnapshot:()=>null,getSetting:()=>null};
      for(const startupOperation of ['install','open','remove']){
        helper.setMode({gatewayMode:'LocalManagedWsl',bundleManifestSha256:'d'.repeat(64),startupOperation});
        const selected=await reader.readGatewayInstalledAdmission();
        assert.equal(selected.admitted,true);assert.equal(selected.nativeQualified,false);assert.equal(selected.publisherAuthenticated,false);
        assert.equal(reader.isGatewayInstalledAdmission(selected),true);
        assert.equal(reader.isGatewayInstalledAdmission(structuredClone(selected)),false);
        assert.throws(()=>bindingModule.createGatewayServerBinding({admission:structuredClone(selected),currentState}));
        assert.throws(()=>bindingModule.createGatewayServerBinding({admission:selected,currentState,owner:{}}));
        const binding=bindingModule.createGatewayServerBinding({admission:selected,currentState});
        assert.equal(reader.isGatewayInstalledAdmission(selected),false);
        assert.throws(()=>bindingModule.createGatewayServerBinding({admission:selected,currentState}));
        assert.equal(binding.state,'NEW');await binding.start();assert.equal(binding.state,'RUNNING');await binding.stop();
        const actual=coordinator.selections.at(-1);assert.equal(actual.startupOperation,startupOperation);
        assert.deepEqual(actual.build,{...source,manifestSha256:'d'.repeat(64)});assert.equal(actual.approvedOrigin,'https://hyperwatch.test');
      }
      for(const altered of [{gatewayMode:'CoreOnly',bundleManifestSha256:'d'.repeat(64),startupOperation:'install'},
        {gatewayMode:'LocalManagedWsl',bundleManifestSha256:null,startupOperation:'install'},
        {gatewayMode:'LocalManagedWsl',bundleManifestSha256:'d'.repeat(64),startupOperation:'auto'},
        {gatewayMode:'External',bundleManifestSha256:'d'.repeat(64),startupOperation:'open'}]){
        helper.setMode(altered);assert.equal((await reader.readGatewayInstalledAdmission()).state,'BLOCKED');
      }
    }
    await fs.writeFile(path.join(root,'PACKAGE-MANIFEST.json'),Buffer.alloc(1048577));assert.equal((await reader.readGatewayInstalledAdmission()).state,'BLOCKED');
    await fs.writeFile(path.join(root,'PACKAGE-MANIFEST.json'),encode(f.manifest));await fs.unlink(path.join(root,'runtime/service/HyperWatch.GatewayOwner.dll'));assert.equal((await reader.readGatewayInstalledAdmission()).state,'BLOCKED');
  }finally{if(prior===undefined)delete process.env.HYPERWATCH_PUBLIC_ORIGIN;else process.env.HYPERWATCH_PUBLIC_ORIGIN=prior;await fs.rm(root,{recursive:true,force:true});}
});


test('actual fixed reader distinguishes initial absence from a pathname disappearing after open',async()=>{
  const text=await fs.readFile(new URL('../src/gateway-installed-admission.mjs',import.meta.url),'utf8');
  const start=text.indexOf('async function readFixed(');assert.ok(start>=0);
  const body=text.slice(start).replace('export async function readGatewayInstalledAdmission','async function readGatewayInstalledAdmission').replace('import.meta.url',"'file:///C:/synthetic/src/gateway-installed-admission.mjs'");
  for(const initiallyMissing of [true,false]){
    let stats=0,opens=0,reads=0;const item={isFile:()=>true,isSymbolicLink:()=>false,nlink:1n,size:2n,dev:1n,ino:2n,mtimeNs:3n,ctimeNs:4n};
    const fake={async lstat(name){assert.ok(name.endsWith('PACKAGE-MANIFEST.json'));if(initiallyMissing || ++stats>1)throw Object.assign(new Error('FAKE_ABSENT'),{code:'ENOENT'});return item;},
      async open(){opens++;return {async stat(){return item;},async read(bytes,offset,length){reads++;if(reads===1){bytes.write('{}',offset);return {bytesRead:2};}return {bytesRead:0};},async close(){}};}};
    const reader=new Function('fs','path','fileURLToPath','bad','manifest','inspectGatewayInstalledAdmission','closed',body+';return readGatewayInstalledAdmission;')(
      fake,path,fileURLToPath,()=>{throw new Error('INVALID');},()=>{throw new Error('No decoder should be reached');},()=>{throw new Error('No decoder should be reached');},(state,code)=>({admitted:false,state,code}));
    const receipt=await reader();assert.equal(receipt.state,initiallyMissing?'UNAVAILABLE':'BLOCKED');assert.equal(receipt.code,initiallyMissing?'PACKAGE_METADATA_ABSENT':'PACKAGE_METADATA_UNREADABLE');assert.equal(opens,initiallyMissing?0:1);if(!initiallyMissing)assert.equal(stats,2);
  }
});
