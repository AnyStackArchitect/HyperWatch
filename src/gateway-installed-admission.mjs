// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import {validateGatewayBundleManifest} from './gateway-bundle.mjs';
import {callHyperWatchService} from './service-ipc.mjs';

const fixedFiles=['runtime/service/HyperWatch.GatewayOwner.dll','runtime/service/HyperWatch.GatewayConfigurationHelper.exe','src/gateway-linux-supervisor.py'];
const rootKeys=['formatVersion','packageVersion','sourceCommit','schemaVersion','nodeEngine','privateNodeRuntime','authBridge','serviceHost','collectorProcess','gatewayOwner','gatewayConfigurationHelper','setupBootstrapper','signing','offlinePrerequisites','releaseVersionResolved','upgradeBaselineVersion','supportedSchemaUpgradeFrom','supportedUpgradeFrom','createdAt','files'];
const ownerKeys=['version','sourceCommit','sourceTree','supervisorSha256','path','sha256','prebuilt','architecture','hostHelperIntegrated','nativeQualified'];
const hex=(v,n)=>typeof v==='string' && v.length===n && /^[0-9a-f]+$/.test(v);
const exact=(v,keys)=>v!==null && typeof v==='object' && !Array.isArray(v) && Object.keys(v).length===keys.length && Object.keys(v).every(k=>keys.includes(k));
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const bad=()=>{throw new Error('Invalid installed gateway metadata.');};
const closed=(state,code,source=null)=>Object.freeze({admitted:false,state,code,source:source&&Object.freeze({...source}),nativeQualified:false,windowsPathCustodyVerified:false,publisherAuthenticated:false});
const installedAdmissions=new WeakSet();
// Provenance check only. A copied/serialized inspection cannot construct a
// production owner. Native opening independently recaptures actual custody.
export const isGatewayInstalledAdmission=value=>value!==null && typeof value==='object' && installedAdmissions.has(value);
export const consumeGatewayInstalledAdmission=value=>isGatewayInstalledAdmission(value) && installedAdmissions.delete(value);

// Bounded strict JSON also rejects duplicate keys before JSON.parse could hide
// them. This decoder never supplies a positive admission capability.
function decode(bytes){
  if(!Buffer.isBuffer(bytes) || bytes.length<1 || bytes.length>1048576)bad();
  let raw=new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(bytes);if(raw[0]==='\uFEFF')raw=raw.slice(1);
  let at=0,nodes=0;
  const whitespace=()=>{while(/[\x20\t\r\n]/.test(raw[at]??'!'))at++;};
  const string=()=>{
    const match=/"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/y;match.lastIndex=at;const result=match.exec(raw);if(!result)bad();at=match.lastIndex;
    const value=JSON.parse(result[0]);if(!value.isWellFormed())bad();return value;
  };
  const value=depth=>{
    if(depth>16 || ++nodes>20000)bad();whitespace();const c=raw[at];
    if(c==='"')return string();
    if(c==='{' || c==='['){
      const object=c==='{',result=object?Object.create(null):[],seen=new Set();at++;whitespace();const end=object?'}':']';if(raw[at]===end){at++;return result;}
      while(true){
        whitespace();let key;if(object){key=string();if(seen.has(key))bad();seen.add(key);whitespace();if(raw[at++]!==':')bad();}
        const child=value(depth+1);if(object)result[key]=child;else result.push(child);whitespace();const next=raw[at++];if(next===end)return result;if(next!==',')bad();
      }
    }
    for(const [word,result] of [['true',true],['false',false],['null',null]])if(raw.startsWith(word,at)){at+=word.length;return result;}
    const number=/-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;number.lastIndex=at;const match=number.exec(raw);if(!match)bad();at=number.lastIndex;const result=Number(match[0]);if(!Number.isSafeInteger(result))bad();return result;
  };
  const result=value(0);whitespace();if(at!==raw.length)bad();return result;
}
function manifest(bytes){
  const m=decode(bytes),reproducible=Object.hasOwn(m,'reproducibleBuild');
  // These producer fields describe the package; neither supplies native or
  // publisher authority. Keep all other root fields closed to additions.
  if(!exact(m,reproducible?[...rootKeys,'reproducibleBuild']:rootKeys) || m.collectorProcess===null || typeof m.collectorProcess!=='object' || Array.isArray(m.collectorProcess) ||
    (reproducible && (m.reproducibleBuild===null || typeof m.reproducibleBuild!=='object' || Array.isArray(m.reproducibleBuild))) ||
    m.formatVersion!==1 || m.packageVersion!=='1.3.9' || m.schemaVersion!==9 || !hex(m.sourceCommit,40) || m.releaseVersionResolved!==true || m.upgradeBaselineVersion!=='1.3.0' ||
    !Array.isArray(m.supportedUpgradeFrom) || m.supportedUpgradeFrom.length || !Array.isArray(m.supportedSchemaUpgradeFrom) || m.supportedSchemaUpgradeFrom.length)bad();
  const a=m.gatewayOwner,b=m.gatewayConfigurationHelper;
  if(!exact(a,ownerKeys) || !exact(b,[...ownerKeys.filter(k=>k!=='hostHelperIntegrated'),'parentIntegrated','requiresAdministrator']) || a.hostHelperIntegrated!==false || a.nativeQualified!==false || b.parentIntegrated!==false || b.nativeQualified!==false || b.requiresAdministrator!==false)bad();
  for(const [entry,name] of [[a,fixedFiles[0]],[b,fixedFiles[1]]])if(entry.version!=='1.3.9.0' || entry.sourceCommit!==m.sourceCommit || !hex(entry.sourceTree,40) || entry.sourceTree!==a.sourceTree || !hex(entry.supervisorSha256,64) || entry.supervisorSha256!==a.supervisorSha256 || entry.path!==name || !hex(entry.sha256,64) || entry.prebuilt!==true || entry.architecture!=='x64')bad();
  if(!Array.isArray(m.files) || m.files.length<3 || m.files.length>2048)bad();const files=new Map();
  for(const file of m.files){
    if(!exact(file,['path','sha256','bytes']) || typeof file.path!=='string' || file.path.length>240 || !/^[A-Za-z0-9._/-]+$/.test(file.path) || file.path.startsWith('/') || !hex(file.sha256,64) || !Number.isSafeInteger(file.bytes) || file.bytes<1 || file.bytes>8589934592)bad();
    for(const part of file.path.split('/'))if(!part || part==='.' || part==='..' || part.endsWith('.') || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(part))bad();
    const key=file.path.toLowerCase();if(files.has(key))bad();files.set(key,file);
  }
  for(const [name,hash] of [[fixedFiles[0],a.sha256],[fixedFiles[1],b.sha256],[fixedFiles[2],a.supervisorSha256]])if(files.get(name.toLowerCase())?.path!==name || files.get(name.toLowerCase())?.sha256!==hash)bad();
  return {m,files,source:{sourceCommit:m.sourceCommit,sourceTree:a.sourceTree}};
}

// Pure nonsecret diagnostics. Even fully self-consistent synthetic bytes and
// booleans cannot establish trusted Windows install custody or qualification.
export function inspectGatewayInstalledAdmission({manifestBytes,payloadBytes,publicOrigin,bundleManifestBytes}={}){
  try{
    const {m,files,source}=manifest(manifestBytes);
    if(!(payloadBytes instanceof Map) || payloadBytes.size!==fixedFiles.length)bad();
    for(const name of fixedFiles){const bytes=payloadBytes.get(name),entry=files.get(name.toLowerCase());if(!Buffer.isBuffer(bytes) || bytes.length>(name.endsWith('.py')?1048576:16777216) || bytes.length!==entry.bytes || sha(bytes)!==entry.sha256)bad();}
    if(publicOrigin===undefined || publicOrigin==='')return closed('UNAVAILABLE','PUBLICATION_NOT_CONFIGURED',source);
    if(typeof publicOrigin!=='string' || publicOrigin.length>261)bad();const origin=new URL(publicOrigin);
    if(origin.origin!==publicOrigin || origin.protocol!=='https:' || origin.port!=='' || origin.username || origin.password || !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(origin.hostname) || origin.hostname.includes('..'))bad();
    if(origin.hostname==='localhost')return closed('UNAVAILABLE','PUBLICATION_UNSUPPORTED_FOR_GATEWAY',source);
    if(bundleManifestBytes!==undefined){const bundle=validateGatewayBundleManifest(decode(bundleManifestBytes),source);if(bundle.files.find(f=>f.role==='supervisor')?.sha256!==m.gatewayOwner.supervisorSha256)bad();}
    return closed('UNAVAILABLE','NATIVE_QUALIFICATION_AUTHORITY_UNAVAILABLE',source);
  }catch{return closed('BLOCKED','INSTALLED_GATEWAY_METADATA_REJECTED');}
}

async function readFixed(root,name,maximum){
  const filename=path.join(root,...name.split('/'));let before;
  try{before=await fs.lstat(filename,{bigint:true});}catch(error){if(error?.code==='ENOENT')throw Object.assign(new Error('Fixed package item is absent.'),{code:'GW_FIXED_ITEM_ABSENT'});throw error;}
  if(!before.isFile() || before.isSymbolicLink() || before.nlink!==1n || before.size<1n || before.size>BigInt(maximum))bad();
  const handle=await fs.open(filename,'r');
  const same=s=>s.isFile() && s.dev===before.dev && s.ino===before.ino && s.nlink===1n && s.size===before.size && s.mtimeNs===before.mtimeNs && s.ctimeNs===before.ctimeNs;
  try{
    if(!same(await handle.stat({bigint:true})))bad();const bytes=Buffer.alloc(Number(before.size));let count=0;
    while(count<bytes.length){const {bytesRead}=await handle.read(bytes,count,bytes.length-count,null);if(!bytesRead)bad();count+=bytesRead;}
    const extra=Buffer.alloc(1);if((await handle.read(extra,0,1,null)).bytesRead || !same(await handle.stat({bigint:true})) || !same(await fs.lstat(filename,{bigint:true})))bad();return bytes;
  }finally{await handle.close();}
}

// Explicit startup only, fixed executing-package paths, no caller root or
// environment enable flag. Node consistency alone is not Windows custody.
// Only the actual helper's protected installed selection admits an attempt;
// native authentication, custody and bundle proof remain mandatory afterward.
export async function readGatewayInstalledAdmission(){
  const root=fileURLToPath(new URL('../',import.meta.url));let bytes;
  try{bytes=await readFixed(root,'PACKAGE-MANIFEST.json',1048576);}catch(error){return closed(error?.code==='GW_FIXED_ITEM_ABSENT'?'UNAVAILABLE':'BLOCKED',error?.code==='GW_FIXED_ITEM_ABSENT'?'PACKAGE_METADATA_ABSENT':'PACKAGE_METADATA_UNREADABLE');}
  try{
    const {source}=manifest(bytes);const payload=new Map();
    for(const name of fixedFiles)payload.set(name,await readFixed(root,name,name.endsWith('.py')?1048576:16777216));
    const diagnostic=inspectGatewayInstalledAdmission({manifestBytes:bytes,payloadBytes:payload,publicOrigin:process.env.HYPERWATCH_PUBLIC_ORIGIN});
    if(process.platform!=='win32' || diagnostic.code!=='NATIVE_QUALIFICATION_AUTHORITY_UNAVAILABLE')return diagnostic;
    // Only the actual authenticated fixed helper may attest its executing
    // Windows package and protected configuration. No injectable reader,
    // caller path or configuration boolean creates this provenance.
    try{
      // Cold startup includes authenticated IPC and custody of the complete
      // installed tree. One bounded request; no retry after sending it.
      const response=await callHyperWatchService('helper','GatewayInstalledAdmission',{...source,manifestSha256:sha(bytes)},{timeoutMs:30000});
      const view=response?.result;
      const fields=['sourceCommit','sourceTree','manifestSha256','approvedOrigin','filesChecked','windowsPathCustodyVerified','nativeQualified','publisherAuthenticated'];
      const selected=exact(view,[...fields,'gatewayMode','bundleManifestSha256','startupOperation']);
      if(response?.ok!==true || response.outcomeIndeterminate===true || (!selected && !exact(view,fields)) ||
         view.sourceCommit!==source.sourceCommit || view.sourceTree!==source.sourceTree || view.manifestSha256!==sha(bytes) || view.approvedOrigin!==process.env.HYPERWATCH_PUBLIC_ORIGIN ||
         !Number.isInteger(view.filesChecked) || view.filesChecked<6 || view.filesChecked>2048 || view.windowsPathCustodyVerified!==true || view.nativeQualified!==false || view.publisherAuthenticated!==false)bad();
      if(selected){
        if(view.gatewayMode==='LocalManagedWsl'){
          if(!hex(view.bundleManifestSha256,64) || !['open','install','remove'].includes(view.startupOperation))bad();
          // This admits an attempt through the actual Core lifetime channel;
          // it is neither native readiness nor a qualification certificate.
          // The helper verifies the selected bundle before owner preparation.
          const receipt=Object.freeze({...diagnostic,admitted:true,state:'ADMITTED',code:'INSTALLED_SELECTION_VERIFIED',
            windowsPathCustodyVerified:true,filesChecked:view.filesChecked,approvedOrigin:view.approvedOrigin,
            build:Object.freeze({...source,manifestSha256:view.bundleManifestSha256}),startupOperation:view.startupOperation});
          installedAdmissions.add(receipt);return receipt;
        }
        if(view.gatewayMode!=='CoreOnly' || view.bundleManifestSha256!==null || view.startupOperation!==null)bad();
      }
      return Object.freeze({...diagnostic,windowsPathCustodyVerified:true,filesChecked:view.filesChecked,approvedOrigin:view.approvedOrigin});
    }catch(error){
      const nativeReason=error?.code==='HW_IPC_TIMEOUT'?'GW_INSTALLED_ADMISSION_TIMEOUT':String(error?.message??'').match(/\bGW_(?:INSTALLED|HELPER|OWNER_PROFILE|STATE|STAGE|HOST)_[A-Z0-9_]{1,80}\b/)?.[0]??'REJECTED_OR_UNAVAILABLE';
      // A bounded source-owned diagnostic tag, never a path, credential,
      // request string, authorization receipt or readiness override.
      return Object.freeze({...closed('BLOCKED','INSTALLED_GATEWAY_CUSTODY_UNVERIFIED',source),nativeReason});
    }
  }catch{return closed('BLOCKED','INSTALLED_GATEWAY_METADATA_REJECTED');}
}
