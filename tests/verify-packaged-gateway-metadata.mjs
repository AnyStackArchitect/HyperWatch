// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Build-time compatibility check using source-owned code and the pinned build
// Node runtime. It reads generated data, never imports package code and never
// invokes IPC.
import fs from 'node:fs/promises';
import path from 'node:path';
import {inspectGatewayInstalledAdmission} from '../src/gateway-installed-admission.mjs';

const root=process.argv[2];
if(typeof root!=='string' || !path.isAbsolute(root))throw new Error('PACKAGE_GATEWAY_METADATA_ROOT_REQUIRED');
async function read(name,maximum){
  const file=await fs.open(path.join(root,...name.split('/')),'r');
  try{
    const info=await file.stat();if(!info.isFile() || info.size<1 || info.size>maximum)throw new Error('PACKAGE_GATEWAY_METADATA_BOUNDS');
    const bytes=Buffer.alloc(info.size);let at=0;
    while(at<bytes.length){const {bytesRead}=await file.read(bytes,at,bytes.length-at,null);if(!bytesRead)throw new Error('PACKAGE_GATEWAY_METADATA_READ');at+=bytesRead;}
    if((await file.read(Buffer.alloc(1),0,1,null)).bytesRead)throw new Error('PACKAGE_GATEWAY_METADATA_CHANGED');return bytes;
  }finally{await file.close();}
}
const manifestBytes=await read('PACKAGE-MANIFEST.json',1048576),payloadBytes=new Map();
for(const name of ['runtime/service/HyperWatch.GatewayOwner.dll','runtime/service/HyperWatch.GatewayConfigurationHelper.exe','src/gateway-linux-supervisor.py'])payloadBytes.set(name,await read(name,name.endsWith('.py')?1048576:16777216));
const diagnostic=inspectGatewayInstalledAdmission({manifestBytes,payloadBytes,publicOrigin:'https://hyperwatch.invalid'});
const ok=diagnostic.admitted===false && diagnostic.state==='UNAVAILABLE' && diagnostic.code==='NATIVE_QUALIFICATION_AUTHORITY_UNAVAILABLE' &&
  diagnostic.nativeQualified===false && diagnostic.windowsPathCustodyVerified===false && diagnostic.publisherAuthenticated===false;
console.log(JSON.stringify({ok,kind:'PackageGatewayMetadataCompatibility',code:diagnostic.code,nativeQualified:false,windowsPathCustodyVerified:false,publisherAuthenticated:false}));
if(!ok)process.exitCode=1;
