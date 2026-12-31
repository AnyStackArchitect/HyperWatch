// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile),sha=bytes=>createHash('sha256').update(bytes).digest('hex');
// The limits only stop a hang. They leave room for the whole suite running at once.
test('installer staging and repair rollback retain the source-bound gateway bundle',{
  skip:process.platform!=='win32',timeout:600000,
},async()=>{
  const temporary=await fs.mkdtemp(path.join(os.tmpdir(),'hw-installed-bundle-copy-'));
  try{
    const result=await execute('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.resolve('tests/GatewayBundle.InstallCopy.ps1'),'-Temporary',temporary],{timeout:90000,windowsHide:true});
    const proof=JSON.parse(result.stdout);assert.equal(proof.verdict,'PASS_ACTUAL_INSTALLER_COPY_LOOPS_ONLY');
    for(const name of ['actualNativeInstallPerformed','aclQualificationClaimed','wslInvoked'])assert.equal(proof[name],false);
  }finally{await fs.rm(temporary,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
test('packaged selection preparation binds actual verifier bytes and opaque receipts without granting native authority',{
  skip:process.platform!=='win32',timeout:300000,
},async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-selection-preparation-'));
  try{
    for(const name of ['scripts','src','runtime/node','runtime/service','gateway-bundle'])await fs.mkdir(path.join(root,name),{recursive:true});
    for(const name of ['scripts/Test-HyperWatchGatewayBundle.mjs','src/gateway-bundle.mjs','src/gateway-linux-supervisor.py'])await fs.copyFile(name,path.join(root,name));
    // Preflight verifies the runtime's recorded bytes without invoking it.
    await fs.writeFile(path.join(root,'runtime/node/node.exe'),'synthetic runtime payload; never executed');
    const supervisor=await fs.readFile('src/gateway-linux-supervisor.py');
    const identity={sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40)};
    const builder=await fs.readFile('scripts/Build-HyperWatchPackage.ps1','utf8');
    const buildSources=builder.match(/\$GatewayOwnerSources=@\(([^)\r\n]+)\)/)?.[1];
    assert.ok(buildSources,'the production owner compiler declares its inputs');
    const sources=[...buildSources.matchAll(/'([^']+)'/g)].map(([,name])=>path.resolve('services','GatewayOwner.'+name+'.cs'));
    const stamp=path.join(root,'GatewayOwner.SourceBinding.cs');
    await fs.writeFile(stamp,Object.entries({
      SourceCommit:identity.sourceCommit,SourceTree:identity.sourceTree,SupervisorSha256:sha(supervisor),
    }).map(([key,value])=>'[assembly:System.Reflection.AssemblyMetadata("HyperWatch.'+key+'","'+value+'")]').join('\n'));
    const owner=path.join(root,'runtime/service/HyperWatch.GatewayOwner.dll');
    const compiler=path.join(process.env.WINDIR,'Microsoft.NET','Framework64','v4.0.30319','csc.exe');
    await execute(compiler,['/nologo','/target:library','/platform:x64','/optimize+','/warnaserror+',
      '/reference:System.dll','/reference:System.Core.dll','/reference:System.Security.dll','/out:'+owner,...sources,stamp],
      {timeout:60000,windowsHide:true});
    const inspector=path.join(root,'runtime/service/HyperWatch.GatewayBundleInspector.exe');
    await execute(compiler,['/nologo','/target:exe','/main:HyperWatch.GatewayOwner.GatewayBundleInspectionProgram','/platform:x64','/optimize+','/warnaserror+',
      '/reference:System.dll','/reference:System.Core.dll','/reference:System.Security.dll','/out:'+inspector,...sources,stamp],
      {timeout:60000,windowsHide:true});
    await fs.writeFile(path.join(root,'runtime/service/HyperWatch.ServiceHost.exe'),'synthetic service image fixture; never executed');
    await fs.cp('scripts',path.join(root,'scripts'),{recursive:true});
    await fs.copyFile('package.json',path.join(root,'package.json'));
    const payload={'gateway-rootfs.tar':Buffer.from('synthetic fixture'), 'gateway-supervisor.py':supervisor,
      'dependency-licenses.txt':Buffer.from('fixture\n'),'dependency-inventory.json':Buffer.from('{}\n')};
    const roles=['rootfs','supervisor','licenses','inventory'];
    const versions={distribution:'ubuntu-22.04.5',java:'17.0.16+8',tomcat:'9.0.123',guacamole:'1.6.0',jsonAuth:'1.6.0',guacd:'1.6.0',python:'3.13.12'};
    const bundle={formatVersion:1,packageVersion:'1.3.7',schemaVersion:9,...identity,architecture:'linux-x64',
      components:Object.fromEntries(Object.entries(versions).map(([key,version])=>[key,{version,sourceUrl:'https://fixtures.invalid/'+key,sourceSha256:'c'.repeat(64)}])),
      files:Object.entries(payload).map(([name,bytes],index)=>({role:roles[index],path:name,bytes:bytes.length,sha256:sha(bytes)}))};
    const bundleBytes=Buffer.from(JSON.stringify(bundle,null,2)+'\n');
    await fs.writeFile(path.join(root,'gateway-bundle/MANAGED-GATEWAY-BUNDLE.json'),bundleBytes);
    for(const [name,bytes]of Object.entries(payload))await fs.writeFile(path.join(root,'gateway-bundle',name),bytes);
    const files=[];
    for(const name of ['runtime/node/node.exe','runtime/service/HyperWatch.GatewayOwner.dll','runtime/service/HyperWatch.GatewayBundleInspector.exe','runtime/service/HyperWatch.ServiceHost.exe','scripts/Test-HyperWatchGatewayBundle.mjs','src/gateway-bundle.mjs','src/gateway-linux-supervisor.py',
      'gateway-bundle/MANAGED-GATEWAY-BUNDLE.json',...Object.keys(payload).map(name=>'gateway-bundle/'+name)]){
      const bytes=await fs.readFile(path.join(root,name));files.push({path:name,bytes:bytes.length,sha256:sha(bytes)});
    }
    const manifest={formatVersion:1,packageVersion:'1.3.9',schemaVersion:9,sourceCommit:identity.sourceCommit,
      privateNodeRuntime:{path:'runtime/node/node.exe',sha256:files[0].sha256},
      gatewayOwner:{path:'runtime/service/HyperWatch.GatewayOwner.dll',...identity,sha256:files[1].sha256,nativeQualified:false,hostHelperIntegrated:false},files};
    const run=()=>execute('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.resolve('tests/GatewaySelection.Preparation.ps1'),
      '-PackageRoot',root,'-Module',path.resolve('scripts/HyperWatch.GatewaySelection.psm1'),'-NativeSource',path.resolve('services/GatewayOwner.LifecycleNative.cs')],{timeout:60000,windowsHide:true});
    const assess=async(mode,action,host='portal.invalid',snapshotPin='')=>{
      const result=await execute('powershell.exe',['-NoProfile','-NonInteractive','-File',path.resolve('tests/GatewaySelection.Preparation.ps1'),
        '-PackageRoot',root,'-Module',path.resolve('scripts/HyperWatch.GatewaySelection.psm1'),'-NativeSource',path.resolve('services/GatewayOwner.LifecycleNative.cs'),
        '-AssessmentMode',mode,'-AssessmentAction',action,'-PublicationHost',host,...(snapshotPin?['-SnapshotGatewayBundleSha256',snapshotPin]:[])],{timeout:60000,windowsHide:true});
      return JSON.parse(result.stdout.trim());
    };
    const hardlink=path.join(root,'extra-rootfs-link.tar');
    for(const scenario of ['valid','foreign-tree','missing-inventory','false-qualification','linked-rootfs','tampered-rootfs','tampered-verifier','tampered-native-verifier','tampered-bundle-inspector']){
      const changed=structuredClone(manifest);
      if(scenario==='foreign-tree')changed.gatewayOwner.sourceTree='d'.repeat(40);
      if(scenario==='missing-inventory')changed.files.pop();
      if(scenario==='false-qualification')changed.gatewayOwner.nativeQualified=true;
      const tampered={
        'tampered-rootfs':'gateway-bundle/gateway-rootfs.tar',
        'tampered-verifier':'scripts/Test-HyperWatchGatewayBundle.mjs',
        'tampered-native-verifier':'runtime/service/HyperWatch.GatewayOwner.dll',
        'tampered-bundle-inspector':'runtime/service/HyperWatch.GatewayBundleInspector.exe',
      }[scenario];
      const original=tampered?await fs.readFile(path.join(root,tampered)):null;
      if(tampered)await fs.appendFile(path.join(root,tampered),'changed');
      if(scenario==='linked-rootfs')await fs.link(path.join(root,'gateway-bundle/gateway-rootfs.tar'),hardlink);
      await fs.writeFile(path.join(root,'PACKAGE-MANIFEST.json'),JSON.stringify(changed,null,2)+'\n');
      if(scenario==='valid'){
        for(const action of ['Install','Modify']){
          const protectedAssessment=await assess('assessment',action,'portal.invalid',sha(bundleBytes));
          assert.equal(protectedAssessment.ok,true,'the verified snapshot admits Managed without loading the runtime');
          assert.equal(protectedAssessment.gatewayPlan.packageSelection.bundleManifestSha256,sha(bundleBytes));
          assert.equal(protectedAssessment.gatewayPlan.packageSelection.sourceTree,identity.sourceTree);
          assert.equal(protectedAssessment.gatewayPlan.gatewayReady,false);
        }
        for(const invalidPin of ['none','0'.repeat(64)]){
          const blocked=await assess('assessment','Install','portal.invalid',invalidPin);
          assert.equal(blocked.ok,false,'missing or incorrect bound digest must not fall back to executable inspection');
        }
        const result=JSON.parse((await run()).stdout);assert.equal(result.verdict,'PASS_SELECTION_PREPARATION_BYTES_ONLY');assert.equal(result.bundleManifestSha256,sha(bundleBytes));
        for(const name of ['copyRejected','invalidLeaseRejected'])assert.equal(result[name],true);
        for(const name of ['nativeQualified','installed','servicesChanged','accountsChanged','wslInvoked'])assert.equal(result[name],false);
        for(const mode of ['assessment','preview'])for(const action of ['Install','Modify']){
          const proof=await assess(mode,action);
          assert.equal(proof.ok,true,`${mode}/${action} must promote verified package bytes`);
          assert.equal(proof.gatewayPlan.status,'Prepared');
          assert.equal(proof.gatewayPlan.gatewayReady,false);
          assert.ok(proof.gatewayPlan.stages.every(stage=>stage.state==='NotExecuted'));
          const denied=await assess(mode,action,'portal.invalid/path');
          assert.equal(denied.ok,false,`${mode}/${action} must reject invalid publication host`);
          assert.equal(denied.gatewayPlan.gatewayReady,false);
        }

      }else {
        await assert.rejects(run);
        if(['foreign-tree','missing-inventory','false-qualification','tampered-rootfs'].includes(scenario)){
          const blocked=await assess('assessment','Install','portal.invalid',sha(bundleBytes));
          assert.equal(blocked.ok,false,'protected assessment must reject inconsistent package metadata or bundle members');
        }
        if(tampered)for(const mode of ['assessment','preview']){
          const denied=await assess(mode,'Install');
          assert.equal(denied.ok,false,`${mode} must reject changed package bytes`);
          assert.equal(denied.gatewayPlan.gatewayReady,false);
        }
        if(tampered)await fs.writeFile(path.join(root,tampered),original);
        if(scenario==='linked-rootfs')await fs.unlink(hardlink);
      }
    }
  }finally{await fs.rm(root,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
