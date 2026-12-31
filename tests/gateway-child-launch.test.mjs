// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);

// The limits only stop a hang. They leave room for the whole suite running at once.
test('actual shared launch gate serializes fake windows, preserves custody and poisons unknown duplicate cleanup',{
  skip:process.platform!=='win32',timeout:240000,
},async()=>{
  const temporaryRoot=path.resolve(os.tmpdir()),directory=await fs.mkdtemp(path.join(temporaryRoot,'hw-child-launch-offline-'));
  try{
    const sources=(await fs.readdir('services')).filter(name=>/^GatewayOwner\..+\.cs$/.test(name)).sort().map(name=>path.resolve('services',name));
    const compiler=path.join(process.env.SystemRoot,'Microsoft.NET','Framework64','v4.0.30319','csc.exe');
    const common=['/nologo','/platform:x64','/optimize+','/warnaserror+','/reference:System.dll','/reference:System.Core.dll','/reference:System.Security.dll'];
    const fixture=path.join(directory,'ChildLaunch.Offline.exe');
    await execute(compiler,[...common,'/target:exe','/main:GatewayChildLaunchOffline',`/out:${fixture}`,...sources,path.resolve('tests/GatewayOwner.ChildLaunch.cs')],{timeout:60000});
    const run=await execute(fixture,['--offline'],{timeout:60000,windowsHide:true});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.verdict,'PASS_OFFLINE_SHARED_LAUNCH_GATE_ONLY');assert.ok(result.checks>=80);
    for(const flag of ['nativeProcessCreated','handlesDuplicated','platformChanged'])assert.equal(result[flag],false);
    const scripts=path.join(directory,'scripts'),runtime=path.join(directory,'runtime','service');await fs.mkdir(scripts);await fs.mkdir(runtime,{recursive:true});
    const module=path.join(scripts,'HyperWatch.ChildLaunch.psm1');await fs.copyFile('scripts/HyperWatch.ChildLaunch.psm1',module);await fs.copyFile('scripts/HyperWatch.ProtectedState.psm1',path.join(scripts,'HyperWatch.ProtectedState.psm1'));
    await execute(compiler,[...common,'/target:library',`/out:${path.join(runtime,'HyperWatch.GatewayOwner.dll')}`,...sources],{timeout:60000});
    const powershell=path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
    const ps=await execute(powershell,['-NoLogo','-NoProfile','-NonInteractive','-File',path.resolve('tests/gateway-child-launch.ps1'),'-Module',module,'-Fixture',fixture],{timeout:60000,windowsHide:true});
    assert.equal(ps.stderr,'');const projection=JSON.parse(ps.stdout);assert.equal(projection.verdict,'PASS_OFFLINE_CHILD_LAUNCH_MODULE_ONLY');assert.equal(projection.argvCases,10);assert.equal(projection.actualTypedGate,true);
    for(const flag of ['nativeOwnerOpened','scmInvoked','platformChanged'])assert.equal(projection[flag],false);
  }finally{assert.equal(path.dirname(directory),temporaryRoot);assert.ok(path.basename(directory).startsWith('hw-child-launch-offline-'));await fs.rm(directory,{recursive:true,force:true});}
});

test('every HostHelper process creation is coordinated and all child waits occur after release',async()=>{
  const helper=await fs.readFile('scripts/Start-HyperWatchHostHelper.ps1','utf8');
  const identity=await fs.readFile('scripts/HyperWatch.CollectorIdentity.psm1','utf8');
  const operations=await fs.readFile('scripts/HyperWatch.HelperOperations.psm1','utf8');
  const helperLines=helper.split(/\r?\n/);
  const startupSteps=['Initialize-HyperWatchStateFileLinks','Initialize-HyperWatchChildLaunch','Initialize-HyperWatchGatewayRequests','while($true){'];
  let previousLine=-1;
  for(const step of startupSteps){
    const line=helperLines.indexOf(step);
    assert.ok(line>previousLine,'Missing or out-of-order HostHelper startup step: '+step);
    assert.equal(helperLines.lastIndexOf(step),line,'Repeated HostHelper startup step: '+step);
    previousLine=line;
  }
  const protectedState=await fs.readFile('scripts/HyperWatch.ProtectedState.psm1','utf8');
  // Request-time file checks may reuse the type. Only this guarded initializer can compile it.
  assert.equal([...protectedState.matchAll(/\bAdd-Type\s+-TypeDefinition\b/gi)].length,1);
  assert.match(protectedState,/^function Initialize-HyperWatchStateFileLinks \{\r?\n\s*if\(-not \('HyperWatch\.StateFileLinks' -as \[type\]\)\)\{\r?\n\s*Add-Type -TypeDefinition @'$/m);
  for(const file of ['scripts/HyperWatch.ServiceIpc.psm1','scripts/HyperWatch.TrustedHosts.psm1','scripts/HyperWatch.GatewayHost.psm1'])assert.doesNotMatch(await fs.readFile(file,'utf8'),/Add-Type -TypeDefinition|Start-Process|\[Diagnostics\.Process\]::Start|&\s*\$/);
  // The request loop itself starts no process.
  assert.doesNotMatch(helper,/\.Start\(\)|&\s*\$|Start-Process|\[Diagnostics\.Process\]/);
  for(const source of [operations,identity]){
    assert.doesNotMatch(source,/&\s*\$|Start-Process|\[Diagnostics\.Process\]::Start/);
    assert.equal([...source.matchAll(/\.Start\(\)/g)].length,[...source.matchAll(/\$(?:process|kill)\.Start\(\)/g)].length,'Uninventoried process creation');
    const starts=[...source.matchAll(/\$(process|kill)\.Start\(\)/g)];assert.ok(starts.length>0);
    for(const start of starts){const before=source.slice(Math.max(0,start.index-140),start.index),after=source.slice(start.index,start.index+260);assert.match(before,/Enter-HyperWatchChildLaunch/);assert.match(after,/finally\{if\(\$null -ne \$launchLease\)\{\$launchLease\.Dispose\(\)\}\}/);}
  }
  assert.match(identity,/ConvertTo-HyperWatchNativeArgument/);
  for(const file of ['scripts/Build-HyperWatchPackage.ps1','scripts/Test-HyperWatchPackage.ps1'])assert.match(await fs.readFile(file,'utf8'),/'scripts\/HyperWatch\.ChildLaunch\.psm1'/);
});
