// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import crypto from 'node:crypto';
import {buildGuacamoleJsonAuth} from '../src/remote-access.mjs';
import {validateGatewayBundleManifest} from '../src/gateway-bundle.mjs';

const run = promisify(execFile);
// The tests build small programs and run them at once. A virus scanner such as Microsoft Defender can take a new program for malware and block or
// remove it, sometimes only between two runs. Then nothing of it was tested. That is a failure as well, and it says what happened.
async function execute(program, args, options) {
  try{return await run(program,args,options);}
  catch(error){
    // Windows says 225 or 226 for a file with a virus, which Node calls UNKNOWN.
    const missing=await fs.access(program).then(()=>false,()=>true);
    if(typeof error.code!=='string' || !['UNKNOWN','ENOENT','EACCES','EPERM','EBUSY'].includes(error.code) && !missing)throw error;
    throw new Error(`NOT TESTED: ${path.basename(program)} ${missing?'is gone':'could not be started'} (${error.code}). This test had just built it, and a virus scanner such as Microsoft Defender has probably blocked it. Look at its protection history. Nothing is known about the code that this program checks.`,{cause:error});
  }
}
const root = fileURLToPath(new URL('../', import.meta.url));

test('a program that a virus scanner removed or blocked is reported as not tested', {skip:process.platform!=='win32'}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-owner-blocked-'));
  try{
    await assert.rejects(execute(path.join(directory,'Gone.exe'),[],{timeout:5000}),/^Error: NOT TESTED: Gone\.exe is gone \(ENOENT\)/);
    // Windows does not start this one either.
    const blocked=path.join(directory,'Blocked.exe');await fs.writeFile(blocked,'This is no program.');
    await assert.rejects(execute(blocked,[],{timeout:5000}),/^Error: NOT TESTED: Blocked\.exe could not be started \(\w+\)/);
    // A program that runs and fails keeps its own error.
    await assert.rejects(execute(process.execPath,['-e','process.exit(3)'],{timeout:5000}),error=>error.code===3);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('qualification record inspection leaves the installed assembly removable on Windows', {skip:process.platform!=='win32'}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'HyperWatchQualificationDecoder-'));
  const powershell=path.join(process.env.WINDIR,'System32','WindowsPowerShell','v1.0','powershell.exe');
  const helper=path.join(root,'tests','helpers','Read-QualificationAssembly.ps1');
  const literal=value=>value.replaceAll("'","''");
  try{
    const seed=path.join(directory,'seed.dll'), installed=path.join(directory,'installed.dll');
    const compile=path.join(directory,'compile.ps1');
    await fs.writeFile(compile,`$ErrorActionPreference='Stop'\nAdd-Type -TypeDefinition 'public static class QualificationDecoderFixture { public static int Value {get{return 17;}} }' -OutputAssembly '${literal(seed)}'\n`);
    await execute(powershell,['-NoProfile','-NonInteractive','-File',compile],{timeout:30_000});
    // A separate process reproduces the actual Windows lock caused by the
    // former LoadFrom inspection. It must exit before the positive case.
    await fs.copyFile(seed,installed);
    const negative=path.join(directory,'negative.ps1');
    await fs.writeFile(negative,`$ErrorActionPreference='Stop'\n$a=[Reflection.Assembly]::LoadFrom('${literal(installed)}')\n$blocked=$false;try{Remove-Item -LiteralPath '${literal(installed)}' -ErrorAction Stop}catch{$blocked=$true}\nif(-not $blocked){throw 'Legacy file load did not reproduce the installed DLL lock'}\n'LEGACY_INSTALLED_DLL_LOCK_REPRODUCED'\n`);
    const before=await execute(powershell,['-NoProfile','-NonInteractive','-File',negative],{timeout:15_000});
    assert.match(before.stdout,/LEGACY_INSTALLED_DLL_LOCK_REPRODUCED/);
    const positive=path.join(directory,'positive.ps1');
    await fs.writeFile(positive,`$ErrorActionPreference='Stop'\n. '${literal(helper)}'\n$a=Read-HyperWatchQualificationAssembly '${literal(installed)}'\nif($a.Location -ne '' -or $a.GetType('QualificationDecoderFixture').GetProperty('Value').GetValue($null,$null) -ne 17){throw 'Read-only inspection bytes differ'}\nRemove-Item -LiteralPath '${literal(installed)}' -ErrorAction Stop\nif(Test-Path -LiteralPath '${literal(installed)}'){throw 'Installed DLL remains pinned'}\n'PASS_READ_ONLY_DECODER_WITHOUT_INSTALLED_FILE_LOCK'\n`);
    const after=await execute(powershell,['-NoProfile','-NonInteractive','-File',positive],{timeout:15_000});
    assert.match(after.stdout,/PASS_READ_ONLY_DECODER_WITHOUT_INSTALLED_FILE_LOCK/);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});


const ownerSources = ['Policy', 'Native', 'Profile', 'Worker', 'WorkerNative', 'Pipe', 'Protocol', 'Supervision', 'State', 'StateNative', 'Provision', 'Removal', 'RemovalArchive', 'InterruptedRemoval', 'Inspection', 'WslControl', 'WslOwnership', 'OwnerConfig', 'Controller', 'Bundle', 'Staging', 'ImportInput', 'ImportAttempt', 'InitializationKey', 'KeyRecovery', 'InterruptedImport', 'InitializedRollback', 'InitializedRollback.Native', 'InitializedRollback.Client', 'InitializedRollback.Archive', 'ImportCompletion', 'ImportOrigin', 'ImportStop', 'ImportTransition', 'ImportPublication','PublicationRecovery','RecoveryStop','CommittedWitness','Retirement','RetirementNative','RetirementStop','RetirementExecution','RuntimeAdmission','RuntimeAdmissionNative','RuntimeController','Configuration','ImportHistoryV2','ImportNamespace','ProcessKernel','ImportClient','ImportSession','ImportHardening','ConfigurationImage','ConfigurationImageNative','ConfigurationImageMetadata','ConfigurationResource','ConfigurationParent','InitializationParent','Exchange','ExchangeClient','ImportCoordinator','RuntimeKey','RuntimeKeyNative','Completion','CompletionNative','TokenBroker','TokenBrokerNative','WebAdmission','TransportGrant','HostRuntime','Preparation','PreparationNative','Installation','InstallationNative','InstallationDirectories','InstallationStore','Setup','SetupNative'].map(name=>path.join(root, 'services', `GatewayOwner.${name}.cs`));
ownerSources.push(path.join(root,'services','GatewayOwner.LifecycleNative.cs'));
const ownerFixtures = [
      path.join(root, 'tests', 'GatewayOwner.Offline.cs'), path.join(root, 'tests', 'GatewayOwner.Transport.cs'), path.join(root, 'tests', 'GatewayOwner.Lifecycle.cs'), path.join(root, 'tests', 'GatewayOwner.WslControl.cs'), path.join(root, 'tests', 'GatewayOwner.Bundle.cs'), path.join(root, 'tests', 'GatewayOwner.Staging.cs'), path.join(root, 'tests', 'GatewayOwner.ImportInput.cs'), path.join(root, 'tests', 'GatewayOwner.ImportAttempt.cs'), path.join(root, 'tests', 'GatewayOwner.InitializationKey.cs'), path.join(root, 'tests', 'GatewayOwner.KeyRecovery.cs'), path.join(root, 'tests', 'GatewayOwner.InterruptedImport.cs'), path.join(root, 'tests', 'GatewayOwner.InterruptedRemoval.cs'), path.join(root, 'tests', 'GatewayOwner.InitializedRollback.cs'), path.join(root, 'tests', 'GatewayOwner.ImportCompletion.cs'), path.join(root, 'tests', 'GatewayOwner.ImportOrigin.cs'), path.join(root, 'tests', 'GatewayOwner.ImportStop.cs'), path.join(root, 'tests', 'GatewayOwner.ImportTransition.cs'), path.join(root, 'tests', 'GatewayOwner.ImportPublication.cs'), path.join(root, 'tests', 'GatewayOwner.PublicationRecovery.cs'), path.join(root, 'tests', 'GatewayOwner.RecoveryStop.cs'), path.join(root, 'tests', 'GatewayOwner.CommittedWitness.cs'), path.join(root, 'tests', 'GatewayOwner.Retirement.cs'), path.join(root, 'tests', 'GatewayOwner.RetirementNative.cs'), path.join(root, 'tests', 'GatewayOwner.RetirementStop.cs'), path.join(root, 'tests', 'GatewayOwner.RetirementExecution.cs'), path.join(root, 'tests', 'GatewayOwner.RuntimeAdmission.cs'),path.join(root,'tests','GatewayOwner.Configuration.cs'),path.join(root,'tests','GatewayOwner.ImportHistoryV2.cs'),path.join(root,'tests','GatewayOwner.ImportNamespace.cs'),path.join(root,'tests','GatewayOwner.ImportClient.cs'),path.join(root,'tests','GatewayOwner.ImportHardening.cs'), path.join(root,'tests','GatewayOwner.Exchange.cs'), path.join(root,'tests','GatewayOwner.ConfigurationResource.cs'), path.join(root,'tests','GatewayOwner.ConfigurationParent.cs'), path.join(root,'tests','GatewayOwner.InitializationParent.cs'), path.join(root,'tests','GatewayOwner.ConfigurationMetadata.cs'), path.join(root,'tests','GatewayOwner.ConfigurationImage.cs'),path.join(root,'tests','GatewayOwner.ImportCoordinator.cs'),path.join(root,'tests','GatewayOwner.RuntimeKey.cs'),path.join(root,'tests','GatewayOwner.Completion.cs'),path.join(root,'tests','GatewayOwner.TokenBroker.cs'),path.join(root,'tests','GatewayOwner.TransportGrant.cs'),path.join(root,'tests','GatewayOwner.HostRuntime.cs'),path.join(root,'tests','GatewayOwner.Preparation.cs'),path.join(root,'tests','GatewayOwner.Installation.cs'),path.join(root,'tests','GatewayOwner.Setup.cs')
];
async function compileOwnerOffline(executable) {
  const compiler = path.join(process.env.WINDIR, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
  await execute(compiler, ['/nologo', '/target:exe', '/main:GatewayOwnerOffline', '/platform:x64', '/optimize+',
    '/warnaserror+', '/reference:System.dll', '/reference:System.Core.dll', '/reference:System.Security.dll', `/out:${executable}`, ...ownerSources, ...ownerFixtures], {timeout:30_000});
}

test('wire interoperability compiler includes the same production and fixture sources as owner admission',async()=>{
  const python=await fs.readFile(path.join(root,'tests','test_gateway_protocol_interop.py'),'utf8');
  const tuple=python.match(/for name in \(([^\n]+)\)\]/);
  assert.ok(tuple,'Python compiler production source list is explicit');
  const sources=[...tuple[1].matchAll(/"([^"]+)"/g)].map(match=>path.join(root,'services',`GatewayOwner.${match[1]}.cs`));
  const fixtures=[...python.matchAll(/str\(ROOT \/ "(tests\/GatewayOwner\.[^"]+\.cs)"\)/g)].map(match=>path.join(root,...match[1].split('/')));
  assert.deepEqual([...sources].sort(),[...ownerSources].sort());
  assert.deepEqual([...fixtures].sort(),[...ownerFixtures].sort());
});

test('owned removal retires its original disk after unregister proof and before journal completion',{
  skip:process.platform!=='win32',timeout:30000,
},async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-removal-disk-'));
  try{
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const {stdout,stderr}=await execute(executable,['--removal-disk-transaction'],{timeout:15000});assert.equal(stderr,'');
    const result=JSON.parse(stdout);assert.equal(result.verdict,'PASS_REMOVAL_DISK_TRANSACTION_MODEL_ONLY');
    assert.ok(result.checks>100);assert.equal(result.nativeStateMutationsPerformed,false);assert.equal(result.wslInvoked,false);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('cold ordinary and removal opening complete the owned stop transaction before proceeding', {
  skip:process.platform!=='win32',timeout:30000,
},async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-cold-opening-'));
  try{
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const {stdout,stderr}=await execute(executable,['--cold-opening-transaction'],{timeout:15000});assert.equal(stderr,'');
    const result=JSON.parse(stdout);assert.equal(result.verdict,'PASS_COLD_OPENING_TRANSACTION_MODEL_ONLY');
    assert.ok(result.checks>=37);
    assert.equal(result.nativeStateMutationsPerformed,false);assert.equal(result.wslInvoked,false);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('a removal reads the large files before it deletes anything',async()=>{
  const removal=await fs.readFile(path.join(root,'services','GatewayOwner.Removal.cs'),'utf8');
  const first=removal.slice(removal.indexOf('public void AssertExclusiveInstalledSource()'),removal.indexOf('public void ConfirmActualOwnedStop()'));
  assert.match(first,/GatewayRemovedMetadataArchive\.ReadLargeFiles\(current,archiveAudit,archiveBundle,archiveDigests,Fence\);[^;]*?if\(spent\+age\.ElapsedMilliseconds>=LatestDeletionMilliseconds\)throw new OwnerFailure\("GW_REMOVAL_SLOW_DISK"\);/s);
  // Finishing an ended build first uses up part of the same request.
  assert.match(removal,/if\(earlier<0\)throw new OwnerFailure\("GW_REMOVAL_OWNER"\);spent=earlier;/);
  const host=await fs.readFile(path.join(root,'services','GatewayOwner.HostRuntime.cs'),'utf8');
  assert.match(host,/Stopwatch spent=Stopwatch\.StartNew\(\);\s*if\(incomplete\)\{\s*unfinishedCompletion\.FinishForRemoval\(\);/);
  assert.match(host,/runtime\.RemoveOwnedInstallation\(incomplete\?spent\.ElapsedMilliseconds:0\);/);
  // Setup must outlast both native limits, or it stops Core during the deletion.
  const selection=await fs.readFile(path.join(root,'scripts','HyperWatch.GatewaySelection.psm1'),'utf8');
  const wait=/Start-Service HyperWatchCore[\s\S]*?ElapsedMilliseconds -lt (\d+)\)/.exec(selection.slice(selection.indexOf('function Invoke-HyperWatchGatewayRemoval')));
  assert.ok(Number(wait[1])>=2*660000+60000);
  const archive=await fs.readFile(path.join(root,'services','GatewayOwner.RemovalArchive.cs'),'utf8');
  const run=archive.slice(archive.indexOf('internal void Run()'),archive.indexOf('internal void CloseKnownHandles()'));
  assert.equal(run.match(/Snapshot\.Capture\(/g).length,3);assert.equal(run.match(/Snapshot\.Capture\([^;]*,Fence,digests\)/g).length,3);
});

test('native removal opening does not skip the canonical stop commit',async()=>{
  const source=await fs.readFile(path.join(root,'services','GatewayOwner.RuntimeController.cs'),'utf8');
  const opening=source.slice(source.indexOf('owned.controller=new GatewayRunController'),source.indexOf('});core.Check();return owned;'));
  assert.match(opening,/GatewayRuntimeOpening\.CompleteOrdinaryOpening\(actual,delegate\{owned\.controller\.Stop\(\);\}\);/);
  assert.doesNotMatch(opening,/if\s*\(\s*removalSelection\s*==\s*null\s*\)/);
});

test('cold startup response can exceed the ordinary transfer limit within its fixed Windows window', {
  skip: process.platform !== 'win32' ? 'Windows owner library required' : false,
  timeout: 30_000,
}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-startup-window-'));
  try{
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--startup-response-window'],{timeout:15_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.verdict,'PASS_LOCAL_PIPE_STARTUP_WINDOW_ONLY');
    assert.equal(result.nativeStateMutationsPerformed,false);assert.equal(result.wslInvoked,false);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('startup supervision retains a bounded private failure fingerprint without copying exception text', {
  skip: process.platform !== 'win32' ? 'Windows owner library required' : false,
  timeout: 30_000,
}, async()=>{
  const host=await fs.readFile(path.join(root,'services','GatewayOwner.HostRuntime.cs'),'utf8');
  assert.match(host,/case "GatewayRuntimeStart":\s*using\(GatewayNativeEvidence\.Begin\(audit\)\)\{runtime\.Start\(\);\}/,
    'the later authenticated start request must retain its own diagnostic audit scope');
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-startup-diagnostic-'));
  try{
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--startup-diagnostic'],{timeout:15_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.verdict,'PASS_STARTUP_DIAGNOSTIC_POLICY_ONLY');
    assert.equal(result.nativeStateMutationsPerformed,false);assert.equal(result.wslInvoked,false);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
test('fresh installation reserves committed and retirement namespaces without granting recovery authority', {
  skip: process.platform !== 'win32' ? 'Windows owner library required' : false,
  timeout: 30_000,
}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-install-reservations-'));
  try{
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--installation-reservations'],{timeout:15_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.verdict,'PASS_FRESH_RESERVATION_POLICY_ONLY');
    for(const name of ['nativeStateMutationsPerformed','nativeClaimsIssued','wslInvoked'])assert.equal(result[name],false);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
test('initialization parent retains a bounded original budget across native preparation and child work', {
  skip: process.platform !== 'win32' ? 'Windows owner library required' : false,
  timeout: 30_000,
}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-init-parent-budget-'));
  try{
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--initialization-parent-budget'],{timeout:15_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.verdict,'PASS_INITIALIZATION_PARENT_ORIGINAL_BUDGET_ONLY');
    assert.equal(result.wslInvoked,false);assert.equal(result.nativeStateMutationsPerformed,false);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
test('WSL terminate informational output cannot replace independent native stop proof', {
  skip: process.platform !== 'win32' ? 'Windows owner library required' : false,
  timeout: 30_000,
}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-terminate-output-'));
  try{
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--wsl-terminate-output'],{timeout:15_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.verdict,'PASS_TERMINATE_ACK_AND_INDEPENDENT_STOP_PROOF_ONLY');
    assert.equal(result.wslInvoked,false);assert.equal(result.nativeStateMutationsPerformed,false);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('closed owner environment expands the Windows profile root with the OS drive', {
  skip: process.platform !== 'win32' ? 'Windows userenv API required' : false,
  timeout: 30_000,
}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-profile-environment-'));
  try {
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--configuration-profile-environment'],{timeout:15_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);for(const field of ['windowsProfileRootExpanded','systemDriveDerivedFromWindows','homeDriveIndependent'])assert.equal(result[field],true);
    assert.equal(result.registryMutated,false);assert.equal(result.wslInvoked,false);
  } finally {await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('configuration registry observation holds only native KEY_READ rights', {
  skip: process.platform !== 'win32' ? 'Windows registry handles required' : false,
  timeout: 30_000,
}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-read-root-'));
  try {
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--configuration-read-root'],{timeout:15_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.grantedAccess,0x20019);
    assert.equal(result.securityDescriptorReadable,true);assert.equal(result.registryMutated,false);assert.equal(result.wslInvoked,false);
  } finally {await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('configuration queries its own token when its process DACL forbids reopening', {
  skip: process.platform !== 'win32' ? 'Windows process DACLs required' : false,
  timeout: 30_000,
}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-self-token-'));
  try {
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--configuration-self-token'],{timeout:15_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);
    assert.equal(result.selfProcessReopenDenied,true);assert.equal(result.productionTokenQuerySucceeded,true);
    assert.equal(result.processDaclRestored,true);assert.equal(result.testThreadRestored,true);assert.equal(result.wslInvoked,false);
  } finally {await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

// This is a Windows-only compiler/native-query test, not native owner admission
// qualification. All logon/profile/privilege operations use explicit fakes.
test('Windows owner admission rejects invalid tokens, profiles and unconfirmed cleanup', {
  skip: process.platform !== 'win32' ? 'Windows .NET Framework and token queries required' : false,
  // The compiled fault matrix shares CPU with the other C#/TLS fixtures in
  // the default parallel suite. This harness budget does not change any
  // production request, lease, watchdog or fake-clock assertion below.
  timeout: 180_000,
}, async()=>{
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'hw-owner-offline-'));
  try {
    const compiler = path.join(process.env.WINDIR, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe');
    const executable = path.join(directory, 'GatewayOwner.Offline.exe');
    const sources = ownerSources;
    await compileOwnerOffline(executable);
    const {stdout,stderr} = await execute(executable, ['--offline'], {timeout:60_000});
    assert.equal(stderr, '');
    const result = JSON.parse(stdout);
    assert.equal(result.verdict, 'PASS_OFFLINE_OWNER_ADMISSION_ONLY');
    assert.ok(Number.isInteger(result.checks) && result.checks >= 221);
    assert.ok(Number.isInteger(result.durableLifecycleChecks) && result.durableLifecycleChecks >= 500);
    assert.ok(Number.isInteger(result.controllerChecks) && result.controllerChecks >= 100);
    assert.ok(Number.isInteger(result.bundleChecks) && result.bundleChecks >= 70);
    assert.ok(Number.isInteger(result.importInputChecks) && result.importInputChecks >= 100);
    assert.ok(Number.isInteger(result.importAttemptChecks) && result.importAttemptChecks >= 100);
    assert.ok(Number.isInteger(result.importPublicationChecks) && result.importPublicationChecks >= 100);
    assert.ok(Number.isInteger(result.publicationRecoveryChecks) && result.publicationRecoveryChecks >= 100);
    assert.ok(Number.isInteger(result.recoveryStopChecks) && result.recoveryStopChecks >= 100);
    assert.ok(Number.isInteger(result.committedWitnessChecks) && result.committedWitnessChecks >= 100);
    assert.ok(Number.isInteger(result.importTransitionChecks) && result.importTransitionChecks >= 100);
    assert.ok(Number.isInteger(result.importStopChecks) && result.importStopChecks >= 100);
    assert.ok(Number.isInteger(result.importOriginChecks) && result.importOriginChecks >= 100);
    assert.ok(Number.isInteger(result.importCompletionChecks) && result.importCompletionChecks >= 100);
    assert.ok(Number.isInteger(result.keyRecoveryChecks) && result.keyRecoveryChecks >= 100);
    assert.ok(Number.isInteger(result.initializationKeyChecks) && result.initializationKeyChecks >= 100);
    assert.ok(Number.isInteger(result.initializationChecks) && result.initializationChecks >= 500);
    assert.ok(Number.isInteger(result.stagingChecks) && result.stagingChecks >= 200);
    assert.ok(Number.isInteger(result.wslControlChecks) && result.wslControlChecks >= 200);
    assert.ok(Number.isInteger(result.recoveryChecks) && result.recoveryChecks >= 200);
    assert.ok(Number.isInteger(result.ownershipChecks) && result.ownershipChecks >= 100);
    assert.equal(result.nativeStateMutationsPerformed, false);
    assert.equal(result.actualLogonPerformed, false);
    assert.equal(result.profileLoaded, false);
    assert.equal(result.actualWorkerProcessCreated, false);
    assert.equal(result.localPipeTransportTested, true);
    assert.equal(result.wslInvoked, false);
    const retirementRun=await execute(executable,['--retirement-offline'],{timeout:20_000});
    assert.equal(retirementRun.stderr,'');
    const retirement=JSON.parse(retirementRun.stdout);
    assert.equal(retirement.verdict,'PASS_OFFLINE_RETIREMENT_PREFIX_ONLY');
    assert.ok(Number.isInteger(retirement.retirementChecks) && retirement.retirementChecks>=33008);
    assert.ok(Number.isInteger(retirement.retirementNativeChecks) && retirement.retirementNativeChecks>=100);
    assert.ok(Number.isInteger(retirement.retirementStopChecks) && retirement.retirementStopChecks>=100);
    assert.ok(Number.isInteger(retirement.retirementExecutionChecks) && retirement.retirementExecutionChecks>=500);
    for(const flag of ['nativeStateMutationsPerformed','actualLogonPerformed','profileLoaded','actualWorkerProcessCreated','wslInvoked'])assert.equal(retirement[flag],false);
    const resumeRun=await execute(executable,['--retirement-resume-offline'],{timeout:20_000});
    assert.equal(resumeRun.stderr,'');const resume=JSON.parse(resumeRun.stdout);
    assert.equal(resume.verdict,'PASS_OFFLINE_RETIREMENT_RESUME_ONLY');assert.ok(resume.checks>=20000);
    for(const flag of ['nativeStateMutationsPerformed','wslInvoked'])assert.equal(resume[flag],false);
    // One case waits until a stop proof has expired, which takes 30 seconds.
    const runtimeRun=await execute(executable,['--runtime-offline'],{timeout:120_000});
    assert.equal(runtimeRun.stderr,'');const runtime=JSON.parse(runtimeRun.stdout);
    assert.equal(runtime.verdict,'PASS_OFFLINE_RUNTIME_ADMISSION_ONLY');
    assert.ok(Number.isInteger(runtime.checks) && runtime.checks>=200);
    for(const flag of ['nativeStateMutationsPerformed','actualLogonPerformed','profileLoaded','actualWorkerProcessCreated','wslInvoked'])assert.equal(runtime[flag],false);
    const configureRun=await execute(executable,['--configuration-offline'],{timeout:20_000});assert.equal(configureRun.stderr,'');const configuration=JSON.parse(configureRun.stdout);assert.equal(configuration.verdict,'PASS_OFFLINE_CONFIGURATION_ONLY');assert.ok(configuration.checks>=100);for(const flag of ['nativeStateMutationsPerformed','actualLogonPerformed','profileLoaded','actualWorkerProcessCreated','wslInvoked'])assert.equal(configuration[flag],false);
    const historyRun=await execute(executable,['--import-history-offline'],{timeout:20_000});assert.equal(historyRun.stderr,'');const history=JSON.parse(historyRun.stdout);assert.equal(history.verdict,'PASS_OFFLINE_IMPORT_HISTORY_V2_ONLY');assert.ok(Number.isInteger(history.checks) && history.checks>=16000);for(const flag of ['nativeStateMutationsPerformed','actualLogonPerformed','profileLoaded','actualWorkerProcessCreated','wslInvoked'])assert.equal(history[flag],false);
    const namespaceRun=await execute(executable,['--namespace-offline'],{timeout:20_000});assert.equal(namespaceRun.stderr,'');const namespace=JSON.parse(namespaceRun.stdout);assert.equal(namespace.verdict,'PASS_OFFLINE_IMPORT_NAMESPACE_ONLY');assert.ok(Number.isInteger(namespace.checks) && namespace.checks>=150);for(const flag of ['nativeStateMutationsPerformed','actualLogonPerformed','profileLoaded','actualWorkerProcessCreated','wslInvoked'])assert.equal(namespace[flag],false);
    const importClientRun=await execute(executable,['--import-client-offline'],{timeout:20_000});assert.equal(importClientRun.stderr,'');const importClient=JSON.parse(importClientRun.stdout);assert.equal(importClient.verdict,'PASS_OFFLINE_IMPORT_CLIENT_ONLY');assert.ok(Number.isInteger(importClient.checks) && importClient.checks>=250);for(const flag of ['nativeStateMutationsPerformed','actualLogonPerformed','profileLoaded','actualWorkerProcessCreated','wslInvoked'])assert.equal(importClient[flag],false);
    const hardeningRun=await execute(executable,['--hardening-offline'],{timeout:20_000});assert.equal(hardeningRun.stderr,'');const hardening=JSON.parse(hardeningRun.stdout);assert.equal(hardening.verdict,'PASS_OFFLINE_IMPORT_HARDENING_ONLY');assert.ok(Number.isInteger(hardening.checks) && hardening.checks>=150);for(const flag of ['nativeStateMutationsPerformed','actualLogonPerformed','profileLoaded','actualWorkerProcessCreated','wslInvoked'])assert.equal(hardening[flag],false);
    const parentRun=await execute(executable,['--preimport-parents-offline'],{timeout:20_000});assert.equal(parentRun.stderr,'');const parents=JSON.parse(parentRun.stdout);
    assert.equal(parents.verdict,'PASS_OFFLINE_PREIMPORT_PARENTS_ONLY');assert.ok(parents.exchangeChecks>=262 && parents.resourceChecks>=44 && parents.configurationChecks>=452 && parents.initializationChecks>=25500);
    for(const flag of ['nativeStateMutationsPerformed','actualLogonPerformed','profileLoaded','actualWorkerProcessCreated','wslInvoked'])assert.equal(parents[flag],false);
    const coordinatorRun=await execute(executable,['--publication-coordinator-offline'],{timeout:20_000});assert.equal(coordinatorRun.stderr,'');const coordinator=JSON.parse(coordinatorRun.stdout);assert.equal(coordinator.verdict,'PASS_OFFLINE_IMPORT_PUBLICATION_COORDINATOR_ONLY');assert.ok(coordinator.checks>=3400);for(const flag of ['nativeStateMutationsPerformed','actualLogonPerformed','profileLoaded','actualWorkerProcessCreated','wslInvoked'])assert.equal(coordinator[flag],false);
    const runtimeKeyRun=await execute(executable,['--runtime-key-offline'],{timeout:20_000});assert.equal(runtimeKeyRun.stderr,'');const runtimeKey=JSON.parse(runtimeKeyRun.stdout);assert.equal(runtimeKey.verdict,'PASS_OFFLINE_RUNTIME_KEY_COPY_ONLY');assert.ok(runtimeKey.checks>=2021);for(const flag of ['nativeStateMutationsPerformed','credentialsCreated','dpapiInvoked'])assert.equal(runtimeKey[flag],false);
    const setupRun=await execute(executable,['--setup-offline'],{timeout:20_000});assert.equal(setupRun.stderr,'');const setup=JSON.parse(setupRun.stdout);assert.equal(setup.verdict,'PASS_OFFLINE_SETUP_SEQUENCE_ONLY');assert.ok(Number.isInteger(setup.checks) && setup.checks>=594);for(const flag of ['nativeStateMutationsPerformed','accountsCreated','profilesCreated','wslInvoked','workerStarted'])assert.equal(setup[flag],false);
    const installationRun=await execute(executable,['--installation-offline'],{timeout:20_000});assert.equal(installationRun.stderr,'');const installation=JSON.parse(installationRun.stdout);assert.equal(installation.verdict,'PASS_OFFLINE_FRESH_INSTALLATION_HANDOFF_ONLY');assert.ok(Number.isInteger(installation.checks) && installation.checks>=1369);for(const flag of ['nativeStateMutationsPerformed','accountsCreated','profilesCreated','wslInvoked'])assert.equal(installation[flag],false);
    const preparationRun=await execute(executable,['--preparation-offline'],{timeout:20_000});assert.equal(preparationRun.stderr,'');const preparation=JSON.parse(preparationRun.stdout);assert.equal(preparation.verdict,'PASS_OFFLINE_INSTALL_PREPARATION_ONLY');assert.ok(preparation.checks>=778);for(const flag of ['nativeStateMutationsPerformed','accountsCreated','profilesCreated'])assert.equal(preparation[flag],false);
    const tokenRun=await execute(executable,['--token-broker-offline'],{timeout:20_000});assert.equal(tokenRun.stderr,'');const token=JSON.parse(tokenRun.stdout);assert.equal(token.verdict,'PASS_OFFLINE_TOKEN_BROKER_ONLY');assert.ok(token.checks>=1958);for(const flag of ['nativeStateMutationsPerformed','dpapiInvoked'])assert.equal(token[flag],false);
    const vectorRun=await execute(executable,['--token-broker-vectors'],{timeout:20_000});assert.equal(vectorRun.stderr,'');const vectors=JSON.parse(vectorRun.stdout);assert.equal(vectors.length,65);
    for(let flags=0;flags<65;flags++){
      const unicode=flags===64;
      const redirection=Object.fromEntries(['clipboardCopy','clipboardPaste','printing','drive','audio','microphone'].map((name,index)=>[name,!unicode&&Boolean(flags&(1<<index))]));
      const expected=buildGuacamoleJsonAuth({humanUser:unicode?'D\\u"ser':'HYPERWATCH\\operator',clusterName:unicode?'Snowman ☃':'Cluster A',vmName:unicode?'Emoji 😀':'VM 01',target:'10.20.30.40',certificateFingerprint:'sha256:'+Array.from({length:32},(_,i)=>((i+1)*7%256).toString(16).padStart(2,'0')).join(':'),policy:{enabled:true,baseUrl:'https://offline.invalid/guacamole',tokenTtlSeconds:30,redirection},secretHex:'0102030405060708090a0b0c0d0e0f10',now:1700000000000});
      assert.equal(vectors[flags],expected.data,`native/Node JSON-auth vector ${flags}`);
    }
    const completionRun=await execute(executable,['--completion-offline'],{timeout:20_000});assert.equal(completionRun.stderr,'');const completion=JSON.parse(completionRun.stdout);assert.equal(completion.verdict,'PASS_OFFLINE_COMPLETION_ORDER_ONLY');assert.ok(completion.checks>=4600);for(const flag of ['nativeStateMutationsPerformed','wslInvoked'])assert.equal(completion[flag],false);
    const payload=Object.fromEntries(['rootfs.tar','supervisor.py','licenses.txt','inventory.json'].map(name=>[name,Buffer.from(`SYNTHETIC-OFFLINE-${name}\n`)]));
    const hash=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
    const identity={sourceCommit:'a'.repeat(40),sourceTree:'b'.repeat(40)};
    const manifest={formatVersion:1,packageVersion:'1.3.7',schemaVersion:9,...identity,architecture:'linux-x64',
      components:Object.fromEntries(Object.entries({distribution:'Ubuntu-24.04',java:'17.0.20.1+1',tomcat:'9.0.123',guacamole:'1.6.0',jsonAuth:'1.6.0',guacd:'1.6.0',python:'3.12.3'}).map(([name,version])=>[name,{version,sourceUrl:`https://fixtures.example.test/${name}`,sourceSha256:'c'.repeat(64)}])),
      files:Object.entries(payload).map(([name,bytes],i)=>({role:['rootfs','supervisor','licenses','inventory'][i],path:name,bytes:bytes.length,sha256:hash(bytes)}))};
    const checkManifest=async(value,reject=false)=>{
      const raw=JSON.stringify(value,null,2)+'\n';
      const {code,stdout,stderr}=await new Promise(resolve=>{
        const child=execFile(executable,['--bundle-manifest'],{windowsHide:true,timeout:5000},(error,stdout,stderr)=>resolve({code:error?.code??0,stdout,stderr}));
        child.stdin.on('error',()=>{});child.stdin.end(raw);
      });
      if(reject){assert.notEqual(code,0);assert.match(stderr,/OFFLINE_FAILURE:OwnerFailure:GW_BUNDLE_/);}
      else {assert.equal(code,0,stderr);assert.equal(JSON.parse(stdout).verdict,'PASS_OFFLINE_BUNDLE_MANIFEST_ONLY');}
    };
    validateGatewayBundleManifest(manifest,identity);await checkManifest(manifest);
    for(const version of ['17.0.21.0.3','17.0.21.0.3+1']){
      const securityUpdate=structuredClone(manifest);securityUpdate.components.java.version=version;
      validateGatewayBundleManifest(securityUpdate,identity);await checkManifest(securityUpdate);
    }
    for(const version of ['17.0.21.0.3.1','17.0.21.','17.0.21.0.3 arbitrary']){
      const malformed=structuredClone(manifest);malformed.components.java.version=version;
      assert.throws(()=>validateGatewayBundleManifest(malformed,identity));await checkManifest(malformed,true);
    }
    const foreign=structuredClone(manifest);foreign.sourceTree='f'.repeat(40);
    assert.throws(()=>validateGatewayBundleManifest(foreign,identity));await checkManifest(foreign,true);
    const incompatible=structuredClone(manifest);incompatible.components.java.version='21.0.1';
    assert.throws(()=>validateGatewayBundleManifest(incompatible,identity));await checkManifest(incompatible,true);
    // Exercise the real assembly metadata reader, not injected identity fields.
    const stamp=path.join(directory,'SyntheticBuildStamp.cs');
      const fixtures=['Offline','Transport','Lifecycle','WslControl','Bundle','Staging','ImportInput','ImportAttempt','InitializationKey','KeyRecovery','InterruptedImport','InterruptedRemoval','InitializedRollback','ImportCompletion','ImportOrigin','ImportStop','ImportTransition','ImportPublication','PublicationRecovery','RecoveryStop','CommittedWitness','Retirement','RetirementNative','RetirementStop','RetirementExecution','RuntimeAdmission','Configuration','ImportHistoryV2','ImportNamespace','ImportClient','ImportHardening','Exchange','ConfigurationResource','ConfigurationParent','InitializationParent','ConfigurationMetadata','ConfigurationImage','ImportCoordinator','RuntimeKey','Completion','TokenBroker','TransportGrant','HostRuntime','Preparation','Installation','Setup'].map(name=>path.join(root,'tests',`GatewayOwner.${name}.cs`));
    for(const duplicate of [false,true]) {
      const attributes=[['SourceCommit',identity.sourceCommit],['SourceTree',identity.sourceTree],['SupervisorSha256',hash(payload['supervisor.py'])]];
      // csc coalesces byte-identical repeated attributes. Distinct values with
      // the same key create actual duplicate metadata rows for this rejection.
      if(duplicate)attributes.push(['SourceCommit','f'.repeat(40)]);
      await fs.writeFile(stamp,attributes.map(([key,value])=>`[assembly:System.Reflection.AssemblyMetadata("HyperWatch.${key}","${value}")]`).join('\n'));
      const bound=path.join(directory,duplicate?'DuplicateStamp.exe':'BoundStamp.exe');
      await execute(compiler,['/nologo','/target:exe', '/main:GatewayOwnerOffline','/platform:x64','/warnaserror+','/reference:System.dll','/reference:System.Core.dll','/reference:System.Security.dll',`/out:${bound}`,...sources,...fixtures,stamp],{timeout:30_000});
      if(duplicate)await assert.rejects(execute(bound,['--build-binding'],{timeout:5000}),error=>error.code===1 && /GW_BUNDLE_BUILD_IDENTITY/.test(error.stderr));
      else assert.equal((await execute(bound,['--build-binding'],{timeout:5000})).stdout.trim(),`${identity.sourceCommit}:${identity.sourceTree}:${hash(payload['supervisor.py'])}`);
    }
    // Inspect compiled bytes as metadata only. These small fixture executables
    // are never launched, and no native image-custody factory is called.
    const metadataRoot=path.join(directory,'metadata-package');const metadataFixtures=path.join(directory,'metadata-fixtures');
    await fs.mkdir(path.join(metadataRoot,'runtime','service'),{recursive:true});
    const supervisor='c'.repeat(64);const version='1.3.9.0';
    const compileMetadata=async(output,{duplicate=false,missing=false,stale=false,versionValue=version,dll=false}={})=>{
      await fs.mkdir(path.dirname(output),{recursive:true});const input=output+'.cs';
      const fields=[['SourceCommit',stale?'f'.repeat(40):identity.sourceCommit],['SourceTree',identity.sourceTree]];
      if(!missing)fields.push(['SupervisorSha256',supervisor]);if(duplicate)fields.push(['SourceTree','e'.repeat(40)]);
      await fs.writeFile(input,`[assembly:System.Reflection.AssemblyVersion("${versionValue}")]\n`+fields.map(([key,value])=>`[assembly:System.Reflection.AssemblyMetadata("HyperWatch.${key}","${value}")]`).join('\n')+'\ninternal static class MetadataOnly{private static int Main(){return 2;}}');
      await execute(compiler,['/nologo',`/target:${dll?'library':'exe'}`,'/platform:x64','/warnaserror+',`/out:${output}`,input],{timeout:5000});
    };
    const helperPath='runtime/service/HyperWatch.GatewayConfigurationHelper.exe',ownerPath='runtime/service/HyperWatch.GatewayOwner.dll';
    await compileMetadata(path.join(metadataRoot,...helperPath.split('/')));await compileMetadata(path.join(metadataRoot,...ownerPath.split('/')),{dll:true});
    const packageFiles=await Promise.all([helperPath,ownerPath].map(async file=>{const bytes=await fs.readFile(path.join(metadataRoot,...file.split('/')));return {path:file,bytes:bytes.length,sha256:hash(bytes)};}));
    const imageMetadata=(file)=>({version,sourceCommit:identity.sourceCommit,sourceTree:identity.sourceTree,supervisorSha256:supervisor,path:file,sha256:packageFiles.find(entry=>entry.path===file).sha256,prebuilt:true,architecture:'x64'});
    const packageManifest={formatVersion:1,packageVersion:'1.3.9',sourceCommit:identity.sourceCommit,schemaVersion:9,nodeEngine:'synthetic',privateNodeRuntime:{},authBridge:{},serviceHost:{},collectorProcess:{signatureStatus:'NotSigned',version,path:'runtime/service/HyperWatch.CollectorProcess.dll',sha256:'d'.repeat(64),prebuilt:true},gatewayOwner:{...imageMetadata(ownerPath),hostHelperIntegrated:false,nativeQualified:false},gatewayConfigurationHelper:{...imageMetadata(helperPath),parentIntegrated:false,nativeQualified:false,requiresAdministrator:false},setupBootstrapper:{},signing:{},offlinePrerequisites:[],releaseVersionResolved:true,upgradeBaselineVersion:'1.3.0',supportedSchemaUpgradeFrom:[],supportedUpgradeFrom:[],createdAt:'2026-01-01T00:00:00Z',files:packageFiles};
    await fs.writeFile(path.join(metadataRoot,'PACKAGE-MANIFEST.json'),JSON.stringify(packageManifest));
    const checkImage=async(value,reject=false,digestFailure=false)=>{
      const input=typeof value==='object'&&!Buffer.isBuffer(value)?JSON.stringify(value):value;
      const result=await new Promise(resolve=>{const child=execFile(executable,['--configuration-image-manifest',identity.sourceCommit,identity.sourceTree,supervisor],{windowsHide:true,timeout:5000},(error,stdout,stderr)=>resolve({code:error?.code??0,stdout,stderr}));child.stdin.on('error',()=>{});child.stdin.end(input);});
      if(reject){assert.equal(result.code,1,result.stderr);if(digestFailure)assert.equal(result.stderr.trim(),'OFFLINE_FAILURE:OwnerFailure:GW_BUNDLE_DIGEST');else assert.match(result.stderr,/OFFLINE_FAILURE:OwnerFailure:GW_CONFIG_IMAGE_/);}else{assert.equal(result.code,0,result.stderr);assert.equal(result.stdout.trim(),'PASS_OFFLINE_CONFIGURATION_IMAGE_MANIFEST_ONLY');}
    };
    assert.equal(Object.keys(packageManifest).length,20);await checkImage(packageManifest);await checkImage('\uFEFF'+JSON.stringify(packageManifest,null,2)+'\n');
    const reproducibleManifest={...packageManifest,reproducibleBuild:{profile:'WindowsPowerShell5-NETFramework48-pinnedRoslyn-CSharp5-unsigned',sourceTimestamp:'2026-01-01T00:00:00Z',toolchainManifestSha256:'a'.repeat(64),compilerSha256:'b'.repeat(64),targetFramework:'net48',languageVersion:'5',zipTimestamp:'2026-01-01T00:00:00Z',environment:{},binaryInputsScope:'Synthetic metadata only',signed:false}};
    assert.equal(Object.keys(reproducibleManifest).length,21);await checkImage(reproducibleManifest);
    for(const original of [packageManifest,reproducibleManifest]){
      for(const change of [m=>delete m.collectorProcess,m=>m.extraProvenance={},m=>{m.CollectorProcess=m.collectorProcess;delete m.collectorProcess;},m=>{m.ReproducibleBuild={};},...['collectorProcess','reproducibleBuild'].flatMap(key=>[null,false,'metadata',[]].map(value=>m=>{m[key]=value;}))]){const bad=structuredClone(original);change(bad);await checkImage(bad,true);}
      const raw=JSON.stringify(original);await checkImage(raw.replace('"collectorProcess":','"collectorProcess":{},"collectorProcess":'),true);
    }
    await checkImage(JSON.stringify(reproducibleManifest).replace('"reproducibleBuild":','"reproducibleBuild":{},"reproducibleBuild":'),true);
    // The package builder uses this source-owned entry on genuine producer
    // bytes; compile and exercise that exact entry here as well.
    const generatedCheck=path.join(directory,'GeneratedConfigurationImageCheck.exe'),generatedStamp=path.join(directory,'GeneratedConfigurationImageStamp.cs');
    await fs.writeFile(generatedStamp,[['SourceCommit',identity.sourceCommit],['SourceTree',identity.sourceTree],['SupervisorSha256',supervisor]].map(([key,value])=>`[assembly:System.Reflection.AssemblyMetadata("HyperWatch.${key}","${value}")]`).join('\n'));
    await execute(compiler,['/nologo','/target:exe','/main:GatewayConfigurationImagePackageCheck','/platform:x64','/warnaserror+','/reference:System.dll','/reference:System.Core.dll','/reference:System.Security.dll',`/out:${generatedCheck}`,...sources,path.join(root,'tests','GatewayOwner.ConfigurationImage.cs'),generatedStamp],{timeout:30_000});
    for(const value of [packageManifest,reproducibleManifest]){
      const generated=path.join(directory,'generated-package-manifest.json');await fs.writeFile(generated,'\uFEFF'+JSON.stringify(value,null,2)+'\n');
      const result=await execute(generatedCheck,[generated],{timeout:5000});assert.equal(result.stderr,'');assert.equal(result.stdout.trim(),'PASS_GENERATED_CONFIGURATION_IMAGE_MANIFEST_ONLY');
    }
    for(const change of [m=>m.sourceCommit='f'.repeat(40),m=>m.packageVersion='1.4.0',m=>m.schemaVersion=10,m=>m.formatVersion=2,m=>m.releaseVersionResolved=false,m=>m.supportedUpgradeFrom=['1.3.0'],m=>m.supportedSchemaUpgradeFrom=[8],m=>m.upgradeBaselineVersion='1.2.0',m=>m.gatewayOwner.sourceTree='e'.repeat(40),m=>m.gatewayConfigurationHelper.sourceTree='e'.repeat(40),m=>m.gatewayConfigurationHelper.supervisorSha256='e'.repeat(64),m=>m.gatewayConfigurationHelper.requiresAdministrator=true,m=>m.gatewayConfigurationHelper.requiresAdministrator='false',m=>m.gatewayOwner.hostHelperIntegrated=true,m=>m.gatewayConfigurationHelper.parentIntegrated=true,m=>m.gatewayOwner.nativeQualified=true,m=>m.gatewayConfigurationHelper.nativeQualified=true,m=>m.gatewayOwner.prebuilt=false,m=>m.gatewayConfigurationHelper.architecture='x86',m=>m.gatewayConfigurationHelper.sha256='g'.repeat(64),m=>m.gatewayConfigurationHelper.path+='-other',m=>m.gatewayOwner.extra=true,m=>delete m.gatewayConfigurationHelper.nativeQualified,m=>m.files.pop(),m=>m.files.push({...m.files[0],path:m.files[0].path.toUpperCase()}),m=>m.files[0].sha256='e'.repeat(64),m=>m.files[0].bytes=0,m=>m.files[0].bytes=8589934593,m=>m.files[0].path='../escape',m=>m.files[0].path='C:/escape',m=>m.files[0].path='runtime\\service\\escape',m=>m.files[0].bytes='1',m=>m.files[0].extra=true]){const bad=structuredClone(packageManifest);change(bad);await checkImage(bad,true,bad.gatewayConfigurationHelper?.sha256==='g'.repeat(64));}
    const raw=JSON.stringify(packageManifest);for(const bad of [raw.replace('"formatVersion":1','"formatVersion":01'),raw.replace('"formatVersion":1','"formatVersion":1,"formatVersion":1'),raw+'null',raw.slice(0,-1),Buffer.from([0xff]),Buffer.alloc(1048577,32)])await checkImage(bad,true);
    for(const mode of ['valid','duplicate','missing','stale','version'])await compileMetadata(path.join(metadataFixtures,mode,`HyperWatch.ConfigurationMetadata.${mode}.exe`),{duplicate:mode==='duplicate',missing:mode==='missing',stale:mode==='stale',versionValue:mode==='version'?'1.3.5.0':version});
    const imageRun=await execute(executable,['--configuration-image-metadata',metadataRoot,path.join(root,'services','GatewayOwner.Configuration.manifest'),metadataFixtures,identity.sourceCommit,identity.sourceTree,supervisor],{timeout:20_000});
    assert.equal(imageRun.stderr,'');const image=JSON.parse(imageRun.stdout);assert.equal(image.verdict,'PASS_OFFLINE_ACTUAL_IMAGE_METADATA_ONLY');assert.ok(image.checks>=63);for(const flag of ['nativeAcquireInvoked','helperInvoked','resourceMappingInvoked'])assert.equal(image[flag],false);
    await assert.rejects(execute(executable, ['--live'], {timeout:20_000}), error=>error.code === 2);
  } finally {
    await fs.rm(directory, {recursive:true, force:true, maxRetries:5, retryDelay:100});
  }
});

// This mode contains real deadline waits over fake native operations. Give it
// a separate mandatory test rather than charging those waits to the legacy
// wrapper's unchanged 60-second budget. Child execution remains capped at 20s.
test('Windows finite transport grants preserve binding, deadlines and cleanup', {
  skip: process.platform !== 'win32' ? 'Windows .NET Framework required' : false,
  timeout: 60_000,
}, async()=>{
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'hw-transport-offline-'));
  try {
    const executable = path.join(directory, 'GatewayOwner.Offline.exe');
    await compileOwnerOffline(executable);
    const transportRun=await execute(executable,['--transport-grant-offline'],{timeout:20_000});assert.equal(transportRun.stderr,'');const transport=JSON.parse(transportRun.stdout);assert.equal(transport.verdict,'PASS_OFFLINE_TRANSPORT_GRANT_ONLY');assert.ok(transport.checks>=119);for(const flag of ['nativeStateMutationsPerformed','dpapiInvoked'])assert.equal(transport[flag],false);
  } finally {
    await fs.rm(directory, {recursive:true, force:true, maxRetries:5, retryDelay:100});
  }
});

// A separate mandatory group keeps facade lifetime/negative-entry checks from
// consuming the established owner and real-deadline test budgets.
test('Windows HostHelper facade retains grants and failed cleanup without native activation', {
  skip: process.platform !== 'win32' ? 'Windows .NET Framework required' : false,
  timeout: 60_000,
}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-host-facade-offline-'));
  try {
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--host-facade-offline'],{timeout:20_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.verdict,'PASS_OFFLINE_HOST_FACADE_ONLY');assert.ok(result.checks>=803);
    for(const flag of ['nativeStateMutationsPerformed','dpapiInvoked','nativeFactoryInvoked'])assert.equal(result[flag],false);
  } finally {await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('headless owner bootstrap writes only a canonical preference in an owned scratch hive', {
  skip:process.platform!=='win32',timeout:30000,
},async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-headless-owner-'));
  try{
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const result=await execute(executable,['--headless-owner-registry'],{timeout:15000,windowsHide:true});
    assert.equal(result.stderr,'');const proof=JSON.parse(result.stdout);
    assert.equal(proof.verdict,'PASS_OWNED_USER_SCRATCH_REGISTRY_ONLY');assert.ok(proof.checks>=15);
    assert.equal(proof.scratchRegistryExercisedAndRemoved,true);
    for(const key of ['gatewayNamespaceMutated','accountsCreated','wslInvoked'])assert.equal(proof[key],false);
  }finally{await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});

test('Windows removal archive renames the original temporary directory handle without replacement', {
  skip: process.platform !== 'win32' ? 'Windows .NET Framework and NTFS handles required' : false,
  timeout: 30_000,
}, async()=>{
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-removal-rename-compiler-'));
  try {
    const executable=path.join(directory,'GatewayOwner.Offline.exe');await compileOwnerOffline(executable);
    const run=await execute(executable,['--removal-rename-native'],{timeout:15_000});assert.equal(run.stderr,'');
    const result=JSON.parse(run.stdout);assert.equal(result.verdict,'PASS_NATIVE_TEMP_RENAME_PRIMITIVE_ONLY');assert.ok(result.checks>=30);
    for(const flag of ['gatewayNamespaceMutated','accountsCreated','wslInvoked','guestStateChanged'])assert.equal(result[flag],false);
  } finally {await fs.rm(directory,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
