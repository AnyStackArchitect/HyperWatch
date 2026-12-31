// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';

for(const name of ['installed','offline','tampered','missing','download-failed','declined','reboot','reboot-batch','reboot-module-pending','reboot-later-failure','reboot-windows-pending','reboot-initiated','vendor-failed','noninteractive','download','other-wsl-provider','wsl-installed','wsl-install','wsl-declined','wsl-notice-tampered','wsl-noninteractive','wsl-invalid-decision']){
 test('administrator prerequisite flow: '+name,{skip:process.platform!=='win32',timeout:15000},()=>{
  const directory=fs.mkdtempSync(path.join(os.tmpdir(),'hw-admin-prereq-'));
  try{
   const ps=path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe');
   const run=spawnSync(ps,['-NoProfile','-NonInteractive','-File','tests/admin-prerequisite-flow.ps1','-Case',name,'-Fixture',directory],{encoding:'utf8',timeout:12000,env:windowsPowerShellEnvironment(process.env,ps)});
   assert.equal(run.stderr,'',run.stderr);assert.ok(run.stdout.trim(),run.error?.message);
   const result=JSON.parse(run.stdout.trim()),trace=JSON.parse(fs.readFileSync(path.join(directory,'trace.json'),'utf8').replace(/^\uFEFF/,''));
   const pendingRestart=name.startsWith('reboot');
   const restartResult=pendingRestart && name!=='reboot-later-failure';
   const expected={'wsl-installed':'ADMINISTRATOR_PREREQUISITES_DETECTED','wsl-install':'ADMINISTRATOR_PREREQUISITES_DETECTED','wsl-declined':'DECLINED_WSL_PREREQUISITE_INSTALLATION',installed:'ADMINISTRATOR_PREREQUISITES_DETECTED',offline:'ADMINISTRATOR_PREREQUISITES_DETECTED',download:'ADMINISTRATOR_PREREQUISITES_DETECTED',declined:'DECLINED_OR_CANCELLED_IN_MICROSOFT_INSTALLER'}[name] || (restartResult?'MICROSOFT_PREREQUISITE_RESTART_REQUIRED':'SAFE_PREREQUISITE_STOP');
   assert.equal(result.status,expected,run.stdout);
   assert.equal(run.status,['installed','offline','download','wsl-installed','wsl-install'].includes(name)?0:restartResult?3010:2);
   assert.equal(result.restartRequired,pendingRestart);
   assert.equal(result.hyperWatchOwnsPrerequisites,false);assert.equal(result.hyperWatchLicenseAcceptanceClaim,false);
   if(['installed','tampered','missing','download-failed','noninteractive','other-wsl-provider','wsl-installed','wsl-declined','wsl-notice-tampered','wsl-noninteractive'].includes(name))assert.equal(trace.vendorArguments.length,0);
   if(['installed','tampered','missing','noninteractive','other-wsl-provider','wsl-installed','wsl-noninteractive'].includes(name))assert.equal(trace.staging,0);
   if(['offline','download','reboot-batch','reboot-later-failure'].includes(name))assert.equal(trace.vendorArguments.length,2);
   if(['declined','reboot','reboot-module-pending','reboot-windows-pending','reboot-initiated','vendor-failed'].includes(name))assert.equal(trace.vendorArguments.length,1);
   if(name==='reboot-batch')assert.deepEqual(result.components.map(row=>row.vendorExitCode),[3010,3010]);
   if(name==='reboot-later-failure')assert.deepEqual(result.components.map(row=>row.vendorExitCode),[3010,1603]);
   if(name==='reboot-initiated')assert.equal(result.components[0].vendorExitCode,1641);
   for(const args of trace.vendorArguments){
    assert.equal(args.length,3);
    assert.equal(args[0],'/i');
    assert.match(args[1],/^"[^"]+\.msi"$/i);
    assert.ok(path.isAbsolute(args[1].slice(1,-1)));
    assert.equal(args[2],'/norestart');
   }
   if(name.startsWith('wsl-')){
    assert.equal(trace.wslReviewDecisions,['wsl-install','wsl-declined','wsl-invalid-decision'].includes(name)?1:0);
    assert.equal(trace.vendorArguments.length,name==='wsl-install'?1:0);
    if(['wsl-install','wsl-declined'].includes(name))assert.deepEqual(trace.reviewMaterialHashes,['c2cfccb812fe482101a8f04597dfc5a9991a6b2748266c47ac91b6a5aae15383','a57ea6cfd6a9bc2dd690fee70ddc2a861ba34ebd78c3c43f6eb205a09b52178b']);
    if(name==='wsl-install')assert.equal(result.components[0].installationAuthorizedAfterMaterialReview,true);
    if(name==='wsl-declined')assert.equal(result.components[0].installationAuthorizedAfterMaterialReview,false);
    if(name==='wsl-notice-tampered')assert.match(result.failure,/WSL_REVIEW_MATERIAL_INTEGRITY_MISMATCH/);
    if(name==='wsl-noninteractive')assert.match(result.failure,/INTERACTIVE_SESSION_REQUIRED/);
    if(name==='wsl-invalid-decision')assert.match(result.failure,/WSL_INSTALLATION_DECISION_INVALID/);
   }
   if(trace.vendorArguments.length===2){assert.match(trace.vendorArguments[0][1],/iis-url-rewrite\.msi/);assert.match(trace.vendorArguments[1][1],/iis-arr\.msi/);}
   if(name==='tampered')assert.match(result.failure,/OFFLINE_INPUT_REJECTED/);
   if(name==='download-failed')assert.match(result.failure,/DOWNLOAD_UNAVAILABLE/);
   if(name==='noninteractive')assert.match(result.failure,/INTERACTIVE_SESSION_REQUIRED/);
   if(name==='other-wsl-provider')assert.match(result.failure,/WSL_PROVIDER_NOT_SELECTED/);
  }finally{fs.rmSync(directory,{recursive:true,force:true});}
 });
}

test('public distribution guard executes nested-container and native MSI controls',{timeout:30000},()=>{
 const python=process.env.HYPERWATCH_PUBLIC_POLICY_PYTHON || (process.platform==='win32'?'python.exe':'python3');
 const run=spawnSync(python,['-I','-B','tests/public-distribution-policy.py','-v'],{encoding:'utf8',timeout:25000,windowsHide:true});
 assert.equal(run.status,0,run.stdout+run.stderr);assert.match(run.stderr,/Ran 5 tests/);
});
