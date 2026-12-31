// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const build=await readFile('scripts/Build-HyperWatchPackage.ps1','utf8');
const packageValidator=await readFile('scripts/Test-HyperWatchPackage.ps1','utf8');
const auth=await readFile('src/auth.mjs','utf8');
const server=await readFile('src/server.mjs','utf8');
const install=await readFile('scripts/Install-HyperWatch.ps1','utf8');
const collector=await readFile('src/collector.mjs','utf8');
const collectorService=await readFile('scripts/Start-HyperWatchCollector.ps1','utf8');
const example=await readFile('config/hyperwatch.env.example.ps1','utf8');
const iisPublishing=await readFile('scripts/Install-HyperWatchIisPublishing.ps1','utf8');
const deployment=await readFile('docs/DEPLOYMENT-WINDOWS.md','utf8');

test('Step 12 customer package uses explicit roots/files instead of broad scripts/docs copying',()=>{
  assert.match(build,/\$allowedRoots=@\('collector\/','public\/','src\/','iis\/public\/'\)/);
  assert.match(build,/\$allowedFiles=@\(/);
  assert.doesNotMatch(build,/\$allowedRoots=@\([^\n]*'docs\/'/);
  assert.doesNotMatch(build,/\$allowedRoots=@\([^\n]*'scripts\/'/);
  for(const forbidden of [
    'scripts/Install-HyperWatchTask.ps1',
    'scripts/Upgrade-HyperWatch.ps1',
    'scripts/Migrate-HyperWatchServiceRuntime.ps1',
    'scripts/Get-HyperWatchLegacyAccessMappings.mjs',
    'scripts/Get-HyperWatchUserGroups.ps1',
    'scripts/Manage-HyperWatchCollectionIdentity.ps1',
    'scripts/Start-HyperWatch.ps1',
    'scripts/dev.mjs',
    'scripts/Test-HyperWatchPublicReadiness.ps1',
    'docs/STEP12-INSTALLER-FIRST-RUN.md',
    'docs/STEP12-IMPLEMENTATION-CONTRACT.md',
    'docs/ROADMAP.md',
    'docs/QUALITY-ASSURANCE.md',
    'docs/UI-DESIGN-BASELINE.md',
    'docs/PUBLIC-ASSET-REVIEW.md'
  ]) assert.doesNotMatch(build,new RegExp("'"+forbidden.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')+"'"));
});

test('Step 12 production authorization is bridge-role only',()=>{
  assert.match(auth,/HYPERWATCH_GROUP_SOURCE \|\| 'bridge-role'/);
  assert.match(auth,/Production HyperWatch authorization requires HYPERWATCH_GROUP_SOURCE=bridge-role/);
  assert.match(auth,/HYPERWATCH_LEGACY_AUTH_TEST_MODE/);
  assert.match(install,/AuthorizationMode = 'bridge-role'/);
  assert.match(install,/Legacy AD authorization is available only to the isolated TestLocalSystem harness/);
  assert.match(install,/Production Repair requires the complete HyperWatch Core, Collector, and Host Helper service runtime/);
});

test('Step 12 production example config teaches local bridge-role authorization and RecoverAdmin only',()=>{
  assert.match(example,/HYPERWATCH_GROUP_SOURCE = 'bridge-role'/);
  assert.match(example,/RecoverAdmin/);
  assert.doesNotMatch(example,/HYPERWATCH_AD_(READER|OPERATOR|ADMIN)_GROUPS/);
  assert.doesNotMatch(example,/HYPERWATCH_BREAKGLASS_(ENABLED|USER|PASSWORD)/);
});

test('Step 12 package validator requires the production payload and rejects legacy/internal files',()=>{
  for(const required of [
    'scripts/Setup-HyperWatch.ps1',
    'scripts/HyperWatch.SetupPrerequisites.psm1',
    'scripts/Manage-HyperWatchAccessGroups.ps1',
    'scripts/Manage-HyperWatchServices.ps1',
    'scripts/Start-HyperWatchCore.ps1',
    'scripts/Start-HyperWatchCollector.ps1',
    'scripts/Start-HyperWatchHostHelper.ps1',
    'runtime/service/HyperWatch.ServiceHost.exe',
    'HyperWatch-Setup.exe'
  ]) assert.ok(packageValidator.includes("'"+required+"'"), 'validator must require '+required);

  for(const forbidden of [
    'scripts/Upgrade-HyperWatch.ps1',
    'scripts/Migrate-HyperWatchServiceRuntime.ps1',
    'scripts/Install-HyperWatchTask.ps1',
    'scripts/Manage-HyperWatchCollectionIdentity.ps1',
    'scripts/Get-HyperWatchLegacyAccessMappings.mjs',
    'scripts/Get-HyperWatchUserGroups.ps1',
    'scripts/Start-HyperWatch.ps1',
    'scripts/dev.mjs',
    'scripts/Test-HyperWatchRelease.ps1',
    'scripts/Test-HyperWatchPublicReadiness.ps1',
    'docs/STEP12-INSTALLER-FIRST-RUN.md',
    'docs/STEP12-IMPLEMENTATION-CONTRACT.md',
    'docs/ROADMAP.md',
    'CONTRIBUTING.md'
  ]) assert.ok(packageValidator.includes("'"+forbidden+"'"), 'validator must forbid '+forbidden);
});


test('Step 12 production Collector cannot inherit or select mock telemetry mode',()=>{
  assert.match(collectorService,/SetEnvironmentVariable\('NODE_ENV','production','Process'\)/);
  assert.match(collectorService,/SetEnvironmentVariable\('HYPERWATCH_COLLECTOR_MODE','powershell','Process'\)/);
  assert.match(collector,/function collectorMode\(\)/);
  assert.match(collector,/mode === 'mock' && process\.env\.NODE_ENV === 'production'/);
  assert.match(collector,/Mock collector mode is unavailable in production/);
  assert.equal((collector.match(/const mode\s*=\s*collectorMode\(\);/g)||[]).length,4);
});


test('Step 12 production startup surfaces contain no prerelease 0.x contract wording',()=>{
  assert.doesNotMatch(auth,/HyperWatch 0\.[0-9]/);
  assert.doesNotMatch(server,/HyperWatch 0\.[0-9]/);
  assert.match(auth,/HyperWatch production authentication requires the built-in listener to remain on loopback/);
  assert.match(server,/Legacy Basic Auth\/LAN-bypass settings are not supported in HyperWatch production/);
  assert.doesNotMatch(server,/AD-backed RBAC/);
  assert.match(server,/bridge-role authorization from the owned local HyperWatch role groups/);
});


test('Step 12 production IIS publication refuses protected bridge configuration without all role SIDs',()=>{
  assert.match(iisPublishing,/Production IIS publication requires Admin, Operator, and Reader HyperWatch local role-group SIDs/);
  assert.match(iisPublishing,/if\(\$TestMode\)[\s\S]*\$roleSidProvided\.Count -notin @\(0,3\)/);
  assert.match(iisPublishing,/elseif\(\$TestMode\)[\s\S]*HyperWatch\(\?:Admin\|Operator\|Reader\)GroupSid/);
  assert.match(iisPublishing,/Production IIS publication cannot generate a protected application without HyperWatch role-group SIDs/);
});


test('Step 12 deployment guide uses the Setup wizard and post-install identity model',()=>{
  assert.match(deployment,/launch \*\*HyperWatch-Setup\.exe\*\*/);
  assert.match(deployment,/Setup intentionally does \*\*not\*\* ask for a gMSA/);
  assert.match(deployment,/use \*\*Connections\*\* to configure the primary Collector identity/);
  assert.match(deployment,/Do not pre-create or manually adopt the HyperWatch IIS site\/application pool for a clean install/);
  assert.match(deployment,/(?:\*\*)?Modify(?:\*\*)? may add monitoring capability and may replace the certificate/);
  assert.doesNotMatch(deployment,/Preferred gMSA example:/);
  assert.doesNotMatch(deployment,/Conventional service-account fallback:/);
  assert.doesNotMatch(deployment,/Create the IIS site and dedicated application pool first/);
});
