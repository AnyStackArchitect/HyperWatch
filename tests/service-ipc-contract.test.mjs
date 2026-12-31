// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const module=await readFile('scripts/HyperWatch.ServiceIpc.psm1','utf8');
const protectedState=await readFile('scripts/HyperWatch.ProtectedState.psm1','utf8');
const client=await readFile('src/service-ipc.mjs','utf8');
const core=await readFile('scripts/Start-HyperWatchCore.ps1','utf8');
const collector=await readFile('scripts/Start-HyperWatchCollector.ps1','utf8');
const helper=await readFile('scripts/Start-HyperWatchHostHelper.ps1','utf8');

test('service IPC pipe ACL admits only the Core service SID and denies NETWORK',()=>{
  assert.match(module,/S-1-5-2/);
  assert.match(module,/Get-HyperWatchServiceSid \$CoreServiceName/);
  assert.match(module,/PipeAccessRights\]::ReadWrite/);
  assert.match(module,/SetAccessRuleProtection\(\$true,\$false\)/);
  assert.doesNotMatch(module,/S-1-5-18/);
  assert.doesNotMatch(module,/S-1-5-32-544/);
});

test('privileged service IPC relies on kernel service-SID authorization, not cross-service process inspection',()=>{
  assert.match(module,/authorizedBy='HyperWatchCore service SID'/);
  assert.doesNotMatch(module,/GetNamedPipeClientProcessId/);
  assert.doesNotMatch(module,/NtQueryInformationProcess|OpenProcess|QueryFullProcessImageName/);
  assert.doesNotMatch(module,/HyperWatch\.NativeProcess|HyperWatch\.NativePipe/);
});

test('service IPC owns an unpredictable endpoint before protected publication',()=>{
  assert.match(module,/RandomNumberGenerator\]::Create\(\)/);
  assert.doesNotMatch(module,/PipeOptions\]::FirstPipeInstance/,'.NET Framework has no FirstPipeInstance option');
  assert.match(protectedState,/0x00080000u/);assert.match(module,/CreateFirstPipeInstance\(\$pipeName,\$security\.GetSecurityDescriptorBinaryForm\(\)/);
  assert.match(module,/endpoint ownership collision was detected/);
  assert.ok(module.indexOf('$pipe=[System.IO.Pipes.NamedPipeServerStream]::new(')<module.indexOf('Publish-HyperWatchServicePipeEndpoint -State $state -PipeName'));
  assert.match(protectedState,/Writers.*ReadAndExecute.*FileSystemRights\]::Write/s);
  assert.match(client,/loadPublishedPipeName\(candidate\)/);
  assert.match(client,/\^\[0-9a-f\]\{64\}\$/);
  assert.ok(client.indexOf('authenticated=true')<client.indexOf('sendRequest();return;'));
});

test('service IPC protocol is versioned, bounded and operation-allowlisted',()=>{
  assert.match(module,/protocolVersion -ne 1/);
  assert.match(module,/package version mismatch/);
  assert.match(module,/AllowedOperations -notcontains/);
  assert.match(module,/MaxChars=262144/);
  assert.match(collector,/AllowedOperations @\('Status','CollectTarget','TestTarget','TestStoredTarget','TestConfiguredTarget','StoreCredential','DeleteCredential','VaultStatus'\)/);
  assert.match(helper,/CollectorIdentityStatus/);
  assert.match(helper,/ValidateCollectorIdentity/);
  assert.match(helper,/ApplyCollectorIdentity/);
  assert.match(helper,/RestartCollector/);
  assert.match(helper,/TrustedHostStatus/);
  assert.match(helper,/AddTrustedHost/);
  assert.match(helper,/RemoveTrustedHost/);
  assert.match(helper,/HyperWatch\.HelperOperations\.psm1/);
  assert.doesNotMatch(collector,/Invoke-Expression|ScriptBlock::Create/);
  assert.doesNotMatch(helper,/Invoke-Expression|ScriptBlock::Create/);
});

test('new service launchers have fixed responsibilities and Host Helper requires LocalSystem',()=>{
  assert.match(core,/HYPERWATCH_CORE_SERVICE/);
  assert.match(core,/src\\bootstrap\.mjs/);
  assert.doesNotMatch(core,/HYPERWATCH_MANAGED_RUNTIME.*true/);
  assert.match(collector,/HyperWatchCollector/);
  assert.match(helper,/S-1-5-18/);
  assert.match(helper,/HyperWatch Host Helper must run as LocalSystem/);
});
