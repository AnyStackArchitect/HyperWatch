// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const install=await readFile('scripts/Install-HyperWatch.ps1','utf8');
const setup=await readFile('scripts/Setup-HyperWatch.ps1','utf8');
const selftest=await readFile('scripts/Test-HyperWatchInstallation.ps1','utf8');

test('production clean install no longer requires a collection ServiceUser',()=>{
  assert.match(install,/\[string\]\$ServiceUser = ''/);
  assert.match(install,/\$UseServiceRuntime=\(-not \$TestLocalSystem -or \$TestNativeService\)/);
  assert.match(install,/TestNativeService requires the isolated TestLocalSystem CI harness/);
  const clean=setup.slice(setup.indexOf("if($Action -eq 'Install'){"),setup.indexOf("} elseif($Action -eq 'Upgrade'){"));
  assert.doesNotMatch(clean,/ServiceUser is required/);
  assert.match(clean,/if\(\$TestLocalSystem\).*?-ServiceUser/s);
});

test('service clean install stages SYSTEM-Admin only then grants package RX to Core and Collector service SIDs',()=>{
  assert.match(install,/Set-HyperWatchApplicationServiceAcl -Path \$InstallPath -ExecutionSids @\(\)/);
  assert.match(install,/Manage-HyperWatchServices\.ps1'.*?-Mode Install/s);
  assert.match(install,/coreServiceSid/);
  assert.match(install,/collectorServiceSid/);
  assert.match(install,/ExecutionSids @\(\$coreServiceSid,\$collectorServiceSid\)/);
});

test('service clean install gives only Core mutable config-data-log access and starts Helper Collector Core in order',()=>{
  assert.match(install,/Set-HyperWatchExactManagedAcl -Path \$ConfigPath -ServiceSid \$ServiceSid -Kind Config/);
  assert.match(install,/Set-HyperWatchExactManagedAcl -Path \$DataPath -ServiceSid \$ServiceSid -Kind MutableDirectory/);
  assert.match(install,/@\('HyperWatchHostHelper','HyperWatchCollector','HyperWatchCore'\)/);
  assert.match(install,/-ServiceRuntime/);
});

test('production service bootstrap skips legacy local Hyper-V and cluster module prerequisites',()=>{
  assert.match(install,/if \(-not \$TestLocalSystem -and -not \$UseServiceRuntime\)/);
});

test('service clean-install rollback removes only package-owned SCM services before deleting the app tree',()=>{
  assert.match(install,/\$servicesRegisteredThisRun/);
  assert.match(install,/Manage-HyperWatchServices\.ps1'.*?-Mode Remove/s);
  assert.match(install,/Windows service rollback could not be proven/);
});

test('installation self-test verifies the three owned services for service runtime',()=>{
  assert.match(selftest,/\[switch\]\$ServiceRuntime/);
  assert.match(selftest,/Manage-HyperWatchServices\.ps1'.*?-Mode Status/s);
  assert.match(selftest,/@\(\$serviceStatus\.services\)\.Count -ne 3/);
  assert.match(selftest,/schema=9/);
});
