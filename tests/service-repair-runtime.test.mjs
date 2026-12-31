// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const install=await readFile('scripts/Install-HyperWatch.ps1','utf8');
const setup=await readFile('scripts/Setup-HyperWatch.ps1','utf8');
const selftest=await readFile('scripts/Test-HyperWatchInstallation.ps1','utf8');

test('repair auto-detects complete SCM runtime and refuses partial service ownership',()=>{
  assert.match(install,/Production Repair requires the complete HyperWatch Core, Collector, and Host Helper service runtime/);
  assert.match(install,/partially registered Windows service runtime/);
  assert.match(install,/\$UseServiceRuntime=\(-not \$TestLocalSystem -or \$TestNativeService\)/);
  assert.match(setup,/complete HyperWatch Core, Collector, and Host Helper service runtime|partial.*service runtime/i);
});

test('service repair proves existing service ownership and uses Core service SID for runtime ACLs',()=>{
  assert.match(install,/Manage-HyperWatchServices\.ps1'.*?-Mode Status/s);
  assert.match(install,/\$ServiceSid=\$coreServiceSid/);
  assert.match(install,/ExecutionSids @\(\$coreServiceSid,\$collectorServiceSid\)/);
  assert.doesNotMatch(
    setup.slice(setup.indexOf("} elseif($Action -in @('Modify','Repair')){"),setup.indexOf("Set-StateProperty $state 'monitoringProfile'")),
    /-ServiceUser',\$installedUser.*?\$serviceRuntime/s
  );
});

test('service repair preserves Core Collector and Host Helper running states',()=>{
  assert.match(install,/repairRunningBefore\['HyperWatchCore'\]/);
  assert.match(install,/repairRunningBefore\['HyperWatchCollector'\]/);
  assert.match(install,/repairRunningBefore\['HyperWatchHostHelper'\]/);
  assert.match(selftest,/CollectorStopped/);
  assert.match(selftest,/HostHelperStopped/);
});

test('Setup repair reads fixed local role-group SID ledger for bridge-role IIS repair',()=>{
  assert.match(setup,/Manage-HyperWatchAccessGroups\.ps1'.*?-Mode Status/s);
  assert.match(setup,/-AuthorizationMode','bridge-role'/);
  assert.match(setup,/-AdminGroupSid/);
  assert.match(setup,/-OperatorGroupSid/);
  assert.match(setup,/-ReaderGroupSid/);
});

test('1.3 repair rollback validates restored schema 9 rather than stale schema 8',()=>{
  assert.match(install,/rollbackStatus\.schema\.current -ne 9/);
  assert.doesNotMatch(install,/rollbackStatus\.schema\.current -ne 8/);
});

