// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const module=await readFile('scripts/HyperWatch.CollectorIdentity.psm1','utf8');
const services=await readFile('scripts/Manage-HyperWatchServices.ps1','utf8');

test('Collector is the only SCM service whose logon account is mutable',()=>{
  assert.match(services,/HyperWatchCollector.*?MutableAccount=\$true/);
  assert.match(services,/HyperWatchCore.*?MutableAccount=\$false/);
  assert.match(services,/HyperWatchHostHelper.*?MutableAccount=\$false/);
  assert.match(services,/if\(-not \$Definition\.MutableAccount/);
});

test('Collector identity module proves exact owned Collector service before mutation',()=>{
  assert.match(module,/ImagePath is not owned by this installation/);
  assert.match(module,/does not have an unrestricted service SID/);
  assert.match(module,/NT SERVICE\\HyperWatchCollector/);
});

test('Collector identity uses a disposable fixed probe service before real SCM mutation',()=>{
  assert.match(module,/HyperWatchIdentityProbe/);
  assert.match(module,/HyperWatch\.ServiceHost\.exe/);
  assert.match(module,/Credential probe service did not remain running after logon/);
  const probe=module.indexOf('Test-HyperWatchCollectorLogon -InstallPath $root -Account $Account');
  const mutate=module.indexOf('Invoke-HyperWatchServiceAccountChange -ServiceName HyperWatchCollector');
  assert.ok(probe>=0 && mutate>probe);
});

test('conventional current account requires previous-password proof so rollback is real',()=>{
  assert.match(module,/current Collector service-account password must be re-entered/);
  assert.match(module,/Test-HyperWatchCollectorLogon -InstallPath \$root -Account \$before\.configuredAccount/);
  assert.match(module,/rollback could not be proven/);
});

test('gMSA path never requires or persists a password',()=>{
  assert.match(module,/gMSA configuration must not include a password/);
  assert.match(module,/\$Password=\$null/);
  assert.doesNotMatch(module,/Set-Content.*Password|Out-File.*Password|Add-Content.*Password/);
});

test('Collector identity apply proves logon by restarting only Collector and restores prior stopped state',()=>{
  assert.match(module,/Start-Service -Name HyperWatchCollector/);
  assert.match(module,/Stop-Service -Name HyperWatchCollector/);
  assert.match(module,/without restarting HyperWatch Core/);
  assert.match(module,/restartRequired=\$false/);
});
