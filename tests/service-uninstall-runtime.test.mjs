// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const uninstall=await readFile('scripts/Uninstall-HyperWatch.ps1','utf8');
const services=await readFile('scripts/Manage-HyperWatchServices.ps1','utf8');

test('publication cleanup uses the validated installed build and incomplete IIS cleanup retains recovery ownership',()=>{
  assert.match(uninstall,/Assert-HyperWatchInstalledApplication -Path \$InstallPath -ExpectedVersion \$ledgerPackageVersion/);
  assert.match(uninstall,/\$script:PublicationPackageRoot=\$InstallPath/);
  assert.match(uninstall,/Join-Path \$script:PublicationPackageRoot \$PackageRelativePath/);
  const guard=uninstall.indexOf('Assert-HyperWatchOwnedIisRemovalComplete $state.iis');
  const deleteApplication=uninstall.indexOf('Remove-Item -LiteralPath $InstallPath -Recurse');
  const deleteLedger=uninstall.lastIndexOf('Remove-Item -LiteralPath $StatePath');
  assert.ok(guard>=0 && deleteApplication>guard && deleteLedger>guard);
});

test('uninstall recognizes the complete SCM runtime and refuses partial or mixed task-service ownership',()=>{
  assert.match(uninstall,/HyperWatch Windows service runtime is only partially registered/);
  assert.match(uninstall,/service and legacy task runtimes coexist/);
  assert.match(uninstall,/offlineLease\.Mode -eq 'services'/);
});

test('service uninstall keeps offline proof held while deleting exact owned services',()=>{
  assert.match(uninstall,/Assert-HyperWatchServiceLeaseIdentity/);
  assert.match(uninstall,/Manage-HyperWatchServices\.ps1'.*?-Mode Remove.*?-StartupType Disabled/s);
  assert.match(uninstall,/removal did not prove all three owned services were deleted/);
  assert.match(services,/ValidateSet\('Automatic','Manual','Disabled'\)/);
});

test('uninstall recognizes all bridge-role IIS server variables and generated SID config values',()=>{
  for(const name of ['HTTP_X_HYPERWATCH_USER_SID','HTTP_X_HYPERWATCH_ROLE']){
    assert.match(uninstall,new RegExp(name));
  }
  for(const key of ['HyperWatchAdminGroupSid','HyperWatchOperatorGroupSid','HyperWatchReaderGroupSid']){
    assert.match(uninstall,new RegExp(key));
  }
});

test('uninstall preflights and finally removes only exact SID-owned local HyperWatch role groups',()=>{
  const loadLocalAccounts=uninstall.indexOf("Import-Module -Name (Join-Path $PSHOME 'Modules\\Microsoft.PowerShell.LocalAccounts') -ErrorAction Stop");
  const firstGroupRead=uninstall.indexOf('Get-LocalGroup -Name');
  assert.ok(loadLocalAccounts>=0 && firstGroupRead>loadLocalAccounts);
  assert.match(uninstall,/access-group ownership state is inconsistent/);
  assert.match(uninstall,/has a different SID; refusing destructive uninstall/);
  assert.match(uninstall,/changed SID before final removal; refusing deletion/);
  assert.match(uninstall,/Remove-LocalGroup -Name \$record\.name/);
  assert.match(uninstall,/access-group ownership ledger remained after local role-group removal/);
});
