// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const source=await readFile('scripts/Manage-HyperWatchAccessGroups.ps1','utf8');

test('local access groups use the locked HyperWatch role names and SID ledger',()=>{
  for(const name of ['HyperWatch Administrators','HyperWatch Operators','HyperWatch Readers']){
    assert.match(source,new RegExp(name.replace(/[.*+?^${}()|[\]\\]/g,'\\$&')));
  }
  assert.match(source,/formatVersion=1/);
  assert.match(source,/Get-LocalGroup -SID \$sidObject/);
  assert.match(source,/group SID changed/);
  assert.match(source,/refusing same-name replacement/);
  assert.match(source,/lockedName=\$definition\.name/);
});

test('clean install refuses to adopt same-named groups without ownership proof',()=>{
  assert.match(source,/name already exists without an ownership ledger/);
  assert.match(source,/Get-LocalGroup -Name \$_\.name/);
  assert.match(source,/Get-LocalGroup -Name \$_\.name/);
});

test('bootstrap and offline Admin recovery resolve an exact principal SID before membership change',()=>{
  assert.match(source,/Translate\(\[System\.Security\.Principal\.SecurityIdentifier\]\)/);
  assert.match(source,/Mode -eq 'RecoverAdmin'/);
  assert.match(source,/Get-VerifiedGroups \$state/);
  assert.match(source,/Add-VerifiedMember \$admin\.name \$resolved/);
  assert.match(source,/if\(\$existing\.Count -eq 0\)/);
});

test('access-group state is protected to SYSTEM and local Administrators',()=>{
  assert.match(source,/'S-1-5-18'/);
  assert.match(source,/'S-1-5-32-544'/);
  assert.match(source,/SetAccessRuleProtection\(\$true,\$false\)/);
  assert.match(source,/Protect-StatePath \$StatePath/);
});

test('owned access-group removal is SID-proven, resumable, and removes Admin last',()=>{
  assert.match(source,/Mode -eq 'RemoveOwned'/);
  assert.match(source,/removedRoles/);
  assert.match(source,/foreach\(\$role in @\('Reader','Operator','Admin'\)\)/);
  assert.match(source,/Get-LocalGroupBySid \$record\.sid/);
  assert.match(source,/Remove-LocalGroup -Name \$currentName/);
  assert.match(source,/Write-State @\(\$state\.groups\).*RemovedRoles \$removed/);
  assert.match(source,/access-group ownership ledger could not be removed/);
});

test('renamed SID-owned groups remain manageable while same-name replacements are never adopted',()=>{
  assert.match(source,/Get-LocalGroup -SID \$sidObject/);
  assert.match(source,/name=\[string\]\$group\.Name/);
  assert.match(source,/Get-LocalGroup -Name \$record\.lockedName/);
  assert.match(source,/refusing same-name replacement/);
});

test('legacy role mappings are resolved to exact SIDs before nesting into local groups',()=>{
  assert.match(source,/AdminMembersJson/);
  assert.match(source,/OperatorMembersJson/);
  assert.match(source,/ReaderMembersJson/);
  assert.match(source,/ConvertFrom-HyperWatchMemberJson/);
  assert.match(source,/Resolve-Principal \(\[string\]\$item\)/);
  assert.match(source,/migratedMembers/);
});
