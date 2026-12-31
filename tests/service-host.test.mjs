// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const source=await readFile('services/HyperWatch.ServiceHost.cs','utf8');
const builder=await readFile('scripts/Build-HyperWatchPackage.ps1','utf8');
const validator=await readFile('scripts/Test-HyperWatchPackage.ps1','utf8');

test('Windows service host exposes only fixed HyperWatch runtime roles plus the credential probe',()=>{
  assert.match(source,/role == "core"\) return new RoleDefinition\("HyperWatchCore", @"scripts\\Start-HyperWatchCore\.ps1"\)/);
  assert.match(source,/role == "collector"\) return new RoleDefinition\("HyperWatchCollector", @"scripts\\Start-HyperWatchCollector\.ps1"\)/);
  assert.match(source,/role == "helper"\) return new RoleDefinition\("HyperWatchHostHelper", @"scripts\\Start-HyperWatchHostHelper\.ps1"\)/);
  assert.match(source,/role == "probe"\) return new RoleDefinition\("HyperWatchIdentityProbe", null, true\)/);
  assert.match(source,/args == null \|\| args\.Length != 1/);
  assert.match(source,/RoleDefinition\.Parse\(args\[0\]\)/);
  assert.doesNotMatch(source,/LauncherRelativePath\s*=\s*args\[/);
});

test('Windows service host owns the complete launcher process tree',()=>{
  assert.match(source,/JobObjectLimitKillOnJobClose = 0x00002000/);
  assert.match(source,/CreateJobObject/);
  assert.match(source,/SetInformationJobObject/);
  assert.match(source,/CreateSuspended \| CreateNoWindow/);
  assert.match(source,/AssignProcessToJobObject\(createdJob, processInfo\.hProcess\)/);
  assert.match(source,/ResumeThread\(processInfo\.hThread\)/);
  assert.match(source,/CloseHandle\(priorJob\)/);
  assert.match(source,/managed\.Exited \+= ChildExited/);
  assert.match(source,/Environment\.Exit\(exitCode == 0 \? 1 : exitCode\)/);
});

test('Windows service host derives only package-owned launchers and trusted Windows PowerShell',()=>{
  assert.match(source,/Environment\.SpecialFolder\.Windows/);
  assert.match(source,/@"System32\\WindowsPowerShell\\v1\.0\\powershell\.exe"/);
  assert.match(source,/launcher\.StartsWith\(scriptsRoot, StringComparison\.OrdinalIgnoreCase\)/);
  assert.match(source,/RequireRegularFile\(launcher, "HyperWatch service launcher"\)/);
  assert.match(source,/FileAttributes\.ReparsePoint/);
  assert.doesNotMatch(source,/ProcessStartInfo\(args/);
});

test('release package prebuilds, records and verifies the service host',()=>{
  assert.match(builder,/services\\HyperWatch\.ServiceHost\.cs/);
  assert.match(builder,/runtime\\service\\HyperWatch\.ServiceHost\.exe/);
  assert.match(builder,/reference:System\.ServiceProcess\.dll/);
  assert.match(builder,/serviceHost=\[ordered\]@\{/);
  assert.match(builder,/roles=@\('core','collector','helper','probe'\)/);
  assert.match(builder,/serviceHostStatus=\[string\]\$serviceHostSignature\.Status/);
  assert.match(validator,/runtime\\service\\HyperWatch\.ServiceHost\.exe/);
  assert.match(validator,/HyperWatch Windows service host assembly identity is invalid/);
  assert.match(validator,/core,collector,helper,probe/);
});
