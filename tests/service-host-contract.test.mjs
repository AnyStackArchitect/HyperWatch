// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const source=await readFile('services/HyperWatch.ServiceHost.cs','utf8');
const builder=await readFile('scripts/Build-HyperWatchPackage.ps1','utf8');

test('Windows service host binds a suspended launcher to its Job Object before resume',()=>{
  assert.match(source,/CreateSuspended\s*=\s*0x00000004/);
  const startBlock=source.slice(source.indexOf('private void StartManagedChild()'),source.indexOf('private static string Quote'));
  const create=startBlock.indexOf('bool createdSuspended = CreateProcess(');
  const assign=startBlock.indexOf('AssignProcessToJobObject(createdJob, processInfo.hProcess)',create);
  const resume=startBlock.indexOf('ResumeThread(processInfo.hThread)',assign);
  assert.ok(create>=0 && assign>create && resume>assign,'launcher must be created suspended, assigned to the job, then resumed');
  assert.match(source,/JobObjectLimitKillOnJobClose/);
  assert.match(source,/CloseHandle\(createdJob\)/);
  assert.match(source,/CloseHandle\(job\)/);
  assert.match(source,/CloseHandle\(priorJob\)/);
  assert.doesNotMatch(source,/created\.Start\(\)/);
});

test('Windows service host exposes only the three runtime roles plus the fixed credential probe role',()=>{
  assert.match(source,/role == "core"/);
  assert.match(source,/role == "collector"/);
  assert.match(source,/role == "helper"/);
  assert.match(source,/role == "probe"/);
  assert.match(source,/HyperWatchIdentityProbe/);
  assert.match(source,/Service role must be core, collector, helper, or probe/);
  assert.match(source,/scripts\\Start-HyperWatchCore\.ps1/);
  assert.match(source,/scripts\\Start-HyperWatchCollector\.ps1/);
  assert.match(source,/scripts\\Start-HyperWatchHostHelper\.ps1/);
});

test('Windows service host validates the full launcher path for reparse points',()=>{
  assert.match(source,/path contains a reparse point/);
  assert.match(source,/StringSplitOptions\.RemoveEmptyEntries/);
  assert.match(source,/FileAttributes\.ReparsePoint/);
});

test('release package prebuilds the service host as an x64 Windows executable',()=>{
  assert.match(builder,/HyperWatch\.ServiceHost\.cs/);
  assert.match(builder,/\/target:winexe/);
  assert.match(builder,/\/platform:x64/);
  assert.match(builder,/System\.ServiceProcess\.dll/);
  assert.match(builder,/runtime\\service\\HyperWatch\.ServiceHost\.exe/);
});
