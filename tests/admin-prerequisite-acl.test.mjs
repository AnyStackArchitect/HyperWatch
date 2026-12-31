// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import path from 'node:path';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';

test('administrator staging rejects delete-child and generic mutation rights while retaining read access', {skip:process.platform!=='win32',timeout:15000},()=>{
  const ps=path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe');
  const run=spawnSync(ps,['-NoProfile','-NonInteractive','-File','tests/admin-prerequisite-acl.ps1'],{encoding:'utf8',timeout:12000,env:windowsPowerShellEnvironment(process.env,ps)});
  assert.equal(run.status,0,run.stdout+run.stderr);
  assert.match(run.stdout,/Administrator staging ACL controls passed: 10/);
});
