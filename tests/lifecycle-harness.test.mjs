// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('Windows lifecycle harness handles delayed recovery and mocked backup obligations', {
  skip: process.platform !== 'win32', timeout: 30000,
}, () => {
  const child = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', fileURLToPath(new URL('lifecycle-harness.ps1', import.meta.url))], {encoding: 'utf8', timeout: 28000});
  assert.equal(child.status, 0, child.stderr + '\n' + child.stdout);
  const record = child.stdout.split(/\r?\n/).find(line => line.startsWith('{'));
  assert.deepEqual(JSON.parse(record), {verdict: 'PASS', cases: 20});
});
