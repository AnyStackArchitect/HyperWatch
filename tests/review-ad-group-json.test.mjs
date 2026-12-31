// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
test('AD resolver production JSON preserves empty/single/multiple group arrays in Windows PowerShell', {
  skip: process.platform === 'win32' ? false : 'Requires Windows PowerShell; live AD is a separate gate.'
}, () => {
  const result = spawnSync('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-File', 'tests/review-ad-group-json.ps1'
  ], {cwd: root, encoding: 'utf8', timeout: 60000, windowsHide: true, maxBuffer: 4 * 1024 ** 2});
  assert.ifError(result.error);
  assert.equal(result.status, 0, result.stdout + '\n' + result.stderr);
  for (const count of [0, 1, 4, 128]) assert.ok(result.stdout.includes(`PASS AD group JSON count=${count}`));
  assert.match(result.stdout, /PASS production serialization: 0,1,4,128;/);
});
