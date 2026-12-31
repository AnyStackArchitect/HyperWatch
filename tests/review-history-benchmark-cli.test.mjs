// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const invalidCases = [['--days', ''], ['--days'], ['--days', '0'], ['--days', '30junk'],
  ['--days', '7', '--days', '30'], ['--unknown', '30']];
for (const script of ['tests/review-history-benchmark.mjs', 'tests/benchmarks/review-history.mjs']) {
  test('History benchmark rejects malformed workload arguments before fixture creation: ' + script, () => {
    const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'hw-benchmark-cli-'));
    const nonexistentTemp = path.join(sandbox, 'must-not-be-created');
    try {
      // No arguments is intentionally a valid default. An empty value is not.
      for (const args of invalidCases) {
        const result = spawnSync(process.execPath, [script, ...args], {
          cwd: root, timeout: 5000, encoding: 'utf8', windowsHide: true,
          env: {...process.env, TMPDIR: nonexistentTemp, TMP: nonexistentTemp, TEMP: nonexistentTemp}
        });
        assert.ifError(result.error);
        assert.equal(result.status, 1, JSON.stringify(args));
        assert.match(result.stderr, /Usage: node tests\//);
        assert.equal(result.stdout, '', 'Invalid workloads must not emit successful benchmark evidence.');
        assert.equal(fs.existsSync(nonexistentTemp), false, 'Argument rejection must precede fixture creation.');
      }
    } finally { fs.rmSync(sandbox, {recursive: true, force: true}); }
  });
}

test('History benchmark scopes Git safe.directory to the exact checked-out root', () => {
  const source = fs.readFileSync(path.join(root, 'tests/review-history-benchmark.mjs'), 'utf8');
  assert.ok(source.includes("['-c', `safe.directory=${root}`, ...args]"),
    'Benchmark Git identity checks must carry an exact-root safe.directory override.');
  assert.doesNotMatch(source, /safe\.directory=\*/,
    'Benchmark must never trust every repository on the runner.');
});
