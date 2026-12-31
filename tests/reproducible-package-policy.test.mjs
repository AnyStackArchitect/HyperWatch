// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';
test('reproducible package policy preserves layout and rejects unbound or signed inputs',{skip:process.platform!=='win32',timeout:30000},()=>{
 const ps=path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe');
 const result=execFileSync(ps,['-NoProfile','-NonInteractive','-File','tests/reproducible-package-policy.ps1'],{encoding:'utf8',timeout:20000,windowsHide:true,env:windowsPowerShellEnvironment(process.env,ps)});
 assert.match(result,/PASS: actual canonical ZIP\/time\/order\/freshness/);
});

test('release verifiers resolve bracketed Windows paths literally', {skip: process.platform !== 'win32'}, () => {
  const powershell = path.join(process.env.SystemRoot, 'System32/WindowsPowerShell/v1.0/powershell.exe');
  const folder = fs.mkdtempSync(path.join(os.tmpdir(), 'HyperWatch [verification]-'));
  const packageName = 'HyperWatch-1.3.9-windows-core.zip';
  const archive = path.join(folder, packageName);
  const sidecar = path.join(folder, 'HyperWatch-1.3.9-windows-core.release.json');
  const run = (script, ...args) => execFileSync(powershell, [
    '-NoProfile', '-NonInteractive', '-File', 'scripts/' + script, '-PackagePath', args[0], ...args.slice(1)
  ], {encoding: 'utf8', timeout: 10000, windowsHide: true, env: windowsPowerShellEnvironment(process.env, powershell)});

  try {
    // The real validators must reach their integrity checks, even with literal brackets in the path.
    fs.writeFileSync(archive, 'Checksum mismatch fixture');
    fs.writeFileSync(sidecar, JSON.stringify({
      formatVersion: 1,
      packageVersion: '1.3.9',
      sourceCommit: 'a'.repeat(40),
      packageFile: packageName,
      packageSha256: '0'.repeat(64)
    }));
    assert.throws(() => run('Test-HyperWatchPackage.ps1', folder),
      error => error.status === 1 && /PACKAGE-MANIFEST\.json is missing/.test(error.stderr));
    assert.throws(() => run('Test-HyperWatchRelease.ps1', archive, '-ReleaseManifestPath', sidecar),
      error => error.status === 1 && /SHA-256 does not match/.test(error.stderr));
  } finally {
    fs.rmSync(folder, {recursive: true, force: true});
  }
});

test('Windows trust and manifest verifiers reject undeclared hidden package files', {skip: process.platform !== 'win32'}, () => {
  const powershell = path.join(process.env.SystemRoot, 'System32/WindowsPowerShell/v1.0/powershell.exe');
  const attrib = path.join(process.env.SystemRoot, 'System32/attrib.exe');
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'HyperWatch-PackageInventory-'));
  const fixture = path.join(work, 'package');
  const verifier = path.resolve('scripts/Test-HyperWatchPackage.ps1');
  const trust = path.join(work, 'Verify-TrustFixture.ps1');
  const run = (script, ...args) => execFileSync(powershell, [
    '-NoProfile', '-NonInteractive', '-File', script, '-PackagePath', fixture, ...args
  ], {encoding: 'utf8', timeout: 10000, windowsHide: true, env: windowsPowerShellEnvironment(process.env, powershell)});

  try {
    fs.mkdirSync(fixture);
    const bytes = Buffer.from('declared file in the package inventory');
    fs.writeFileSync(path.join(fixture, 'declared.txt'), bytes);
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    fs.writeFileSync(path.join(fixture, 'PACKAGE-MANIFEST.json'), JSON.stringify({
      formatVersion: 1, packageVersion: '1.3.9', sourceCommit: 'a'.repeat(40),
      files: [{path: 'declared.txt', bytes: bytes.length, sha256}]
    }));

    const builder = fs.readFileSync('scripts/Build-HyperWatchPackage.ps1', 'utf8');
    const body = builder.match(/\[void\]\$trustLines\.Add\(@'\r?\n(function Assert-NoReparseTree[\s\S]*?)\r?\n'@\)/);
    assert.ok(body, 'build-generated Setup trust verifier is missing');
    fs.writeFileSync(trust, [
      'param([string]$PackagePath)', "$ErrorActionPreference = 'Stop'",
      "$expected = @{'declared.txt' = '" + sha256 + "'}", body[1]
    ].join('\n'));
    assert.equal(JSON.parse(run(trust)).payloadFiles, 1);

    const unexpected = path.join(fixture, 'inventory-fixture.txt');
    fs.writeFileSync(unexpected, 'undeclared inventory fixture');
    try {
      execFileSync(attrib, ['+H', unexpected], {windowsHide: true});
      assert.throws(() => run(trust),
        error => error.status === 1 && /Trusted package payload file count changed/.test(error.stderr));
      assert.throws(() => run(verifier),
        error => error.status === 1 && /Undeclared package payload/.test(error.stderr));
    } finally {
      execFileSync(attrib, ['-H', unexpected], {windowsHide: true});
      fs.unlinkSync(unexpected);
    }
    assert.equal(JSON.parse(run(trust)).payloadFiles, 1);
  } finally {
    fs.rmSync(work, {recursive: true, force: true});
  }
});
