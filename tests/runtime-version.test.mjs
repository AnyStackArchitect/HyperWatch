// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {
  MIN_NODE_22_VERSION,
  MIN_NODE_24_VERSION,
  assertSupportedNodeVersion,
  nodeVersionAtLeast,
  supportedNodeVersion
} from '../src/runtime-version.mjs';

test('security runtime floor permits only the validated patched LTS lines', () => {
  assert.equal(MIN_NODE_22_VERSION, '22.23.5');
  assert.equal(MIN_NODE_24_VERSION, '24.24.0');

  assert.equal(supportedNodeVersion('22.13.1'), false);
  assert.equal(supportedNodeVersion('22.23.2'), false);
  assert.equal(supportedNodeVersion('22.23.3'), false);
  assert.equal(supportedNodeVersion('22.23.4'), false);
  assert.equal(supportedNodeVersion('22.23.5'), true);
  assert.equal(supportedNodeVersion('22.24.0'), true);

  assert.equal(supportedNodeVersion('23.11.1'), false);
  assert.equal(supportedNodeVersion('24.20.0'), false);
  assert.equal(supportedNodeVersion('24.21.0'), false);
  assert.equal(supportedNodeVersion('24.23.0'), false);
  assert.equal(supportedNodeVersion('24.24.0'), true);
  assert.equal(supportedNodeVersion('24.22.3'), false);
  assert.equal(supportedNodeVersion('24.25.0'), true);
  assert.equal(supportedNodeVersion('25.0.0'), false);
  assert.equal(supportedNodeVersion('26.10.0'), false);
  assert.equal(supportedNodeVersion('not-a-version'), false);

  assert.equal(nodeVersionAtLeast('24.24.0', '24.24.0'), true);
  assert.equal(nodeVersionAtLeast('24.20.9', '24.24.0'), false);
  assert.throws(
    () => assertSupportedNodeVersion('23.11.1'),
    /requires Node\.js 22\.23\.5\+ within 22\.x or 24\.24\.0\+ within 24\.x/
  );
  assert.doesNotThrow(() => assertSupportedNodeVersion('22.23.5'));
  assert.doesNotThrow(() => assertSupportedNodeVersion('24.24.0'));
});

test('package runtime selection preserves immutable releases and applies the current security baseline', {
  skip: process.platform !== 'win32'
}, () => {
  const verifier = fileURLToPath(new URL('../scripts/Test-HyperWatchPackage.ps1', import.meta.url)).replaceAll("'", "''");
  const script = [
    "$ErrorActionPreference='Stop';Set-StrictMode -Version Latest",
    '$tokens=$null;$errors=$null',
    "$ast=[Management.Automation.Language.Parser]::ParseFile('" + verifier + "',[ref]$tokens,[ref]$errors)",
    "if(@($errors).Count){throw 'PACKAGE_VERIFIER_PARSE_FAILED'}",
    "$names=@('currentNodeSecurityBaseline','earlierNodeSecurityBaseline','expectedNodeRuntimeVersion','expectedNodeEngine','expectedNodeLicensePath','expectedNodeLicenseSha256','expectedNodePeVersion')",
    '$statements=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left -is [Management.Automation.Language.VariableExpressionAst] -and $names -contains $node.Left.VariablePath.UserPath},$true))',
    "if($statements.Count -ne 7){throw 'EXACT_PRODUCTION_POLICY_ASSIGNMENTS_MISSING'}",
    '$policy=[scriptblock]::Create(($statements|ForEach-Object {$_.Extent.Text})-join [Environment]::NewLine)',
    '$guards=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.IfStatementAst] -and $node.Extent.Text.StartsWith("if(`$runtimeVersionInfo.FileMajorPart")},$true))',
    "if($guards.Count -ne 1){throw 'EXACT_PRODUCTION_PE_GUARD_MISSING'}",
    '$peGuard=[scriptblock]::Create($guards[0].Extent.Text)',
    "foreach($case in @(@('1.3.0','24.21.0','>=22.23.3 <23 || >=24.21.0 <25','5888dbb9a1d2b18f2c3e6c5f6af1b39de658372b402a0577b002777f14c62ace'),@('1.3.5','24.21.0','>=22.23.3 <23 || >=24.21.0 <25','5888dbb9a1d2b18f2c3e6c5f6af1b39de658372b402a0577b002777f14c62ace'),@('1.3.6','24.22.3','>=22.23.5 <23 || >=24.22.3 <25','5888dbb9a1d2b18f2c3e6c5f6af1b39de658372b402a0577b002777f14c62ace'),@('1.3.8','24.22.3','>=22.23.5 <23 || >=24.22.3 <25','5888dbb9a1d2b18f2c3e6c5f6af1b39de658372b402a0577b002777f14c62ace'),@('1.3.9','24.24.0','>=22.23.5 <23 || >=24.24.0 <25','0d3371e921ea91519c5fb046f169eb2fb3ac3a9cee53d06a7e87604425dc491b'))){",
    ' $manifest=[pscustomobject]@{packageVersion=$case[0]};. $policy',
    " if($expectedNodeRuntimeVersion -cne $case[1] -or $expectedNodeEngine -cne $case[2] -or $expectedNodeLicensePath -cne ('THIRD-PARTY-NOTICES/Node.js-'+$case[1]+'-LICENSE.txt') -or $expectedNodeLicenseSha256 -cne $case[3]){throw 'PRODUCTION_PACKAGE_POLICY_SELECTION_FAILED'}",
    ' $v=[version]$case[1];$runtimeVersionInfo=[pscustomobject]@{FileMajorPart=$v.Major;FileMinorPart=$v.Minor;FileBuildPart=$v.Build;FilePrivatePart=0};. $peGuard',
    " foreach($field in @('FileMajorPart','FileMinorPart','FileBuildPart')){$runtimeVersionInfo.$field++;$rejected=$false;try{. $peGuard}catch{if($_.Exception.Message -notlike 'Private Node runtime metadata validation failed.*'){throw};$rejected=$true};$runtimeVersionInfo.$field--;if(-not$rejected){throw ('PE_MISMATCH_NOT_REJECTED '+$field)}}",
    '}',
    "$runtimeVersionInfo=[Diagnostics.FileVersionInfo]::GetVersionInfo('" + process.execPath.replaceAll("'", "''") + "')",
    '$accepted=$true;try{. $peGuard}catch{if($_.Exception.Message -notlike "Private Node runtime metadata validation failed.*"){throw};$accepted=$false}',
    "if($accepted -ne ('" + process.versions.node + "' -ceq $expectedNodeRuntimeVersion)){throw 'REAL_NODE_PE_ADMISSION_MISMATCH'}",
    "'PASS_REAL_PRODUCTION_PACKAGE_POLICY_5_CASES_AND_PE_GUARD'"
  ].join('\n');
  const executable = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const result = execFileSync(executable, ['-NoLogo', '-NoProfile', '-NonInteractive', '-EncodedCommand', Buffer.from(script, 'utf16le').toString('base64')], {
    encoding: 'utf8', timeout: 20000, maxBuffer: 64 * 1024, windowsHide: true
  });
  assert.match(result, /PASS_REAL_PRODUCTION_PACKAGE_POLICY_5_CASES_AND_PE_GUARD/);
});
