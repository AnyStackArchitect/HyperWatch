// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
const root=path.resolve('.');
test('owned IIS origin canonicalization rejects ambiguous origins and preserves protected literal configuration',{skip:process.platform!=='win32'},()=>{
  const shell=path.join(process.env.SystemRoot||'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe');
  const result=spawnSync(shell,['-NoLogo','-NoProfile','-NonInteractive','-File',path.join(root,'tests','publication-origin-offline.ps1'),'-Root',root],{encoding:'utf8',timeout:30000});
  assert.equal(result.error,undefined);assert.equal(result.status,0,result.stdout+'\n'+result.stderr);
  assert.match(result.stdout,/PASS_PURE_ORIGIN_AND_LITERAL_CONFIG_ONLY/);
});
test('clean install and same-version repair receive the owned IIS hostname origin while Core still refuses request-derived origins',()=>{
  const setup=fs.readFileSync('scripts/Setup-HyperWatch.ps1','utf8'),install=fs.readFileSync('scripts/Install-HyperWatch.ps1','utf8');
  assert.equal((setup.match(/'-PublicOrigin',\(New-HyperWatchPublicationOrigin -HostName \$HostName\)/g)||[]).length,2);
  assert.match(install,/Assert-HyperWatchExecutionAcl[^\n]+ConfigPath[\s\S]*?if\(\$PublicOrigin\)[\s\S]*?WriteAllBytes\(\$ConfigPath/);
  const owner=fs.readFileSync('src/gateway-core-owner.mjs','utf8');assert.match(owner,/origin\.origin!==approvedOrigin/);assert.doesNotMatch(owner,/x-forwarded-host|headers\.host/);
});

test('packaging includes the imported publication module and repair restores captured bytes before restarting',()=>{
  const build=fs.readFileSync('scripts/Build-HyperWatchPackage.ps1','utf8');
  const verify=fs.readFileSync('scripts/Test-HyperWatchPackage.ps1','utf8');
  assert.match(build,/\$allowedFiles\s*=\s*@\([\s\S]*?'scripts\/HyperWatch\.Publication\.psm1'/);
  assert.match(verify,/manifest\.packageVersion -ge \[version\]'1\.3\.6'[\s\S]*?\$requiredFiles \+= @\('scripts\/HyperWatch\.Publication\.psm1'/);
  const install=fs.readFileSync('scripts/Install-HyperWatch.ps1','utf8');
  const capture=install.indexOf('$publicationConfigOriginalBytes=$originalPublicationBytes');
  assert.ok(capture>=0 && capture<install.indexOf('[IO.File]::WriteAllBytes($ConfigPath,$updatedPublicationBytes)'));
  const restore=install.indexOf('Restore-HyperWatchPublicationConfigBytes -Path $existingConfig');
  assert.ok(restore>=0);
  const rollback=install.slice(restore);
  assert.match(rollback,/-ProveOffline \{Assert-HyperWatchOffline -Lease \$offlineLease\}/);
  assert.match(rollback,/-ProveConfig \{Assert-HyperWatchExecutionAcl -Path \$existingConfig/);
  assert.ok(rollback.indexOf('Exit-HyperWatchOffline')>0);
});
