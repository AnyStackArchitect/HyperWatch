// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read=path=>readFileSync(new URL(`../${path}`,import.meta.url),'utf8');

// An unattended Install over existing data used to end in the generic
// "Setup could not continue" result, with the reason in neither the JSON nor a log.
test('every clean-install refusal is tagged for the unattended result',()=>{
  const setup=read('scripts/Setup-HyperWatch.ps1');
  const shared=read('scripts/HyperWatch.SetupPrerequisites.psm1');
  const sources=setup+shared;
  assert.match(setup,/Assert-HyperWatchCleanInstallRoots @\(\$InstallPath,\$DataPath\)/);
  assert.match(setup,/if\(\$Action -eq 'Install'\)\{\s*Import-Module [^\n]*HyperWatch\.SetupPrerequisites\.psm1[^\n]*\n\s*Assert-HyperWatchCleanSetupState \$SetupStateRoot/);
  const refusals=sources.match(/\[InvalidOperationException\]::new\((?:'|")CLEAN_INSTALL_REFUSED:/g)||[];
  const tags=sources.match(/\$refusal\.Data\['HyperWatchCleanInstallRefused'\]=\$true\s+throw \$refusal/g)||[];
  assert.equal(refusals.length,3);
  assert.equal(tags.length,3);
  assert.doesNotMatch(sources,/throw \((?:'|")CLEAN_INSTALL_REFUSED/);
});

test('the unattended runner reports the refusal as BLOCKED before any change',()=>{
  const runner=read('scripts/Invoke-HyperWatchUnattended.ps1');
  const branch=runner.slice(runner.indexOf("HyperWatchCleanInstallRefused"));
  assert.match(branch,/result='BLOCKED';phase='CleanInstall'/);
  assert.match(branch,/installationChangesStarted=\$false/);
  assert.match(branch,/\[Console\]::Error\.WriteLine\(\$_\.Exception\.Message\)/);
  const check=runner.indexOf('Assert-HyperWatchCleanInstallRoots @(');
  const records=runner.indexOf('Assert-HyperWatchCleanSetupState $stateRoot');
  for(const position of [check,records])assert.ok(position>0&&position<runner.indexOf('New-HyperWatchLocalCertificate.ps1'),'a refused Install must not leave a certificate');
  assert.ok(runner.indexOf("HyperWatchCleanInstallRefused")<runner.indexOf("$blocked=$null"),'refusal must be handled before the generic failure');
});
