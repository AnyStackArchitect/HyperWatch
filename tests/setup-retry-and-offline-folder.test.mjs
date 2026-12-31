// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read=path=>readFileSync(new URL(`../${path}`,import.meta.url),'utf8');
const setup=read('installer/HyperWatch.Setup.cs');

test('a failed Install with proven rollback offers Try again with the same choices',()=>{
  assert.match(setup,/retryAvailable = actualAction == "Install" && rollbackState == "proven";/);
  assert.match(setup,/backButton\.Text = retryAvailable \? "Try again" : "Back";\s+backButton\.Enabled = retryAvailable && !busy;/);
  assert.match(setup,/if \(CurrentPageKind\(\) == PageKind\.Complete && retryAvailable\) await RetryAfterProvenRollbackAsync\(\);\s+else Navigate\(-1\);/);
  const retry=setup.slice(setup.indexOf('private async Task RetryAfterProvenRollbackAsync()'));
  const body=retry.slice(0,retry.indexOf('private void OpenHyperWatch()'));
  // Lifecycle state and certificates are read again, because rollback removed what the run created.
  assert.match(body,/retryAvailable = false;[\s\S]*await DiscoverActionsAsync\(\);[\s\S]*LoadCertificates\(\);[\s\S]*activePosition = 0;/);
  assert.match(body,/if \(SelectedAction\(\) == "Install"\)[\s\S]*profile\.SelectedIndex = keptProfile;[\s\S]*gatewayMode\.SelectedIndex = keptGateway;/);
});

test('a prerequisite folder with no MSI is caught before Setup starts',()=>{
  assert.match(setup,/Directory\.EnumerateFiles\(offlinePrerequisiteDirectory, "\*\.msi", SearchOption\.TopDirectoryOnly\)\.Any\(\)/);
  assert.match(setup,/MessageBoxButtons\.RetryCancel/);
});

test('every missing offline Microsoft file is named in one error',()=>{
  const prepare=read('scripts/Prepare-HyperWatchPrerequisites.ps1');
  assert.match(prepare,/if\(\$missing\.Count\)\{throw \('ADMINISTRATOR_OFFLINE_INPUT_MISSING: '\+\(\$missing -join ', '\)\)\}/);
  assert.match(prepare,/if\(\$registry\[\$spec\.fileName\]\)\{continue\}/);
});
