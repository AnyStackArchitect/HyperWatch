// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const moduleText=await readFile('scripts/HyperWatch.Config.psm1','utf8');
const consumers=[
  'scripts/Backup-HyperWatch.ps1',
  'scripts/Install-HyperWatch.ps1',
  'scripts/Install-HyperWatchTask.ps1',
  'scripts/Restore-HyperWatchBackup.ps1',
  'scripts/Start-HyperWatch.ps1',
  'scripts/Test-HyperWatchInstallation.ps1'
];

test('PowerShell lifecycle config loading is literal-only',async()=>{
  assert.match(moduleText,/function Import-HyperWatchLiteralEnvConfig/);
  assert.match(moduleText,/not a safe literal environment assignment/);
  assert.match(moduleText,/contains duplicate active assignment/);
  assert.match(moduleText,/unsupported environment variable/);
  assert.match(moduleText,/Parse and validate the entire file before mutating process state/);
  assert.match(moduleText,/Host config is authoritative for runtime settings/);
  assert.match(moduleText,/Test-HyperWatchProcessControlVariable/);
  assert.doesNotMatch(moduleText,/Test-HyperWatchProcessControlVariable[\s\S]{0,700}HYPERWATCH_IDENTITY_PIPE_NAME/);
  for(const externalSecret of ['HYPERWATCH_SECRET_KEY','HYPERWATCH_BREAKGLASS_ENABLED','HYPERWATCH_BREAKGLASS_USER','HYPERWATCH_BREAKGLASS_PASSWORD','HYPERWATCH_GUACAMOLE_JSON_SECRET']){
    assert.match(moduleText,new RegExp(externalSecret));
  }

  assert.match(moduleText,/\$name -eq 'PORT' -or \$name -match '\^HYPERWATCH_'/);
  assert.match(moduleText,/SetEnvironmentVariable\(\$name,\$null,\[EnvironmentVariableTarget\]::Process\)/);
  assert.match(moduleText,/SetEnvironmentVariable\(\[string\]\$entry\.Key,\[string\]\$entry\.Value,\[EnvironmentVariableTarget\]::Process\)/);
  assert.match(moduleText,/if\(\$null -eq \$prior\)\{\$null\}else\{\[string\]\$prior\}/);

  for(const path of consumers){
    const text=await readFile(path,'utf8');
    assert.match(text,/Import-HyperWatchLiteralEnvConfig -Path/,`${path} must use the literal-only config loader`);
    assert.doesNotMatch(
      text,
      /^\s*\.\s+\$(?:Config|ConfigPath|existingConfig)\s*$/m,
      `${path} must not dot-source executable configuration`
    );
  }
});
