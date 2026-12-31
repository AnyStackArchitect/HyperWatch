// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const session=await readFile('collector/HyperWatch.StandaloneSession.psm1','utf8');
const snapshot=await readFile('collector/Get-HyperWatchStandaloneSnapshot.ps1','utf8');
const remote=await readFile('collector/Get-HyperWatchStandaloneSnapshot.Remote.ps1','utf8');
const diag=await readFile('collector/Test-HyperWatchStandaloneAccess.ps1','utf8');
const collector=await readFile('src/collector.mjs','utf8');

test('standalone collection uses one authenticated PSSession and package-owned remote scripts',()=>{
  assert.match(snapshot,/Open-HyperWatchStandaloneSession/);
  assert.match(snapshot,/Invoke-Command -Session \$opened\.Session -FilePath/);
  assert.match(diag,/Invoke-Command -Session \$opened\.Session -FilePath/);
  assert.doesNotMatch(remote,/-ComputerName/);
  assert.doesNotMatch(remote,/New-CimSession/);
});

test('stored WinRM credentials require HTTPS while integrated Kerberos retains HTTP fallback',()=>{
  const httpsAttempt=session.indexOf('New-PSSession @base -UseSSL');
  const storedRefusal=session.indexOf('if($Credential){',httpsAttempt);
  const integratedHttpAttempt=session.indexOf('New-PSSession @base',httpsAttempt+1);
  assert.ok(httpsAttempt>=0 && storedRefusal>httpsAttempt && integratedHttpAttempt>storedRefusal);
  assert.match(session,/Stored-credential WinRM requires HTTPS; HTTP fallback is disabled/);
  assert.match(session,/\$authentication=if\(\$Credential\)\{'Negotiate'\}else\{'Kerberos'\}/);
  assert.match(session,/Authentication=\$authentication/);
  assert.match(session,/Transport='http';TrustedHostsUsed=\$false/);
  assert.doesNotMatch(session,/HTTP fallback is refused because TrustedHosts/);
  assert.doesNotMatch(session,/NegotiateWithImplicitCredential|SkipCACheck|SkipCNCheck|AllowUnencrypted/);
  assert.doesNotMatch(session,/Set-Item.*TrustedHosts|TrustedHosts.*\*/);
  assert.doesNotMatch(session,/CredSSP/i);
});

test('workgroup hosts are no longer rejected for not being domain joined',()=>{
  assert.doesNotMatch(remote,/outside the supported Step 2 security boundary|PartOfDomain.*throw/s);
  assert.match(remote,/partOfDomain=\[bool\]\$cs\.PartOfDomain/);
});

test('stored password crosses into PowerShell only over stdin, never argv or env',()=>{
  assert.match(collector,/child\.stdin\.end\(payload\)/);
  assert.match(snapshot,/CredentialFromStdin/);
  assert.doesNotMatch(collector,/password.*fullArgs|HYPERWATCH_.*PASSWORD/i);
});
