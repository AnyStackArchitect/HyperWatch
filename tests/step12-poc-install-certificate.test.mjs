// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const read = path => readFile(path, 'utf8');
const [wizard, assessment, prereq, lifecycle, generator, builder] = await Promise.all([
  'installer/HyperWatch.Setup.cs',
  'scripts/Test-HyperWatchSetupPrerequisites.ps1',
  'scripts/HyperWatch.SetupPrerequisites.psm1',
  'scripts/Setup-HyperWatch.ps1',
  'scripts/New-HyperWatchLocalCertificate.ps1',
  'scripts/Build-HyperWatchPackage.ps1'
].map(read));

test('fresh install System Check elevates every blocking prerequisite and its remediation', () => {
  assert.match(wizard, /typedChecks\.Where\(check => Text\(check, "state"\) == "blocking"\)/);
  assert.match(wizard, /summary\.AppendLine\("- " \+ Text\(check, "name"\) \+ ": " \+ Text\(check, "current"\)\)/);
  assert.match(wizard, /summary\.AppendLine\("  Fix: " \+ fix\)/);
  assert.match(wizard, /systemChecks\.Controls\.Add\(CheckSummary\(summary\.ToString\(\)/);
  assert.match(wizard, /typedChecks\.OrderBy\(check => Text\(check, "state"\) == "blocking" \? 0/);
  assert.match(wizard, /TextRenderer\.MeasureText\(summary\.Text, summary\.Font/);
  assert.doesNotMatch(wizard, /Blocking prerequisites remain\. Correct them and run Recheck/);
});

test('certificate generation is an explicit elevated user operation against verified package content', () => {
  assert.match(wizard, /createLocalCertificate\.Click \+= async delegate \{ await CreateLocalCertificateAsync\(\); \}/);
  assert.match(wizard, /if \(busy \|\| SelectedAction\(\) != "Install"\) return/);
  assert.match(wizard, /MessageBox\.Show\(this,[\s\S]*"Create new local cert", MessageBoxButtons\.OKCancel/);
  assert.match(wizard, /CreateVerifiedPackageSnapshot\(SourceRoot\(\)\)/);
  assert.match(wizard, /Path\.Combine\(snapshot,"scripts","New-HyperWatchLocalCertificate\.ps1"\)/);
  assert.match(wizard, /DeleteProtectedPackageSnapshot\(snapshot\)/);
  const createMethod = wizard.split("private async Task CreateLocalCertificateAsync()")[1].split("private void LoadCertificates()")[0];
  assert.doesNotMatch(createMethod, /await Task\.Run\(delegate \{ DeleteProtectedPackageSnapshot\(snapshot\)/);
  assert.match(wizard, /allowUntrustedSelfSigned\.Checked = true/);
  assert.match(builder, /'scripts\/New-HyperWatchLocalCertificate\.ps1'/);
});

test('local certificate helper creates a one-year non-exportable leaf, never a trust anchor', () => {
  assert.match(generator, /New-SelfSignedCertificate -DnsName \$hostnameValue/);
  assert.match(generator, /-CertStoreLocation 'Cert:\\LocalMachine\\My'/);
  assert.match(generator, /-Type SSLServerAuthentication/);
  assert.match(generator, /-KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256/);
  assert.match(generator, /-KeyExportPolicy NonExportable/);
  assert.match(generator, /AddYears\(1\)/);
  assert.match(generator, /'1\.3\.6\.1\.5\.5\.7\.3\.1'/);
  assert.match(generator, /\[string\]\$_\.ObjectId\}/);
  assert.doesNotMatch(generator, /\$_\.ObjectId\.Value/);
  assert.match(wizard, /SecondaryButton\("Create new local cert"\)/);
  assert.doesNotMatch(wizard, /Create local POC certificate|POC-only self-signed|180-day/);
  assert.match(generator, /WindowsBuiltInRole\]::Administrator/);
  assert.doesNotMatch(generator, /-CertStoreLocation 'Cert:\\LocalMachine\\Root'/);
  assert.doesNotMatch(generator, /Import-Certificate|Import-PfxCertificate|New-Item.*\\Root/);
  assert.match(generator, /Remove-Item -LiteralPath.*\$created\.Thumbprint/);
});

test('self-signed exception is explicit and bounded to trust-chain issuer failures', () => {
  assert.match(assessment, /-AllowUntrustedSelfSignedCertificate:\$AllowUntrustedSelfSignedCertificate/);
  assert.match(prereq, /if\(\$Action -eq 'Install' -and \$AllowUntrustedSelfSignedCertificate\)/);
  assert.match(prereq, /\$cert\.Subject\.Equals\(\$cert\.Issuer/);
  assert.match(prereq, /X509ChainStatusFlags\]::UntrustedRoot/);
  assert.match(prereq, /X509ChainStatusFlags\]::PartialChain/);
  assert.match(prereq, /\$onlyUnknownIssuer/);
  assert.match(prereq, /'https-certificate' 'HTTPS certificate' external-review/);
  assert.match(prereq, /\[string\]\$_\.ObjectId\}/);
  assert.doesNotMatch(prereq, /\$_\.ObjectId\.Value/);
  assert.match(prereq, /'HTTPS certificate' external-review 'Local self-signed certificate is not chain-trusted'/);
  assert.match(prereq, /'https-certificate' 'HTTPS certificate' blocking 'Local certificate chain is not trusted\/usable'/);
  assert.match(prereq, /Test-HyperWatchSetupCertificateHostname -Certificate \$cert -HostName \$HostName/);
});

test('clean install persists opt-in by exact thumbprint; Repair/Modify cannot enroll a new one', () => {
  assert.match(lifecycle, /if\(\$Action -ne 'Install'\)\{throw 'New untrusted self-signed certificate opt-in/);
  assert.match(lifecycle, /'allowUntrustedSelfSignedCertificate' \$true/);
  assert.match(lifecycle, /'localSelfSignedThumbprint' \$CertificateThumbprint/);
  assert.match(prereq, /\$Action -in @\('Modify','Repair'\)/);
  assert.match(prereq, /\$ownedState\.iis\.localSelfSignedThumbprint/);
  assert.match(prereq, /Equals\(\$normalizedThumb,\[StringComparison\]::OrdinalIgnoreCase\)/);
  assert.match(wizard, /allowUntrustedSelfSigned\.Enabled = false/);
  assert.match(wizard, /if \(allowUntrustedSelfSigned\.Checked && actualAction == "Install"\)/);
});

test('System Check returns a native array without PowerShell 5.1 generic-list conversion failure', () => {
  assert.match(prereq, /checks=\$checks\.ToArray\(\)/);
  assert.doesNotMatch(prereq, /checks=@\(\$checks\)/);
});

test('blank HTTPS certificate passes argument binding so the operator gets a blocking row rather than an exception', () => {
  assert.match(prereq, /\[string\]\$CertificateThumbprint='',/);
  assert.doesNotMatch(prereq, /\[Parameter\(Mandatory=\$true\)\]\[string\]\$CertificateThumbprint,/);
  assert.match(prereq, /'https-certificate' 'HTTPS certificate' blocking 'No valid certificate selected'/);
});

test('self-signed trust waiver cannot be applied to a CA-issued certificate', () => {
  assert.match(prereq, /'Self-signed certificate mode is selected, but the certificate is not self-signed'/);
  assert.match(lifecycle, /'Local self-signed evaluation opt-in requires a self-signed certificate, not a CA-issued certificate.'/);
});
