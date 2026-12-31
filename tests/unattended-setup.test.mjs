// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
test('unattended JSON plans preserve profiles and refuse script injection, test modes, upgrades and coerced flags',{skip:process.platform!=='win32'},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File','tests/unattended-setup-policy.ps1'],{encoding:'utf8'});
  assert.equal(result.status,0,result.stdout+result.stderr);
  assert.ok(JSON.parse(result.stdout.trim()).cases>=25);
});
test('Setup verifies package trust then exercises the HostHelper loader before any lifecycle command',()=>{
  const source=readFileSync('installer/HyperWatch.Setup.cs','utf8');
  const verify=source.slice(source.indexOf('private static void VerifyTrustedPackageSnapshot('),source.indexOf('private static string CreateVerifiedPackageSnapshot('));
  const trust=verify.indexOf('& $env:HYPERWATCH_TRUST_SCRIPT -PackagePath');
  const load=verify.indexOf('Initialize-HyperWatchChildLaunch;');
  const requests=verify.indexOf('Initialize-HyperWatchGatewayRequests');
  assert.ok(trust>=0 && trust<load && load<requests && requests<verify.indexOf('exit 0'));
  assert.match(verify,/catch \{exit 41\}[\s\S]*process\.ExitCode == 41\) throw new HostHelperLoadException/);
  assert.doesNotMatch(verify,/Unblock-File|Remove-Item|Zone\.Identifier|LoadFromRemoteSources/i);
  const unattended=source.slice(source.indexOf('internal static int RunUnattended('),source.indexOf('private static string UnattendedFailureJson('));
  assert.match(unattended,/catch \(HostHelperLoadException ex\)[\s\S]*result = "BLOCKED", phase = "HostHelperLoad"[\s\S]*installationChangesStarted = false[\s\S]*return 1;/);
  assert.match(source,/stateBanner\.Text = ex is HostHelperLoadException \? ex\.Message/);
});

test('Setup bounds and admits package files before protected staging',()=>{
  const source=readFileSync('installer/HyperWatch.Setup.cs','utf8');
  const builder=readFileSync('scripts/Build-HyperWatchPackage.ps1','utf8');
  const inspect=source.slice(source.indexOf('private static PackageSourceInventory InspectPackageSource('),source.indexOf('private static void AssertPackageStagingCapacity('));
  const copy=source.slice(source.indexOf('private static void CopyPackageFileBounded('),source.indexOf('private sealed class HostHelperLoadException'));
  const snapshot=source.slice(source.indexOf('private static string CreateVerifiedPackageSnapshot('),source.indexOf('private static void DeleteProtectedPackageSnapshot('));

  assert.match(builder,/bytes=\[int64\]\$item\.Length/);
  assert.match(builder,/__PACKAGE_FILE_INVENTORY_BASE64__[\s\S]*?bootstrapInventoryBase64/);
  assert.match(source,/PackageMaximumFiles = 65536[\s\S]*PackageMaximumFileBytes = 8589934592L[\s\S]*PackageMaximumStagingBytes = 34359738368L/);
  assert.match(source,/PackageStagingReserveBytes = 536870912L/);
  // Packages extracted under C:\ inherit Authenticated Users Modify; the bounds
  // below, not folder ownership, keep Setup from filling the system volume.
  assert.doesNotMatch(source,/AssertPackageSourceCustody|grants lower-trust write access/);
  assert.match(inspect,/Directory\.EnumerateFileSystemEntries[\s\S]*observedEntries > expectedFiles\.Count \+ expectedDirectories\.Count/);
  assert.match(inspect,/unexpected directory[\s\S]*unexpected file[\s\S]*length != expected\.ExactBytes/);
  assert.match(copy,/FileShare\.Read[\s\S]*sourceBytes > expected\.MaximumBytes[\s\S]*FileMode\.CreateNew[\s\S]*input\.ReadByte\(\) != -1/);
  assert.doesNotMatch(copy,/File\.Copy|GetFileSystemEntries/);
  const inspectAt=snapshot.indexOf('InspectPackageSource(source)');
  const capacityAt=snapshot.indexOf('AssertPackageStagingCapacity(programData, inventory.MaximumStagingBytes)');
  const stageAt=snapshot.indexOf('Directory.CreateDirectory(stage, ProtectedPackageDirectorySecurity())');
  const copyAt=snapshot.indexOf('CopyPackageInventory(inventory, stage)');
  const verifyAt=snapshot.indexOf('VerifyTrustedPackageSnapshot(stage)');
  assert.ok(inspectAt>=0 && inspectAt<capacityAt && capacityAt<stageAt && stageAt<copyAt && copyAt<verifyAt);
  assert.match(source,/drive\.AvailableFreeSpace < required/);
});

test('nested virtualization is an external review for local WSL on Hyper-V only',()=>{
  const source=readFileSync('scripts/HyperWatch.SetupPrerequisites.psm1','utf8');
  const check=source.slice(source.indexOf("if(($GatewayMode -ceq 'LocalManagedWsl' -or $preservesManaged)"),source.indexOf('$wsl=Get-HyperWatchWslPrerequisiteState'));
  assert.match(check,/Action -ne 'Uninstall'[\s\S]*Virtual Machine\\Guest\\Parameters[\s\S]*'wsl-hyperv'[\s\S]*external-review/);
  assert.doesNotMatch(check,/Set-VMProcessor|Set-VMHost/);
});

test('production EXE unattended path uses the same verified snapshot and bounded fixed lifecycle process',()=>{
  const source=readFileSync('installer/HyperWatch.Setup.cs','utf8');
  const body=source.slice(source.indexOf('internal static int RunUnattended'),source.indexOf('private static string QuoteArgument'));
  assert.match(source,/args.Length == 2 && args\[0\] == "--unattended"/);
  const main=source.slice(source.indexOf('private static int Main(string[] args)'));
  const verify=main.indexOf('return SetupForm.VerifyPackagedSource()');
  const platform=main.indexOf('if (!IsSupportedSetupPlatform())');
  assert.ok(verify >= 0 && verify < platform && platform < main.indexOf('return SetupForm.RunUnattended(args[1])'));
  assert.ok(platform >= 0 && platform < main.indexOf('Application.Run(new SetupForm())'));
  assert.match(main,/phase = "Platform"[\s\S]*?installationChangesStarted = false/);
  assert.match(body,/CreateVerifiedPackageSnapshot/);
  assert.match(body,/RunPowerShellAsync\(args, snapshot\)/);
  assert.match(body,/Invoke-HyperWatchUnattended\.ps1/);
  assert.match(body,/DeleteProtectedPackageSnapshot/);
  assert.doesNotMatch(body,/new SetupForm|Application\.Run/);
  const script=readFileSync('scripts/Invoke-HyperWatchUnattended.ps1','utf8');
  assert.match(script,/Assert-HyperWatchStateObject \$PlanPath/);
  assert.match(script,/FileShare\]::None/);
  assert.match(script,/New-HyperWatchLocalCertificate\.ps1/);
  assert.match(script,/Setup-HyperWatch\.ps1'\) @parameters/);
  assert.doesNotMatch(script,/Invoke-Expression|ScriptBlock\]::Create|Remove-Item|Set-ItemProperty/);
});

test('Setup refuses a management server with a Hyper-V, clustering or domain controller role, but still uninstalls',{skip:process.platform!=='win32'},()=>{
  const script=`
$ErrorActionPreference='Stop'
$installed=@()
function Import-Module {}
function Get-WindowsFeature {[CmdletBinding()]param([string[]]$Name) foreach($n in $Name){[pscustomobject]@{Name=$n;Installed=$n -in $script:installed}}}
$source=[IO.File]::ReadAllText((Join-Path $PWD 'scripts\\HyperWatch.SetupPrerequisites.psm1'))
$tree=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$null,[ref]$null)
foreach($name in 'Get-HyperWatchRefusedServerRoles','Assert-HyperWatchDedicatedServer'){
  $function=$tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
  Invoke-Expression $function.Extent.Text
}
foreach($role in 'none','Hyper-V','Failover-Clustering','AD-Domain-Services'){
  $script:installed=@($role);$refused=''
  try{Assert-HyperWatchDedicatedServer}catch{$refused=[string]$_.Exception.Data['HyperWatchRefusedServerRoles']}
  if($role -eq 'none'){if($refused){throw "Refused a dedicated server: $refused"}}
  elseif($refused -cne $role){throw "Did not refuse $role : $refused"}
}
'ok'`;
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8'});
  assert.equal(result.status,0,result.stdout+result.stderr);
  assert.match(result.stdout,/ok/);
  const setup=readFileSync('scripts/Setup-HyperWatch.ps1','utf8').replaceAll('\r\n','\n');
  const guard=setup.search(/\nif\(\$Action -ne 'Uninstall' [^\n]+\{\n[^\n]+\n    Assert-HyperWatchDedicatedServer\n/);
  assert.ok(guard>0);
  for(const change of ['=@(Restore-HyperWatchMissingFiles','Initialize-HyperWatchStateDirectory $SetupStateRoot','Start-Transcript'])
    assert.ok(guard<setup.indexOf(change),change);
  // The wizard creates its certificate before System Check runs.
  const certificate=readFileSync('scripts/New-HyperWatchLocalCertificate.ps1','utf8');
  const check=certificate.indexOf('\nAssert-HyperWatchDedicatedServer');
  assert.ok(check>0 && check<certificate.indexOf('Initialize-HyperWatchStateDirectory $SetupStateRoot'));
});
