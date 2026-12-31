# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$Temporary)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent;$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Install-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Production installer parse failed'}
$loops=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.ForEachStatementAst] -and $n.Variable.VariablePath.UserPath -ceq 'dir'},$true))
function Select-Loop([string]$marker){$matches=@($loops|Where-Object {$_.Extent.Text.Contains($marker)});if($matches.Count -ne 1){throw 'Production copy loop ambiguous'};[scriptblock]::Create($matches[0].Extent.Text)}
$snapshot=Select-Loop 'Copy-Item $source -Destination $repairRollback'
$stage=Select-Loop 'Copy-Item $source -Destination $InstallPath'
$restore=Select-Loop 'Copy-Item $old -Destination $InstallPath'
$SourcePath=Join-Path $Temporary 'source';$InstallPath=Join-Path $Temporary 'installed';$repairRollback=Join-Path $Temporary 'rollback'
foreach($p in @($SourcePath,$InstallPath,$repairRollback)){if(-not [IO.Path]::GetFullPath($p).StartsWith([IO.Path]::GetFullPath($Temporary)+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Disposable copy boundary failed'};New-Item -Path (Join-Path $p 'gateway-bundle') -ItemType Directory -Force|Out-Null}
$members=@('MANAGED-GATEWAY-BUNDLE.json','gateway-rootfs.tar','gateway-supervisor.py','gateway-client.json')
foreach($name in $members){[IO.File]::WriteAllText((Join-Path $SourcePath ('gateway-bundle/'+$name)),'new:'+ $name);[IO.File]::WriteAllText((Join-Path $InstallPath ('gateway-bundle/'+$name)),'old:'+ $name)}
[IO.File]::WriteAllText((Join-Path $InstallPath 'gateway-bundle/old-only.bin'),'must be replaced')
$env:HYPERWATCH_TEST_FAIL_REPAIR_DURING_SNAPSHOT=$null
& $snapshot
foreach($name in $members){if(-not(Test-Path (Join-Path $repairRollback ('gateway-bundle/'+$name)))){throw 'Repair snapshot omitted gateway payload'}}
& $stage
foreach($name in $members){if([IO.File]::ReadAllText((Join-Path $InstallPath ('gateway-bundle/'+$name))) -cne ('new:'+$name)){throw 'Installed gateway payload differs from package'}}
if(Test-Path (Join-Path $InstallPath 'gateway-bundle/old-only.bin')){throw 'Staging merged stale gateway bytes'}
& $restore
foreach($name in $members){if([IO.File]::ReadAllText((Join-Path $InstallPath ('gateway-bundle/'+$name))) -cne ('old:'+$name)){throw 'Repair rollback omitted original gateway payload'}}
if([IO.File]::ReadAllText((Join-Path $InstallPath 'gateway-bundle/old-only.bin')) -cne 'must be replaced'){throw 'Rollback lost original package bytes'}
@{verdict='PASS_ACTUAL_INSTALLER_COPY_LOOPS_ONLY';actualNativeInstallPerformed=$false;aclQualificationClaimed=$false;wslInvoked=$false}|ConvertTo-Json -Compress
