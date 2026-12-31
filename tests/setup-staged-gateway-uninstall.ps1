# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the shipped removal of a copied gateway package on files of this test.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
Add-Type -TypeDefinition 'namespace HyperWatch.Lifecycle { public class NativeLease { public sealed class SetupLease { public int Captured, Open; public void CaptureRuntime() { Captured++; } public System.IDisposable EnterMutation() { if (Captured != 1) throw new System.InvalidOperationException("no runtime"); Open++; return new Hold(this); } private sealed class Hold : System.IDisposable { private readonly SetupLease owner; internal Hold(SetupLease value) { owner = value; } public void Dispose() { owner.Open--; } } } } }'
$module=Import-Module (Join-Path $root 'scripts\HyperWatch.GatewaySelection.psm1') -PassThru -Force
$temp=Join-Path ([IO.Path]::GetTempPath()) ('hw-staged-gateway-'+[guid]::NewGuid().ToString('N'))
$inbox=Join-Path $temp 'gateway-inbox';$digest='c'*64;$target=Join-Path $inbox $digest
$config=Join-Path $temp 'app\config\hyperwatch.env.ps1'
$world=@{Inbox=$inbox;Other=$false;AppearsLater=$false;States=@('Stopped','Stopped','Stopped');Untrusted='';Digest=$digest;Reads=0}
$cases=0
function Assert($Value,$Message){if(-not $Value){throw $Message}}
& $module {param($world)
    $script:world=$world
    function script:Import-Module {}
    function script:Get-HyperWatchStagedGatewayInbox {
        $script:world.Reads++
        if($script:world.Other -or ($script:world.AppearsLater -and $script:world.Reads -gt 1)){return}
        if(Test-Path -LiteralPath $script:world.Inbox){$script:world.Inbox}
    }
    function script:Assert-HyperWatchNoGatewayResidue {if(Test-Path -LiteralPath $script:world.Inbox){throw 'residue'}}
    function script:Assert-HyperWatchInstalledExecutionTrust {param($Path)}
    function script:Assert-HyperWatchStateObject {param($Path)if($script:world.Untrusted -and (Split-Path -Leaf $Path) -eq $script:world.Untrusted){throw 'untrusted'}}
    function script:Get-HyperWatchServiceDefinitions {param($InstallPath)0..2}
    function script:Get-HyperWatchOwnedServiceState {param($Definition,$InstallPath)[pscustomobject]@{State=$script:world.States[$Definition]}}
    function script:Get-HyperWatchGatewayPackageSelectionData {param($PackageRoot,$Origin)
        [pscustomobject]@{digest=$script:world.Digest;members=@([pscustomobject]@{path='MANAGED-GATEWAY-BUNDLE.json'},[pscustomobject]@{path='hyperwatch-gateway-rootfs.tar'})}}
} $world
function Reset([string[]]$Files=@('MANAGED-GATEWAY-BUNDLE.json','hyperwatch-gateway-rootfs.tar')){
    if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Recurse -Force}
    $null=New-Item -ItemType Directory -Path $target -Force
    foreach($file in $Files){[IO.File]::WriteAllText((Join-Path $target $file),$file)}
    $world.Other=$false;$world.AppearsLater=$false;$world.States=@('Stopped','Stopped','Stopped');$world.Untrusted='';$world.Digest=$digest;$world.Reads=0
    $script:lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new()
    $null=New-Item -ItemType Directory -Path (Split-Path -Parent $config) -Force
    [IO.File]::WriteAllText($config,"`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'`r`n")
}
function Remove-Staged {Remove-HyperWatchStagedGatewayPackage -Lease $script:lease -InstallPath (Join-Path $temp 'app')}
function Case([string]$Label,[scriptblock]$Body){& $Body;if($script:lease.Open){throw "$Label left the mutation open."};$script:cases++}
function Untouched([int]$Files){Assert (@(Get-ChildItem -LiteralPath $inbox -Recurse -Force -File).Count -eq $Files) 'A refused removal deleted something.'}
function Refused([string]$Code,[int]$Files=2){
    $message='';try{$null=Remove-Staged}catch{$message=$_.Exception.Message}
    Assert ($message -ceq $Code) ("Expected $Code, got '$message'.");Untouched $Files
}
try{
    Case 'The copied package is removed once the runtime is held' {
        Reset;Assert ((Remove-Staged) -eq $true) 'Not removed.'
        Assert (-not (Test-Path -LiteralPath $inbox) -and (Test-Path -LiteralPath $temp) -and $script:lease.Captured -eq 1) 'Wrong result.'
    }
    Case 'An incomplete or empty copy is removed too' {
        Reset @('MANAGED-GATEWAY-BUNDLE.json');Assert ((Remove-Staged) -eq $true) 'Not removed.'
        Reset @();[IO.Directory]::Delete($target);Assert ((Remove-Staged) -eq $true -and -not (Test-Path -LiteralPath $inbox)) 'Not removed.'
    }
    Case 'An installed gateway goes through its normal removal' {
        Reset;$world.Other=$true;Assert ((Remove-Staged) -eq $false -and $script:lease.Captured -eq 0) 'Must not act.';Untouched 2
    }
    Case 'A service that may be installing the gateway is left alone' {
        foreach($state in 'Running','Start Pending'){
            Reset;$world.States=@($state,'Stopped','Stopped');Assert ((Remove-Staged) -eq $false -and $script:lease.Captured -eq 0) 'Must not act.';Untouched 2
        }
    }
    Case 'A running HyperWatch that does not use the copy yet is no obstacle' {
        foreach($text in "`$env:PORT='8787'","`$env:HYPERWATCH_GATEWAY_MODE='CoreOnly'"){
            Reset;$world.States=@('Running','Running','Running');[IO.File]::WriteAllText($config,$text)
            Assert ((Remove-Staged) -eq $true -and -not (Test-Path -LiteralPath $inbox) -and $script:lease.Captured -eq 1) 'Not removed.'
        }
    }
    Case 'A gateway that appears before the runtime is held stops the removal' {Reset;$world.AppearsLater=$true;Refused 'GW_MAINTENANCE_STAGED_PACKAGE_CHANGED'}
    Case 'Anything that is not part of the installed package is kept' {
        Reset @('MANAGED-GATEWAY-BUNDLE.json','notes.txt');Refused 'GW_MAINTENANCE_STAGED_PACKAGE_UNKNOWN'
        Reset;$world.Digest='d'*64;Refused 'GW_MAINTENANCE_STAGED_PACKAGE_UNKNOWN'
        Reset;[IO.File]::WriteAllText((Join-Path $inbox 'loose.txt'),'x');Refused 'GW_MAINTENANCE_STAGED_PACKAGE_UNKNOWN' 3
        Reset;$null=New-Item -ItemType Directory -Path (Join-Path $target 'MANAGED-GATEWAY-BUNDLE.d');Refused 'GW_MAINTENANCE_STAGED_PACKAGE_UNKNOWN'
    }
    Case 'A file others can change is kept' {Reset;$world.Untrusted='hyperwatch-gateway-rootfs.tar';Refused 'untrusted'}
}finally{if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Recurse -Force}}
[Console]::WriteLine((@{verdict='PASS';cases=$cases}|ConvertTo-Json -Compress))
