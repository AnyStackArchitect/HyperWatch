# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$Module,[Parameter(Mandatory)][string]$Fixture)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path (Split-Path -Parent $Module) 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Initialize-HyperWatchStateFileLinks
if(-not ('HyperWatch.StateFileLinks' -as [type])){throw 'Protected-state query type missing'}
Import-Module $Module -ErrorAction Stop
if($null -ne (Enter-HyperWatchChildLaunch)){throw 'Unexpected preloaded launch gate'}
Initialize-HyperWatchChildLaunch
$lease=Enter-HyperWatchChildLaunch
if($null -eq $lease -or $lease.GetType().FullName -cne 'HyperWatch.GatewayOwner.GatewayChildLaunch'){throw 'Actual typed gate was not loaded'}
try{$nested=Enter-HyperWatchChildLaunch;try{if($null -eq $nested){throw 'Nested gate missing'}}finally{$nested.Dispose()}}finally{$lease.Dispose()}
$values=@('', 'plain', 'has spaces', 'a"b', 'ends\', 'spaces end\', '\"', 'C:\Program Files\HyperWatch\', '"C:\Program Files\HyperWatch\ServiceHost.exe" probe', 'Unicode ☃ é')
$psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$Fixture
$psi.Arguments='--quote '+(@($values | ForEach-Object {ConvertTo-HyperWatchNativeArgument $_}) -join ' ')
$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
$process=[Diagnostics.Process]::new();$process.StartInfo=$psi
try{
    if(-not $process.Start()){throw 'Synthetic argv fixture did not start'}
    $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
    if(-not $process.WaitForExit(5000) -or -not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout,$stderr),5000)){throw 'Synthetic argv fixture timed out'}
    if($process.ExitCode -ne 0 -or $stderr.Result){throw 'Synthetic argv fixture failed'}
    $lines=([string]$stdout.Result) -split '\r?\n'
    if([int]$lines[0] -ne $values.Count){throw 'Quoted argument count changed'}
    for($i=0;$i -lt $values.Count;$i++){
        $actual=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($lines[$i+1]))
        if($actual -cne $values[$i]){throw "Quoted argument changed at $i"}
    }
}finally{$process.Dispose()}
# The exact query type is already loaded; repeated initialization must not compile.
function Add-Type {throw 'Unexpected late dynamic compilation'}
Initialize-HyperWatchStateFileLinks
foreach($bad in @("line`nbreak","null`0byte","line`rbreak")){
    $rejected=$false;try{$null=ConvertTo-HyperWatchNativeArgument $bad}catch{$rejected=$true}
    if(-not $rejected){throw 'Control character accepted'}
}
[ordered]@{verdict='PASS_OFFLINE_CHILD_LAUNCH_MODULE_ONLY';argvCases=$values.Count;actualTypedGate=$true;nativeOwnerOpened=$false;scmInvoked=$false;platformChanged=$false}|ConvertTo-Json -Compress
