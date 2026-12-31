# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory=$true)][string]$PackagePath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '..\scripts\HyperWatch.ProtectedState.psm1') -Force
$root=Join-Path ([IO.Path]::GetPathRoot($env:WINDIR)) ('HyperWatchUnattendedFixture.'+[guid]::NewGuid().ToString('N'))
Initialize-HyperWatchStateDirectory $root
$before=@(Get-ChildItem $env:ProgramData -Directory -Filter 'HyperWatch-Bootstrap-*'|ForEach-Object FullName)
try{
    # Setup reports a phase and never the raw reason. Each case therefore differs
    # from the next in one thing only, and that thing must decide the phase.
    $app=Join-Path $root 'absent';$setup=Join-Path $root 'setup';$ledger=Join-Path $setup 'setup-state.json'
    $plan=@{Action='Repair';InstallPath=$app;DataPath=(Join-Path $root 'data');SetupStateRoot=$setup;HostName='unattended-fixture.invalid'}
    foreach($case in @(
        # Refused for the unknown property: without it, the same plan gets further.
        @{name='invalid-plan';kind='SetupFailureDiagnostic';result='FAILED';phase='PlanValidation';changes=$false},
        # Refused for the missing application: with an older one, the same plan gets further.
        @{name='valid-plan-lifecycle-refusal';kind='SetupFailureDiagnostic';result='FAILED';phase='Lifecycle';changes=$null},
        @{name='older-application';kind='SetupAdmissionDiagnostic';result='BLOCKED';phase='InstalledVersion';changes=$false}
    )){
        $planPath=Join-Path $root ($case.name+'.json')
        $casePlan=$plan.Clone();if($case.name -ceq 'invalid-plan'){$casePlan.Command='must never execute'}
        Write-HyperWatchStateJson $planPath $casePlan
        if($case.name -ceq 'older-application'){
            Write-HyperWatchStateJson (Join-Path $app 'package.json') @{name='hyperwatch';version='1.3.0'}
            Write-HyperWatchStateJson $ledger @{packageVersion='1.3.0';installPath=$app;dataPath=$plan.DataPath}
            $installed=@(Get-ChildItem -LiteralPath $app,$setup -Recurse -File|Get-FileHash|ForEach-Object {$_.Path+' '+$_.Hash}) -join '|'
        }
        $start=[Diagnostics.ProcessStartInfo]::new()
        $start.FileName=Join-Path $PackagePath 'HyperWatch-Setup.exe'
        $start.Arguments='--unattended "'+$planPath+'"'
        $start.UseShellExecute=$false;$start.CreateNoWindow=$true
        $start.RedirectStandardOutput=$true;$start.RedirectStandardError=$true
        $process=[Diagnostics.Process]::Start($start)
        try{
            $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
            if(-not $process.WaitForExit(90000)){$process.Kill();throw 'Unattended EXE fixture timed out'}
            $detail=$stdout.Result+$stderr.Result
            if($process.ExitCode -eq 0){throw 'Production EXE falsely accepted a rejected unattended operation'}
            $report=$null;try{$report=$stdout.Result|ConvertFrom-Json}catch{}
            if($report -isnot [pscustomobject] -or $report.ok -ne $false -or $report.kind -cne $case.kind -or $report.result -cne $case.result -or
               $report.phase -cne $case.phase -or $report.installationChangesStarted -ne $case.changes){
                throw ('Packaged EXE did not refuse '+$case.name+' as expected: '+$detail)
            }
            if($detail -match 'must never execute'){throw 'Packaged EXE repeated plan content in its diagnostics'}
            if($case.name -cne 'older-application'){
                if(Test-Path -LiteralPath $app){throw 'Failed Repair created an application installation'}
            }elseif((@(Get-ChildItem -LiteralPath $app,$setup -Recurse -File|Get-FileHash|ForEach-Object {$_.Path+' '+$_.Hash}) -join '|') -cne $installed){
                throw 'A refused Repair changed the older application or its ownership record'
            }
        }finally{$process.Dispose()}
    }
    $leaked=@(Get-ChildItem $env:ProgramData -Directory -Filter 'HyperWatch-Bootstrap-*'|Where-Object {$before -notcontains $_.FullName})
    if($leaked.Count){throw 'Unattended EXE leaked protected package staging'}
    Write-Host 'Production unattended EXE passed protected-plan rejection, actual lifecycle refusal and older-version refusal; no installation was claimed.'
}finally{
    if([IO.Path]::GetFullPath($root) -notmatch '^[A-Za-z]:\\HyperWatchUnattendedFixture\.[a-f0-9]{32}$'){throw 'Unsafe unattended fixture cleanup path'}
    Assert-HyperWatchStateTree $root
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop
}
