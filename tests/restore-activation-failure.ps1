# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the shipped end of a restore with controlled services. A restored runtime
# that does not start must never leave the restore recorded as succeeded.
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Restore-HyperWatchBackup.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Production restore did not parse.'}
$tries=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.TryStatementAst]},$true))
$activation=@($tries | Where-Object {$_.Finally -and $_.Finally.Statements.Count -and $_.Finally.Statements[0].Extent.Text -ceq '$activationFailure=$null'})
$validation=@($tries | Where-Object {$_.Body.Statements.Count -and $_.Body.Statements[0].Extent.Text -clike 'if($activationFailure)*'})
if($activation.Count -ne 1 -or $validation.Count -ne 1){throw 'Production restore completion was not found.'}
$completion=[scriptblock]::Create('try{}finally'+$activation[0].Finally.Extent.Text+"`n"+$validation[0].Extent.Text)

function Exit-HyperWatchOffline {
    param($Lease,[switch]$KeepStopped)
    $script:events+=,$(if($KeepStopped){'closed-stopped'}else{'activate'})
    if(-not $KeepStopped -and $script:startFails){throw 'fixture service start refused'}
    if($KeepStopped -and $script:closeFails){throw 'fixture close refused'}
    $Lease.Closed=$true
}
function Suspend-HyperWatchCoreForLifecycle {param($Lease,$InstallPath,[switch]$Reacquire) $script:events+=,'reacquire';if($script:guardFails){throw 'fixture guard refused'}}
function Enter-HyperWatchOffline {param($InstallPath,$DataPath) [pscustomobject]@{Closed=$false}}
function Assert-HyperWatchOffline {param($Lease)}
function Fixture-Node {$global:LASTEXITCODE=0;$script:recorded+=,[string]$args[4];'{"status":"failed-post-restore-validation"}'}
function Fixture-SelfTest {$script:events+=,'self-test';$global:LASTEXITCODE=0}
$node='Fixture-Node';$PowerShellExe='Fixture-SelfTest';$lifecycle='fixture';$BackupPath='fixture';$restoreAttemptId='fixture'
$InstallPath=Join-Path $PSScriptRoot '..';$DataPath='fixture';$selfTest='fixture'
$serviceRuntime=$true;$runtimeWasRunning=$true;$collectorWasRunning=$true;$helperWasRunning=$true;$freshGatewaySelection=$null
$HyperWatchLifecycleLease=[pscustomobject]@{};$HyperWatchLifecycleLease|Add-Member -MemberType ScriptMethod -Name ReleaseForActivation -Value {}
function Invoke-Completion([switch]$StartFails,[switch]$GuardFails,[switch]$CloseFails,[bool]$Resume=$true){
    $script:startFails=$StartFails;$script:guardFails=$GuardFails;$script:closeFails=$CloseFails
    $script:events=@();$script:recorded=@()
    $resumeRuntime=$Resume;$offlineLease=[pscustomobject]@{Closed=$false}
    # These belong to the machine running the test.
    $previous=$env:HYPERWATCH_ALLOW_OFFLINE_RESTORE;$previousBootstrap=$env:HYPERWATCH_EXTERNAL_BOOTSTRAP_READY;$previousAccessGroupState=$env:HYPERWATCH_ACCESS_GROUP_STATE_PATH
    try{$null=. $completion;return ''}catch{return $_.Exception.Message}
}
function Check($Condition,[string]$Message){if(-not $Condition){throw ($Message+' events='+($script:events -join ',')+' recorded='+($script:recorded -join '|'))};$script:cases++}
$cases=0
$failure=Invoke-Completion
Check ($failure -ceq '' -and $recorded.Count -eq 0 -and ($events -join ',') -ceq 'activate,self-test') "A good restore changed: $failure"
$failure=Invoke-Completion -StartFails
Check ($failure -match 'remains disabled and stopped' -and $failure -match 'fixture service start refused') "The start failure was lost: $failure"
Check ($recorded.Count -eq 1 -and $recorded[0] -match 'could not be started' -and ($events -join ',') -ceq 'activate,reacquire,closed-stopped') 'The restore was not recorded as failed and stopped.'
$failure=Invoke-Completion -StartFails -GuardFails
Check ($failure -match 'could not be proven stopped' -and $recorded.Count -eq 1 -and $recorded[0] -match 'fixture guard refused') "An unguarded failure was not recorded: $failure"
$failure=Invoke-Completion -CloseFails -Resume $false
Check ($failure -ceq 'fixture close refused' -and $recorded.Count -eq 0) "A failure before activation changed: $failure"
[ordered]@{verdict='PASS';cases=$cases}|ConvertTo-Json -Compress
