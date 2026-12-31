# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
function Import-FixtureFunction([string]$File,[string]$Name){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot $File),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw "Cannot parse $File"}
    $fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $Name},$true)
    if(-not $fn){throw "Missing $Name"}
    return [scriptblock]::Create($fn.Extent.Text)
}
. (Import-FixtureFunction 'helpers\Native-ServiceFixture.ps1' 'Wait-NativeFixture')
$fixturePackage=Get-Content -LiteralPath (Join-Path $PSScriptRoot '../package.json') -Raw | ConvertFrom-Json
$script:fixtureVersion=[string]$fixturePackage.version
if([string]::IsNullOrWhiteSpace($script:fixtureVersion)){throw 'Lifecycle readiness fixture cannot resolve the current package version.'}
$script:elapsed=0;$script:readyAfter=20
function Start-Sleep {param($Milliseconds) $script:elapsed+=$Milliseconds/1000}
function Get-NativeFixtureHeaders {return @{}}
function Invoke-NativeFixtureApi {
    param($Method,$Path,$Headers)
    if($script:elapsed -lt $script:readyAfter){throw '503: startup proof pending'}
    return [pscustomobject]@{ok=$true;version=$script:fixtureVersion;database=[pscustomobject]@{ok=$true}}
}
Wait-NativeFixture 'fixture'
if($script:elapsed -lt 20){throw 'Recovery was accepted without health proof.'}
$script:elapsed=0;$script:readyAfter=200
$failed=$false
try{Wait-NativeFixture 'fixture'}catch{if($_ -notmatch 'did not become ready'){throw};$failed=$true}
if(-not $failed -or $script:elapsed -ne 60){throw 'Unhealthy native runtime did not fail within the bounded recovery deadline.'}
# These cases execute the production transaction and functions with all service,
# native lease, product-child and data-provider effects replaced in this process.
# They are unit fault coverage, not Windows/native lifecycle acceptance.
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.ServiceProcess
Add-Type -TypeDefinition @'
using System;
namespace HyperWatch.Lifecycle {
    public sealed class NativeLease {
        public sealed class SetupLease {
            public Action Capture, Release, Close;
            public void CaptureRuntime() { Capture(); }
            public void ReacquireAfterMaintenance() { Capture(); }
            public void ReleaseForActivation() { Release(); }
            public void Dispose() { Close(); }
        }
    }
}
'@
. (Import-FixtureFunction '../scripts/HyperWatch.Lifecycle.psm1' 'Suspend-HyperWatchCoreForLifecycle')
. (Import-FixtureFunction '../scripts/HyperWatch.Lifecycle.psm1' 'Stop-HyperWatchCoreForLifecycle')
. (Import-FixtureFunction '../scripts/HyperWatch.Lifecycle.psm1' 'Resume-HyperWatchCoreAfterLifecycle')
. (Import-FixtureFunction '../scripts/HyperWatch.Offline.psm1' 'Exit-HyperWatchOffline')
. (Import-FixtureFunction '../scripts/Backup-HyperWatch.ps1' 'Test-HyperWatchPathWithin')
$backupText=[IO.File]::ReadAllText((Join-Path $PSScriptRoot '../scripts/Backup-HyperWatch.ps1'))
$transactionStart=$backupText.IndexOf('$offlineLease=$null')
if($transactionStart -lt 0){throw 'Production backup transaction is absent.'}
# Reuse the complete actual tail, including its actual catches, finally blocks
# and success emission. Only the preceding external admission is supplied below.
$script:backupTransaction=[scriptblock]::Create("try {"+[Environment]::NewLine+$backupText.Substring($transactionStart))
$script:backupCases=0

function Assert-BackupUnit([bool]$Condition,[string]$Name){
    if(-not $Condition){throw ('Backup obligation unit failed: '+$Name)}
}
function Has-BackupException($ErrorRecord,[Exception]$Expected,[string]$Code='',[ref]$Found){
    if($null -eq $ErrorRecord){return $false}
    $pending=[Collections.Generic.Stack[Exception]]::new()
    $seen=[Collections.Generic.HashSet[Exception]]::new()
    $pending.Push($ErrorRecord.Exception)
    while($pending.Count){
        $item=$pending.Pop()
        if(-not $seen.Add($item)){continue}
        if(($Expected -and [object]::ReferenceEquals($item,$Expected)) -or ($Code -and $item.Message -ceq $Code)){
            if($null -ne $Found){$Found.Value=$item}
            return $true
        }
        if($item -is [AggregateException]){foreach($inner in $item.InnerExceptions){$pending.Push($inner)}}
        if($item.InnerException){$pending.Push($item.InnerException)}
    }
    return $false
}
function Reset-BackupUnit([string]$Fault,[bool]$Running=$true){
    $global:HwBackupObligationFixture=@{
        Fault=$Fault;State=$(if($Running){'Running'}else{'Stopped'})
        Before=[pscustomobject]@{Name='HyperWatchCore';State=$(if($Running){'Running'}else{'Stopped'});Running=$Running;StartMode='Auto';ServiceSid='fixture-owned-sid';Identity='fixture-owned-core'}
        Stops=0;Starts=0;Captures=0;Releases=0;IntentCloses=0
        GateCloses=0;MutexReleases=0;MutexCloses=0;Restores=0
        OfflineLease=$null;Events=[Collections.Generic.List[string]]::new()
        Primary=[InvalidOperationException]::new('PRIMARY_BACKUP_FAILURE')
        CaptureError=[InvalidOperationException]::new('HW_LIFECYCLE_UNAVAILABLE',[UnauthorizedAccessException]::new('HW_LIFECYCLE_OBJECT_UNTRUSTED'))
        Secondary=[InvalidOperationException]::new('SECONDARY_CLEANUP_FAILURE')
    }
}
function New-BackupUnitResource([string]$Kind){
    $resource=[pscustomobject]@{Kind=$Kind;CanRead=$true}
    $resource|Add-Member ScriptMethod Dispose {
        $f=$global:HwBackupObligationFixture
        if($this.Kind -eq 'gate'){
            $f.GateCloses++;$f.Events.Add('gate-close')
            if($f.Fault -in @('gate','primary-gate')){throw $f.Secondary}
        }else{$f.MutexCloses++;$f.Events.Add('mutex-close')}
        $this.CanRead=$false
    }
    $resource|Add-Member ScriptMethod ReleaseMutex {
        $f=$global:HwBackupObligationFixture
        $f.MutexReleases++;$f.Events.Add('mutex-release')
        if($f.Fault -eq 'mutex'){throw $f.Secondary}
    }
    return $resource
}
function New-BackupUnitLease {
    return [pscustomobject]@{
        Mode='services';Closed=$false;ExitSucceeded=$false;RestorationCompleted=$false
        RuntimeTouched=$true;Gate=(New-BackupUnitResource 'gate')
        Mutex=(New-BackupUnitResource 'mutex');MutexOwned=$true
        States=@([pscustomobject]@{Name='HyperWatchCore';Running=$false})
        InstallPath='C:\Fixture\HyperWatch';DataPath='C:\Fixture\data'
        Known=@{};TimeoutSeconds=1
    }
}
function Import-Module {
    [CmdletBinding()]param([string]$Name)
    if([IO.Path]::GetFileName($Name) -notin @('HyperWatch.ProtectedState.psm1','HyperWatch.Offline.psm1')){throw 'Unexpected module import in unit fixture.'}
}
function Join-Path {
    param([string]$Path,[string]$ChildPath)
    # AST-loaded production functions have no module filename. Supply only that
    # mocked module-root dependency; do not rewrite their control flow.
    if(-not $Path){
        if($ChildPath -notin @('HyperWatch.ProtectedState.psm1','HyperWatch.Offline.psm1')){throw 'Unexpected empty fixture module path.'}
        $Path='C:\Fixture\Modules'
    }
    return [IO.Path]::Combine($Path,$ChildPath)
}
function Assert-HyperWatchInstalledExecutionTrust {param($Path) if($global:HwBackupObligationFixture.Fault -eq 'identity'){throw $global:HwBackupObligationFixture.Primary}}
function Get-HyperWatchServiceDefinitions {param($InstallPath) [pscustomobject]@{Name='HyperWatchCore'}}
function Get-HyperWatchOwnedServiceState {param($Definition,$InstallPath) $global:HwBackupObligationFixture.Before}
function Assert-HyperWatchServiceLeaseIdentity {
    param($State,$InstallPath)
    $f=$global:HwBackupObligationFixture
    if($f.Fault -eq 'identity'){throw $f.Primary}
    return [pscustomobject]@{Name=$State.Name;State=$f.State;StartMode='Auto'}
}
# No crash and no queued restart here. lifecycle-core-restart.ps1 covers those.
function Resolve-HyperWatchCrashedCoreState {param($State) $State}
function Get-HyperWatchCoreRestartDue {$null}
function Stop-Service {
    [CmdletBinding()]param([string]$Name)
    if($Name -cne 'HyperWatchCore'){throw 'Foreign service stop attempted.'}
    $f=$global:HwBackupObligationFixture;$f.Stops++;$f.Events.Add('stop')
    if($f.Fault -eq 'stop'){throw $f.Primary}
    $f.State='Stopped'
}
function Start-Service {
    [CmdletBinding()]param([string]$Name)
    if($Name -cne 'HyperWatchCore'){throw 'Foreign service start attempted.'}
    $f=$global:HwBackupObligationFixture;$f.Starts++;$f.Events.Add('start')
    if($f.Fault -eq 'primary-resume'){throw $f.Secondary}
    $f.State='Running'
}
function Get-Service {
    [CmdletBinding()]param([string]$Name)
    if($Name -cne 'HyperWatchCore'){throw 'Foreign service read attempted.'}
    $service=[pscustomobject]@{Name=$Name}
    $service|Add-Member ScriptMethod WaitForStatus {
        param($Status,$Timeout)
        if($global:HwBackupObligationFixture.State -cne [string]$Status){throw 'Modeled service did not reach Stopped.'}
    }
    return $service
}
function Enter-HyperWatchOffline {
    param($InstallPath,$DataPath,[ref]$LeaseState)
    $f=$global:HwBackupObligationFixture
    if($f.Fault -eq 'before-offline'){throw $f.Primary}
    $lease=New-BackupUnitLease;$LeaseState.Value=$lease;$f.OfflineLease=$lease
    if($f.Fault -eq 'entry-closed'){Exit-HyperWatchOffline $lease;throw $f.Primary}
    if($f.Fault -eq 'entry-kept'){Exit-HyperWatchOffline $lease -KeepStopped;throw $f.Primary}
    if($f.Fault -eq 'entry-unclosed'){throw $f.Primary}
    return $lease
}
function Assert-HyperWatchOffline {param($Lease)}
function Restore-HyperWatchOfflineServices {
    param($States,$TimeoutSeconds,$InstallPath)
    $f=$global:HwBackupObligationFixture;$f.Restores++;$f.Events.Add('restore')
    $f.State='Stopped'
}
function Stop-HyperWatchOfflineServicesFailClosed {param($States,$InstallPath,$DataPath,$Known,$TimeoutSeconds) $global:HwBackupObligationFixture.State='Stopped'}
function Get-Content {
    [CmdletBinding()]param([string]$Path,[string]$LiteralPath,[switch]$Raw)
    if($Path -cne 'C:\Fixture\HyperWatch\package.json'){throw 'Unexpected data read in unit fixture.'}
    return '{"version":"1.3.9"}'
}
function Test-Path {
    [CmdletBinding()]param([string]$Path,[string]$LiteralPath,[string]$PathType)
    if($LiteralPath -ceq 'C:\Fixture\backups\one' -and $PathType -ceq 'Container'){return $true}
    throw 'Unexpected provider read in unit fixture.'
}
function Remove-Item {
    [CmdletBinding()]param([string]$LiteralPath)
    if($LiteralPath -cne 'Env:\HYPERWATCH_ACCESS_GROUP_STATE_PATH'){throw 'Unexpected provider mutation in unit fixture.'}
}
function Protect-HyperWatchBackupTree {param($Path,$Label)}
function Invoke-BackupUnitNode {
    param([string]$Script,[string]$Command,[Parameter(ValueFromRemainingArguments=$true)]$Other)
    $f=$global:HwBackupObligationFixture;$global:LASTEXITCODE=0
    if($f.Fault -in @('primary','primary-release','primary-gate','primary-dispose','primary-resume')){throw $f.Primary}
    $manifest=[ordered]@{formatVersion=2;appVersion='1.3.9';sameHostRollbackReady=$true}
    if($Command -ceq 'backup'){return ([ordered]@{backupDir='C:\Fixture\backups\one';manifest=$manifest;validation=@{ok=$true}}|ConvertTo-Json -Depth 6 -Compress)}
    if($Command -ceq 'validate-backup'){return ([ordered]@{ok=$true;manifest=$manifest}|ConvertTo-Json -Depth 6 -Compress)}
    throw 'Unexpected product child in unit fixture.'
}
function Invoke-BackupUnit {
    $f=$global:HwBackupObligationFixture
    $HyperWatchLifecycleLease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new()
    $HyperWatchLifecycleLease.Capture=[Action]{
        $fx=$global:HwBackupObligationFixture;$fx.Captures++;$fx.Events.Add('capture')
        if($fx.Fault -eq 'capture'){throw $fx.CaptureError}
    }
    $HyperWatchLifecycleLease.Release=[Action]{
        $fx=$global:HwBackupObligationFixture;$fx.Releases++;$fx.Events.Add('release')
        if($fx.Fault -in @('release','primary-release')){throw $fx.Secondary}
    }
    $HyperWatchLifecycleLease.Close=[Action]{
        $fx=$global:HwBackupObligationFixture;$fx.IntentCloses++;$fx.Events.Add('intent-close')
        if($fx.Fault -in @('dispose','primary-dispose')){throw $fx.Secondary}
    }
    $InstallPath='C:\Fixture\HyperWatch';$DataPath='C:\Fixture\data';$Reason='unit-only'
    $ExpectedBackupRoot='C:\Fixture\backups';$Online=$false
    $serviceNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
    $presentServices=$serviceNames;$accessGroupRecoveryPath=$null
    $node='Invoke-BackupUnitNode';$lifecycle='fixture-lifecycle'
    $completedBackupResult=$null;$outerFailure=$null
    $output=@();$failure=$null
    try{$output=@(& $script:backupTransaction)}catch{$failure=$_}
    $global:HwBackupObligationLastCase=[pscustomobject]@{Output=$output;Failure=$failure;Fixture=$f}
    return $global:HwBackupObligationLastCase
}

# Capture failure happens after the real production function's modeled stop.
Reset-BackupUnit 'capture';$case=Invoke-BackupUnit
Assert-BackupUnit ($case.Fixture.Stops -eq 1 -and $case.Fixture.Captures -eq 1 -and $case.Fixture.Starts -eq 0) 'capture-after-stop'
Assert-BackupUnit ((Has-BackupException $case.Failure $case.Fixture.CaptureError) -and (Has-BackupException $case.Failure $null 'HW_BACKUP_CORE_RECOVERY_REQUIRED') -and $case.Output.Count -eq 0) 'capture cause and no success'
$recovery=$null;$null=Has-BackupException $case.Failure $null 'HW_BACKUP_CORE_RECOVERY_REQUIRED' ([ref]$recovery)
Assert-BackupUnit ([object]::ReferenceEquals($recovery.Data['HyperWatch.CoreBeforeLifecycle'],$case.Fixture.Before) -and $recovery.Data['HyperWatch.RuntimeReleased'] -eq $false) 'exact original state retained without release proof'
$script:backupCases++

Reset-BackupUnit 'identity';$case=Invoke-BackupUnit
Assert-BackupUnit ($case.Fixture.Stops -eq 0 -and $case.Fixture.Starts -eq 0 -and (Has-BackupException $case.Failure $case.Fixture.Primary) -and $case.Output.Count -eq 0) 'identity failure before stop'
$script:backupCases++

Reset-BackupUnit 'capture' $false;$case=Invoke-BackupUnit
Assert-BackupUnit ($case.Fixture.Stops -eq 0 -and $case.Fixture.Starts -eq 0 -and (Has-BackupException $case.Failure $case.Fixture.CaptureError) -and -not(Has-BackupException $case.Failure $null 'HW_BACKUP_CORE_RECOVERY_REQUIRED')) 'stopped capture baseline'
$script:backupCases++

foreach($fault in @('before-offline','entry-closed','entry-unclosed')){
    Reset-BackupUnit $fault;$case=Invoke-BackupUnit
    Assert-BackupUnit ($case.Fixture.Stops -eq 1 -and $case.Fixture.Releases -eq 1 -and $case.Fixture.Starts -eq 1 -and $case.Fixture.IntentCloses -eq 1) ($fault+' safe compensation')
    Assert-BackupUnit ((Has-BackupException $case.Failure $case.Fixture.Primary) -and $case.Output.Count -eq 0) ($fault+' primary no success')
    $script:backupCases++
}
foreach($fault in @('gate','mutex','release')){
    Reset-BackupUnit $fault;$case=Invoke-BackupUnit
    Assert-BackupUnit ($case.Fixture.Starts -eq 0 -and $case.Output.Count -eq 0 -and (Has-BackupException $case.Failure $case.Fixture.Secondary)) ($fault+' no unsafe activation')
    Assert-BackupUnit (Has-BackupException $case.Failure $null 'HW_BACKUP_CORE_RECOVERY_REQUIRED') ($fault+' retained obligation')
    $script:backupCases++
}
Reset-BackupUnit 'dispose';$case=Invoke-BackupUnit
Assert-BackupUnit ($case.Fixture.Starts -eq 1 -and $case.Fixture.IntentCloses -eq 1 -and $case.Output.Count -eq 0 -and (Has-BackupException $case.Failure $case.Fixture.Secondary)) 'outer dispose no success'
$script:backupCases++

foreach($fault in @('primary-release','primary-gate','primary-dispose','primary-resume')){
    Reset-BackupUnit $fault;$case=Invoke-BackupUnit
    Assert-BackupUnit ((Has-BackupException $case.Failure $case.Fixture.Primary) -and (Has-BackupException $case.Failure $case.Fixture.Secondary) -and $case.Output.Count -eq 0 -and $case.Fixture.Starts -le 1) ($fault+' preserves both failures')
    $script:backupCases++
}
Reset-BackupUnit 'none';$case=Invoke-BackupUnit
Assert-BackupUnit ($null -eq $case.Failure -and $case.Output.Count -eq 1 -and $case.Fixture.Starts -eq 1 -and $case.Fixture.IntentCloses -eq 1) 'successful backup emits once after close'
Assert-BackupUnit ($case.Fixture.OfflineLease.ExitSucceeded -and $case.Fixture.OfflineLease.RestorationCompleted -and $case.Fixture.Events.IndexOf('release') -lt $case.Fixture.Events.IndexOf('start') -and $case.Fixture.Events.IndexOf('gate-close') -lt $case.Fixture.Events.IndexOf('start')) 'positive release order'
Exit-HyperWatchOffline $case.Fixture.OfflineLease
Assert-BackupUnit ($case.Fixture.GateCloses -eq 1 -and $case.Fixture.Restores -eq 1 -and $case.Fixture.Starts -eq 1) 'idempotent close no duplicate start'
$script:backupCases++

Reset-BackupUnit 'none' $false;$case=Invoke-BackupUnit
Assert-BackupUnit ($null -eq $case.Failure -and $case.Output.Count -eq 1 -and $case.Fixture.Stops -eq 0 -and $case.Fixture.Starts -eq 0) 'successful stopped baseline'
$script:backupCases++

Reset-BackupUnit 'entry-kept';$case=Invoke-BackupUnit
Assert-BackupUnit ($case.Fixture.OfflineLease.ExitSucceeded -and -not $case.Fixture.OfflineLease.RestorationCompleted -and $case.Fixture.Starts -eq 0 -and $case.Output.Count -eq 0 -and (Has-BackupException $case.Failure $case.Fixture.Primary)) 'kept stopped is not restoration'
$script:backupCases++

Reset-BackupUnit 'primary';$case=Invoke-BackupUnit
Assert-BackupUnit ((Has-BackupException $case.Failure $case.Fixture.Primary) -and $case.Fixture.Starts -eq 1 -and $case.Output.Count -eq 0) 'primary survives successful compensation'
$script:backupCases++
Assert-BackupUnit ($script:backupCases -eq 18) 'complete unit fault case count'
Write-Output '{"verdict":"PASS","cases":20}'
