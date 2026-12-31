# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the shipped functions that keep Core stopped for maintenance. Services,
# events and the lock are replaced in this process. This is not Windows acceptance.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Add-Type -AssemblyName System.ServiceProcess
Add-Type -TypeDefinition @'
using System;
namespace HyperWatch.Lifecycle {
    public sealed class NativeLease {
        public sealed class SetupLease {
            public Action Capture;
            public void CaptureRuntime() { Capture(); }
            public void ReacquireAfterMaintenance() { Capture(); }
        }
    }
}
'@
function Import-FixtureFunction([string]$File,[string]$Name){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile([IO.Path]::Combine($PSScriptRoot,$File),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw "Cannot parse $File"}
    $fn=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $Name},$true)
    if(-not $fn){throw "Missing $Name"}
    return [scriptblock]::Create($fn.Extent.Text)
}
foreach($name in @('Get-HyperWatchCoreRestartDue','Stop-HyperWatchCoreForLifecycle','Clear-HyperWatchPendingCoreRestart','Restart-HyperWatchHeldHostHelper','Suspend-HyperWatchCoreForLifecycle')){
    . (Import-FixtureFunction '../scripts/HyperWatch.Lifecycle.psm1' $name)
}
. (Import-FixtureFunction '../scripts/HyperWatch.Offline.psm1' 'Resolve-HyperWatchCrashedCoreState')
. (Import-FixtureFunction '../scripts/HyperWatch.Offline.psm1' 'Start-HyperWatchFailedHostHelper')

$install='C:\Fixture\HyperWatch';$helperProcess=4711
function Import-Module {[CmdletBinding()]param([string]$Name)}
function Join-Path {param([string]$Path,[string]$ChildPath) [IO.Path]::Combine($(if($Path){$Path}else{'C:\Fixture\Modules'}),$ChildPath)}
function Assert-HyperWatchInstalledExecutionTrust {param($Path)}
function Get-HyperWatchServiceDefinitions {param($InstallPath) foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){[pscustomobject]@{Name=$name}}}
function Get-HyperWatchOwnedServiceState {param($Definition,$InstallPath)
    $service=$script:services[$Definition.Name]
    [pscustomobject]@{Name=$Definition.Name;State=$service.State;Running=($service.State -ceq 'Running');StartMode=$service.StartMode}
}
function Assert-HyperWatchServiceLeaseIdentity {param($State,$InstallPath) Get-HyperWatchOwnedServiceState ([pscustomobject]@{Name=$State.Name}) $InstallPath}
function Set-HyperWatchServiceStartupMode {param([string]$Name,[string]$Mode) $script:calls.Add("mode:$Name=$Mode");$script:services[$Name].StartMode=$Mode}
function Stop-Service {[CmdletBinding()]param([string]$Name)
    # Windows refuses to stop a service that is still starting.
    $code=if($script:services[$Name].State -ceq 'Start Pending'){1061}else{$script:stopError}
    if($code){$script:calls.Add("refused:$Name")
        throw [InvalidOperationException]::new("Service '$Name' cannot be stopped.",[InvalidOperationException]::new('Cannot stop the service.',[ComponentModel.Win32Exception]::new([int]$code)))}
    $script:calls.Add("stop:$Name");$script:services[$Name].State='Stopped'
}
function Start-Service {[CmdletBinding()]param([string]$Name) $script:calls.Add("start:$Name");if($script:startError){throw 'FIXTURE_START'};$script:services[$Name].State='Running'
    if($Name -ceq 'HyperWatchHostHelper'){$script:held=$false}}
function Get-Service {[CmdletBinding()]param([string]$Name)
    $service=[pscustomobject]@{Name=$Name}
    $service|Add-Member ScriptMethod WaitForStatus {param($Status,$Timeout) if($script:services[$this.Name].State -cne [string]$Status){throw 'Modeled service did not reach its state.'}}
    return $service
}
function Get-CimInstance {[CmdletBinding()]param($ClassName,$Property,$Filter)
    if($ClassName -ceq 'Win32_Process'){return [pscustomobject]@{ProcessId=$helperProcess;ParentProcessId=300;CreationDate=[DateTime]::Now.AddMinutes(-5)
        CommandLine='powershell.exe -File "C:\Fixture\HyperWatch\scripts\Start-HyperWatchHostHelper.ps1"'}}
    $name=[regex]::Match($Filter,"'([A-Za-z]+)'").Groups[1].Value
    return [pscustomobject]@{Name=$name;State=$script:services[$name].State;ExitCode=[uint32]$script:services[$name].ExitCode;ProcessId=300}
}
function Get-WinEvent {[CmdletBinding()]param($FilterHashtable)
    if($FilterHashtable.LogName -ceq 'System'){return $script:crashes}
    return $script:gatewayEvents
}
function Start-Sleep {param($Milliseconds)
    $script:sleeps++
    # A queued restart fails while the service is disabled, and starts it otherwise.
    if($script:sleeps -eq $script:restartAtSleep){
        if($script:services['HyperWatchCore'].StartMode -ceq 'Disabled'){$script:calls.Add('restart-refused')}
        else{$script:calls.Add('restart-by-windows');$script:services['HyperWatchCore'].State='Running'}
    }
    if($script:sleeps -eq 4){$script:crashes=@()}
    if($script:sleeps -eq $script:startedAtSleep){$script:services['HyperWatchCore'].State='Running'}
}
function New-Crash([string]$Service,[int]$SecondsAgo,[long]$Delay){[pscustomobject]@{TimeCreated=[DateTime]::Now.AddSeconds(-$SecondsAgo);Properties=@($Service,'3',[string]$Delay,'1','Restart the service'|ForEach-Object {[pscustomobject]@{Value=$_}})}}
function New-GatewayEvent([int]$Record,[string]$Kind,[string]$Audit,[string]$Tail,[int]$ProcessId=$helperProcess){
    [pscustomobject]@{RecordId=$Record;Message='';Properties=@([pscustomobject]@{Value="HW_GATEWAY_$Kind|1.3.9|9|"+('a'*40)+'|'+('b'*40)+"|$ProcessId|$Audit|$Tail"})}
}
$auditA='11111111-1111-4111-8111-111111111111';$auditB='22222222-2222-4222-8222-222222222222'
function Reset-Case([string]$Core='Running',[int]$ExitCode=0){
    $script:services=@{HyperWatchCore=@{State=$Core;StartMode='Auto';ExitCode=$ExitCode};HyperWatchCollector=@{State='Running';StartMode='Auto';ExitCode=0};HyperWatchHostHelper=@{State='Running';StartMode='Auto';ExitCode=0}}
    $script:calls=[Collections.Generic.List[string]]::new();$script:crashes=@();$script:gatewayEvents=@();$script:sleeps=0;$script:restartAtSleep=0
    $script:held=$false;$script:captures=0;$script:busyCaptures=0;$script:startsBeforeCapture=0;$script:captureState=''
    $script:stopError=0;$script:startError=$false;$script:startedState='Running';$script:startedAtSleep=0
}
function Invoke-Case([switch]$Reacquire,[switch]$Held){
    $lease=[HyperWatch.Lifecycle.NativeLease+SetupLease]::new()
    $lease.Capture=[Action]{
        $script:captures++
        if($script:startsBeforeCapture -gt 0){$script:startsBeforeCapture--;$script:services['HyperWatchCore'].State=$script:startedState;throw 'HW_LIFECYCLE_UNAVAILABLE: HW_LIFECYCLE_BUSY'}
        if($script:held -or $script:captures -le $script:busyCaptures){throw 'HW_LIFECYCLE_UNAVAILABLE: HW_LIFECYCLE_BUSY'}
        $script:captureState=$script:services['HyperWatchCore'].State+'/'+$script:services['HyperWatchCore'].StartMode
    }
    $before=$null
    $result=Suspend-HyperWatchCoreForLifecycle -Lease $lease -InstallPath $install -Reacquire:$Reacquire -Held:$Held -BeforeState ([ref]$before)
    if(-not [object]::ReferenceEquals($result,$before)){throw 'The caller did not get the state before the stop.'}
    return $result
}
$cases=0
function Assert-Case([bool]$Condition,[string]$Name){if(-not $Condition){throw ("$Name failed. Calls: "+($script:calls -join ', ')+" capture=$script:captureState")};$script:cases++}

Reset-Case;$before=Invoke-Case
Assert-Case ($before.Running -and ($script:calls -join ',') -ceq 'stop:HyperWatchCore' -and $script:captureState -ceq 'Stopped/Auto') 'a normal stop'

# Core crashed and Windows has queued a restart.
Reset-Case 'Stopped' 1067;$script:crashes=@((New-Crash 'HyperWatch Core' 100 120000),(New-Crash 'HyperWatch Core' 20 30000));$script:restartAtSleep=2;$before=Invoke-Case -Reacquire
Assert-Case ($before.Running -and $before.State -ceq 'Running') 'a crashed Core counts as running'
Assert-Case (($script:calls -join ',') -ceq 'stop:HyperWatchCore,mode:HyperWatchCore=Disabled,restart-refused,mode:HyperWatchCore=Auto' -and $script:captureState -ceq 'Stopped/Auto') 'the queued restart is used up first'

# Without a gateway, Setup already holds the lock while Windows restarts Core.
foreach($state in @('Running','Stopped')){
    Reset-Case $state 1067;$script:crashes=@(New-Crash 'HyperWatch Core' 20 30000);$script:restartAtSleep=2;$null=Invoke-Case -Held
    Assert-Case ($script:services['HyperWatchCore'].State -ceq 'Stopped' -and $script:services['HyperWatchCore'].StartMode -ceq 'Auto' -and $script:calls.Contains('restart-refused') -and $script:captures -eq 0) ('Core stays stopped under a lock that is already held: '+$state)
}

# An administrator stopped Core by hand while a restart was queued.
Reset-Case 'Stopped' 0;$script:crashes=@(New-Crash 'HyperWatch Core' 20 30000);$script:restartAtSleep=2;$before=Invoke-Case
Assert-Case (-not $before.Running -and $script:calls.Contains('restart-refused') -and $script:captureState -ceq 'Stopped/Auto') 'a Core stopped by hand stays stopped'
Reset-Case 'Stopped' 1077;$before=Invoke-Case
Assert-Case (-not $before.Running -and $script:calls.Count -eq 0) 'a Core that never started stays stopped'
Reset-Case 'Stopped' 1067;$script:services['HyperWatchHostHelper'].State='Stopped';$before=Invoke-Case
Assert-Case (-not $before.Running) 'a crashed Core without its Host Helper stays stopped'

# Windows does not start a failed Host Helper again, so maintenance does it.
foreach($core in @('Running','Stopped')){
    Reset-Case $core 1067;$script:services['HyperWatchHostHelper'].State='Stopped';$script:services['HyperWatchHostHelper'].ExitCode=1067
    Assert-Case ((Start-HyperWatchFailedHostHelper $install) -and ($script:calls -join ',') -ceq 'start:HyperWatchHostHelper') "a failed Host Helper is started, Core $core"
    $script:calls.Clear();$before=Invoke-Case
    Assert-Case ($before.Running) "a Core that failed with its Host Helper counts as running, Core $core"
}
foreach($other in @(
    @{Name='stopped by hand';State='Stopped';ExitCode=0;StartMode='Auto'},
    @{Name='never started';State='Stopped';ExitCode=1077;StartMode='Auto'},
    @{Name='disabled';State='Stopped';ExitCode=1067;StartMode='Disabled'},
    @{Name='running';State='Running';ExitCode=0;StartMode='Auto'})){
    Reset-Case;foreach($key in @('State','ExitCode','StartMode')){$script:services['HyperWatchHostHelper'][$key]=$other[$key]}
    Assert-Case (-not (Start-HyperWatchFailedHostHelper $install) -and $script:calls.Count -eq 0) ('no start of a Host Helper: '+$other.Name)
}
Reset-Case;$script:services['HyperWatchHostHelper'].State='Stopped';$script:services['HyperWatchHostHelper'].ExitCode=1067;$script:startError=$true
Assert-Case (-not (Start-HyperWatchFailedHostHelper $install) -and $script:services['HyperWatchHostHelper'].State -ceq 'Stopped') 'a Host Helper that cannot start is left to the caller'

Reset-Case;$script:crashes=@((New-Crash 'HyperWatch Core' 300 120000),(New-Crash 'Another Service' 5 120000));$null=Invoke-Case
Assert-Case (($script:calls -join ',') -ceq 'stop:HyperWatchCore') 'old crashes and other services do not matter'

# A failed restoration of the start mode must reach the caller.
Reset-Case 'Stopped' 1067;$script:crashes=@(New-Crash 'HyperWatch Core' 20 30000)
$original=${function:Set-HyperWatchServiceStartupMode};function Set-HyperWatchServiceStartupMode {param([string]$Name,[string]$Mode) if($Mode -ceq 'Auto'){throw 'FIXTURE_MODE'}}
$message='';try{$null=Invoke-Case}catch{$message=$_.Exception.Message};Set-Item Function:\Set-HyperWatchServiceStartupMode $original
Assert-Case ($message -ceq 'FIXTURE_MODE' -and $script:captures -eq 0) 'a start mode that cannot be restored'

# Windows starts Core again while the lock is still in use.
Reset-Case;$script:startsBeforeCapture=2;$null=Invoke-Case
Assert-Case (@($script:calls|Where-Object {$_ -ceq 'stop:HyperWatchCore'}).Count -eq 3 -and $script:captureState -ceq 'Stopped/Auto') 'a Core that starts again is stopped again'
Reset-Case;$script:startsBeforeCapture=20;$message='';try{$null=Invoke-Case}catch{$message=$_.Exception.Message}
Assert-Case ($message -ceq 'HW_LIFECYCLE_CORE_NOT_STOPPED' -and $script:captureState -ceq '') 'a Core that keeps starting is refused'
Reset-Case;$script:startsBeforeCapture=1;$script:startedState='Start Pending';$script:startedAtSleep=3;$null=Invoke-Case
Assert-Case (($script:calls -join ',') -ceq 'stop:HyperWatchCore,refused:HyperWatchCore,refused:HyperWatchCore,stop:HyperWatchCore' -and $script:captureState -ceq 'Stopped/Auto') 'a Core that is just starting is stopped once it runs'
Reset-Case;$script:stopError=5;$message='';try{$null=Invoke-Case}catch{$message=$_.Exception.GetBaseException().NativeErrorCode}
Assert-Case ($message -eq 5 -and ($script:calls -join ',') -ceq 'refused:HyperWatchCore' -and $script:captures -eq 0) 'any other refusal to stop is reported at once'

# The Host Helper holds a gateway whose cleanup failed.
$cleanup='cleanup|GW_INITIALIZE_AMBIGUOUS_RETAINED'
Reset-Case;$script:held=$true;$script:gatewayEvents=@((New-GatewayEvent 1 'NATIVE' $auditA 'OwnerClosed'),(New-GatewayEvent 2 'FAILURE' $auditB $cleanup));$null=Invoke-Case
Assert-Case (($script:calls -join ',') -ceq 'stop:HyperWatchCore,stop:HyperWatchHostHelper,start:HyperWatchHostHelper' -and $script:captureState -ceq 'Stopped/Auto') 'a Host Helper that holds a failed gateway is restarted once'
foreach($other in @(
    @{Name='no event';Events=@()},
    @{Name='a cleanup that ended later';Events=@((New-GatewayEvent 3 'NATIVE' $auditB 'OwnerClosed'),(New-GatewayEvent 2 'FAILURE' $auditB $cleanup))},
    @{Name='another failure';Events=@(New-GatewayEvent 2 'FAILURE' $auditB 'initialize|GW_EXCHANGE_WAIT')},
    @{Name='another process';Events=@(New-GatewayEvent 2 'FAILURE' $auditB $cleanup 99)})){
    Reset-Case;$script:busyCaptures=3;$script:gatewayEvents=$other.Events;$null=Invoke-Case
    Assert-Case (($script:calls -join ',') -ceq 'stop:HyperWatchCore' -and $script:captures -eq 4) ('the Host Helper keeps running: '+$other.Name)
}
Write-Output ('{"verdict":"PASS","cases":'+$cases+'}')
