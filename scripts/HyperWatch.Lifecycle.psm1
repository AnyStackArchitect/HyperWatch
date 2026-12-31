# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Initialize-HyperWatchLifecycleType {
    if(-not ('HyperWatch.Lifecycle.NativeLease' -as [type])){
        $native=Join-Path $PSScriptRoot 'HyperWatch.LifecycleNative.cs'
        if(-not(Test-Path -LiteralPath $native -PathType Leaf)){$native=Join-Path (Split-Path -Parent $PSScriptRoot) 'services/GatewayOwner.LifecycleNative.cs'}
        Add-Type -Path $native -ErrorAction Stop
    }
}
function Enter-HyperWatchLifecycle([string]$ScriptPath,[string]$Action,[switch]$IntentOnly) {
    Initialize-HyperWatchLifecycleType
    $delegation=Get-Variable -Name HyperWatchPrivateLifecycleDelegation -Scope Global -ErrorAction SilentlyContinue
    if($null -ne $delegation){
        $capability=$delegation.Value
        Remove-Variable -Name HyperWatchPrivateLifecycleDelegation -Scope Global -Force
        return [HyperWatch.Lifecycle.NativeLease]::Claim($capability,$ScriptPath,[Management.Automation.Runspaces.Runspace]::DefaultRunspace.InstanceId,$Action)
    }
    if($IntentOnly){return [HyperWatch.Lifecycle.NativeLease+SetupLease]::AcquireIntent()}
    return [HyperWatch.Lifecycle.NativeLease+SetupLease]::Acquire()
}
function Get-HyperWatchCoreRestartDue {
    # After a crash Windows restarts Core on a timer. Event 7031 has the service
    # name, the crash count, the delay in milliseconds and the action.
    $now=[DateTime]::UtcNow;$due=$null
    foreach($event in @(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager';Id=7031;StartTime=$now.ToLocalTime().AddMinutes(-10)} -ErrorAction SilentlyContinue)){
        $delay=[long]0
        if($event.Properties.Count -lt 3 -or [string]$event.Properties[0].Value -cne 'HyperWatch Core' -or
            -not [long]::TryParse([string]$event.Properties[2].Value,[ref]$delay) -or $delay -lt 0 -or $delay -gt 600000){continue}
        $at=$event.TimeCreated.ToUniversalTime().AddMilliseconds($delay+5000)
        if($at -gt $now -and ($null -eq $due -or $at -gt $due)){$due=$at}
    }
    return $due
}
function Stop-HyperWatchCoreForLifecycle {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    while($true){
        try{Stop-Service -Name HyperWatchCore -ErrorAction Stop;break}catch{
            # Windows refuses to stop a service that is still starting (error
            # 1061). A crashed Core can be started again at any moment.
            $refusal=$_.Exception.GetBaseException()
            if($refusal -isnot [ComponentModel.Win32Exception] -or $refusal.NativeErrorCode -ne 1061 -or $clock.ElapsedMilliseconds -ge 60000){throw}
            Start-Sleep -Milliseconds 250
        }
    }
    (Get-Service HyperWatchCore -ErrorAction Stop).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(60))
}
function Clear-HyperWatchPendingCoreRestart {
    param([Parameter(Mandatory)]$Before,[Parameter(Mandatory)][string]$InstallPath)
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    # Every crash queues its own restart, and stopping the service cancels none
    # of them. While the service is disabled each one fails and is used up.
    $due=Get-HyperWatchCoreRestartDue
    if($null -eq $due -or $Before.StartMode -ceq 'Disabled'){return}
    Set-HyperWatchServiceStartupMode -Name HyperWatchCore -Mode Disabled
    try{
        while($null -ne $due){
            # One restart can start just before the service was disabled.
            if((Assert-HyperWatchServiceLeaseIdentity $Before $InstallPath).State -cne 'Stopped'){Stop-HyperWatchCoreForLifecycle}
            Start-Sleep -Milliseconds 500
            $due=Get-HyperWatchCoreRestartDue
        }
    }finally{Set-HyperWatchServiceStartupMode -Name HyperWatchCore -Mode $Before.StartMode}
}
function Restart-HyperWatchHeldHostHelper {
    param([Parameter(Mandatory)][string]$InstallPath)
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    # When its cleanup of a failed gateway fails, the Host Helper keeps the
    # gateway and the runtime lock until its process ends. The cleanup is over
    # by then, so ending the process interrupts nothing, like a Windows restart.
    # The events only give a reason to restart the service. They prove nothing
    # about the gateway, which every later step checks itself.
    $definition=@(Get-HyperWatchServiceDefinitions $InstallPath|Where-Object Name -ceq 'HyperWatchHostHelper')
    if($definition.Count -ne 1){throw 'HW_LIFECYCLE_HELPER_DEFINITION'}
    $before=Get-HyperWatchOwnedServiceState $definition[0] $InstallPath
    if($before.State -cne 'Running'){return $false}
    $service=Get-CimInstance Win32_Service -Filter "Name='HyperWatchHostHelper'" -ErrorAction Stop
    $scriptPath=Join-Path ([IO.Path]::GetFullPath($InstallPath)) 'scripts\Start-HyperWatchHostHelper.ps1'
    $process=@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction Stop|Where-Object {
        $_.ParentProcessId -eq $service.ProcessId -and ([string]$_.CommandLine).IndexOf($scriptPath,[StringComparison]::OrdinalIgnoreCase) -ge 0})
    if($process.Count -ne 1){return $false}
    $pattern='\AHW_GATEWAY_(?:NATIVE|FAILURE)\|1\.3\.9\|9\|[0-9a-f]{40}\|[0-9a-f]{40}\|'+[int]$process[0].ProcessId+'\|([0-9a-f-]{36})\|(OwnerClosed|cleanup\|GW_[A-Z0-9_]+)\z'
    $held=[Collections.Generic.HashSet[string]]::new()
    foreach($event in @(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application';Id=@(1366,1368);StartTime=$process[0].CreationDate} -ErrorAction SilentlyContinue|Sort-Object RecordId)){
        $raw=if($event.Properties.Count -eq 1){[string]$event.Properties[0].Value}else{[string]$event.Message}
        $match=[regex]::Match($raw.Trim(),$pattern)
        if(-not $match.Success){continue}
        if($match.Groups[2].Value -ceq 'OwnerClosed'){$null=$held.Remove($match.Groups[1].Value)}else{$null=$held.Add($match.Groups[1].Value)}
    }
    if(-not $held.Count){return $false}
    Stop-Service -Name HyperWatchHostHelper -ErrorAction Stop
    (Get-Service HyperWatchHostHelper -ErrorAction Stop).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(60))
    $null=Assert-HyperWatchServiceLeaseIdentity $before $InstallPath
    Start-Service -Name HyperWatchHostHelper -ErrorAction Stop
    (Get-Service HyperWatchHostHelper -ErrorAction Stop).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(30))
    return $true
}
function Suspend-HyperWatchCoreForLifecycle {
    param([Parameter(Mandatory)]$Lease,[Parameter(Mandatory)][string]$InstallPath,[switch]$Reacquire,[switch]$Held,[ref]$BeforeState)
    if($Lease -isnot [HyperWatch.Lifecycle.NativeLease+SetupLease]){throw 'HW_LIFECYCLE_PARENT_REQUIRED'}
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    Assert-HyperWatchInstalledExecutionTrust $InstallPath
    $definition=@(Get-HyperWatchServiceDefinitions $InstallPath|Where-Object Name -ceq 'HyperWatchCore')
    if($definition.Count -ne 1){throw 'HW_LIFECYCLE_CORE_DEFINITION'}
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $before=Get-HyperWatchOwnedServiceState $definition[0] $InstallPath
    while($before.State -notin @('Running','Stopped') -and $clock.ElapsedMilliseconds -lt 60000){
        Start-Sleep -Milliseconds 250
        $before=Get-HyperWatchOwnedServiceState $definition[0] $InstallPath
    }
    if($before.State -notin @('Running','Stopped')){throw 'HW_LIFECYCLE_CORE_TRANSITION'}
    $before=Resolve-HyperWatchCrashedCoreState $before
    # Return ownership of the original restoration obligation before stopping.
    # This snapshot is not native/runtime closure authority.
    if($null -ne $BeforeState){$BeforeState.Value=$before}
    if($before.Running){Stop-HyperWatchCoreForLifecycle}
    $busy=$null;$startedAgain=0;$helperRestarted=$false
    while($true){
        $current=Assert-HyperWatchServiceLeaseIdentity $before $InstallPath
        if($current.State -cne 'Stopped'){
            if(++$startedAgain -gt 5){throw 'HW_LIFECYCLE_CORE_NOT_STOPPED'}
            Stop-HyperWatchCoreForLifecycle
            continue
        }
        # Windows must not start Core while the caller changes it.
        if($null -ne (Get-HyperWatchCoreRestartDue) -and $before.StartMode -cne 'Disabled'){Clear-HyperWatchPendingCoreRestart $before $InstallPath;continue}
        # Without a gateway, Setup holds the runtime from its start.
        if($Held){break}
        try{if($Reacquire){$Lease.ReacquireAfterMaintenance()}else{$Lease.CaptureRuntime()};break}catch{
            # Busy is the sole retryable result. In particular, an abandoned
            # native owner is retained for reconciliation, never retried green.
            $failure=$_.Exception.ToString()
            if($failure -notmatch 'HW_LIFECYCLE_BUSY' -or $failure -match 'HW_LIFECYCLE_ABANDONED'){throw}
            # A gateway that is still starting needs up to five minutes to end.
            if($null -eq $busy){$busy=[Diagnostics.Stopwatch]::StartNew()}
            if($busy.ElapsedMilliseconds -ge 360000){throw}
            if(-not $helperRestarted){$helperRestarted=Restart-HyperWatchHeldHostHelper $InstallPath}
            Start-Sleep -Milliseconds 250
        }
    }
    return $before
}
function Resume-HyperWatchCoreAfterLifecycle {
    param([Parameter(Mandatory)]$Before,[Parameter(Mandatory)][string]$InstallPath)
    # Callers outside Setup (the publication recovery tool) have not loaded it.
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    $current=Assert-HyperWatchServiceLeaseIdentity $Before $InstallPath
    if($current.State -cne 'Stopped'){throw 'HW_LIFECYCLE_CORE_NOT_STOPPED'}
    if($Before.Running){Start-Service -Name HyperWatchCore -ErrorAction Stop}
}
function Complete-HyperWatchManagedMaintenanceRuntime {
    param([Parameter(Mandatory)]$Lease,[Parameter(Mandatory)][object[]]$Before,[Parameter(Mandatory)][string]$InstallPath,[ref]$ActivationReleased)
    if($Lease -isnot [HyperWatch.Lifecycle.NativeLease+SetupLease]){throw 'HW_LIFECYCLE_PARENT_REQUIRED'}
    $names=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
    if($Before.Count-ne3-or@($Before|Select-Object -ExpandProperty Name -Unique).Count-ne3-or
       @($Before|Where-Object {$_.Name-cnotin$names-or$_.State-cnotin@('Running','Stopped')}).Count){throw 'HW_LIFECYCLE_RUNTIME_BEFORE_REQUIRED'}
    $core=@($Before|Where-Object Name -ceq 'HyperWatchCore')[0]
    $helper=@($Before|Where-Object Name -ceq 'HyperWatchHostHelper')[0]
    if($core.Running-and-not$helper.Running){throw 'HW_LIFECYCLE_CORE_HELPER_STATE'}
    $reacquired=$false
    if(-not$core.Running){
        # Prove the temporary native owner actually closed before stopping its
        # helper. The original state snapshot is never closure authority.
        $null=Suspend-HyperWatchCoreForLifecycle -Lease $Lease -InstallPath $InstallPath -Reacquire
        $reacquired=$true
        if($null-ne$ActivationReleased){$ActivationReleased.Value=$false}
    }
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    $offline=Get-Module HyperWatch.Offline
    & $offline {param($states,$install) Restore-HyperWatchOfflineServices -States $states -InstallPath $install} $Before $InstallPath
    return [pscustomobject]@{runtimeReacquired=$reacquired;runtimeStopped=(-not$core.Running)}
}
function Invoke-HyperWatchLifecycleChild {
    param([Parameter(Mandatory)]$Lease,[Parameter(Mandatory)][string[]]$Arguments,[hashtable]$FreshTransaction)
    # Retain the transaction in this process. No orphaned privileged child or
    # inherited handle remains when Setup terminates. The isolated runspace
    # receives the actual one-use capability privately, before execution.
    $prefix=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File')
    if($Arguments.Count -lt 6){throw 'HW_LIFECYCLE_CHILD_ARGUMENTS'}
    for($i=0;$i -lt $prefix.Count;$i++){if($Arguments[$i] -cne $prefix[$i]){throw 'HW_LIFECYCLE_CHILD_ARGUMENTS'}}
    $child=[IO.Path]::GetFullPath($Arguments[5])
    if((Split-Path $child -Leaf) -cnotin @('Install-HyperWatch.ps1','Uninstall-HyperWatch.ps1')){throw 'HW_LIFECYCLE_CHILD_ARGUMENTS'}
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
    Assert-HyperWatchStatePath $child
    $runspace=[Management.Automation.Runspaces.RunspaceFactory]::CreateRunspace()
    $powershell=$null;$token=$null
    $originalConfig=[Environment]::GetEnvironmentVariable('HYPERWATCH_CONFIG_PATH','Process')
    try{
        $runspace.Open()
        $action=if((Split-Path $child -Leaf) -ceq 'Uninstall-HyperWatch.ps1'){'Uninstall'}elseif($Arguments -ccontains '-Repair'){'Repair'}else{'Install'}
        $token=$Lease.Delegate($child,$runspace.InstanceId,$action)
        $text=$token.ReadScript();$parseTokens=$null;$parseErrors=$null
        $ast=[Management.Automation.Language.Parser]::ParseInput($text,$child,[ref]$parseTokens,[ref]$parseErrors)
        if($parseErrors.Count){throw 'HW_LIFECYCLE_CHILD_PARSE_FAILED'}
        $ownedScript=$ast.GetScriptBlock()
        $runspace.SessionStateProxy.SetVariable('HyperWatchPrivateLifecycleDelegation',$token)
        if($null -ne $FreshTransaction){
            if($action -cnotin @('Install','Uninstall')){throw 'Only a clean Install and its rollback can share fresh destination custody.'}
            $runspace.SessionStateProxy.SetVariable('HyperWatchFreshInstallTransaction',$FreshTransaction)
        }
        $powershell=[Management.Automation.PowerShell]::Create();$powershell.Runspace=$runspace
        $parameters=@{}
        for($i=6;$i -lt $Arguments.Count;$i++){
            $name=$Arguments[$i]
            if($name -cnotmatch '^-[A-Za-z][A-Za-z0-9]*$'){throw 'HW_LIFECYCLE_CHILD_ARGUMENTS'}
            $key=$name.Substring(1);if($parameters.ContainsKey($key)){throw 'HW_LIFECYCLE_CHILD_ARGUMENTS'}
            if($i+1 -lt $Arguments.Count -and $Arguments[$i+1] -notmatch '^-[A-Za-z][A-Za-z0-9]*$'){$i++;$parameters[$key]=$Arguments[$i]}
            else{$parameters[$key]=$true}
        }
        $null=$powershell.AddScript('param($OwnedLifecycleScript,$BoundLifecycleParameters) & $OwnedLifecycleScript @BoundLifecycleParameters').AddArgument($ownedScript).AddArgument($parameters)
        try{$output=$powershell.Invoke()}catch{
            $reason=$powershell.InvocationStateInfo.Reason
            if($reason -is [Management.Automation.RuntimeException]){
                throw [InvalidOperationException]::new(('HW_LIFECYCLE_CHILD_FAILED: '+$reason.Message+' '+$reason.ErrorRecord.ScriptStackTrace),$_.Exception)
            }
            throw
        }
        if($powershell.HadErrors){throw ('HW_LIFECYCLE_CHILD_FAILED: '+($powershell.Streams.Error -join [Environment]::NewLine))}
        $output
        $global:LASTEXITCODE=0
    }finally{
        if($powershell){$powershell.Dispose()}
        $runspace.Dispose()
        if($token){$Lease.CancelUnused($token)}
        [Environment]::SetEnvironmentVariable('HYPERWATCH_CONFIG_PATH',$originalConfig,'Process')
    }
}
Export-ModuleMember -Function Enter-HyperWatchLifecycle,Invoke-HyperWatchLifecycleChild,Suspend-HyperWatchCoreForLifecycle,Resume-HyperWatchCoreAfterLifecycle,Complete-HyperWatchManagedMaintenanceRuntime
