# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# An offline lifecycle operation owns both task admission and a held OS file lease.
# This module is Windows-specific. It never terminates unrelated processes.
Set-StrictMode -Version 2.0

function Get-HyperWatchProcessInventory {
    # Keep every process, including arbitrarily named descendants. Retrieve only
    # the fields used for ownership and PID creation identity.
    @(Get-CimInstance -ClassName Win32_Process -Property ProcessId,ParentProcessId,CreationDate,ExecutablePath,CommandLine,Name -ErrorAction Stop)
}

function Get-HyperWatchProcessCreationTime {
    param($Value)
    if ($null -eq $Value) { return $null }
    try { return [DateTime]$Value } catch { return $null }
}

function Test-HyperWatchProcessDescendant {
    param($Parent,$Child)
    if ([int]$Child.ParentProcessId -ne [int]$Parent.ProcessId) { return $false }
    $parentCreated=Get-HyperWatchProcessCreationTime $Parent.CreationDate
    $childCreated=Get-HyperWatchProcessCreationTime $Child.CreationDate
    if ($null -eq $parentCreated -or $null -eq $childCreated) { return $false }
    # Win32_Process.ParentProcessId can outlive the real parent relationship after PID
    # reuse. A process created before the supposed parent cannot be its descendant.
    return $childCreated -ge $parentCreated
}

function Test-HyperWatchManagedProcessEntryPoint {
    param($Process,[string]$InstallPath)
    $root=[IO.Path]::GetFullPath($InstallPath).TrimEnd('\','/') + '\'
    $command=([string]$Process.CommandLine).Replace('/','\').Trim()
    $executable=[string]$Process.ExecutablePath
    if([string]::IsNullOrWhiteSpace($executable) -or [string]::IsNullOrWhiteSpace($command)){ return $false }

    $exeName=[IO.Path]::GetFileName($executable.Replace('/','\'))
    try { $resolvedEntryExecutable=[IO.Path]::GetFullPath($executable) } catch { return $false }

    $expectedServiceHost=[IO.Path]::GetFullPath((Join-Path $root 'runtime\service\HyperWatch.ServiceHost.exe'))
    if($resolvedEntryExecutable.Equals($expectedServiceHost,[StringComparison]::OrdinalIgnoreCase)){
        foreach($role in @('core','collector','helper')){
            $quoted=('"'+$expectedServiceHost+'" '+$role)
            $plain=($expectedServiceHost+' '+$role)
            if($command.Equals($quoted,[StringComparison]::OrdinalIgnoreCase) -or
               $command.Equals($plain,[StringComparison]::OrdinalIgnoreCase)){
                return $true
            }
        }
        return $false
    }

    if($exeName -in @('powershell.exe','pwsh.exe')){
        try {
            $trustedExecutable=[IO.Path]::GetFullPath([string](Get-Command $exeName -ErrorAction Stop).Source)
        } catch { return $false }
        if(-not $resolvedEntryExecutable.Equals($trustedExecutable,[StringComparison]::OrdinalIgnoreCase)){ return $false }

        $match=[regex]::Match($command,'(?i)(?:^|\s)-File\s+(?:"([^"]+)"|''([^'']+)''|(\S+))')
        if(-not $match.Success){ return $false }
        $scriptPath=''
        foreach($index in @(1,2,3)){
            if($match.Groups[$index].Success){$scriptPath=$match.Groups[$index].Value;break}
        }
        if(-not $scriptPath){ return $false }
        try { $resolved=[IO.Path]::GetFullPath($scriptPath) } catch { return $false }
        foreach($relative in @(
            'scripts\Start-HyperWatch.ps1',
            'scripts\Manage-HyperWatchCollectionIdentity.ps1',
            'scripts\Start-HyperWatchCore.ps1',
            'scripts\Start-HyperWatchCollector.ps1',
            'scripts\Start-HyperWatchHostHelper.ps1'
        )){
            if($resolved.Equals(($root+$relative),[StringComparison]::OrdinalIgnoreCase)){ return $true }
        }
        return $false
    }

    $expectedNode=[IO.Path]::GetFullPath((Join-Path $root 'runtime\node\node.exe'))
    if(-not $resolvedEntryExecutable.Equals($expectedNode,[StringComparison]::OrdinalIgnoreCase)){ return $false }

    foreach($relative in @('src\bootstrap.mjs','src\server.mjs')){
        $entry=[IO.Path]::GetFullPath(($root+$relative))
        $escaped=[regex]::Escape($entry)
        $pattern='(?i)(?:^|\s)(?:"'+$escaped+'"|'''+$escaped+'''|'+$escaped+')(?=\s|$)'
        if([regex]::IsMatch($command,$pattern)){ return $true }
    }
    return $false
}

function Find-HyperWatchManagedProcess {
    param([string]$InstallPath,[hashtable]$Known)
    $root=[IO.Path]::GetFullPath($InstallPath).TrimEnd('\','/') + '\'
    $processes=@(Get-HyperWatchProcessInventory)
    $matched=@{}
    foreach ($item in $processes) {
        $key=[string]$item.ProcessId
        $created=[string]$item.CreationDate
        $ours=Test-HyperWatchManagedProcessEntryPoint -Process $item -InstallPath $root
        if ($ours -or ($Known.ContainsKey($key) -and $Known[$key] -eq $created)) {
            if ($item.ProcessId -ne $PID) { $matched[$key]=$item; $Known[$key]=$created }
        }
    }
    # Remember descendants before stopping their parent, including subsequently orphaned children.
    do {
        $added=$false
        foreach ($item in $processes) {
            $key=[string]$item.ProcessId
            $parentKey=[string]$item.ParentProcessId
            if ($item.ProcessId -ne $PID -and -not $matched.ContainsKey($key) -and $matched.ContainsKey($parentKey)) {
                $parent=$matched[$parentKey]
                if (Test-HyperWatchProcessDescendant -Parent $parent -Child $item) {
                    $matched[$key]=$item; $Known[$key]=[string]$item.CreationDate; $added=$true
                }
            }
        }
    } while ($added)
    @($matched.Values)
}

function Stop-HyperWatchManagedProcess {
    param([string]$InstallPath,[hashtable]$Known)
    $failures=@()
    foreach ($item in @(Find-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known)) {
        $key=[string]$item.ProcessId
        $expected=[string]$Known[$key]
        try {
            $current=Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = {0}" -f [int]$item.ProcessId) -ErrorAction Stop
            if (-not $current) { continue }
            if ([string]$current.CreationDate -ne $expected) {
                $failures += "PID $key identity changed before shutdown; refusing to terminate it."
                continue
            }
            try {
                Stop-Process -Id ([int]$item.ProcessId) -Force -ErrorAction Stop
            } catch {
                # The process can exit naturally after the identity check but before
                # Stop-Process executes. Re-prove the PID before treating that race as
                # a shutdown failure; a missing or reused PID means the owned process
                # is already gone and must not be restarted or killed by identity.
                $after=Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = {0}" -f [int]$item.ProcessId) -ErrorAction SilentlyContinue
                if (-not $after -or [string]$after.CreationDate -ne $expected) { continue }
                $failures += "PID $key termination: $($_.Exception.Message)"
            }
        } catch {
            $failures += "PID $key termination preflight: $($_.Exception.Message)"
        }
    }
    if ($failures.Count) {
        throw ('Managed process termination could not be proven safe: '+($failures -join '; '))
    }
}

function Assert-HyperWatchTaskOwner {
    param(
        $Task,
        [string]$InstallPath,
        [string[]]$AllowedRelativeScripts=@('scripts\Start-HyperWatch.ps1','scripts\Manage-HyperWatchCollectionIdentity.ps1')
    )
    $root=[IO.Path]::GetFullPath($InstallPath).TrimEnd('\','/') + '\'
    if (@($Task.Actions).Count -ne 1) { throw 'Managed task has an unexpected action count; no task was changed.' }
    $action=$Task.Actions[0]
    $arguments=[string]$action.Arguments
    $rawExecutable=([string]$action.Execute).Trim()
    $executable=[IO.Path]::GetFileName($rawExecutable.Replace('/','\'))
    if ($executable -notin @('powershell.exe','pwsh.exe')) { throw 'Managed task is not a PowerShell file action.' }

    # Legacy HyperWatch tasks may store the bare executable name. If a task stores
    # an explicit path, require it to be the currently trusted PowerShell binary;
    # a foreign same-named executable must never satisfy task ownership.
    if($rawExecutable -match '[\\/]' -or [IO.Path]::IsPathRooted($rawExecutable)){
        $expanded=[Environment]::ExpandEnvironmentVariables($rawExecutable)
        try { $resolvedExecutable=[IO.Path]::GetFullPath($expanded) }
        catch { throw "Task '$($Task.TaskName)' has an invalid PowerShell executable path." }
        $trustedCommand=Get-Command $executable -ErrorAction Stop
        $trustedExecutable=[IO.Path]::GetFullPath([string]$trustedCommand.Source)
        if(-not $resolvedExecutable.Equals($trustedExecutable,[StringComparison]::OrdinalIgnoreCase)){
            throw "Task '$($Task.TaskName)' uses an untrusted PowerShell executable path."
        }
    }
    $match=[regex]::Match($arguments,'(?i)(?:^|\s)-File\s+(?:"([^"]+)"|''([^'']+)''|(\S+))')
    $scriptPath=''
    if ($match.Success) {
        foreach ($index in @(1,2,3)) { if ($match.Groups[$index].Success) { $scriptPath=$match.Groups[$index].Value; break } }
    }
    $valid=$false
    if ($scriptPath) {
        $resolved=[IO.Path]::GetFullPath($scriptPath)
        foreach ($relative in $AllowedRelativeScripts) {
            if ($resolved.Equals(($root+$relative),[StringComparison]::OrdinalIgnoreCase)) { $valid=$true }
        }
    }
    if (-not $valid) { throw "Task '$($Task.TaskName)' does not belong to this installation; refusing to stop it." }
}

function Get-HyperWatchTaskPrincipalSid {
    param($Task)
    $userId=[string]$Task.Principal.UserId
    if([string]::IsNullOrWhiteSpace($userId)){
        throw "Task '$($Task.TaskName)' has no resolvable principal."
    }
    if($userId -in @('SYSTEM','NT AUTHORITY\SYSTEM')){ return 'S-1-5-18' }
    try {
        return ([System.Security.Principal.NTAccount]::new($userId)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        throw "Task '$($Task.TaskName)' principal SID could not be resolved: $($_.Exception.Message)"
    }
}

function Assert-HyperWatchTaskLeaseIdentity {
    param($Task,$State)
    if(-not $State -or [string]::IsNullOrWhiteSpace([string]$State.PrincipalSid)){
        throw "Task '$($Task.TaskName)' offline lease does not contain a principal SID."
    }
    $currentSid=Get-HyperWatchTaskPrincipalSid -Task $Task
    if($currentSid -ne [string]$State.PrincipalSid){
        throw "Task '$($Task.TaskName)' principal changed during the offline lifecycle operation."
    }
}

function Test-HyperWatchDatabaseExclusive {
    param([string]$DataPath)
    foreach ($name in @('hyperwatch.db','hyperwatch.db-wal','hyperwatch.db-shm')) {
        $file=Join-Path $DataPath $name
        if (Test-Path -LiteralPath $file -PathType Leaf) {
            $handle=$null
            try { $handle=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None) }
            finally { if ($handle) { $handle.Dispose() } }
        }
    }
}

function Stop-HyperWatchOfflineTasksFailClosed {
    param(
        [object[]]$States,
        [string]$InstallPath,
        [string]$DataPath,
        [hashtable]$Known,
        [int]$TimeoutSeconds=30
    )

    $failures=@()
    $validated=@()
    # Prove every task still belongs to this installation before changing any of them.
    foreach ($before in $States) {
        try {
            $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath
            Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
            $validated += $before
        } catch {
            $failures += "$($before.Name) ownership: $($_.Exception.Message)"
        }
    }
    if ($failures.Count) {
        throw ('Fail-closed runtime shutdown refused because task ownership could not be proven: '+($failures -join '; '))
    }

    # Snapshot the newly restarted process tree before stopping the task wrappers so
    # descendants that become orphaned remain attributable to this installation.
    try { $null=@(Find-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known) }
    catch { $failures += ('process inventory: '+$_.Exception.Message) }

    foreach ($before in $validated) {
        try {
            $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath
            Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
            Disable-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop | Out-Null
        }
        catch { $failures += "$($before.Name) disable: $($_.Exception.Message)" }
    }
    foreach ($before in $validated) {
        try {
            $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath
            Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
            if ($task.State -in @('Running','Queued')) {
                Stop-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            }
        } catch { $failures += "$($before.Name) stop: $($_.Exception.Message)" }
    }
    if ($failures.Count) {
        throw ('Fail-closed runtime shutdown could not be initiated safely: '+($failures -join '; '))
    }

    # Scheduled Task stop requests can terminate only the PowerShell wrapper while
    # leaving owned Node descendants alive. Terminate only descendants whose
    # installation ownership and PID creation identity were already proven.
    Stop-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known

    $watch=[Diagnostics.Stopwatch]::StartNew()
    $last='No quiescent observation'
    do {
        try {
            $pending=@()
            foreach ($before in $validated) {
                $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
                Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath
                Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
                if ($task.Settings.Enabled -or $task.State -in @('Running','Queued')) { $pending += $before.Name }
            }
            $live=@(Find-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known)
            if ($live.Count) {
                Stop-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known
                $live=@(Find-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known)
            }
            if (-not $pending.Count -and -not $live.Count) {
                Test-HyperWatchDatabaseExclusive -DataPath $DataPath
                return
            }
            $last='tasks='+($pending -join ',')+'; processes='+(($live | ForEach-Object {[string]$_.ProcessId}) -join ',')
        } catch {
            $last=$_.Exception.Message
        }
        Start-Sleep -Milliseconds 100
    } while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds)

    throw ('Fail-closed runtime shutdown could not be proven before the deadline: '+$last)
}

function Restore-HyperWatchOfflineTasks {
    param(
        [object[]]$States,
        [int]$TimeoutSeconds=30,
        [Parameter(Mandatory=$true)][string]$InstallPath
    )
    $failures=@()
    # The tasks were owned when the lease was acquired, but maintenance can run
    # long enough for an external actor to replace a same-named task. Re-prove
    # every task before re-enabling or starting any of them.
    foreach ($before in $States) {
        try {
            $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath
            Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
        } catch {
            $failures += "$($before.Name) ownership: $($_.Exception.Message)"
        }
    }
    if ($failures.Count) {
        throw ('Runtime state restoration refused because task ownership could not be proven: '+($failures -join '; '))
    }

    # Restore enablement first; start the helper before the application.
    foreach ($before in $States) {
        try {
            $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath
            Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
            if ($before.Enabled) { Enable-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop | Out-Null }
            else { Disable-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop | Out-Null }
        } catch { $failures += "$($before.Name): $($_.Exception.Message)" }
    }
    foreach ($before in @($States | Sort-Object @{Expression={if($_.Name -match 'Identity Helper'){0}else{1}}})) {
        try {
            $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath
            Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
            if ($before.Running -and $task.State -notin @('Running','Queued')) {
                # A task may legitimately have been Running while future triggers were disabled.
                # Temporarily enable only this owned task for the explicit restart, then restore
                # disabled admission even when Start-ScheduledTask fails.
                if (-not $before.Enabled) { Enable-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop | Out-Null }
                try { Start-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop }
                finally { if (-not $before.Enabled) { Disable-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop | Out-Null } }
            }
            elseif (-not $before.Running -and $task.State -in @('Running','Queued')) {
                Stop-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            }
        } catch { $failures += "$($before.Name): $($_.Exception.Message)" }
    }
    if ($failures.Count) { throw ('Runtime state restoration failed: '+($failures -join '; ')) }
    $watch=[Diagnostics.Stopwatch]::StartNew()
    do {
        $pending=@()
        foreach ($before in $States) {
            $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath
            Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
            if ([bool]$task.Settings.Enabled -ne $before.Enabled -or
                ($before.Running -and $task.State -ne 'Running') -or
                (-not $before.Running -and $task.State -in @('Running','Queued'))) { $pending += $before.Name }
        }
        if (-not $pending.Count) { return }
        Start-Sleep -Milliseconds 100
    } while ($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw ('Prior runtime state was not restored within the deadline: '+($pending -join ', '))
}


function Get-HyperWatchServiceDefinitions {
    param([Parameter(Mandatory=$true)][string]$InstallPath)
    $root=[IO.Path]::GetFullPath($InstallPath)
    $serviceHostPath=[IO.Path]::GetFullPath((Join-Path $root 'runtime\service\HyperWatch.ServiceHost.exe'))
    if(-not(Test-Path -LiteralPath $serviceHostPath -PathType Leaf)){throw 'HyperWatch Windows service host is missing. Choose Repair in Setup from the package that installed HyperWatch to put it back.'}
    @(
        [pscustomobject]@{Name='HyperWatchCore';DisplayName='HyperWatch Core';Role='core';FixedAccount='NT AUTHORITY\LocalService';StopOrder=0;StartOrder=2;HostPath=$serviceHostPath},
        [pscustomobject]@{Name='HyperWatchCollector';DisplayName='HyperWatch Collector';Role='collector';FixedAccount='';StopOrder=1;StartOrder=1;HostPath=$serviceHostPath},
        [pscustomobject]@{Name='HyperWatchHostHelper';DisplayName='HyperWatch Host Helper';Role='helper';FixedAccount='LocalSystem';StopOrder=2;StartOrder=0;HostPath=$serviceHostPath}
    )
}

function Test-HyperWatchOwnedImagePath([string]$HostPath,[string]$Role,[string]$Actual){
    $full=[IO.Path]::GetFullPath($HostPath)
    $actualPath=([string]$Actual).Trim()
    $quoted=('"{0}" {1}' -f $full,$Role)
    if($actualPath.Equals($quoted,[StringComparison]::OrdinalIgnoreCase)){return $true}
    if($full -match '\s'){return $false}
    return $actualPath.Equals(('{0} {1}' -f $full,$Role),[StringComparison]::OrdinalIgnoreCase)
}

function Get-HyperWatchOwnedServiceState {
    param(
        [Parameter(Mandatory=$true)]$Definition,
        [Parameter(Mandatory=$true)][string]$InstallPath
    )
    $registry="HKLM:\SYSTEM\CurrentControlSet\Services\$($Definition.Name)"
    $service=Get-CimInstance -ClassName Win32_Service -Property Name,DisplayName,StartName,StartMode,State -Filter ("Name='"+([string]$Definition.Name).Replace("'","''")+"'") -ErrorAction SilentlyContinue
    if(-not $service -or -not(Test-Path -LiteralPath $registry)){
        throw "HyperWatch service '$($Definition.Name)' is not completely registered."
    }
    $state=Get-ItemProperty -LiteralPath $registry -ErrorAction Stop
    if(-not (Test-HyperWatchOwnedImagePath ([string]$Definition.HostPath) ([string]$Definition.Role) ([string]$state.ImagePath))){
        throw "HyperWatch service '$($Definition.Name)' ImagePath is not owned by this installation."
    }
    if(-not ([string]$service.DisplayName).Equals([string]$Definition.DisplayName,[StringComparison]::Ordinal)){
        throw "HyperWatch service '$($Definition.Name)' display name is not owned by this installation."
    }
    if([int]$state.ServiceSidType -ne 1){
        throw "HyperWatch service '$($Definition.Name)' does not have an unrestricted service SID."
    }
    $startName=[string]$service.StartName
    if([string]::IsNullOrWhiteSpace($startName)){throw "HyperWatch service '$($Definition.Name)' has no logon identity."}
    if($Definition.FixedAccount -and -not $startName.Equals([string]$Definition.FixedAccount,[StringComparison]::OrdinalIgnoreCase)){
        throw "HyperWatch service '$($Definition.Name)' has an unexpected logon identity."
    }
    try{
        $serviceSid=([System.Security.Principal.NTAccount]::new("NT SERVICE\$($Definition.Name)")).Translate([System.Security.Principal.SecurityIdentifier]).Value
    }catch{
        throw "HyperWatch service '$($Definition.Name)' SID could not be resolved: $($_.Exception.Message)"
    }
    $startMode=[string]$service.StartMode
    if($startMode -notin @('Auto','Manual','Disabled')){
        throw "HyperWatch service '$($Definition.Name)' has an unsupported start mode '$startMode'."
    }
    [pscustomobject]@{
        Name=[string]$Definition.Name
        Role=[string]$Definition.Role
        StartName=$startName
        ServiceSid=[string]$serviceSid
        StartMode=$startMode
        Running=([string]$service.State -eq 'Running')
        State=[string]$service.State
        ImagePath=[string]$state.ImagePath
    }
}

function Assert-HyperWatchServiceLeaseIdentity {
    param(
        [Parameter(Mandatory=$true)]$State,
        [Parameter(Mandatory=$true)][string]$InstallPath
    )
    $definition=@(Get-HyperWatchServiceDefinitions -InstallPath $InstallPath | Where-Object {$_.Name -eq $State.Name}) | Select-Object -First 1
    if(-not $definition){throw "Offline service lease references an unknown service '$($State.Name)'."}
    $current=Get-HyperWatchOwnedServiceState -Definition $definition -InstallPath $InstallPath
    if(-not ([string]$current.StartName).Equals([string]$State.StartName,[StringComparison]::OrdinalIgnoreCase)){
        throw "Service '$($State.Name)' logon identity changed during the offline lifecycle operation."
    }
    if([string]$current.ServiceSid -ne [string]$State.ServiceSid){
        throw "Service '$($State.Name)' SID changed during the offline lifecycle operation."
    }
    return $current
}

function Start-HyperWatchFailedHostHelper {
    param([Parameter(Mandatory=$true)][string]$InstallPath)
    # Windows restarts Core and the Collector after a failure, but not the Host
    # Helper. Maintenance of a local gateway needs it, also to finish a removal
    # that ended together with it. One that an administrator stopped has no
    # error, and stays stopped. 1077: not started since Windows started.
    $definition=@(Get-HyperWatchServiceDefinitions $InstallPath|Where-Object Name -ceq 'HyperWatchHostHelper')
    if($definition.Count -ne 1){throw 'HW_LIFECYCLE_HELPER_DEFINITION'}
    $before=Get-HyperWatchOwnedServiceState $definition[0] $InstallPath
    if($before.State -cne 'Stopped' -or $before.StartMode -ceq 'Disabled'){return $false}
    $service=Get-CimInstance -ClassName Win32_Service -Property Name,State,ExitCode -Filter "Name='HyperWatchHostHelper'" -ErrorAction Stop
    if([string]$service.State -ne 'Stopped' -or [int64]$service.ExitCode -in @(0,1077)){return $false}
    # Repair can also replace the files of a helper that cannot start. Every
    # caller reads the state of the services again and decides by that.
    try{
        Start-Service -Name HyperWatchHostHelper -ErrorAction Stop
        (Get-Service HyperWatchHostHelper -ErrorAction Stop).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(30))
    }catch{return $false}
    return $true
}
function Resolve-HyperWatchCrashedCoreState {
    param([Parameter(Mandatory=$true)]$State)
    # Windows restarts a Core that failed, so between two attempts it is only
    # stopped for a moment. Maintenance has to start it again as well. A Core
    # that an administrator stopped has no error, and stays stopped.
    if($State.Name -cne 'HyperWatchCore' -or $State.State -cne 'Stopped' -or $State.StartMode -ceq 'Disabled'){return $State}
    $core=Get-CimInstance -ClassName Win32_Service -Property Name,State,ExitCode -Filter "Name='HyperWatchCore'" -ErrorAction Stop
    $helper=Get-CimInstance -ClassName Win32_Service -Property Name,State -Filter "Name='HyperWatchHostHelper'" -ErrorAction Stop
    # 1077: Windows has not started the service since the last restart.
    $failed=[string]$core.State -ne 'Stopped' -or [int64]$core.ExitCode -notin @(0,1077)
    if(-not $failed -or $null -eq $helper -or [string]$helper.State -ne 'Running'){return $State}
    $resolved=$State.PSObject.Copy();$resolved.State='Running';$resolved.Running=$true
    return $resolved
}

function Set-HyperWatchServiceStartupMode {
    param([string]$Name,[ValidateSet('Auto','Manual','Disabled')][string]$Mode)
    $value=switch($Mode){'Auto'{'Automatic'}'Manual'{'Manual'}'Disabled'{'Disabled'}}
    Set-Service -Name $Name -StartupType $value -ErrorAction Stop
}

function Stop-HyperWatchOfflineServicesFailClosed {
    param(
        [object[]]$States,
        [string]$InstallPath,
        [string]$DataPath,
        [hashtable]$Known,
        [int]$TimeoutSeconds=30
    )
    $validated=@()
    foreach($before in $States){
        $null=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $InstallPath
        $validated += $before
    }
    $null=@(Find-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known)
    foreach($before in @($validated | Sort-Object @{Expression={
        if($_.Name -eq 'HyperWatchCore'){0}elseif($_.Name -eq 'HyperWatchCollector'){1}else{2}
    }})){
        $null=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $InstallPath
        Set-HyperWatchServiceStartupMode -Name $before.Name -Mode Disabled
    }
    foreach($before in @($validated | Sort-Object @{Expression={
        if($_.Name -eq 'HyperWatchCore'){0}elseif($_.Name -eq 'HyperWatchCollector'){1}else{2}
    }})){
        $null=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $InstallPath
        $service=Get-Service -Name $before.Name -ErrorAction Stop
        if($service.Status -ne 'Stopped'){
            Stop-Service -Name $before.Name -ErrorAction Stop
            $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds($TimeoutSeconds))
        }
    }

    $watch=[Diagnostics.Stopwatch]::StartNew()
    $last='No quiescent service observation'
    do{
        try{
            $pending=@()
            foreach($before in $validated){
                $current=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $InstallPath
                if($current.StartMode -ne 'Disabled' -or $current.State -ne 'Stopped'){$pending += $before.Name}
            }
            $live=@(Find-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known)
            if($live.Count){
                Stop-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known
                $live=@(Find-HyperWatchManagedProcess -InstallPath $InstallPath -Known $Known)
            }
            if(-not $pending.Count -and -not $live.Count){
                Test-HyperWatchDatabaseExclusive -DataPath $DataPath
                return
            }
            $last='services='+($pending -join ',')+'; processes='+(($live|ForEach-Object{[string]$_.ProcessId}) -join ',')
        }catch{$last=$_.Exception.Message}
        Start-Sleep -Milliseconds 100
    }while($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "Fail-closed service shutdown could not be proven before the deadline: $last"
}

function Restore-HyperWatchOfflineServices {
    param(
        [object[]]$States,
        [string]$InstallPath,
        [int]$TimeoutSeconds=30
    )
    foreach($before in $States){$null=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $InstallPath}

    foreach($before in $States){
        Set-HyperWatchServiceStartupMode -Name $before.Name -Mode ([string]$before.StartMode)
    }

    # Core uses the Host Helper: it stops before the Host Helper and starts after it.
    foreach($before in @($States | Where-Object {-not $_.Running} | Sort-Object @{Expression={
        if($_.Name -eq 'HyperWatchCore'){0}elseif($_.Name -eq 'HyperWatchCollector'){1}else{2}
    }})){
        $null=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $InstallPath
        $service=Get-Service -Name $before.Name -ErrorAction Stop
        if($service.Status -ne 'Stopped'){
            Stop-Service -Name $before.Name -ErrorAction Stop
            $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds($TimeoutSeconds))
        }
    }

    foreach($before in @($States | Where-Object {$_.Running} | Sort-Object @{Expression={
        if($_.Name -eq 'HyperWatchHostHelper'){0}elseif($_.Name -eq 'HyperWatchCollector'){1}else{2}
    }})){
        $null=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $InstallPath
        $service=Get-Service -Name $before.Name -ErrorAction Stop
        if($service.Status -ne 'Running'){
            $restoreDisabled=[string]$before.StartMode -eq 'Disabled'
            if($restoreDisabled){Set-HyperWatchServiceStartupMode -Name $before.Name -Mode Manual}
            try{
                Start-Service -Name $before.Name -ErrorAction Stop
                $service=Get-Service -Name $before.Name -ErrorAction Stop
                $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds($TimeoutSeconds))
            }finally{
                if($restoreDisabled){Set-HyperWatchServiceStartupMode -Name $before.Name -Mode Disabled}
            }
        }
    }

    $watch=[Diagnostics.Stopwatch]::StartNew()
    do{
        $pending=@()
        foreach($before in $States){
            $current=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $InstallPath
            if($current.StartMode -ne [string]$before.StartMode -or
               ($before.Running -and $current.State -ne 'Running') -or
               (-not $before.Running -and $current.State -ne 'Stopped')){
                $pending += $before.Name
            }
        }
        if(-not $pending.Count){return}
        Start-Sleep -Milliseconds 100
    }while($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw ('Prior service runtime state was not restored within the deadline: '+($pending -join ', '))
}

# A failed restore leaves all three services stopped and disabled on purpose, and
# the lifecycle state keeps the reason until HyperWatch runs again. Only that
# recorded state is recovered here. A service an administrator disabled, or a
# partly disabled runtime, is refused by name.
function Get-HyperWatchRestoreHoldCause([string]$DataPath){
    $path=Join-Path $DataPath 'lifecycle-state.json'
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){return ''}
    $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -gt 1048576){return ''}
    try{
        $state=Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
        if($state.PSObject.Properties['restoreHold']){
            $cause=if($state.restoreHold){[string]$state.restoreHold.cause}else{''}
            return $(if($cause -cin @('validation','host-settings','rollback')){$cause}else{''})
        }
        # HyperWatch 1.3.7 recorded only the last restore.
        if([string]$state.lastRestore.status -cne 'failed-post-restore-validation'){return ''}
        return $(if(([string]$state.lastRestore.error).StartsWith('Host reconciliation failed',[StringComparison]::Ordinal)){'host-settings'}else{'validation'})
    }catch{return ''}
}
# HyperWatch runs again, so the failed restore no longer explains anything. Without
# this, services that an administrator disables later would look like its work.
function Clear-HyperWatchRestoreHold {
    param([Parameter(Mandatory=$true)][string]$InstallPath,[Parameter(Mandatory=$true)][string]$DataPath)
    $dataBefore=$env:HYPERWATCH_DATA_DIR
    try{
        if(-not (Get-HyperWatchRestoreHoldCause $DataPath) -or [string](Get-Service -Name HyperWatchCore -ErrorAction Stop).Status -ne 'Running'){return}
        $env:HYPERWATCH_DATA_DIR=$DataPath
        $reply=(& (Join-Path $InstallPath 'runtime\node\node.exe') (Join-Path $InstallPath 'scripts\hyperwatch-lifecycle.mjs') clear-restore-hold 2>&1)-join ' '
        if($LASTEXITCODE -ne 0){throw $reply}
    }catch{Write-Warning ('HyperWatch runs again, but the record of the failed restore could not be cleared: '+$_.Exception.Message)}
    finally{$env:HYPERWATCH_DATA_DIR=$dataBefore}
}
# A restore that replaces the failed one writes everything again, so every reason
# counts here. It may then start the services that the failed one disabled.
function Test-HyperWatchServicesDisabledByRestore {
    param([Parameter(Mandatory=$true)][string]$InstallPath,[Parameter(Mandatory=$true)][string]$DataPath)
    $states=@(Get-HyperWatchServiceDefinitions $InstallPath|ForEach-Object {Get-HyperWatchOwnedServiceState $_ $InstallPath})
    return $states.Count -eq 3 -and @($states|Where-Object {$_.StartMode -ne 'Disabled' -or $_.State -ne 'Stopped'}).Count -eq 0 -and
        [bool](Get-HyperWatchRestoreHoldCause $DataPath)
}
function Resolve-HyperWatchDisabledServices {
    param([Parameter(Mandatory=$true)][string]$InstallPath,[Parameter(Mandatory=$true)][string]$DataPath,
        [Parameter(Mandatory=$true)][ValidateSet('Repair','Modify','Uninstall','Restore')][string]$Action,[switch]$Start)
    # The checks that follow report an incomplete or foreign service themselves.
    try{$states=@(Get-HyperWatchServiceDefinitions $InstallPath|ForEach-Object {Get-HyperWatchOwnedServiceState $_ $InstallPath})}catch{return}
    $disabled=@($states|Where-Object {$_.StartMode -eq 'Disabled' -and (-not $_.Running -or $_.Name -eq 'HyperWatchCore')})
    if(-not $disabled.Count){return}
    $hold=if(@($states|Where-Object {$_.StartMode -eq 'Disabled' -and $_.State -eq 'Stopped'}).Count -eq 3){Get-HyperWatchRestoreHoldCause $DataPath}else{''}
    if($hold -ceq 'validation' -and $Action -notin @('Modify','Restore')){
        try{
            if($Start){Start-HyperWatchRecoveredServices -States $states -InstallPath $InstallPath}
            else{foreach($state in $states){Set-HyperWatchServiceStartupMode -Name $state.Name -Mode Auto}}
        }catch{
            $cause=$_.Exception
            try{Undo-HyperWatchServiceRecovery -States $states -InstallPath $InstallPath}
            catch{throw [AggregateException]::new('The HyperWatch services could not be started after the failed restore, or disabled again.',[Exception[]]@($cause,$_.Exception))}
            throw [InvalidOperationException]::new(('A restore failed its checks, and the restored services still do not start: '+$cause.Message+' They are disabled again. Fix that cause, or restore another backup, then run Setup again.'),$cause)
        }
        return $states
    }
    # Gateway removal only needs Core, and a Host Helper that is already running.
    if($Action -eq 'Uninstall' -and -not @($states|Where-Object {($_.Name -eq 'HyperWatchCore' -and $_.StartMode -eq 'Disabled') -or ($_.Name -eq 'HyperWatchHostHelper' -and -not $_.Running)}).Count){return}
    $names=@($disabled|ForEach-Object {$_.Name}) -join ', '
    $message=if($hold -ceq 'validation'){'A restore failed its checks, so the HyperWatch services are disabled. Run Repair first, then '+$Action+'.'}
        elseif($hold -ceq 'host-settings' -and $Action -in @('Repair','Modify')){'A restore could not write the settings of this server, so the HyperWatch services are disabled. Run the restore again.'}
        elseif($hold -ceq 'rollback' -and $Action -in @('Repair','Modify')){'A restore failed and could not put the previous data back, so the HyperWatch services are disabled. Restore a backup.'}
        else{'These HyperWatch services are disabled: '+$names+'. Set them to Automatic in Windows Services, then run '+$(if($Action -eq 'Restore'){'the restore'}else{'Setup'})+' again.'}
    $refusal=[InvalidOperationException]::new('GW_MAINTENANCE_SERVICE_DISABLED: '+$message)
    $refusal.Data['HyperWatchServicesDisabled']=$true
    throw $refusal
}
function Undo-HyperWatchServiceRecovery {
    param([Parameter(Mandatory=$true)][object[]]$States,[Parameter(Mandatory=$true)][string]$InstallPath,[switch]$StoppedOnly)
    if(-not $StoppedOnly){Restore-HyperWatchOfflineServices -States $States -InstallPath $InstallPath -TimeoutSeconds 60;return}
    foreach($state in $States){
        if((Assert-HyperWatchServiceLeaseIdentity -State $state -InstallPath $InstallPath).State -eq 'Stopped'){Set-HyperWatchServiceStartupMode -Name $state.Name -Mode Disabled}
    }
}
function Start-HyperWatchRecoveredServices {
    param([Parameter(Mandatory=$true)][object[]]$States,[Parameter(Mandatory=$true)][string]$InstallPath)
    $running=@($States|ForEach-Object {$copy=$_.PSObject.Copy();$copy.StartMode='Auto';$copy.Running=$true;$copy.State='Running';$copy})
    Restore-HyperWatchOfflineServices -States $running -InstallPath $InstallPath -TimeoutSeconds 60
}
function Assert-HyperWatchOffline {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Lease)
    if ($Lease.Closed -or -not $Lease.Gate -or -not $Lease.Gate.CanRead) { throw 'Offline runtime lease is not held.' }
    if([string]$Lease.Mode -eq 'services'){
        foreach($before in $Lease.States){
            $current=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $Lease.InstallPath
            if($current.StartMode -ne 'Disabled' -or $current.State -ne 'Stopped'){
                throw "Service '$($before.Name)' is not disabled and stopped."
            }
        }
    }else{
        foreach ($before in $Lease.States) {
            $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
            Assert-HyperWatchTaskOwner -Task $task -InstallPath $Lease.InstallPath
            Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
            if ($task.Settings.Enabled -or $task.State -in @('Running','Queued')) { throw "Task '$($before.Name)' is not disabled and stopped." }
        }
    }
    $live=@(Find-HyperWatchManagedProcess -InstallPath $Lease.InstallPath -Known $Lease.Known)
    if ($live.Count) { throw ('Managed processes have not exited: '+(($live | ForEach-Object {[string]$_.ProcessId}) -join ', ')) }
    Test-HyperWatchDatabaseExclusive -DataPath $Lease.DataPath
}

function Exit-HyperWatchOffline {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Lease,[object[]]$RestoreStates=$null,[switch]$KeepStopped)
    if ($Lease.Closed) { return }
    $Lease.Closed=$true
    try {
        if ($Lease.Gate) { $Lease.Gate.Dispose(); $Lease.Gate=$null }
        if (-not $KeepStopped) {
            if ($null -eq $RestoreStates) { $RestoreStates=$Lease.States }
            if([string]$Lease.Mode -eq 'services'){
                try {
                    Restore-HyperWatchOfflineServices -States $RestoreStates -TimeoutSeconds $Lease.TimeoutSeconds -InstallPath $Lease.InstallPath
                } catch {
                    $restoreFailure=$_.Exception.Message
                    try {
                        Stop-HyperWatchOfflineServicesFailClosed -States $Lease.States -InstallPath $Lease.InstallPath -DataPath $Lease.DataPath -Known $Lease.Known -TimeoutSeconds $Lease.TimeoutSeconds
                    } catch {
                        throw "Runtime state restoration failed and fail-closed service shutdown could not be proven: $($_.Exception.Message). Original restoration failure: $restoreFailure"
                    }
                    throw "Runtime state restoration failed; managed services were disabled and stopped. Original restoration failure: $restoreFailure"
                }
            }else{
                try {
                    Restore-HyperWatchOfflineTasks -States $RestoreStates -TimeoutSeconds $Lease.TimeoutSeconds -InstallPath $Lease.InstallPath
                } catch {
                    $restoreFailure=$_.Exception.Message
                    try {
                        Stop-HyperWatchOfflineTasksFailClosed -States $Lease.States -InstallPath $Lease.InstallPath -DataPath $Lease.DataPath -Known $Lease.Known -TimeoutSeconds $Lease.TimeoutSeconds
                    } catch {
                        throw "Runtime state restoration failed and fail-closed shutdown could not be proven: $($_.Exception.Message). Original restoration failure: $restoreFailure"
                    }
                    throw "Runtime state restoration failed; managed tasks were disabled and stopped. Original restoration failure: $restoreFailure"
                }
            }
        }
    } finally {
        if ($Lease.MutexOwned) { $Lease.Mutex.ReleaseMutex(); $Lease.MutexOwned=$false }
        $Lease.Mutex.Dispose()
    }
    # Closed is an idempotency latch, not proof that a fallible close succeeded.
    $Lease.ExitSucceeded=$true
    $Lease.RestorationCompleted=(-not $KeepStopped)
}

function Enter-HyperWatchOffline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$InstallPath,
        [Parameter(Mandatory=$true)][string]$DataPath,
        [string[]]$TaskNames=@('HyperWatch','HyperWatch Identity Helper'),
        [ValidateRange(1,300)][int]$TimeoutSeconds=30,
        [ValidateRange(1,300)][int]$VerificationTimeoutSeconds=120,
        [ref]$LeaseState
    )
    # SCM waits retain their original bound. Two complete fresh CIM observations
    # need a separate allowance on busy hosts. Explicit legacy timeout callers
    # retain their previous verification bound unless they opt into another one.
    if ($PSBoundParameters.ContainsKey('TimeoutSeconds') -and -not $PSBoundParameters.ContainsKey('VerificationTimeoutSeconds')) {
        $VerificationTimeoutSeconds=$TimeoutSeconds
    }
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Managed offline lifecycle requires Windows.' }
    $root=(Resolve-Path -LiteralPath $InstallPath -ErrorAction Stop).Path
    $data=(Resolve-Path -LiteralPath $DataPath -ErrorAction Stop).Path
    $sha=[Security.Cryptography.SHA256]::Create()
    try { $hash=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($data.ToLowerInvariant())))).Replace('-','') }
    finally { $sha.Dispose() }
    $mutex=[Threading.Mutex]::new($false,('Global\HyperWatchLifecycle-'+$hash))
    $owned=$false
    try { $owned=$mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $owned=$true }
    if (-not $owned) { $mutex.Dispose(); throw 'Another lifecycle operation owns this installation.' }

    $serviceNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
    $presentServices=@($serviceNames | Where-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue})
    if($presentServices.Count -gt 0 -and $presentServices.Count -ne $serviceNames.Count){
        $mutex.ReleaseMutex();$mutex.Dispose()
        throw 'HyperWatch service runtime is only partially registered; offline lifecycle refuses mixed ownership.'
    }
    $mode=if($presentServices.Count -eq $serviceNames.Count){'services'}else{'tasks'}
    $lease=[pscustomobject]@{
        InstallPath=$root;DataPath=$data;Mode=$mode;States=@();Known=@{};Gate=$null;
        Mutex=$mutex;MutexOwned=$true;Closed=$false;ExitSucceeded=$false;RestorationCompleted=$false;RuntimeTouched=$false;TasksTouched=$false;
        TimeoutSeconds=$TimeoutSeconds;VerificationTimeoutSeconds=$VerificationTimeoutSeconds
    }
    # Keep the exact in-progress lease reachable if acquisition later throws.
    if($null -ne $LeaseState){$LeaseState.Value=$lease}
    try {
        if($mode -eq 'services'){
            foreach($definition in @(Get-HyperWatchServiceDefinitions -InstallPath $root)){
                $lease.States += Get-HyperWatchOwnedServiceState -Definition $definition -InstallPath $root
            }
            $null=@(Find-HyperWatchManagedProcess -InstallPath $root -Known $lease.Known)
            $lease.RuntimeTouched=$true
            Stop-HyperWatchOfflineServicesFailClosed -States $lease.States -InstallPath $root -DataPath $data -Known $lease.Known -TimeoutSeconds $TimeoutSeconds
        }else{
            foreach ($name in $TaskNames) {
                $task=Get-ScheduledTask -TaskName $name -TaskPath '\' -ErrorAction Stop
                Assert-HyperWatchTaskOwner -Task $task -InstallPath $root
                $principalSid=Get-HyperWatchTaskPrincipalSid -Task $task
                $lease.States += [pscustomobject]@{
                    Name=$name
                    Path=[string]$task.TaskPath
                    Enabled=[bool]$task.Settings.Enabled
                    Running=($task.State -in @('Running','Queued'))
                    PrincipalSid=[string]$principalSid
                }
            }
            $null=@(Find-HyperWatchManagedProcess -InstallPath $root -Known $lease.Known)
            $lease.TasksTouched=$true
            $lease.RuntimeTouched=$true
            foreach ($before in $lease.States) {
                $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
                Assert-HyperWatchTaskOwner -Task $task -InstallPath $root
                Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
                Disable-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop | Out-Null
            }
            foreach ($before in $lease.States) {
                $task=Get-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop
                Assert-HyperWatchTaskOwner -Task $task -InstallPath $root
                Assert-HyperWatchTaskLeaseIdentity -Task $task -State $before
                if ($task.State -in @('Running','Queued')) { Stop-ScheduledTask -TaskName $before.Name -TaskPath $before.Path -ErrorAction Stop }
            }
            Stop-HyperWatchManagedProcess -InstallPath $root -Known $lease.Known
        }

        $watch=[Diagnostics.Stopwatch]::StartNew();$last='No quiescent observation';$stable=0;$observationSeconds=0
        do {
            $observation=[Diagnostics.Stopwatch]::StartNew()
            try {
                if (-not $lease.Gate) {
                    $lease.Gate=[IO.File]::Open((Join-Path $data '.runtime-lease'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
                }
                Assert-HyperWatchOffline -Lease $lease
                $last='Quiescent observation succeeded'
                $stable++
                if ($stable -ge 2 -and $watch.Elapsed.TotalSeconds -lt $VerificationTimeoutSeconds) { return $lease }
            } catch { $stable=0; $last=$_.Exception.Message }
            finally { $observationSeconds=$observation.Elapsed.TotalSeconds }
            Start-Sleep -Milliseconds 100
        } while ($watch.Elapsed.TotalSeconds -lt $VerificationTimeoutSeconds)
        throw ("Runtime quiescence was not proven before the deadline: {0}; stable observations={1}/2; elapsed={2:F2}s; last observation={3:F2}s; verification budget={4}s" -f $last,$stable,$watch.Elapsed.TotalSeconds,$observationSeconds,$VerificationTimeoutSeconds)
    } catch {
        $originalFailure=$_
        $original=$originalFailure.Exception.Message
        $unsafeRestart=$false
        if($lease.RuntimeTouched){
            try{
                $wouldRestart=@($lease.States | Where-Object {$_.Running}).Count -gt 0
                $unsafeRestart=$wouldRestart -and @(Find-HyperWatchManagedProcess -InstallPath $root -Known $lease.Known).Count -gt 0
            }catch{$unsafeRestart=$true}
        }
        try { Exit-HyperWatchOffline -Lease $lease -KeepStopped:($unsafeRestart -or -not $lease.RuntimeTouched) }
        catch {
            $kind=if($mode -eq 'services'){'service'}else{'task'}
            throw [AggregateException]::new(
                "Offline preflight failed and prior $kind state could not be restored.",
                [Exception[]]@($originalFailure.Exception,$_.Exception))
        }
        if ($unsafeRestart) {
            $kind=if($mode -eq 'services'){'services'}else{'tasks'}
            throw [InvalidOperationException]::new(
                "Offline preflight failed; surviving processes prevent safe restart. Managed $kind remain disabled.",
                $originalFailure.Exception)
        }
        throw $originalFailure
    }
}
Export-ModuleMember -Function Clear-HyperWatchRestoreHold,Resolve-HyperWatchDisabledServices,Test-HyperWatchServicesDisabledByRestore,Undo-HyperWatchServiceRecovery,Start-HyperWatchRecoveredServices,Enter-HyperWatchOffline,Assert-HyperWatchOffline,Exit-HyperWatchOffline,Assert-HyperWatchTaskOwner,Get-HyperWatchTaskPrincipalSid,Assert-HyperWatchTaskLeaseIdentity,Get-HyperWatchServiceDefinitions,Get-HyperWatchOwnedServiceState,Assert-HyperWatchServiceLeaseIdentity,Resolve-HyperWatchCrashedCoreState,Start-HyperWatchFailedHostHelper,Set-HyperWatchServiceStartupMode,Find-HyperWatchManagedProcess,Stop-HyperWatchManagedProcess,Test-HyperWatchProcessDescendant
