# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the shipped recovery with services that exist only in this process.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
Add-Type -AssemblyName System.ServiceProcess
$module=Import-Module (Join-Path $root 'scripts\HyperWatch.Offline.psm1') -PassThru -Force
$data=Join-Path ([IO.Path]::GetTempPath()) ('hw-failed-restore-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $data
$cases=0
function Assert($Value,$Message){if(-not $Value){throw $Message}}
function Case([string]$Label,[scriptblock]$Body){& $Body;$script:cases++}
$names=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
$services=@{};$log=[Collections.Generic.List[string]]::new();$fault=@{Start='';Disable=''}
& $module {param($services,$log,$fault)
    $script:services=$services;$script:log=$log;$script:fault=$fault
    function script:Get-HyperWatchServiceDefinitions {param($InstallPath)foreach($name in 'HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper'){[pscustomobject]@{Name=$name}}}
    function script:Get-HyperWatchOwnedServiceState {param($Definition,$InstallPath)
        $service=$script:services[$Definition.Name];if(-not $service){throw 'not completely registered'}
        [pscustomobject]@{Name=$Definition.Name;StartName='LocalSystem';ServiceSid='S-1-5-80-1';StartMode=$service.StartMode;State=$service.State;Running=($service.State -eq 'Running')}}
    function script:Set-Service {[CmdletBinding()]param($Name,$StartupType)
        if($StartupType -eq 'Disabled' -and $script:fault.Disable -eq $Name){throw 'fixture disable failure'}
        $script:services[$Name].StartMode=$(if($StartupType -eq 'Automatic'){'Auto'}else{[string]$StartupType});$script:log.Add("$StartupType $Name")}
    function script:Start-Service {[CmdletBinding()]param($Name)
        if($script:fault.Start -eq $Name){throw 'fixture dependency missing'}
        if($script:services[$Name].StartMode -eq 'Disabled'){throw 'a disabled service cannot start'}
        $script:services[$Name].State='Running';$script:log.Add("start $Name")}
    function script:Stop-Service {[CmdletBinding()]param($Name)$script:services[$Name].State='Stopped';$script:log.Add("stop $Name")}
    function script:Get-Service {[CmdletBinding()]param($Name)
        $value=[pscustomobject]@{Status=$script:services[$Name].State}
        $value|Add-Member ScriptMethod WaitForStatus {param($expected,$timeout)};$value}
} $services $log $fault
# Without a hold the record looks like the one HyperWatch 1.3.7 wrote.
function Reset([string]$StartMode='Disabled',[string]$State='Stopped',[string]$Status='failed-post-restore-validation',[string]$ErrorText='Self-test failed.',[string]$Hold=''){
    foreach($name in $names){$services[$name]=@{StartMode=$StartMode;State=$State}}
    $log.Clear();$fault.Start='';$fault.Disable=''
    $record=@{lastRestore=@{status=$Status;error=$ErrorText}}
    if($Hold){$record.restoreHold=$(if($Hold -eq 'cleared'){$null}else{@{cause=$Hold;error='fixture'}})}
    [IO.File]::WriteAllText((Join-Path $data 'lifecycle-state.json'),($record|ConvertTo-Json))
}
function Resolve([string]$Action,[switch]$Start){Resolve-HyperWatchDisabledServices -InstallPath 'C:\Synthetic' -DataPath $data -Action $Action -Start:$Start}
function Refusal([scriptblock]$Body){try{$null=& $Body}catch{return $_.Exception};throw 'Expected a refusal.'}
function Disabled-ByRestore {Test-HyperWatchServicesDisabledByRestore -InstallPath 'C:\Synthetic' -DataPath $data}
function All([string]$StartMode,[string]$State){@($names|Where-Object {$services[$_].StartMode -ne $StartMode -or $services[$_].State -ne $State}).Count -eq 0}
try{
    Case 'Repair starts the services of a failed restore in order' {
        Reset;$states=@(Resolve Repair -Start)
        Assert ($states.Count -eq 3 -and (All Auto Running)) 'Services were not recovered.'
        Assert ((@($log|Where-Object {$_ -like 'start *'}) -join ',') -ceq 'start HyperWatchHostHelper,start HyperWatchCollector,start HyperWatchCore') 'Wrong start order.'
    }
    Case 'An offline transaction only enables them, starts them later and can undo it' {
        Reset;$states=@(Resolve Repair);Assert (All Auto Stopped) 'Services must stay stopped.'
        Start-HyperWatchRecoveredServices -States $states -InstallPath 'C:\Synthetic';Assert (All Auto Running) 'Services did not start.'
        $log.Clear();Undo-HyperWatchServiceRecovery -States $states -InstallPath 'C:\Synthetic';Assert (All Disabled Stopped) 'Recovery was not undone.'
        Assert ((@($log|Where-Object {$_ -like 'stop *'}) -join ',') -ceq 'stop HyperWatchCore,stop HyperWatchCollector,stop HyperWatchHostHelper') 'Core uses the Host Helper, so it must stop first.'
    }
    Case 'Uninstall enables without starting, and its undo leaves a running service alone' {
        Reset;$states=@(Resolve Uninstall);Assert (All Auto Stopped) 'Uninstall must not start services.'
        $services.HyperWatchHostHelper.State='Running';Undo-HyperWatchServiceRecovery -States $states -InstallPath 'C:\Synthetic' -StoppedOnly
        Assert ($services.HyperWatchCore.StartMode -eq 'Disabled' -and $services.HyperWatchHostHelper.StartMode -eq 'Auto') 'Undo changed the wrong service.'
    }
    Case 'A service that still cannot start is disabled again and explained' {
        Reset;$fault.Start='HyperWatchCollector';$failure=Refusal {Resolve Repair -Start}
        Assert ((All Disabled Stopped) -and $failure.Message -like '*fixture dependency missing*disabled again*') ('Unsafe or unclear failure: '+$failure.Message)
        Reset;$fault.Start='HyperWatchCollector';$fault.Disable='HyperWatchCore';$failure=Refusal {Resolve Repair -Start}
        Assert ($failure -is [AggregateException] -and $failure.InnerExceptions.Count -eq 2) 'A failed undo lost one of its causes.'
    }
    Case 'Modify asks for Repair first' {
        Reset;$failure=Refusal {Resolve Modify};Assert ($failure.Message -like '*Run Repair first*' -and $failure.Data['HyperWatchServicesDisabled'] -and -not $log.Count) 'Modify was not refused cleanly.'
    }
    Case 'Restore asks for Repair when a gateway needs the services, and recognizes what a failed restore disabled' {
        Reset;$failure=Refusal {Resolve Restore};Assert ($failure.Message -like '*Run Repair first, then Restore.' -and -not $log.Count) ('Restore was not refused cleanly: '+$failure.Message)
        Reset -Status succeeded;$failure=Refusal {Resolve Restore};Assert ($failure.Message -like '*then run the restore again.' -and -not $log.Count) ('Unclear refusal: '+$failure.Message)
        Reset;Assert (Disabled-ByRestore) 'A failed restore was not recognized.'
        Reset -ErrorText 'Host reconciliation failed before runtime restart: fixture';Assert (Disabled-ByRestore) 'The next restore writes the host settings again.'
        Reset -Status succeeded;Assert (-not (Disabled-ByRestore)) 'An administrator disabled these services.'
        Reset;$services.HyperWatchCollector.StartMode='Auto';Assert (-not (Disabled-ByRestore)) 'A failed restore disables all three services.'
        Assert (-not $log.Count) 'A check changed a service.'
    }
    Case 'A later restore that was refused or rolled back does not hide the failed one' {
        foreach($status in 'failed-pre-apply','failed-rolled-back'){
            Reset -Status $status -Hold validation;Assert (Disabled-ByRestore) 'The next restore must start these services.'
            Assert (@(Resolve Repair -Start).Count -eq 3 -and (All Auto Running)) 'Services were not recovered.'
        }
    }
    Case 'Repair and Modify name the restore when only that helps' {
        foreach($action in 'Repair','Modify'){
            Reset -Hold host-settings;$failure=Refusal {Resolve $action -Start};Assert ($failure.Message -like '*settings of this server*Run the restore again.' -and $failure.Data['HyperWatchServicesDisabled']) $failure.Message
            Reset -ErrorText 'Host reconciliation failed before runtime restart: fixture';$failure=Refusal {Resolve $action -Start};Assert ($failure.Message -like '*Run the restore again.') $failure.Message
            Reset -Status rollback-failed -Hold rollback;$failure=Refusal {Resolve $action -Start};Assert ($failure.Message -like '*previous data*Restore a backup.') $failure.Message
        }
        foreach($cause in 'host-settings','rollback'){
            Reset -Status failed-rolled-back -Hold $cause;Assert (Disabled-ByRestore) 'The next restore replaces everything.'
            foreach($action in 'Uninstall','Restore'){$failure=Refusal {Resolve $action};Assert ($failure.Message -like '*HyperWatchCore, HyperWatchCollector, HyperWatchHostHelper*Automatic*') $failure.Message}
        }
        Assert (-not $log.Count) 'A refusal changed a service.'
    }
    Case 'Services disabled after HyperWatch ran again are not started' {
        Reset -Hold cleared;Assert (-not (Disabled-ByRestore)) 'The failed restore was already repaired.'
        foreach($action in 'Repair','Uninstall','Restore'){$failure=Refusal {Resolve $action};Assert ($failure.Message -like '*Automatic*') $failure.Message}
        Reset -Hold unknown;$null=Refusal {Resolve Repair -Start};Assert (-not (Disabled-ByRestore) -and -not $log.Count) 'An unknown reason was accepted.'
    }
    Case 'The record of the failed restore is cleared once Core runs again' {
        & $module {
            function script:Invoke-FixtureNode {
                $script:log.Add('node '+($args -join ' ')+' '+$env:HYPERWATCH_DATA_DIR);$global:LASTEXITCODE=0
                if($script:fault.Start -eq 'node'){$global:LASTEXITCODE=1;'fixture database is locked'}
            }
            Set-Alias -Scope Script -Name 'C:\Synthetic\runtime\node\node.exe' -Value Invoke-FixtureNode
        }
        function Clear-Hold {Clear-HyperWatchRestoreHold -InstallPath 'C:\Synthetic' -DataPath $data 3>&1}
        $dataBefore=$env:HYPERWATCH_DATA_DIR;$env:HYPERWATCH_DATA_DIR='fixture'
        try{
            Reset -StartMode Auto -State Running -Hold validation;$warning=@(Clear-Hold)
            Assert (($log -join ',') -ceq "node C:\Synthetic\scripts\hyperwatch-lifecycle.mjs clear-restore-hold $data" -and -not $warning.Count) ('Not cleared: '+($log -join ','))
            $log.Clear();$fault.Start='node';$warning=@(Clear-Hold)
            Assert ($warning.Count -eq 1 -and [string]$warning[0] -like '*could not be cleared: fixture database is locked') ('A failure must only warn: '+($warning -join ','))
            Reset -StartMode Auto -State Stopped -Hold validation;$warning=@(Clear-Hold)
            foreach($status in 'succeeded',''){Reset -StartMode Auto -State Running -Status $status;$warning+=@(Clear-Hold)}
            Reset -StartMode Auto -State Running -Hold cleared;$warning+=@(Clear-Hold)
            Assert (-not $log.Count -and -not $warning.Count) 'There was nothing to clear.'
            Reset -Hold validation;$services.Remove('HyperWatchCore');$warning=@(Clear-Hold);Assert ($warning.Count -eq 1) 'A finished Repair must not fail here.'
            Assert ($env:HYPERWATCH_DATA_DIR -ceq 'fixture') 'The environment of Setup changed.'
        }finally{$env:HYPERWATCH_DATA_DIR=$dataBefore}
    }
    Case 'Every other disabled state is refused by name and left unchanged' {
        foreach($status in 'succeeded','failed-rolled-back','rollback-failed',''){Reset -Status $status;$failure=Refusal {Resolve Repair -Start};Assert ($failure.Message -like '*GW_MAINTENANCE_SERVICE_DISABLED*HyperWatchCore, HyperWatchCollector, HyperWatchHostHelper*Automatic*' -and $failure.Data['HyperWatchServicesDisabled'] -and -not $log.Count) $status}
        Reset -ErrorText 'Host reconciliation failed before runtime restart: fixture';$null=Refusal {Resolve Repair -Start};Assert (-not $log.Count) 'An unreconciled host was started.'
        Reset;$services.HyperWatchCollector.StartMode='Auto';$failure=Refusal {Resolve Repair -Start};Assert ($failure.Message -notlike '*HyperWatchCollector*' -and -not $log.Count) 'A partly disabled runtime was changed.'
        Reset;[IO.File]::WriteAllText((Join-Path $data 'lifecycle-state.json'),'{broken');$null=Refusal {Resolve Repair -Start}
        Remove-Item -LiteralPath (Join-Path $data 'lifecycle-state.json');$null=Refusal {Resolve Repair -Start};Assert (-not $log.Count) 'Missing evidence was accepted.'
    }
    Case 'Uninstall ignores a disabled Collector that gateway removal does not need' {
        Reset -StartMode Auto -State Running;$services.HyperWatchCollector=@{StartMode='Disabled';State='Stopped'}
        Assert ($null -eq (Resolve Uninstall) -and -not $log.Count) 'Uninstall was refused or changed a service.'
        $services.HyperWatchHostHelper.State='Stopped';$null=Refusal {Resolve Uninstall}
    }
    Case 'Enabled services and an incomplete registration are left to the existing checks' {
        Reset -StartMode Auto -State Running;Assert ($null -eq (Resolve Repair -Start) -and -not $log.Count) 'A healthy runtime was changed.'
        Reset -StartMode Auto;Assert ($null -eq (Resolve Repair -Start) -and -not $log.Count) 'An intentionally stopped runtime was started.'
        Reset;$services.Remove('HyperWatchCollector');Assert ($null -eq (Resolve Uninstall) -and -not $log.Count) 'An incomplete registration was changed.'
    }
    @{verdict='PASS';cases=$cases}|ConvertTo-Json -Compress
}finally{Remove-Item -LiteralPath $data -Recurse -Force}
