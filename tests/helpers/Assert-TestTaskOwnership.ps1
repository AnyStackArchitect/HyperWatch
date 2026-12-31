# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# A lifecycle gate may clean up only tasks created beneath this run's unique
# disposable root. Never adopt/delete a pre-existing task with the same name.
function New-HyperWatchProtectedTestRoot {
    param([Parameter(Mandatory=$true)][string]$Path)
    if(Test-Path -LiteralPath $Path){throw 'Disposable protected test root already exists.'}
    $acl=[System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true,$false)
    $admins=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $acl.SetOwner($admins)
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){
        $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            [System.Security.Principal.SecurityIdentifier]$sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            [System.Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow))
    }
    [void][IO.Directory]::CreateDirectory($Path,$acl)
    if(-not(Get-Acl -LiteralPath $Path).AreAccessRulesProtected){throw 'Disposable test root ACL is not protected.'}
}

function Assert-HyperWatchTestTaskOwnership {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][string]$WorkRoot)
    $root=[IO.Path]::GetFullPath($WorkRoot).TrimEnd('\','/') + '\'
    # Enumeration failures must block cleanup, never masquerade as absent tasks.
    $tasks=@(Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object { $_.TaskName -in @('HyperWatch','HyperWatch Identity Helper') })
    foreach ($task in $tasks) {
        $name=[string]$task.TaskName
        if (@($task.Actions).Count -ne 1) { throw "BLOCKED: refusing to change pre-existing task '$name'." }
        $action=$task.Actions[0]
        $match=[regex]::Match([string]$action.Arguments,'(?i)(?:^|\s)-File\s+(?:"([^"]+)"|''([^'']+)''|(\S+))')
        $script=''
        if ($match.Success) {
            foreach ($index in @(1,2,3)) { if ($match.Groups[$index].Success) { $script=$match.Groups[$index].Value; break } }
        }
        if (-not $script -or -not ([IO.Path]::GetFullPath($script)).StartsWith($root,[StringComparison]::OrdinalIgnoreCase)) {
            throw "BLOCKED: task '$name' does not belong to this disposable test run. No task was changed."
        }
    }
}

# A failed prior CI process can outlive Task Scheduler after its disposable task
# was removed. Reclaim only processes whose command line proves they belong to one
# of HyperWatch's GUID-scoped ProgramData test roots. Real installations never use
# these disposable root names.
function Remove-HyperWatchOrphanedTestProcesses {
    [CmdletBinding()]
    param()

    $tasks=@(Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object { $_.TaskName -in @('HyperWatch','HyperWatch Identity Helper') })
    if($tasks.Count){ return }

    $programData=[IO.Path]::GetFullPath([Environment]::GetFolderPath('CommonApplicationData')).TrimEnd('\','/')
    $pattern=[regex]::Escape($programData) + '\\HyperWatch(?:Step2Setup|IdentitySurrogate|LifecycleGate)\.[0-9A-Fa-f]{32}\\'
    $find={
        @(Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
            $_.ProcessId -ne $PID -and
            $_.Name -in @('node.exe','powershell.exe','pwsh.exe') -and
            -not [string]::IsNullOrWhiteSpace([string]$_.CommandLine) -and
            [string]$_.CommandLine -match $pattern
        })
    }

    $orphans=& $find
    foreach($process in $orphans){
        Stop-Process -Id ([int]$process.ProcessId) -Force -ErrorAction Stop
    }
    for($i=0;$i -lt 50;$i++){
        $remaining=& $find
        if($remaining.Count -eq 0){ return }
        Start-Sleep -Milliseconds 100
    }
    $details=((& $find) | ForEach-Object { "$($_.Name):$($_.ProcessId)" }) -join ', '
    throw "BLOCKED: disposable HyperWatch test processes remained after orphan cleanup: $details"
}

# Called once, before any installer/API mutation in a new disposable run.
# A different service can occupy the fixed test port without either named task.
function Assert-HyperWatchTestHostIdle {
    [CmdletBinding()]
    param([int]$Port=8787)
    $tasks=@(Get-ScheduledTask -TaskPath '\' -ErrorAction Stop | Where-Object { $_.TaskName -in @('HyperWatch','HyperWatch Identity Helper') })
    if ($tasks.Count) { throw 'BLOCKED: existing HyperWatch tasks prevent disposable lifecycle validation.' }
    foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
        if((Get-Service -Name $name -ErrorAction SilentlyContinue) -or (Test-Path -LiteralPath ("HKLM:\SYSTEM\CurrentControlSet\Services\"+$name))){
            throw "BLOCKED: existing HyperWatch service prevents disposable lifecycle validation: $name"
        }
    }
    $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop | Where-Object { $_.LocalPort -eq $Port })
    if ($listeners.Count) { throw "BLOCKED: port $Port is already occupied; no application request or cleanup was attempted." }
}

# Local-SAM fixtures must never turn into Active Directory writes on a DC.
# Missing, malformed, or unreadable role information is not permission to run.
function Assert-HyperWatchLocalAccountTestHost {
    [CmdletBinding()]
    param()
    $systems=@(Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop)
    if ($systems.Count -ne 1 -or $null -eq $systems[0].DomainRole) {
        throw 'BLOCKED: local-account fixture requires positively identified non-DC host role.'
    }
    $role=[string]$systems[0].DomainRole
    if ($role -notmatch '^[0-3]$') {
        throw 'BLOCKED: local-account fixture is prohibited on domain controllers or unknown host roles. No account was created.'
    }
}
