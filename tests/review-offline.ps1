# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# No real scheduled task is changed. The Windows file-sharing and Node launch checks
# use real OS handles and child processes against disposable directories.
$ErrorActionPreference='Stop'
$RepoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$work=Join-Path ([IO.Path]::GetTempPath()) ('hw-offline-fixture-'+[guid]::NewGuid().ToString('N'))
$install=Join-Path $work 'installation with spaces'
$data=Join-Path $work 'data'
New-Item -ItemType Directory -Path (Join-Path $install 'scripts'),$data -Force | Out-Null
$database=Join-Path $data 'hyperwatch.db'
[IO.File]::WriteAllText($database,'unchanged-fixture')
$node=(Get-Command node.exe -ErrorAction Stop).Source
$managedNode=Join-Path $install 'runtime\node\node.exe'
$passed=0

function Reset-Fixture {
    $global:HwOfflineFixture=@{Tasks=@{};StopDenied=$false;StartDeniedTask='';Live=$false;LiveAfterStartTask='';Orphan=$false;Delay=$false;Ticks=0;Stops=0;Disables=0;Scans=0;EnumerationDenied=$false;ListenerBusy=$false;StoppedIds=@();ProcessStops=0;ReuseManagedPid=$false;ExitBeforeStop=$false;TaskReads=0;DriftActionOnRead=0;DriftTask='HyperWatch';SlowHeldLeaseScan=$false;HeldLeaseObservations=0}
    foreach ($name in @('HyperWatch','HyperWatch Identity Helper')) {
        $script=if($name -eq 'HyperWatch'){'Start-HyperWatch.ps1'}else{'Manage-HyperWatchCollectionIdentity.ps1'}
        $global:HwOfflineFixture.Tasks[$name]=[pscustomobject]@{
            TaskName=$name;TaskPath='\';State='Running';Settings=[pscustomobject]@{Enabled=$true}
            Principal=[pscustomobject]@{UserId='SYSTEM'}
            Actions=@([pscustomobject]@{Execute='powershell.exe';Arguments=('-File "'+(Join-Path $install ('scripts\'+$script))+'"')})
        }
    }
}
# This fixture models the legacy scheduler runtime. Real fixed-name services
# created by another isolated CI job must never select the native-service path
# or receive mutation requests from this process.
function global:Get-Service { [CmdletBinding()] param([string]$Name) return $null }
function global:Stop-Service { [CmdletBinding()] param([string]$Name,[switch]$Force) throw 'Fixture attempted a real service stop.' }
function global:Start-Service { [CmdletBinding()] param([string]$Name) throw 'Fixture attempted a real service start.' }
function global:Set-Service { [CmdletBinding()] param([string]$Name,[string]$StartupType) throw 'Fixture attempted a real service mutation.' }
function global:Test-Path {
    [CmdletBinding()] param([string]$Path,[string]$LiteralPath,[string]$PathType)
    $probe=if($LiteralPath){$LiteralPath}else{$Path}
    if($probe -in @('HKLM:\SYSTEM\CurrentControlSet\Services\HyperWatchCore','HKLM:\SYSTEM\CurrentControlSet\Services\HyperWatchCollector','HKLM:\SYSTEM\CurrentControlSet\Services\HyperWatchHostHelper')){return $false}
    return Microsoft.PowerShell.Management\Test-Path @PSBoundParameters
}
function global:Get-ScheduledTask {
    [CmdletBinding()] param([string]$TaskName,[string]$TaskPath)
    $f=$global:HwOfflineFixture
    if($f.EnumerationDenied){throw 'Fixture: task enumeration denied'}
    if(-not $TaskName){return @($f.Tasks.Values)}
    $f.TaskReads++
    if($f.DriftActionOnRead -gt 0 -and $f.TaskReads -eq $f.DriftActionOnRead -and $TaskName -eq $f.DriftTask){
        $f.Tasks[$TaskName].Actions[0].Arguments='-File C:\Unrelated\Start-HyperWatch.ps1'
        $f.DriftActionOnRead=0
    }
    if($f.Delay -and $f.Stops -gt 0){$f.Ticks++;if($f.Ticks -ge 4){foreach($t in $f.Tasks.Values){$t.State='Ready'}}}
    $f.Tasks[$TaskName]
}
function global:Disable-ScheduledTask {
    [CmdletBinding()] param([string]$TaskName,[string]$TaskPath)
    $global:HwOfflineFixture.Disables++;$global:HwOfflineFixture.Tasks[$TaskName].Settings.Enabled=$false
}
function global:Enable-ScheduledTask {
    [CmdletBinding()] param([string]$TaskName,[string]$TaskPath)
    $global:HwOfflineFixture.Tasks[$TaskName].Settings.Enabled=$true
}
function global:Stop-ScheduledTask {
    [CmdletBinding()] param([string]$TaskName,[string]$TaskPath)
    $f=$global:HwOfflineFixture
    if($f.StopDenied){throw 'Fixture: stop access denied'}
    $f.Stops++;if(-not $f.Delay){$f.Tasks[$TaskName].State='Ready'}
}
function global:Start-ScheduledTask {
    [CmdletBinding()] param([string]$TaskName,[string]$TaskPath)
    if($global:HwOfflineFixture.StartDeniedTask -eq $TaskName){throw ('Fixture: start access denied for '+$TaskName)}
    $global:HwOfflineFixture.Tasks[$TaskName].State='Running'
    if($global:HwOfflineFixture.LiveAfterStartTask -eq $TaskName){$global:HwOfflineFixture.Live=$true}
}
function global:Get-CimInstance {
    [CmdletBinding()] param([string]$ClassName,[string]$Filter,[string[]]$Property)
    $f=$global:HwOfflineFixture;$f.Scans++
    if($f.SlowHeldLeaseScan -and (Test-Path -LiteralPath (Join-Path $data '.runtime-lease'))){
        $probe=$null;$held=$false
        try {$probe=[IO.File]::Open((Join-Path $data '.runtime-lease'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)}
        catch [IO.IOException] {$held=$true}
        finally {if($probe){$probe.Dispose()}}
        if($held){
            $f.HeldLeaseObservations++
            $slowIndex=if($f.ContainsKey('SlowObservationIndex')){$f.SlowObservationIndex}else{1}
            if($f.HeldLeaseObservations -eq $slowIndex){Start-Sleep -Milliseconds 1100}
        }
    }
    $rows=@()
    if($f.Live -or ($f.Orphan -and $f.Stops -eq 0)) {
        $rows += [pscustomobject]@{ProcessId=900001;ParentProcessId=1;CreationDate=[datetime]'2026-09-30T18:00:00Z';ExecutablePath=$managedNode;CommandLine=('"'+$managedNode+'" "'+(Join-Path $install 'src\bootstrap.mjs')+'"')}
    }
    if($f.Orphan){
        $rows += [pscustomobject]@{ProcessId=900002;ParentProcessId=900001;CreationDate=[datetime]'2026-09-30T18:00:01Z';ExecutablePath='C:\Windows\System32\conhost.exe';CommandLine='node independent-child.mjs'}
        # Simulate a stale Win32_Process ParentProcessId collision after PID reuse.
        # This older unrelated process cannot be a child of the newer managed parent.
        $rows += [pscustomobject]@{ProcessId=900004;ParentProcessId=900001;CreationDate=[datetime]'2026-09-30T17:00:00Z';ExecutablePath='C:\Windows\System32\csrss.exe';CommandLine='C:\Windows\System32\csrss.exe'}
    }
    # These processes must never be identified or killed by the guard.
    $rows += [pscustomobject]@{ProcessId=900003;ParentProcessId=1;CreationDate='other';ExecutablePath=$managedNode;CommandLine=('"'+$managedNode+'" C:\UnrelatedProduct\src\bootstrap.mjs')}
    $rows += [pscustomobject]@{ProcessId=900005;ParentProcessId=1;CreationDate=[datetime]'2026-09-30T18:00:03Z';ExecutablePath='C:\Windows\System32\cmd.exe';CommandLine=('cmd.exe /c echo "'+(Join-Path $install 'src\bootstrap.mjs')+'"')}
    $rows += [pscustomobject]@{ProcessId=900006;ParentProcessId=1;CreationDate=[datetime]'2026-09-30T18:00:04Z';ExecutablePath='C:\Temp\powershell.exe';CommandLine=('C:\Temp\powershell.exe -File "'+(Join-Path $install 'scripts\Start-HyperWatch.ps1')+'"')}
    $rows=@($rows|Where-Object{$f.StoppedIds -notcontains [int]$_.ProcessId})
    if($Filter -match 'ProcessId\s*=\s*(\d+)'){
        $id=[int]$Matches[1]
        $rows=@($rows|Where-Object ProcessId -eq $id)
        if($f.ReuseManagedPid -and $id-eq900001-and$rows.Count){
            $rows=@([pscustomobject]@{ProcessId=900001;ParentProcessId=1;CreationDate=[datetime]'2026-09-30T18:00:02Z';ExecutablePath=$rows[0].ExecutablePath;CommandLine=$rows[0].CommandLine})
        }
    }
    $rows
}
function global:Stop-Process {
    [CmdletBinding()] param([int]$Id,[switch]$Force)
    $f=$global:HwOfflineFixture
    if($Id-in@(900003,900004,900005,900006)){throw 'Fixture: unrelated process termination attempted'}
    $f.ProcessStops++
    $f.StoppedIds=@($f.StoppedIds)+$Id
    if($Id-eq900001){
        $f.Live=$false
        if($f.ExitBeforeStop){throw 'Cannot find a process with the process identifier 900001.'}
    }
}
function global:Get-NetTCPConnection {
    [CmdletBinding()]param([string]$State)
    if($global:HwOfflineFixture.ListenerBusy){[pscustomobject]@{State='Listen';LocalPort=8787}}
}
function Check([bool]$Condition,[string]$Message){if(-not $Condition){throw $Message}}
function Expect-Failure([scriptblock]$Action,[string]$Contains){
    $failure=$null
    try{& $Action}catch{$failure=$_.Exception}
    # Cleanup may add a typed outer failure. Follow only its primary cause,
    # never a secondary cleanup error, and require the original failure.
    $cause=$failure;$matched=$false;$depth=0
    while($null -ne $cause -and $depth -lt 16){
        if($cause.Message -match [regex]::Escape($Contains)){$matched=$true;break}
        $cause=$cause.InnerException;$depth++
    }
    Check $matched ('Wrong primary failure: '+[string]$failure)
    # The verification reader must coexist with the deliberately open writer.
    # Production quiescence still requires FileShare.None; this is evidence reading only.
    $stream=[IO.File]::Open($database,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    $reader=$null
    try {
        $reader=New-Object IO.StreamReader($stream)
        Check ($reader.ReadToEnd() -eq 'unchanged-fixture') 'Preflight failure modified database content.'
    } finally {
        if($null -ne $reader){$reader.Dispose()}
        $stream.Dispose()
    }
}
function Check-Restored {
    foreach($t in $global:HwOfflineFixture.Tasks.Values){Check ($t.Settings.Enabled -and $t.State -eq 'Running') 'Prior enabled/running state was not restored.'}
}
$module=Import-Module (Join-Path $RepoRoot 'scripts\HyperWatch.Offline.psm1') -Force -PassThru
try {
    Reset-Fixture
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    try{
        Assert-HyperWatchOffline $lease
        foreach($t in $global:HwOfflineFixture.Tasks.Values){Check (-not $t.Settings.Enabled -and $t.State -ne 'Running') 'Task admission not closed.'}
        $runtimeModule=Join-Path $RepoRoot 'src\runtime-lease.mjs'
        $code="import{pathToFileURL}from'node:url';try{const m=await import(pathToFileURL(process.argv[1]).href);m.acquireRuntimeLease(process.argv[2]);}catch(e){process.stdout.write(e.message);process.exitCode=19;}"
        $result=& $node --input-type=module -e $code $runtimeModule $data
        Check ($LASTEXITCODE -eq 19) 'A new real Node runtime opened the offline-held lease.'
        Check ([string]$result -match 'offline maintenance') 'Runtime lease failure was not explicit.'
    }finally{Exit-HyperWatchOffline $lease}
    Check-Restored
    $null=& $node --input-type=module -e $code $runtimeModule $data
    Check ($LASTEXITCODE -eq 0) 'Runtime lease did not become available after release.'
    $passed++

    Reset-Fixture;$global:HwOfflineFixture.StopDenied=$true
    Expect-Failure {Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 1} 'stop access denied'
    Check-Restored;$passed++

    Reset-Fixture;$global:HwOfflineFixture.Live=$true
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    try{
        Check ($global:HwOfflineFixture.StoppedIds -contains 900001) 'Owned managed process was not terminated during offline entry.'
        Check ($global:HwOfflineFixture.StoppedIds -notcontains 900003) 'Unrelated private-node process was terminated by the offline guard.'
        Check ($global:HwOfflineFixture.StoppedIds -notcontains 900005) 'Unrelated process mentioning a HyperWatch path was terminated by the offline guard.'
        Check (-not $lease.Known.ContainsKey('900005')) 'Command-line substring alone attributed an unrelated process as managed.'
        Check ($global:HwOfflineFixture.StoppedIds -notcontains 900006) 'Foreign PowerShell process was terminated by the offline guard.'
        Check (-not $lease.Known.ContainsKey('900006')) 'Foreign PowerShell executable path was attributed as managed.'
        Assert-HyperWatchOffline $lease
    }finally{Exit-HyperWatchOffline $lease}
    Check-Restored;$passed++

    Reset-Fixture;$global:HwOfflineFixture.Orphan=$true
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    try{
        Check ($lease.Known.ContainsKey('900001')) 'Owned managed parent was not attributed before task shutdown.'
        Check ($lease.Known.ContainsKey('900002')) 'Owned descendant was not attributed before task shutdown.'
        Check ($global:HwOfflineFixture.StoppedIds -notcontains 900001) 'Parent already removed by task shutdown was terminated again.'
        Check ($global:HwOfflineFixture.StoppedIds -contains 900002) 'Owned orphan descendant was not terminated.'
        Check (-not$lease.Known.ContainsKey('900004')) 'Older process with a stale colliding ParentProcessId was attributed as managed.'
        Check ($global:HwOfflineFixture.StoppedIds -notcontains 900003) 'Unrelated process was terminated while cleaning an orphan.'
        Check ($global:HwOfflineFixture.StoppedIds -notcontains 900004) 'Older stale-parent process was terminated while cleaning an orphan.'
        Assert-HyperWatchOffline $lease
    }finally{Exit-HyperWatchOffline $lease}
    Check-Restored;$passed++

    Reset-Fixture;$global:HwOfflineFixture.Live=$true;$global:HwOfflineFixture.ReuseManagedPid=$true
    Expect-Failure {Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 1} 'identity changed before shutdown'
    Check ($global:HwOfflineFixture.ProcessStops -eq 0) 'PID reuse guard terminated a process whose identity changed.'
    foreach($t in $global:HwOfflineFixture.Tasks.Values){Check (-not$t.Settings.Enabled) 'PID reuse safety failure must leave scheduler admission closed.'}
    $passed++

    Reset-Fixture;$global:HwOfflineFixture.Live=$true;$global:HwOfflineFixture.ExitBeforeStop=$true
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    try{
        Assert-HyperWatchOffline $lease
        Check ($global:HwOfflineFixture.ProcessStops -eq 1) 'Natural-exit race fixture did not reach Stop-Process.'
        foreach($t in $global:HwOfflineFixture.Tasks.Values){Check (-not$t.Settings.Enabled) 'Natural process exit race reopened task admission.'}
    }finally{Exit-HyperWatchOffline $lease}
    Check-Restored;$passed++

    Reset-Fixture;$global:HwOfflineFixture.Delay=$true
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    $global:HwOfflineFixture.Delay=$false
    try{Check ($global:HwOfflineFixture.Ticks -ge 4) 'Delayed exit was not observed.';Assert-HyperWatchOffline $lease}
    finally{Exit-HyperWatchOffline $lease}
    Check-Restored;$passed++

    Reset-Fixture
    $writer=[IO.File]::Open($database,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
    try{Expect-Failure {Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 1} 'quiescence was not proven'}
    finally{$writer.Dispose()}
    Check ([IO.File]::ReadAllText($database) -eq 'unchanged-fixture') 'Database changed after the fixture writer was released.'
    Check-Restored;$passed++

    Reset-Fixture
    foreach($t in $global:HwOfflineFixture.Tasks.Values){$t.State='Ready';$t.Settings.Enabled=$false}
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    Exit-HyperWatchOffline $lease
    foreach($t in $global:HwOfflineFixture.Tasks.Values){Check (-not $t.Settings.Enabled -and $t.State -ne 'Running') 'Intentionally stopped/disabled state changed.'}
    $passed++

    Reset-Fixture
    $global:HwOfflineFixture.Tasks['HyperWatch'].Actions[0].Arguments='-File C:\Unrelated\Start-HyperWatch.ps1'
    Expect-Failure {Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 1} 'does not belong to this installation'
    Check ($global:HwOfflineFixture.Stops -eq 0 -and $global:HwOfflineFixture.Disables -eq 0) 'An unrelated task was modified.'
    $passed++

    Reset-Fixture
    # Reads 1-2 are the initial ownership snapshot; read 3 is the first
    # mutation-time re-proof immediately before HyperWatch would be disabled.
    $global:HwOfflineFixture.DriftActionOnRead=3
    Expect-Failure {Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 1} 'does not belong to this installation'
    Check ($global:HwOfflineFixture.Disables -eq 0 -and $global:HwOfflineFixture.Stops -eq 0) 'Mutation-time task ownership drift was acted on before re-proof.'
    $passed++

    Reset-Fixture
    $global:HwOfflineFixture.Tasks['HyperWatch'].Actions[0].Arguments=('-File "'+(Join-Path $install 'scripts\Manage-HyperWatchCollectionIdentity.ps1')+'"')
    Expect-Failure {
        Assert-HyperWatchTaskOwner -Task $global:HwOfflineFixture.Tasks['HyperWatch'] -InstallPath $install -AllowedRelativeScripts @('scripts\Start-HyperWatch.ps1')
    } 'does not belong to this installation'
    Check ($global:HwOfflineFixture.Stops -eq 0 -and $global:HwOfflineFixture.Disables -eq 0) 'Strict runtime-task ownership proof changed task state.'
    $passed++

    Reset-Fixture
    $global:HwOfflineFixture.Tasks['HyperWatch'].Actions[0].Execute='C:\Temp\powershell.exe'
    Expect-Failure {
        Assert-HyperWatchTaskOwner -Task $global:HwOfflineFixture.Tasks['HyperWatch'] -InstallPath $install
    } 'untrusted PowerShell executable path'
    Check ($global:HwOfflineFixture.Stops -eq 0 -and $global:HwOfflineFixture.Disables -eq 0) 'Foreign PowerShell path ownership proof changed task state.'
    $passed++

    Reset-Fixture
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    try{
        $global:HwOfflineFixture.Tasks['HyperWatch'].Settings.Enabled=$true
        Expect-Failure {Assert-HyperWatchOffline $lease} 'not disabled and stopped'
        $global:HwOfflineFixture.Tasks['HyperWatch'].Settings.Enabled=$false
    }finally{Exit-HyperWatchOffline $lease}
    Check-Restored;$passed++

    Reset-Fixture
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    try{
        $global:HwOfflineFixture.Tasks['HyperWatch'].Principal.UserId='BUILTIN\Administrators'
        Expect-Failure {Assert-HyperWatchOffline $lease} 'principal changed during the offline lifecycle operation'
        $global:HwOfflineFixture.Tasks['HyperWatch'].Principal.UserId='SYSTEM'
        Assert-HyperWatchOffline $lease
    }finally{Exit-HyperWatchOffline $lease}
    Check-Restored;$passed++

    Reset-Fixture
    foreach($t in $global:HwOfflineFixture.Tasks.Values){$t.Settings.Enabled=$false}
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    Exit-HyperWatchOffline $lease
    foreach($t in $global:HwOfflineFixture.Tasks.Values){Check (-not $t.Settings.Enabled -and $t.State -eq 'Running') 'Running-but-disabled prior state was not restored.'}
    $passed++

    Reset-Fixture
    $global:HwOfflineFixture.StartDeniedTask='HyperWatch'
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    Expect-Failure {Exit-HyperWatchOffline $lease} 'managed tasks were disabled and stopped'
    foreach($t in $global:HwOfflineFixture.Tasks.Values){
        Check (-not $t.Settings.Enabled -and $t.State -notin @('Running','Queued')) 'Partial runtime restoration did not fail closed.'
    }
    $passed++

    Reset-Fixture
    $global:HwOfflineFixture.LiveAfterStartTask='HyperWatch Identity Helper'
    $global:HwOfflineFixture.StartDeniedTask='HyperWatch'
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 1
    Expect-Failure {Exit-HyperWatchOffline $lease} 'managed tasks were disabled and stopped'
    Check ($global:HwOfflineFixture.StoppedIds -contains 900001) 'Fail-closed shutdown did not terminate the owned process restarted during partial restoration.'
    Check ($global:HwOfflineFixture.StoppedIds -notcontains 900003) 'Fail-closed shutdown terminated an unrelated process.'
    foreach($t in $global:HwOfflineFixture.Tasks.Values){
        Check (-not $t.Settings.Enabled -and $t.State -notin @('Running','Queued')) 'Surviving child regression did not leave scheduler admission closed.'
    }
    $global:HwOfflineFixture.Live=$false
    $passed++

    Reset-Fixture
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 2
    $global:HwOfflineFixture.Tasks['HyperWatch'].Actions[0].Arguments='-File C:\Unrelated\Start-HyperWatch.ps1'
    Expect-Failure {Exit-HyperWatchOffline $lease} 'task ownership could not be proven'
    foreach($t in $global:HwOfflineFixture.Tasks.Values){
        Check (-not $t.Settings.Enabled -and $t.State -notin @('Running','Queued')) 'Task replacement during maintenance was re-enabled or restarted.'
    }
    $passed++

    # A single slow successful observation cannot authorize offline mutation.
    Reset-Fixture;$global:HwOfflineFixture.SlowHeldLeaseScan=$true
    Expect-Failure {Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 1} 'stable observations=1/2'
    Check ($global:HwOfflineFixture.HeldLeaseObservations -ge 1) 'Slow observation fixture did not exercise the held runtime lease.'
    Check-Restored;$passed++

    Reset-Fixture;$global:HwOfflineFixture.SlowHeldLeaseScan=$true;$global:HwOfflineFixture.SlowObservationIndex=2
    Expect-Failure {Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 1} 'stable observations=2/2'
    Check-Restored;$passed++

    # A distinct verification allowance permits two fresh observations while
    # preserving the original short service-control/restore timeout.
    Reset-Fixture;$global:HwOfflineFixture.SlowHeldLeaseScan=$true
    $lease=Enter-HyperWatchOffline -InstallPath $install -DataPath $data -TimeoutSeconds 1 -VerificationTimeoutSeconds 3
    try{
        Check ($global:HwOfflineFixture.HeldLeaseObservations -ge 2) 'Slow observation bypassed the two-observation requirement.'
        Check ($lease.TimeoutSeconds -eq 1 -and $lease.VerificationTimeoutSeconds -eq 3) 'Verification allowance changed the service-control timeout.'
    }finally{Exit-HyperWatchOffline $lease}
    Check-Restored;$passed++

    . (Join-Path $PSScriptRoot 'helpers\Assert-TestTaskOwnership.ps1')
    Reset-Fixture
    Assert-HyperWatchTestTaskOwnership -WorkRoot $work
    Check ($global:HwOfflineFixture.Stops -eq 0) 'An ownership read changed a task.'
    $passed++
    Reset-Fixture
    $global:HwOfflineFixture.Tasks['HyperWatch'].Actions[0].Arguments='-File C:\Production\Start-HyperWatch.ps1'
    Expect-Failure {Assert-HyperWatchTestTaskOwnership -WorkRoot $work} 'does not belong to this disposable test run'
    Check ($global:HwOfflineFixture.Stops -eq 0) 'Foreign task was stopped by the test preflight.'
    $passed++
    Reset-Fixture;$global:HwOfflineFixture.EnumerationDenied=$true
    Expect-Failure {Assert-HyperWatchTestTaskOwnership -WorkRoot $work} 'task enumeration denied'
    Check ($global:HwOfflineFixture.Stops -eq 0) 'Failed inventory authorized cleanup.'
    $passed++

    Reset-Fixture;$global:HwOfflineFixture.Tasks=@{}
    Assert-HyperWatchTestHostIdle
    $passed++
    Reset-Fixture;$global:HwOfflineFixture.Tasks=@{};$global:HwOfflineFixture.ListenerBusy=$true
    Expect-Failure {Assert-HyperWatchTestHostIdle} 'port 8787 is already occupied'
    Check ($global:HwOfflineFixture.Stops -eq 0) 'Occupied-port preflight changed runtime state.'
    $passed++

    [pscustomobject]@{verdict='PASS';cases=$passed;kind='Windows real file-sharing and Node launch / isolated scheduler and process fixtures';notProven='Live installer and domain acceptance are separate gates.'} | ConvertTo-Json -Compress
} finally {
    Remove-Module $module -ErrorAction SilentlyContinue
    foreach($name in @('Get-Service','Stop-Service','Start-Service','Set-Service','Test-Path','Get-ScheduledTask','Disable-ScheduledTask','Enable-ScheduledTask','Stop-ScheduledTask','Start-ScheduledTask','Get-CimInstance','Stop-Process','Get-NetTCPConnection')){Remove-Item ('Function:\'+$name) -ErrorAction SilentlyContinue}
    Remove-Variable HwOfflineFixture -Scope Global -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
