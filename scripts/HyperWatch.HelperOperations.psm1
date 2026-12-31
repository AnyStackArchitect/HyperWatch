# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# The Host Helper answers one request at a time and must answer each browser RDP
# session check within seconds. Work that can wait on a domain controller, the
# service manager, WinRM or a child process therefore runs here, each operation in
# its own runspace beside the request loop. A request starts the operation and
# returns at once; OperationStatus reads the outcome.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$Root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ChildLaunch.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.CollectorIdentity.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.TrustedHosts.psm1') -ErrorAction Stop

$script:HelperOperationModule=$PSCommandPath
$script:HelperOperations=@{}
$script:HelperOperationFailures=[Collections.Generic.Queue[object]]::new()
$HelperOperationRetentionMs=300000
# A backup reads and writes the database several times, which takes minutes when
# it is large. The page stops waiting long before this limit.
$BackupLimitMs=3600000
$BackupSettleMs=5000

# Each operation waits for the running operations named here. Everything else may
# run at the same time.
$collectorChange=@('CreateBackup','ApplyCollectorIdentity','RestartCollector')
$accessWork=@('AccessGroupStatus','ResolveAccessPrincipal','AddAccessMember','RemoveAccessMember')
$trustWork=@('TrustedHostStatus','AddTrustedHost','RemoveTrustedHost')
$script:HelperOperationConflicts=@{
    CreateBackup=$collectorChange
    ApplyCollectorIdentity=$collectorChange+'ValidateCollectorIdentity'
    RestartCollector=$collectorChange+'ValidateCollectorIdentity'
    ValidateCollectorIdentity=@('ValidateCollectorIdentity','ApplyCollectorIdentity','RestartCollector')
    CollectorIdentityStatus=@('ApplyCollectorIdentity','RestartCollector')
}
foreach($name in $accessWork){$script:HelperOperationConflicts[$name]=$accessWork}
foreach($name in $trustWork){$script:HelperOperationConflicts[$name]=$trustWork}

function Get-HyperWatchIdentityJournalPath {
    return Join-Path (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-HostHelper') 'identity-operation.json'
}
function Read-HyperWatchIdentityJournal {
    $path=Get-HyperWatchIdentityJournalPath
    Initialize-HyperWatchStateDirectory (Split-Path -Parent $path)
    if(-not(Test-Path -LiteralPath $path)){return $null}
    Assert-HyperWatchStateObject $path
    $journal=Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if($journal.version -ne 1 -or $journal.state -notin @('pending','completed') -or $journal.installPath -ne $Root){throw 'Identity operation journal is untrusted or belongs to another installation.'}
    return $journal
}
function Write-HyperWatchIdentityJournal($Journal){
    Write-HyperWatchStateJson (Get-HyperWatchIdentityJournalPath) $Journal
}
function Quote-HyperWatchProcessArgument([string]$Value){
    if($null -eq $Value){return '""'}
    if($Value -notmatch '[\s"]'){return $Value}
    return '"' + $Value.Replace('"','\"') + '"'
}

function Invoke-HyperWatchAccessGroupOperation([string]$Mode,$Payload){
    if($Mode -notin @('StatusMembers','Resolve','AddMember','RemoveMember')){throw 'Unsupported HyperWatch access-group operation.'}
    $manager=Join-Path $PSScriptRoot 'Manage-HyperWatchAccessGroups.ps1'
    if(-not(Test-Path -LiteralPath $manager -PathType Leaf)){throw 'HyperWatch access-group manager is missing.'}
    $statePath=Join-Path (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup') 'access-groups.json'

    $json=if($null -eq $Payload){'{}'}else{$Payload | ConvertTo-Json -Depth 4 -Compress}
    $bytes=[Text.Encoding]::UTF8.GetBytes($json)
    if($bytes.Length -gt 8192){throw 'HyperWatch access-group helper payload is too large.'}
    $payloadBase64=[Convert]::ToBase64String($bytes)

    $powershell=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
    if(-not(Test-Path -LiteralPath $powershell -PathType Leaf)){throw 'Windows PowerShell was not found in System32.'}

    $psi=[Diagnostics.ProcessStartInfo]::new()
    $psi.FileName=$powershell
    $psi.Arguments=(
        '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File {0} -Mode {1} -StatePath {2}' -f
        (Quote-HyperWatchProcessArgument $manager),
        (Quote-HyperWatchProcessArgument $Mode),
        (Quote-HyperWatchProcessArgument $statePath)
    )
    $psi.WorkingDirectory=$Root
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.EnvironmentVariables['HYPERWATCH_ACCESS_REQUEST_B64']=$payloadBase64

    $process=[Diagnostics.Process]::new()
    $process.StartInfo=$psi
    try{
        $launchLease=Enter-HyperWatchChildLaunch
        try{if(-not $process.Start()){throw 'HyperWatch access-group helper process could not be started.'}}finally{if($null -ne $launchLease){$launchLease.Dispose()}}
        $stdoutTask=$process.StandardOutput.ReadToEndAsync()
        $stderrTask=$process.StandardError.ReadToEndAsync()

        if(-not $process.WaitForExit(15000)){
            try{$process.Kill()}catch{}
            try{$null=$process.WaitForExit(5000)}catch{}
            # A stopped membership change may already have taken effect.
            if($Mode -in @('AddMember','RemoveMember')){throw 'HyperWatch access-group operation timed out. Its outcome is indeterminate.'}
            throw 'HyperWatch access-group operation timed out.'
        }

        $tasks=[Threading.Tasks.Task[]]@($stdoutTask,$stderrTask)
        if(-not [Threading.Tasks.Task]::WaitAll($tasks,5000)){
            throw 'HyperWatch access-group helper output did not drain after process exit.'
        }

        $stdout=[string]$stdoutTask.Result
        $stderr=[string]$stderrTask.Result
        if($stdout.Length -gt 262144 -or $stderr.Length -gt 65536){throw 'HyperWatch access-group helper returned too much data.'}

        if($process.ExitCode -ne 0){
            $detail=($stderr.Trim() -replace '[\r\n\0]+',' ')
            if(-not $detail){$detail='Access-group helper failed.'}
            throw $detail.Substring(0,[Math]::Min(1000,$detail.Length))
        }

        $lines=@($stdout -split '[\r\n]+' | Where-Object {$_})
        if(-not $lines.Count){throw 'HyperWatch access-group helper returned no result.'}
        try{return $lines[-1] | ConvertFrom-Json -ErrorAction Stop}
        catch{throw "HyperWatch access-group helper returned invalid JSON: $($_.Exception.Message)"}
    }finally{
        $payloadBase64=$null
        if($process){$process.Dispose()}
    }
}

function Invoke-HyperWatchBackupCapture {
    $powershell=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
    $script=Join-Path $Root 'scripts\Backup-HyperWatch.ps1'
    $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$powershell
    $psi.Arguments=('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File {0} -InstallPath {1} -Reason operator-ui -Online' -f
        (Quote-HyperWatchProcessArgument $script),(Quote-HyperWatchProcessArgument $Root))
    $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
    $process=[Diagnostics.Process]::new();$process.StartInfo=$psi
    try{
        $launchLease=Enter-HyperWatchChildLaunch
        try{if(-not $process.Start()){throw 'Privileged backup capture did not start.'}}finally{if($null -ne $launchLease){$launchLease.Dispose()}}
        $output=$process.StandardOutput.ReadToEndAsync();$errors=$process.StandardError.ReadToEndAsync()
        if(-not $process.WaitForExit($BackupLimitMs)){
            # Once termination is requested the capture may have finished anyway.
            $kill=[Diagnostics.Process]::new()
            $kill.StartInfo=[Diagnostics.ProcessStartInfo]::new();$kill.StartInfo.FileName=Join-Path ([Environment]::GetFolderPath('System')) 'taskkill.exe'
            $kill.StartInfo.Arguments='/PID '+$process.Id+' /T /F';$kill.StartInfo.UseShellExecute=$false;$kill.StartInfo.CreateNoWindow=$true
            try{
                $launchLease=Enter-HyperWatchChildLaunch
                try{if(-not $kill.Start()){throw 'Privileged backup capture outcome is indeterminate: its termination did not start.'}}finally{if($null -ne $launchLease){$launchLease.Dispose()}}
                if(-not $process.WaitForExit($BackupSettleMs)){throw 'Privileged backup capture outcome is indeterminate: it timed out and its process did not stop.'}
            }finally{$kill.Dispose()}
            throw 'Privileged backup capture outcome is indeterminate after timeout.'
        }
        if(-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($output,$errors),$BackupSettleMs)){throw 'Privileged backup output did not drain.'}
        if($process.ExitCode -ne 0){throw ('Privileged backup capture failed: '+([string]$errors.Result).Trim())}
        if(([string]$output.Result).Length -gt 250000){throw 'Privileged backup metadata is too large.'}
        $lines=@(([string]$output.Result) -split '[\r\n]+' | Where-Object {$_})
        if(-not $lines.Count){throw 'Privileged backup capture returned no result.'}
        return $lines[-1] | ConvertFrom-Json -ErrorAction Stop
    }finally{$process.Dispose()}
}

function Invoke-HyperWatchIdentityValidation($Payload){
    $password=[string]$Payload.password
    try{return Test-HyperWatchCollectorIdentity -InstallPath $Root -Kind ([string]$Payload.kind) -Account ([string]$Payload.account) -Password $password}
    finally{
        $password=$null
        Clear-HyperWatchPayloadPasswords $Payload
    }
}

function Invoke-HyperWatchIdentityChange($Payload,[string]$RequestId){
    $kind=[string]$Payload.kind
    $account=[string]$Payload.account
    $password=[string]$Payload.password
    $previousPassword=[string]$Payload.previousPassword
    $identityJournal=$null
    try{
        $earlierJournal=Read-HyperWatchIdentityJournal
        $prior=Get-HyperWatchCollectorIdentityStatus -InstallPath $Root
        $requestedSid=([Security.Principal.NTAccount]::new($account)).Translate([Security.Principal.SecurityIdentifier]).Value
        $identityJournal=[ordered]@{version=1;state='pending';requestId=$RequestId;installPath=$Root;priorSid=[string]$prior.configuredSid;priorRunning=[bool]$prior.running;requestedSid=$requestedSid}
        Write-HyperWatchIdentityJournal $identityJournal
        $result=Set-HyperWatchCollectorIdentity -InstallPath $Root -Kind $kind -Account $account -Password $password -PreviousPassword $previousPassword
        $identityJournal.state='completed';Write-HyperWatchIdentityJournal $identityJournal
        return $result
    }catch{
        $applyFailure=$_
        # A change that never touched the Collector, or that proved its
        # original account again, is finished. Closing the journal lets
        # collection continue and a corrected request be sent. An earlier
        # unfinished change stays pending.
        $outcome=[string]$applyFailure.Exception.Data['HyperWatch.CollectorOutcome']
        if($identityJournal -and $outcome -in @('unchanged','restored')){
            if($outcome -eq 'unchanged' -and $earlierJournal -and $earlierJournal.state -eq 'pending'){
                Write-HyperWatchIdentityJournal $earlierJournal
            }else{
                $identityJournal.state='completed';Write-HyperWatchIdentityJournal $identityJournal
                $identityJournal=$null
            }
        }
        # The journal is still pending: the original account is not proven, and
        # same SID/running state cannot prove rollback of a password refresh.
        # Preserve durable uncertainty through Core/helper restarts until an
        # explicit Collector restart proves the configured logon credential.
        if($identityJournal){$applyFailure.Exception.Data['HyperWatch.OutcomeIndeterminate']=$true}
        throw $applyFailure
    }finally{
        $password=$null
        $previousPassword=$null
        Clear-HyperWatchPayloadPasswords $Payload
    }
}

function Invoke-HyperWatchCollectorRestart {
    $journal=Read-HyperWatchIdentityJournal
    # An interrupted identity change can leave a Collector stopped that was
    # running before it. Finishing that change must resume collection.
    $keepRunning=[bool]($journal -and $journal.state -eq 'pending' -and $journal.priorRunning)
    $result=Restart-HyperWatchCollectorService -InstallPath $Root -KeepRunning:$keepRunning
    if($journal -and $journal.state -eq 'pending'){
        if([string]$result.status.configuredSid -notin @([string]$journal.priorSid,[string]$journal.requestedSid)){throw 'Identity restart outcome is indeterminate; the configured SID matches neither recorded identity.'}
        $journal.state='completed';Write-HyperWatchIdentityJournal $journal
    }
    return $result
}

function Get-HyperWatchJournaledIdentityStatus {
    $result=Get-HyperWatchCollectorIdentityStatus -InstallPath $Root
    $journal=Read-HyperWatchIdentityJournal
    if($journal -and $journal.state -eq 'pending'){$result | Add-Member -Force -NotePropertyName restartRequired -NotePropertyValue $true}
    return $result
}

# Runs in the operation's own runspace. It always returns an outcome.
function Invoke-HyperWatchHelperOperation {
    param([Parameter(Mandatory=$true)][string]$Operation,$Payload,[string]$RequestId)
    try{
        $result=switch($Operation){
            'CreateBackup'{Invoke-HyperWatchBackupCapture;break}
            'CollectorIdentityStatus'{Get-HyperWatchJournaledIdentityStatus;break}
            'ValidateCollectorIdentity'{Invoke-HyperWatchIdentityValidation $Payload;break}
            'ApplyCollectorIdentity'{Invoke-HyperWatchIdentityChange $Payload $RequestId;break}
            'RestartCollector'{Invoke-HyperWatchCollectorRestart;break}
            'TrustedHostStatus'{Get-HyperWatchTrustedHostStatus -HostName ([string]$Payload.host);break}
            'AddTrustedHost'{Add-HyperWatchTrustedHost -HostName ([string]$Payload.host);break}
            'RemoveTrustedHost'{Remove-HyperWatchTrustedHost -HostName ([string]$Payload.host);break}
            'AccessGroupStatus'{Invoke-HyperWatchAccessGroupOperation -Mode StatusMembers -Payload $null;break}
            'ResolveAccessPrincipal'{Invoke-HyperWatchAccessGroupOperation -Mode Resolve -Payload $Payload;break}
            'AddAccessMember'{Invoke-HyperWatchAccessGroupOperation -Mode AddMember -Payload $Payload;break}
            'RemoveAccessMember'{Invoke-HyperWatchAccessGroupOperation -Mode RemoveMember -Payload $Payload;break}
            default{throw 'Host Helper operation is not allowed.'}
        }
        return @{ok=$true;result=$result}
    }catch{
        $failure=$_
        return @{
            ok=$false;failure=$failure;error=[string]$failure.Exception.Message
            indeterminate=[bool]($failure.Exception.Data['HyperWatch.OutcomeIndeterminate'] -or
                $failure.Exception.Message -match 'indeterminate|rollback could not be proven|fail-closed')
        }
    }
}

function Clear-HyperWatchPayloadPasswords($Payload){
    if($Payload -isnot [pscustomobject]){return}
    foreach($name in @('password','previousPassword')){if($Payload.PSObject.Properties[$name]){$Payload.$name=$null}}
}

function Start-HyperWatchHelperOperation {
    param([Parameter(Mandatory=$true)][string]$Operation,$Payload,[string]$RequestId)
    $started=$false
    try{
        $reply=Open-HyperWatchHelperOperation $Operation $Payload $RequestId
        $started=$reply.state -ceq 'running'
        return $reply
    }finally{
        # A started operation clears its own passwords when it has used them.
        if(-not $started){Clear-HyperWatchPayloadPasswords $Payload}
    }
}

function Open-HyperWatchHelperOperation([string]$Operation,$Payload,[string]$RequestId){
    Step-HyperWatchHelperOperations
    if(-not $script:HelperOperationConflicts.ContainsKey($Operation)){throw 'Host Helper operation is not allowed.'}
    foreach($active in @($script:HelperOperations.Values | Where-Object {$_.state -ceq 'running'})){
        if($active.operation -notin $script:HelperOperationConflicts[$Operation]){continue}
        # A backup can take minutes, so say so. Core waits for anything shorter.
        if($active.operation -eq 'CreateBackup'){
            throw $(if($Operation -eq 'CreateBackup'){'A HyperWatch backup is already running.'}else{'A HyperWatch backup is running. Try again when it finishes.'})
        }
        return [ordered]@{state='busy';operation=$active.operation}
    }
    $shell=[PowerShell]::Create()
    try{
        [void]$shell.AddCommand('Import-Module').AddParameter('Name',$script:HelperOperationModule).AddParameter('ErrorAction','Stop')
        [void]$shell.AddStatement().AddCommand('Invoke-HyperWatchHelperOperation').AddParameter('Operation',$Operation).AddParameter('Payload',$Payload).AddParameter('RequestId',$RequestId)
        $async=$shell.BeginInvoke()
    }catch{$shell.Dispose();throw}
    $id=[guid]::NewGuid().ToString('D')
    $script:HelperOperations[$id]=@{id=$id;operation=$Operation;state='running';shell=$shell;async=$async;clock=[Diagnostics.Stopwatch]::StartNew();result=$null;error='';indeterminate=$false}
    return [ordered]@{operationId=$id;state='running'}
}

function Step-HyperWatchHelperOperations {
    # Never waits and never throws: each outcome is kept for OperationStatus.
    foreach($entry in @($script:HelperOperations.Values)){
        if($entry.state -cne 'running'){
            if($entry.clock.ElapsedMilliseconds -gt $HelperOperationRetentionMs){$script:HelperOperations.Remove($entry.id)}
            continue
        }
        if(-not $entry.async.IsCompleted){continue}
        $failure=$null
        try{
            $outcome=@($entry.shell.EndInvoke($entry.async))
            if($outcome.Count -ne 1){throw 'The Host Helper operation outcome is indeterminate: it returned no result.'}
            if($outcome[0].ok){$entry.result=$outcome[0].result}
            else{$failure=$outcome[0].failure;$entry.error=$outcome[0].error;$entry.indeterminate=$outcome[0].indeterminate}
        }catch{$failure=$_;$entry.error=[string]$_.Exception.Message;$entry.indeterminate=$true}
        try{$entry.shell.Dispose()}catch{}
        $entry.shell=$null;$entry.async=$null;$entry.clock.Restart()
        if($null -eq $failure){$entry.state='completed';continue}
        $entry.error=$entry.error -replace '[\r\n\0]+',' '
        $entry.error=$entry.error.Substring(0,[Math]::Min(1000,$entry.error.Length))
        $entry.state='failed'
        $script:HelperOperationFailures.Enqueue([pscustomobject]@{operation=$entry.operation;failure=$failure})
    }
}

# Returns failures not yet written to the local event log.
function Update-HyperWatchHelperOperations {
    Step-HyperWatchHelperOperations
    while($script:HelperOperationFailures.Count){$script:HelperOperationFailures.Dequeue()}
}

function Get-HyperWatchHelperOperationStatus([string]$OperationId){
    Step-HyperWatchHelperOperations
    $entry=$script:HelperOperations[$OperationId]
    # A restarted helper no longer knows the operation it had started.
    if($null -eq $entry){return [ordered]@{operationId=$OperationId;state='unknown'}}
    if($entry.state -ceq 'completed'){return [ordered]@{operationId=$OperationId;state='completed';result=$entry.result}}
    if($entry.state -ceq 'failed'){return [ordered]@{operationId=$OperationId;state='failed';error=$entry.error;outcomeIndeterminate=$entry.indeterminate}}
    return [ordered]@{operationId=$OperationId;state='running'}
}

Export-ModuleMember -Function Invoke-HyperWatchHelperOperation,Start-HyperWatchHelperOperation,Update-HyperWatchHelperOperations,Get-HyperWatchHelperOperationStatus
