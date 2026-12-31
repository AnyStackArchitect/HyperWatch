# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Write-HyperWatchValidationJson([string]$Path,$Value) {
    $temporary=$Path+'.'+[Guid]::NewGuid().ToString('N')+'.tmp'
    [IO.File]::WriteAllText($temporary,($Value|ConvertTo-Json -Depth 15),[Text.UTF8Encoding]::new($false))
    if([IO.File]::Exists($Path)){
        # Invoke the exact overload to preserve a genuine null backup path in PS5.
        $replace=[IO.File].GetMethod('Replace',[type[]]@([string],[string],[string]))
        [void]$replace.Invoke($null,[object[]]@($temporary,$Path,$null))
    }else{[IO.File]::Move($temporary,$Path)}
}
function Get-HyperWatchValidationHash([string]$Text) {
    $hash=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($hash.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text)))).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose()}
}
function Get-HyperWatchValidationIdentity([string]$Source) {
    $head=(& git -C $Source rev-parse HEAD);if($LASTEXITCODE){throw 'Cannot read source HEAD'}
    $tree=(& git -C $Source rev-parse 'HEAD^{tree}');if($LASTEXITCODE){throw 'Cannot read source tree'}
    $working=@(& git -C $Source status --porcelain=v1);if($LASTEXITCODE){throw 'Cannot read working state'}
    $files=@(& git -C $Source -c core.quotepath=false ls-files -co --exclude-standard | Sort-Object -Unique)
    if($LASTEXITCODE){throw 'Cannot enumerate source'}
    $manifest=@(foreach($file in $files){
        $full=Join-Path $Source $file
        if(Test-Path -LiteralPath $full -PathType Leaf){[ordered]@{path=$file;sha256=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()}}
    })
    return [ordered]@{head=([string]$head).Trim();tree=([string]$tree).Trim();content=(Get-HyperWatchValidationHash ($manifest|ConvertTo-Json -Compress));dirty=($working.Count -gt 0);workingState=$working;manifest=$manifest}
}
function Test-HyperWatchValidationResources([double]$FreeGiB,[double]$MinimumGiB,[double]$CommitFreeGiB,[int]$ActiveHeavy=1) {
    return ($FreeGiB -ge $MinimumGiB -and $CommitFreeGiB -ge 2 -and $ActiveHeavy -le 1)
}
function Get-HyperWatchValidationResources {
    $os=Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
    return [ordered]@{utc=[DateTime]::UtcNow.ToString('o');freeHostGiB=([double]$os.FreePhysicalMemory/1MB);freeCommitGiB=([double]$os.FreeVirtualMemory/1MB);fullVmInventory='Not established by this local validation';heavyConcurrency=1}
}
function Stop-HyperWatchValidationChild($Child) {
    return $Child.Cleanup(3000)
}
function Initialize-HyperWatchValidationProcess {
    if(-not ('HyperWatch.Processes.OwnedProcess' -as [type])){
        Add-Type -Path (Join-Path (Split-Path -Parent $PSScriptRoot) 'services\OwnedProcess.cs') -ErrorAction Stop
    }
}
function Invoke-HyperWatchValidationCheck {
    param([string]$Name,[string]$Executable,[string[]]$Arguments,[string]$Source,[string]$Output,
          [ValidateRange(1,7200)][int]$TimeoutSeconds=1800,[scriptblock]$Checkpoint=$null,[string]$ExpectedOutput='',[string]$ExpectedExecutableHash='')
    if($Name -notmatch '\A[a-z0-9-]{1,80}\z'){throw 'Invalid validation phase name'}
    $log=Join-Path $Output ($Name+'.log');$stderr=$log+'.stderr'
    $entry=[ordered]@{name=$Name;status='RUNNING';exitCode=$null;reason=$null;startedUtc=[DateTime]::UtcNow.ToString('o');deadlineUtc=[DateTime]::UtcNow.AddSeconds($TimeoutSeconds).ToString('o');timeoutSeconds=$TimeoutSeconds;pid=$null;processStartedUtc=$null;cleanupConfirmed=$true;completedUtc=$null;log=[IO.Path]::GetFileName($log);stderr=[IO.Path]::GetFileName($stderr)}
    [IO.File]::WriteAllText($log,'');[IO.File]::WriteAllText($stderr,'')
    $child=$null;$age=[Diagnostics.Stopwatch]::StartNew()
    try{
        $entry['executable']=[IO.Path]::GetFullPath($Executable)
        $entry['executableSha256']=(Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash.ToLowerInvariant()
        if($ExpectedExecutableHash -and $entry.executableSha256 -cne $ExpectedExecutableHash){throw 'Executable content changed before launch'}
        if($Checkpoint){& $Checkpoint $entry}
        $quoted=@($Arguments|ForEach-Object {'"'+[regex]::Replace([regex]::Replace($_,'(\\*)"','$1$1\"'),'(\\+)$','$1$1')+'"'})
        Initialize-HyperWatchValidationProcess
        $child=[HyperWatch.Processes.OwnedProcess]::Start($Executable,($quoted -join ' '),$Source,$log,$stderr)
        $entry.pid=$child.Id;$entry.processStartedUtc=$child.StartTime.ToUniversalTime().ToString('o')
        if($Checkpoint){& $Checkpoint $entry}
        while($true){
            $rootExited=$child.WaitForExit(50)
            if($rootExited -and $child.ActiveProcesses -eq 0){break}
            if($age.ElapsedMilliseconds -ge $TimeoutSeconds*1000){$entry.reason=if($rootExited){'OWNED_DESCENDANTS'}else{'TIMEOUT'};break}
            # Runtime launchers may exit just before their child. Completion
            # belongs to the whole job under this same original budget.
            if($rootExited){Start-Sleep -Milliseconds 5}
        }
        if($age.ElapsedMilliseconds -ge $TimeoutSeconds*1000 -and -not $entry.reason){$entry.reason='TIMEOUT'}
        if($entry.reason){$entry.cleanupConfirmed=Stop-HyperWatchValidationChild $child;$entry.status='FAIL'}
        else{
            $entry.exitCode=$child.ExitCode
            if($null -eq $entry.exitCode){$entry.status='FAIL';$entry.reason='MISSING_EXIT_CODE'}
            elseif($entry.exitCode -ne 0){$entry.status='FAIL';$entry.reason='NONZERO_EXIT'}
            elseif($ExpectedOutput -and ([IO.File]::ReadAllText($log).Trim() -cne $ExpectedOutput)){$entry.status='FAIL';$entry.reason='TOOL_VERSION_MISMATCH'}
            else{$entry.status='PASS'}
        }
    }catch{$entry.status='FAIL';$entry.reason='HARNESS_'+$_.Exception.GetType().Name}
    finally{
        if($child){
            try{$entry.cleanupConfirmed=Stop-HyperWatchValidationChild $child}
            catch{$entry.cleanupConfirmed=$false}
            try{$child.Dispose()}catch{$entry.cleanupConfirmed=$false}
            if(-not $entry.cleanupConfirmed){$entry.status='FAIL';$entry.reason='CLEANUP_UNCONFIRMED'}
        }
        $entry.completedUtc=[DateTime]::UtcNow.ToString('o')
        foreach($pair in @(@{key='log';file=$log},@{key='stderr';file=$stderr})){
            $entry[$pair.key+'Bytes']=(Get-Item -LiteralPath $pair.file).Length
            $entry[$pair.key+'Sha256']=(Get-FileHash -LiteralPath $pair.file -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        if($Checkpoint){& $Checkpoint $entry}
    }
    return $entry
}
function Invoke-HyperWatchValidationPlan {
    param([object[]]$Plan,[string]$Source,[string]$Output,$Identity,[scriptblock]$ReadIdentity,[switch]$Resume,[double]$MinimumFreeGiB=10)
    $lock=$null;$heavy=New-Object Threading.Mutex($false,'Local\HyperWatch-LocalValidation-Heavy')
    $held=$false
    try{
        if(@($Plan|Where-Object heavy).Count){
            try{$held=$heavy.WaitOne(0)}catch [Threading.AbandonedMutexException]{$held=$true}
            if(-not $held){throw 'Another validation worker owns the heavy phase'}
        }
        $lock=[IO.File]::Open((Join-Path $Output 'owner.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
        $normalized=@($Plan|ForEach-Object{
            [ordered]@{name=$_.name;exe=$_.exe;exeSha256=(Get-FileHash -LiteralPath $_.exe -Algorithm SHA256).Hash.ToLowerInvariant();args=@($_.args);timeoutSeconds=$_.timeoutSeconds;dependsOn=@($_.dependsOn);heavy=[bool]$_.heavy;expectedOutput=if($_.Contains('expectedOutput')){$_.expectedOutput}else{''}}
        })
        if(@($normalized.name|Select-Object -Unique).Count -ne $normalized.Count){throw 'Duplicate phase names'}
        $planHash=Get-HyperWatchValidationHash ($normalized|ConvertTo-Json -Depth 8 -Compress)
        $path=Join-Path $Output 'local-results.json'
        $report=[ordered]@{schema=3;evidenceKind='LOCAL_WINDOWS';githubExecution=$false;identity=$Identity;planSha256=$planHash;status='RUNNING';ownerPid=$PID;checks=@();history=@();notCovered=@('Exact-artifact native installation','Installed IWA and real targets','Browser, SMTP, RDP and complete lifecycle','Public export, merge and publication');utc=[DateTime]::UtcNow.ToString('o')}
        if(Test-Path -LiteralPath $path){
            if(-not $Resume){throw 'Existing validation evidence requires explicit Resume'}
            $prior=Get-Content -LiteralPath $path -Raw -Encoding UTF8|ConvertFrom-Json
            if($prior.schema -ne 3){throw 'Resume receipt schema differs; preserve original evidence'}
            foreach($field in @('head','tree','content')){if($prior.identity.$field -cne $Identity.$field){throw 'Resume source identity differs'}}
            if($prior.planSha256 -cne $planHash){throw 'Resume plan differs'}
            $report.history=@($prior.history)
            if(@($prior.checks.name|Select-Object -Unique).Count -ne @($prior.checks).Count){throw 'Duplicate receipt phases'}
            foreach($entry in $prior.checks){
                $bound=@($normalized|Where-Object name -eq $entry.name)
                if($bound.Count -ne 1 -or $entry.status -cnotin @('PASS','FAIL','BLOCKED','NOT_RUN','RUNNING')){throw 'Unknown receipt phase/status'}
                if($entry.status -cin @('BLOCKED','NOT_RUN')){
                    if($entry.PSObject.Properties['pid'] -and $entry.pid){throw 'Blocked phase has an execution identity'}
                    $report.history+=@($entry)
                    continue
                }
                if($entry.executableSha256 -cne $bound[0].exeSha256){throw 'Completed tool identity differs'}
                if($entry.status -cin @('PASS','FAIL') -and $entry.reason -cne 'INTERRUPTED_NO_REPLAY'){
                    if($entry.status -eq 'PASS' -and ($entry.exitCode -ne 0 -or -not $entry.cleanupConfirmed)){throw 'Invalid completed PASS receipt'}
                    foreach($stream in @('log','stderr')){
                        $expected=if($stream -eq 'log'){$entry.name+'.log'}else{$entry.name+'.log.stderr'}
                        if($entry.$stream -cne $expected){throw 'Receipt stream path differs'}
                        $file=Join-Path $Output $expected
                        $property=$stream+'Sha256'
                        if(-not(Test-Path -LiteralPath $file -PathType Leaf) -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.$property){throw 'Completed stream evidence missing or changed'}
                    }
                }
                $report.checks+=@($entry)
            }
            foreach($entry in $report.checks){
                if($entry.status -eq 'RUNNING'){
                    # No automatic replay, even if the original PID has disappeared.
                    $entry.status='FAIL';$entry.reason='INTERRUPTED_NO_REPLAY'
                    $entry.cleanupConfirmed=$false
                }
            }
        }elseif($Resume){throw 'No receipt to resume'}
        Write-HyperWatchValidationJson $path $report
        foreach($check in $normalized){
            if(@($report.checks|Where-Object name -eq $check.name).Count){continue}
            $current=& $ReadIdentity
            $drift=$false;foreach($field in @('head','tree','content')){if($current.$field -cne $Identity.$field){$drift=$true}}
            $reason=$null;$resources=$null
            if($drift){$reason='SOURCE_DRIFT'}
            foreach($dependency in $check.dependsOn){if(-not @($report.checks|Where-Object {$_.name -eq $dependency -and $_.status -eq 'PASS'}).Count){$reason='DEPENDENCY_'+$dependency}}
            if($check.heavy -and -not $reason){
                if(@($report.checks|Where-Object {
                    if($_ -is [Collections.IDictionary]){$_.Contains('cleanupConfirmed') -and -not $_.cleanupConfirmed}
                    else{$_.PSObject.Properties['cleanupConfirmed'] -and -not $_.cleanupConfirmed}
                }).Count){$reason='OWNED_WORK_UNCONFIRMED'}
            }
            if($check.heavy -and -not $reason){
                $resources=Get-HyperWatchValidationResources
                if(-not(Test-HyperWatchValidationResources $resources.freeHostGiB $MinimumFreeGiB $resources.freeCommitGiB 1)){$reason='RESOURCE_ADMISSION'}
            }
            if($reason){
                $report.checks+=@([ordered]@{name=$check.name;status='BLOCKED';exitCode=$null;reason=$reason;resources=$resources})
                Write-HyperWatchValidationJson $path $report
                continue
            }
            $callback={param($entry)
                $report.checks=@($report.checks|Where-Object name -ne $check.name)+@($entry)
                Write-HyperWatchValidationJson $path $report
            }.GetNewClosure()
            $null=Invoke-HyperWatchValidationCheck -Name $check.name -Executable $check.exe -Arguments $check.args -Source $Source -Output $Output -TimeoutSeconds $check.timeoutSeconds -Checkpoint $callback -ExpectedOutput $check.expectedOutput -ExpectedExecutableHash $check.exeSha256
            $report.checks[-1]['resources']=$resources
            Write-HyperWatchValidationJson $path $report
        }
        $current=& $ReadIdentity;$stable=$true
        foreach($field in @('head','tree','content')){if($current.$field -cne $Identity.$field){$stable=$false}}
        $report['sourceStateStable']=$stable
        $report.status=if(-not @($report.checks|Where-Object status -ne 'PASS').Count -and $stable){'PASS_LOCAL_PROFILE_ONLY'}else{'NOT_PASS'}
        $report.utc=[DateTime]::UtcNow.ToString('o')
        Write-HyperWatchValidationJson $path $report
        return $report
    }finally{if($lock){$lock.Dispose()};if($held){$heavy.ReleaseMutex()};$heavy.Dispose()}
}
Export-ModuleMember -Function Write-HyperWatchValidationJson,Get-HyperWatchValidationIdentity,Test-HyperWatchValidationResources,Invoke-HyperWatchValidationCheck,Invoke-HyperWatchValidationPlan

