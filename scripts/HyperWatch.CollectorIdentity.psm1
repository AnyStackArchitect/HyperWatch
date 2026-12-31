# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ChildLaunch.psm1') -ErrorAction Stop

$script:ScExe=Join-Path ([Environment]::GetFolderPath('System')) 'sc.exe'
if(-not(Test-Path -LiteralPath $script:ScExe -PathType Leaf)){throw 'sc.exe was not found in System32.'}

function Resolve-HyperWatchIdentityAccount {
    param([Parameter(Mandatory=$true)][string]$Account,[string]$Context='requested account')
    $value=$Account.Trim()
    if([string]::IsNullOrWhiteSpace($value) -or $value.Length -gt 256 -or $value -match '[\r\n\0]'){
        throw 'Collection identity account is invalid.'
    }
    if($value -notmatch '^[^\\\s]+\\[^\\\s]+$' -and $value -notmatch '^[^@\s]+@[^@\s]+$' -and
       $value -notin @('NT AUTHORITY\LocalService','NT AUTHORITY\LOCAL SERVICE')){
        throw 'Collection identity account must use DOMAIN\\account or account@domain format.'
    }
    # SCM reports local SAM service accounts as .\name. LSA name lookup needs
    # the real machine name; expand only that explicit local-account notation.
    $lookup=if($value.StartsWith('.\',[StringComparison]::Ordinal)){
        [Environment]::MachineName+'\'+$value.Substring(2)
    }else{$value}
    try{
        $sid=([System.Security.Principal.NTAccount]::new($lookup)).Translate([System.Security.Principal.SecurityIdentifier])
        $qualified=$sid.Translate([System.Security.Principal.NTAccount]).Value
    }catch{
        throw "Collection identity account could not be resolved ($Context, '$value'): $($_.Exception.Message)"
    }
    return [pscustomobject]@{input=$value;sid=[string]$sid.Value;qualifiedName=[string]$qualified}
}

function Get-HyperWatchIdentityKind {
    param([string]$Account,[string]$Sid='')
    if($Sid -eq 'S-1-5-19' -or $Account -match '^NT AUTHORITY\\LOCAL SERVICE$'){return 'built-in'}
    if($Account -and $Account.EndsWith('$')){return 'gmsa'}
    if($Account){return 'service-account'}
    return 'unknown'
}

function Test-HyperWatchOwnedImagePath([string]$HostPath,[string]$Role,[string]$Actual){
    $full=[IO.Path]::GetFullPath($HostPath)
    $actualPath=([string]$Actual).Trim()
    $quoted=('"{0}" {1}' -f $full,$Role)
    if($actualPath.Equals($quoted,[StringComparison]::OrdinalIgnoreCase)){return $true}
    if($full -match '\s'){return $false}
    return $actualPath.Equals(('{0} {1}' -f $full,$Role),[StringComparison]::OrdinalIgnoreCase)
}

function Get-HyperWatchCollectorIdentityStatus {
    param([Parameter(Mandatory=$true)][string]$InstallPath)
    $root=[IO.Path]::GetFullPath($InstallPath)
    $serviceHostPath=[IO.Path]::GetFullPath((Join-Path $root 'runtime\service\HyperWatch.ServiceHost.exe'))
    if(-not(Test-Path -LiteralPath $serviceHostPath -PathType Leaf)){throw 'HyperWatch service host is missing.'}
    $service=Get-CimInstance -ClassName Win32_Service -Filter "Name='HyperWatchCollector'" -ErrorAction SilentlyContinue
    $registry='HKLM:\SYSTEM\CurrentControlSet\Services\HyperWatchCollector'
    if(-not $service -or -not(Test-Path -LiteralPath $registry)){throw 'HyperWatchCollector service is not completely registered.'}
    $state=Get-ItemProperty -LiteralPath $registry -ErrorAction Stop
    if(-not(Test-HyperWatchOwnedImagePath $serviceHostPath 'collector' ([string]$state.ImagePath))){throw 'HyperWatchCollector service ImagePath is not owned by this installation.'}
    if(-not([string]$service.DisplayName).Equals('HyperWatch Collector',[StringComparison]::Ordinal)){throw 'HyperWatchCollector service display name is not owned by this installation.'}
    if([int]$state.ServiceSidType -ne 1){throw 'HyperWatchCollector service does not have an unrestricted service SID.'}
    $startName=[string]$service.StartName
    $resolved=Resolve-HyperWatchIdentityAccount -Account $startName -Context 'current Collector service account'
    $serviceSid=([System.Security.Principal.NTAccount]::new('NT SERVICE\HyperWatchCollector')).Translate([System.Security.Principal.SecurityIdentifier]).Value
    return [pscustomobject]@{
        serviceName='HyperWatchCollector'
        configuredAccount=[string]$resolved.qualifiedName
        configuredSid=[string]$resolved.sid
        configuredKind=Get-HyperWatchIdentityKind -Account ([string]$resolved.qualifiedName) -Sid ([string]$resolved.sid)
        serviceSid=[string]$serviceSid
        startMode=[string]$service.StartMode
        state=[string]$service.State
        running=([string]$service.State -eq 'Running')
        processId=[int]$service.ProcessId
        restartRequired=$false
        serviceManaged=$true
    }
}

function Invoke-HyperWatchServiceAccountChange {
    param(
        [Parameter(Mandatory=$true)][string]$ServiceName,
        [Parameter(Mandatory=$true)][string]$Account,
        [string]$Password=$null
    )
    $service=Get-CimInstance -ClassName Win32_Service -Filter ("Name='"+$ServiceName.Replace("'","''")+"'") -ErrorAction Stop
    $arguments=@{StartName=$Account}
    if($null -ne $Password){$arguments.StartPassword=$Password}
    try{
        $result=Invoke-CimMethod -InputObject $service -MethodName Change -Arguments $arguments -ErrorAction Stop
    }finally{
        if($arguments.ContainsKey('StartPassword')){$arguments['StartPassword']=$null}
    }
    if([int]$result.ReturnValue -ne 0){throw "Windows service identity change failed for $ServiceName. ReturnValue=$([int]$result.ReturnValue)"}
}

function Invoke-HyperWatchSc {
    param([Parameter(Mandatory=$true)][string[]]$Arguments)
    $psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$script:ScExe
    $psi.Arguments=(@($Arguments | ForEach-Object {ConvertTo-HyperWatchNativeArgument $_}) -join ' ')
    $psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
    $process=[Diagnostics.Process]::new();$process.StartInfo=$psi
    try{
        $launchLease=Enter-HyperWatchChildLaunch
        try{if(-not $process.Start()){throw 'Collection identity SCM command did not start.'}}finally{if($null -ne $launchLease){$launchLease.Dispose()}}
        $stdout=$process.StandardOutput.ReadToEndAsync();$stderr=$process.StandardError.ReadToEndAsync()
        if(-not $process.WaitForExit(20000)){try{$process.Kill()}catch{};throw 'Collection identity SCM outcome is indeterminate after timeout.'}
        if(-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout,$stderr),5000)){throw 'Collection identity SCM output remains unconfirmed.'}
        $output=@((([string]$stdout.Result)+([string]$stderr.Result)) -split '[\r\n]+' | Where-Object {$_})
        if($process.ExitCode -ne 0){throw ("sc.exe failed. Exit="+$process.ExitCode+" Arguments="+($Arguments -join ' ')+" Output="+(($output|Out-String).Trim()))}
        return @($output)
    }finally{$process.Dispose()}
}

function Wait-HyperWatchServiceState {
    param([Parameter(Mandatory=$true)][string]$Name,[Parameter(Mandatory=$true)][ValidateSet('Running','Stopped')][string]$State,[int]$TimeoutSeconds=20)
    $service=Get-Service -Name $Name -ErrorAction Stop
    $desired=if($State -eq 'Running'){[System.ServiceProcess.ServiceControllerStatus]::Running}else{[System.ServiceProcess.ServiceControllerStatus]::Stopped}
    if([string]$service.Status -ne $State){$service.WaitForStatus($desired,[TimeSpan]::FromSeconds($TimeoutSeconds))}
    $verify=Get-Service -Name $Name -ErrorAction Stop
    if([string]$verify.Status -ne $State){throw "Service $Name did not reach state $State."}
}

function Wait-HyperWatchServiceAbsent {
    param([Parameter(Mandatory=$true)][string]$Name,[int]$TimeoutSeconds=20)
    $watch=[Diagnostics.Stopwatch]::StartNew()
    do{
        if(-not(Get-Service -Name $Name -ErrorAction SilentlyContinue) -and -not(Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name")){return}
        Start-Sleep -Milliseconds 100
    }while($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "Service $Name remained registered after removal."
}

function Assert-HyperWatchNoReparseTree {
    param([Parameter(Mandatory=$true)][string]$Path)
    if(-not(Test-Path -LiteralPath $Path)){return}
    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([IO.Path]::GetFullPath($Path))
    while($pending.Count){
        $current=$pending.Pop()
        $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "Identity probe path contains a reparse point: $current"}
        if($item.PSIsContainer){
            foreach($child in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){$pending.Push([string]$child.FullName)}
        }
    }
}

function Set-HyperWatchProbeAcl {
    param([Parameter(Mandatory=$true)][string]$Path,[Parameter(Mandatory=$true)][string]$CandidateSid)
    $system=[System.Security.Principal.SecurityIdentifier]'S-1-5-18'
    $admins=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $candidate=[System.Security.Principal.SecurityIdentifier]$CandidateSid
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){[void]$acl.RemoveAccessRuleSpecific($rule)}
    $acl.SetOwner($admins)
    $inherit=[System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    foreach($entry in @(
        [pscustomobject]@{Sid=$system;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$admins;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$candidate;Rights=[System.Security.AccessControl.FileSystemRights]::ReadAndExecute}
    )){
        [void]$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,$inherit,[System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        ))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}

function Remove-HyperWatchOwnedProbeService {
    param([Parameter(Mandatory=$true)][string]$ProbeRoot)
    $name='HyperWatchIdentityProbe'
    $service=Get-Service -Name $name -ErrorAction SilentlyContinue
    $registry="HKLM:\SYSTEM\CurrentControlSet\Services\$name"
    if(-not $service -and -not(Test-Path -LiteralPath $registry)){return}
    if(-not $service -or -not(Test-Path -LiteralPath $registry)){throw 'HyperWatch identity probe service is partially registered.'}
    $state=Get-ItemProperty -LiteralPath $registry -ErrorAction Stop
    $image=[string]$state.ImagePath
    $root=[IO.Path]::GetFullPath($ProbeRoot).TrimEnd('\')+'\'
    $normalized=$image.Trim().Trim('"')
    if(-not $normalized.EndsWith(' probe',[StringComparison]::OrdinalIgnoreCase)){throw 'Existing HyperWatch identity probe service does not have the expected probe role.'}
    $exe=$normalized.Substring(0,$normalized.Length-6).Trim().Trim('"')
    $exeFull=[IO.Path]::GetFullPath($exe)
    if(-not $exeFull.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){throw 'Existing HyperWatch identity probe service points outside the owned probe root.'}
    if($service.Status -ne 'Stopped'){
        Stop-Service -Name $name -Force -ErrorAction Stop
        Wait-HyperWatchServiceState -Name $name -State Stopped -TimeoutSeconds 20
    }
    $null=Invoke-HyperWatchSc -Arguments @('delete',$name)
    Wait-HyperWatchServiceAbsent -Name $name -TimeoutSeconds 20
}

function Test-HyperWatchCollectorLogon {
    param(
        [Parameter(Mandatory=$true)][string]$InstallPath,
        [Parameter(Mandatory=$true)][string]$Account,
        [Parameter(Mandatory=$true)][string]$Sid,
        [ValidateSet('gmsa','service-account')][string]$Kind,
        [string]$Password=$null
    )
    if($Kind -eq 'service-account' -and ([string]::IsNullOrEmpty($Password) -or $Password.Length -gt 1024 -or $Password -match '[\r\n\0]')){
        throw 'A valid one-time service-account password is required.'
    }
    if($Kind -eq 'gmsa' -and $Password){throw 'gMSA configuration must not include a password.'}

    $probeBase=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-IdentityProbes'
    Initialize-HyperWatchStateDirectory $probeBase
    Assert-HyperWatchNoReparseTree -Path $probeBase
    Remove-HyperWatchOwnedProbeService -ProbeRoot $probeBase

    $probeDir=Join-Path $probeBase ([guid]::NewGuid().ToString('N'))
    Initialize-HyperWatchStateDirectory $probeDir
    $probeExe=Join-Path $probeDir 'HyperWatch.ServiceHost.exe'
    $sourceExe=Join-Path ([IO.Path]::GetFullPath($InstallPath)) 'runtime\service\HyperWatch.ServiceHost.exe'
    if(-not(Test-Path -LiteralPath $sourceExe -PathType Leaf)){throw 'HyperWatch service host is missing for identity validation.'}
    Assert-HyperWatchStatePath $sourceExe
    Copy-Item -LiteralPath $sourceExe -Destination $probeExe -Force
    Assert-HyperWatchStateObject $probeExe
    if((Get-FileHash -LiteralPath $sourceExe -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $probeExe -Algorithm SHA256).Hash){
        throw 'HyperWatch identity probe executable copy could not be verified.'
    }
    Set-HyperWatchProbeAcl -Path $probeDir -CandidateSid $Sid

    $name='HyperWatchIdentityProbe'
    $created=$false
    try{
        $image=('"'+$probeExe+'" probe')
        $null=Invoke-HyperWatchSc -Arguments @('create',$name,'binPath=',$image,'type=','own','start=','demand','obj=','LocalSystem','DisplayName=','HyperWatch Identity Probe')
        $created=$true
        $null=Invoke-HyperWatchSc -Arguments @('sidtype',$name,'unrestricted')
        Invoke-HyperWatchServiceAccountChange -ServiceName $name -Account $Account -Password $(if($Kind -eq 'service-account'){$Password}else{$null})
        try{Start-Service -Name $name -ErrorAction Stop}catch{
            $failure=$_.Exception
            while($failure){
                if($failure -is [ComponentModel.Win32Exception] -and $failure.NativeErrorCode -eq 1069){
                    throw 'Credential probe rejected service logon. Windows error 1069.'
                }
                $failure=$failure.InnerException
            }
            throw
        }
        Wait-HyperWatchServiceState -Name $name -State Running -TimeoutSeconds 20
        Start-Sleep -Milliseconds 750
        $probe=Get-CimInstance -ClassName Win32_Service -Filter "Name='$name'" -ErrorAction Stop
        if([string]$probe.State -ne 'Running' -or [int]$probe.ProcessId -le 0){throw 'Credential probe service did not remain running after logon.'}
        $resolved=Resolve-HyperWatchIdentityAccount -Account ([string]$probe.StartName) -Context 'credential probe service account'
        if([string]$resolved.sid -ne $Sid){throw 'Credential probe service did not run under the requested account SID.'}
        return [pscustomobject]@{ok=$true;account=[string]$resolved.qualifiedName;sid=[string]$resolved.sid;kind=$Kind}
    }finally{
        $Password=$null
        if($created){
            try{
                $svc=Get-Service -Name $name -ErrorAction SilentlyContinue
                if($svc -and $svc.Status -ne 'Stopped'){
                    Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
                    try{Wait-HyperWatchServiceState -Name $name -State Stopped -TimeoutSeconds 10}catch{}
                }
                if(Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name"){
                    try{$null=Invoke-HyperWatchSc -Arguments @('delete',$name)}catch{}
                    try{Wait-HyperWatchServiceAbsent -Name $name -TimeoutSeconds 10}catch{}
                }
            }catch{}
        }
        if(Test-Path -LiteralPath $probeDir){
            try{Assert-HyperWatchNoReparseTree -Path $probeDir;Remove-Item -LiteralPath $probeDir -Recurse -Force -ErrorAction Stop}catch{}
        }
    }
}

function Test-HyperWatchCollectorIdentity {
    param(
        [Parameter(Mandatory=$true)][string]$InstallPath,
        [Parameter(Mandatory=$true)][ValidateSet('gmsa','service-account')][string]$Kind,
        [Parameter(Mandatory=$true)][string]$Account,
        [string]$Password=''
    )
    if($Kind -eq 'gmsa' -and -not $Account.EndsWith('$')){throw 'A gMSA account name must end with $.'}
    if($Kind -eq 'service-account' -and $Account.EndsWith('$')){throw 'Use identity type gmsa for an account name ending with $.'}
    $resolved=Resolve-HyperWatchIdentityAccount -Account $Account
    $credentialValidated=$false
    if($Kind -eq 'gmsa' -or $Password){
        $null=Test-HyperWatchCollectorLogon -InstallPath $InstallPath -Account $Account -Sid $resolved.sid -Kind $Kind -Password $(if($Kind -eq 'service-account'){$Password}else{$null})
        $credentialValidated=$true
    }
    return [pscustomobject]@{
        ok=$true
        kind=$Kind
        account=[string]$resolved.qualifiedName
        sid=[string]$resolved.sid
        credentialRequired=$Kind -eq 'service-account'
        credentialValidated=$credentialValidated
        status=Get-HyperWatchCollectorIdentityStatus -InstallPath $InstallPath
    }
}

function Set-HyperWatchCollectorIdentity {
    param(
        [Parameter(Mandatory=$true)][string]$InstallPath,
        [Parameter(Mandatory=$true)][ValidateSet('gmsa','service-account')][string]$Kind,
        [Parameter(Mandatory=$true)][string]$Account,
        [string]$Password='',
        [string]$PreviousPassword=''
    )
    # Callers read HyperWatch.CollectorOutcome from a failure: 'unchanged' means
    # the Collector was never touched, 'restored' means its original account was
    # restored and logged on again. A failure without it is not proven.
    try{
    $root=[IO.Path]::GetFullPath($InstallPath)
    $before=Get-HyperWatchCollectorIdentityStatus -InstallPath $root
    if($before.startMode -eq 'Disabled'){throw 'Collector identity cannot change while the Collector service is disabled.'}
    if($Kind -eq 'gmsa' -and -not $Account.EndsWith('$')){throw 'A gMSA account name must end with $.'}
    if($Kind -eq 'service-account' -and $Account.EndsWith('$')){throw 'Use identity type gmsa for an account name ending with $.'}
    if($Kind -eq 'service-account' -and ([string]::IsNullOrEmpty($Password) -or $Password.Length -gt 1024 -or $Password -match '[\r\n\0]')){
        throw 'A valid one-time service-account password is required.'
    }
    $target=Resolve-HyperWatchIdentityAccount -Account $Account

    if($before.configuredKind -eq 'service-account'){
        if([string]::IsNullOrEmpty($PreviousPassword) -or $PreviousPassword.Length -gt 1024 -or $PreviousPassword -match '[\r\n\0]'){
            throw 'The current Collector service-account password must be re-entered so rollback can be proven before changing identity.'
        }
        $null=Test-HyperWatchCollectorLogon -InstallPath $root -Account $before.configuredAccount -Sid $before.configuredSid -Kind service-account -Password $PreviousPassword
    }
    $null=Test-HyperWatchCollectorLogon -InstallPath $root -Account $Account -Sid $target.sid -Kind $Kind -Password $(if($Kind -eq 'service-account'){$Password}else{$null})
    }catch{
        $_.Exception.Data['HyperWatch.CollectorOutcome']='unchanged'
        throw
    }

    $mutationStarted=$false
    try{
        # Stopping the Collector is already a change. Any later failure must
        # restore its account and running state.
        $mutationStarted=$true
        if($before.running){
            Stop-Service -Name HyperWatchCollector -Force -ErrorAction Stop
            Wait-HyperWatchServiceState -Name HyperWatchCollector -State Stopped -TimeoutSeconds 30
        }
        $null=Get-HyperWatchCollectorIdentityStatus -InstallPath $root
        Invoke-HyperWatchServiceAccountChange -ServiceName HyperWatchCollector -Account $Account -Password $(if($Kind -eq 'service-account'){$Password}else{$null})

        Start-Service -Name HyperWatchCollector -ErrorAction Stop
        Wait-HyperWatchServiceState -Name HyperWatchCollector -State Running -TimeoutSeconds 30
        Start-Sleep -Milliseconds 1000
        $updated=Get-HyperWatchCollectorIdentityStatus -InstallPath $root
        if(-not $updated.running -or [string]$updated.configuredSid -ne [string]$target.sid){
            throw 'Collector identity change did not produce a running service under the requested account.'
        }
        if(-not $before.running){
            Stop-Service -Name HyperWatchCollector -Force -ErrorAction Stop
            Wait-HyperWatchServiceState -Name HyperWatchCollector -State Stopped -TimeoutSeconds 30
            $updated=Get-HyperWatchCollectorIdentityStatus -InstallPath $root
        }

        return [pscustomobject]@{
            ok=$true
            applied=$true
            profile=[pscustomobject]@{id='primary';name='Primary collection identity';kind=$Kind;account=[string]$updated.configuredAccount}
            status=$updated
            restartRequired=$false
            collectorRestarted=$true
            previousAccount=[string]$before.configuredAccount
            previousSid=[string]$before.configuredSid
            note='Collector identity was changed and logon-proven without restarting HyperWatch Core.'
        }
    }catch{
        $failure=$_.Exception
        if($mutationStarted){
            try{
                $current=Get-Service -Name HyperWatchCollector -ErrorAction SilentlyContinue
                if($current -and $current.Status -ne 'Stopped'){
                    Stop-Service -Name HyperWatchCollector -Force -ErrorAction Stop
                    Wait-HyperWatchServiceState -Name HyperWatchCollector -State Stopped -TimeoutSeconds 20
                }
                $rollbackPassword=$(if($before.configuredKind -eq 'service-account'){$PreviousPassword}else{$null})
                Invoke-HyperWatchServiceAccountChange -ServiceName HyperWatchCollector -Account $before.configuredAccount -Password $rollbackPassword
                if($before.running){
                    Start-Service -Name HyperWatchCollector -ErrorAction Stop
                    Wait-HyperWatchServiceState -Name HyperWatchCollector -State Running -TimeoutSeconds 30
                }
                $rolled=Get-HyperWatchCollectorIdentityStatus -InstallPath $root
                if([string]$rolled.configuredSid -ne [string]$before.configuredSid -or [bool]$rolled.running -ne [bool]$before.running){
                    throw 'Collector identity rollback state did not match the pre-change service.'
                }
            }catch{
                throw "Collector identity change failed and rollback could not be proven. Collector remains fail-closed. Original: $($failure.Message) Rollback: $($_.Exception.Message)"
            }
            # Only a running Collector proves that the restored credential logs on.
            if($before.running){$failure.Data['HyperWatch.CollectorOutcome']='restored'}
        }
        throw $failure
    }finally{
        $Password=$null
        $PreviousPassword=$null
    }
}

function Restart-HyperWatchCollectorService {
    param([Parameter(Mandatory=$true)][string]$InstallPath,[switch]$KeepRunning)
    $before=Get-HyperWatchCollectorIdentityStatus -InstallPath $InstallPath
    if($before.startMode -eq 'Disabled'){throw 'Collector service is disabled.'}
    if($before.running){
        Stop-Service -Name HyperWatchCollector -Force -ErrorAction Stop
        Wait-HyperWatchServiceState -Name HyperWatchCollector -State Stopped -TimeoutSeconds 30
    }
    Start-Service -Name HyperWatchCollector -ErrorAction Stop
    Wait-HyperWatchServiceState -Name HyperWatchCollector -State Running -TimeoutSeconds 30
    Start-Sleep -Milliseconds 750
    $after=Get-HyperWatchCollectorIdentityStatus -InstallPath $InstallPath
    if(-not $after.running){throw 'Collector service did not remain running after restart.'}
    if(-not $before.running -and -not $KeepRunning){
        Stop-Service -Name HyperWatchCollector -Force -ErrorAction Stop
        Wait-HyperWatchServiceState -Name HyperWatchCollector -State Stopped -TimeoutSeconds 30
        $after=Get-HyperWatchCollectorIdentityStatus -InstallPath $InstallPath
    }
    return [pscustomobject]@{ok=$true;collectorRestarted=$true;restartScheduled=$false;status=$after}
}

Export-ModuleMember -Function Get-HyperWatchCollectorIdentityStatus,Test-HyperWatchCollectorIdentity,Set-HyperWatchCollectorIdentity,Restart-HyperWatchCollectorService,Test-HyperWatchCollectorLogon
