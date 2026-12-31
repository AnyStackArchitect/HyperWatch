# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [ValidateSet('Install','Status','Remove')][string]$Mode='Status',
    [string]$InstallPath='C:\Program Files\HyperWatch',
    [ValidateSet('Automatic','Manual','Disabled')][string]$StartupType='Automatic',
    [switch]$PreserveTrustedHosts
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$ScExe=Join-Path ([Environment]::GetFolderPath('System')) 'sc.exe'
if(-not(Test-Path -LiteralPath $ScExe -PathType Leaf)){throw 'sc.exe was not found in System32.'}

function Assert-HyperWatchRegularPath([string]$Path,[string]$Label){
    $full=[IO.Path]::GetFullPath($Path);$root=[IO.Path]::GetPathRoot($full);$current=$root
    $separators=[char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    foreach($segment in @($full.Substring($root.Length).Split($separators,[StringSplitOptions]::RemoveEmptyEntries))){
        $current=Join-Path $current $segment
        if(-not(Test-Path -LiteralPath $current)){continue}
        $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "$Label cannot traverse a reparse point or junction: $current"}
    }
    if(-not(Test-Path -LiteralPath $full -PathType Leaf)){throw "$Label was not found: $full"}
    return $full
}
function Invoke-HyperWatchSc([string[]]$Arguments){
    $output=@(& $ScExe @Arguments 2>&1);$code=[int]$LASTEXITCODE;$global:LASTEXITCODE=0
    if($code -ne 0){throw ("sc.exe failed. Exit=$code Arguments="+($Arguments -join ' ')+" Output="+(($output|Out-String).Trim()))}
    return @($output)
}
function Invoke-HyperWatchScCreate($Definition,[string]$StartType){
    # Windows PowerShell 5.1 mangles embedded quote boundaries when an array
    # containing '"C:\Program Files\...exe" role' is passed directly to sc.exe.
    # The CreateProcess command line must contain escaped inner quotes for the
    # service image path. Keep the rest of the service lifecycle unchanged.
    $allowedNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
    if([string]$Definition.Name -notin $allowedNames){throw 'Refusing unrecognized service name.'}
    if([string]$Definition.Role -notin @('core','collector','helper')){throw 'Refusing unrecognized service host role.'}
    if($StartType -notin @('auto','demand','disabled')){throw 'Refusing unsupported service startup type.'}
    $hostPath=[IO.Path]::GetFullPath([string]$Definition.HostPath)
    if(-not(Test-Path -LiteralPath $hostPath -PathType Leaf)){throw 'Verified service host executable missing.'}
    if($hostPath -match '[\r\n"]'){throw 'Service executable path contains invalid native argument characters.'}
    $name=[string]$Definition.Name
    $role=[string]$Definition.Role
    $account=[string]$Definition.Account
    $display=[string]$Definition.DisplayName
    if($account -notin @('NT AUTHORITY\LocalService','LocalSystem')){
        throw 'Refusing an unapproved bootstrap Windows service logon identity.'
    }
    if($display -match '[\r\n"]'){throw 'Service display name contains invalid characters.'}
    # sc.exe requires binPath= as a distinct token and a single escaped
    # string argument whose inner executable path remains quoted.
    $args='create '+$name+' binPath= "\"'+$hostPath+'\" '+$role+'" type= own start= '+
        $StartType+' obj= "'+$account+'" DisplayName= "'+$display+'"'
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$ScExe
    $psi.Arguments=$args
    $psi.UseShellExecute=$false
    $psi.RedirectStandardOutput=$true
    $psi.RedirectStandardError=$true
    $psi.CreateNoWindow=$true
    $process=[Diagnostics.Process]::Start($psi)
    try{
        $output=$process.StandardOutput.ReadToEnd()
        $errorOutput=$process.StandardError.ReadToEnd()
        $process.WaitForExit()
        if($process.ExitCode -ne 0){
            throw ('sc.exe create failed. Exit='+$process.ExitCode+' Output='+$output+' '+$errorOutput)
        }
    }finally{$process.Dispose()}
}
function Get-HyperWatchDefinitions([string]$Root){
    $serviceHostPath=Assert-HyperWatchRegularPath (Join-Path $Root 'runtime\service\HyperWatch.ServiceHost.exe') 'HyperWatch Windows service host'
    @(
        [pscustomobject]@{Name='HyperWatchCore';DisplayName='HyperWatch Core';Role='core';Launcher='scripts\Start-HyperWatchCore.ps1';Account='NT AUTHORITY\LocalService';MutableAccount=$false;Description='HyperWatch Core application service'},
        [pscustomobject]@{Name='HyperWatchCollector';DisplayName='HyperWatch Collector';Role='collector';Launcher='scripts\Start-HyperWatchCollector.ps1';Account='NT AUTHORITY\LocalService';MutableAccount=$true;Description='HyperWatch infrastructure collection service'},
        [pscustomobject]@{Name='HyperWatchHostHelper';DisplayName='HyperWatch Host Helper';Role='helper';Launcher='scripts\Start-HyperWatchHostHelper.ps1';Account='LocalSystem';MutableAccount=$false;Description='HyperWatch privileged host operations helper'}
    )|ForEach-Object{
        [void](Assert-HyperWatchRegularPath (Join-Path $Root $_.Launcher) ("$($_.DisplayName) launcher"))
        $_|Add-Member -NotePropertyName HostPath -NotePropertyValue $serviceHostPath -PassThru
    }
}
function Get-HyperWatchExpectedImagePath($Definition){return ('"{0}" {1}' -f ([IO.Path]::GetFullPath([string]$Definition.HostPath)),[string]$Definition.Role)}
function Test-HyperWatchOwnedImagePath($Definition,[string]$Actual){
    $hostPath=[IO.Path]::GetFullPath([string]$Definition.HostPath)
    $role=[string]$Definition.Role
    $actualPath=([string]$Actual).Trim()
    $quoted=Get-HyperWatchExpectedImagePath $Definition
    if($actualPath.Equals($quoted,[StringComparison]::OrdinalIgnoreCase)){return $true}
    if($hostPath -match '\s'){return $false}
    $unquoted=('{0} {1}' -f $hostPath,$role)
    return $actualPath.Equals($unquoted,[StringComparison]::OrdinalIgnoreCase)
}
function Get-HyperWatchServiceSid([string]$Name){
    try{return ([System.Security.Principal.NTAccount]::new("NT SERVICE\$Name")).Translate([System.Security.Principal.SecurityIdentifier]).Value}
    catch{throw "Service SID for $Name could not be resolved: $($_.Exception.Message)"}
}
function Get-HyperWatchOwnedService($Definition,[string]$ExpectedStartMode){
    $registry="HKLM:\SYSTEM\CurrentControlSet\Services\$($Definition.Name)"
    $service=Get-CimInstance -ClassName Win32_Service -Filter ("Name='"+$Definition.Name.Replace("'","''")+"'") -ErrorAction SilentlyContinue
    $registryExists=Test-Path -LiteralPath $registry
    if(-not $service -and -not $registryExists){return $null}
    if(-not $service -or -not $registryExists){throw "Service $($Definition.Name) is partially registered; refusing ownership."}
    $state=Get-ItemProperty -LiteralPath $registry -ErrorAction Stop
    $expectedImage=Get-HyperWatchExpectedImagePath $Definition
    if(-not (Test-HyperWatchOwnedImagePath $Definition ([string]$state.ImagePath))){throw "Service $($Definition.Name) has an unexpected ImagePath; refusing ownership."}
    if(-not ([string]$service.DisplayName).Equals([string]$Definition.DisplayName,[StringComparison]::Ordinal)){throw "Service $($Definition.Name) has an unexpected display name; refusing ownership."}
    if(-not $Definition.MutableAccount -and -not ([string]$service.StartName).Equals([string]$Definition.Account,[StringComparison]::OrdinalIgnoreCase)){throw "Service $($Definition.Name) has an unexpected logon identity; refusing ownership."}
    if(-not ([string]$service.StartMode).Equals($ExpectedStartMode,[StringComparison]::OrdinalIgnoreCase)){throw "Service $($Definition.Name) has an unexpected start mode; refusing ownership."}
    $sidProperty=$state.PSObject.Properties['ServiceSidType'];$sidType=if($null -eq $sidProperty){0}else{[int]$sidProperty.Value}
    if($sidType -ne 1){throw "Service $($Definition.Name) does not have an unrestricted service SID."}
    [pscustomobject]@{Name=[string]$Definition.Name;DisplayName=[string]$service.DisplayName;Role=[string]$Definition.Role;Account=[string]$service.StartName;StartMode=[string]$service.StartMode;State=[string]$service.State;ServiceSid=(Get-HyperWatchServiceSid $Definition.Name);ImagePath=[string]$state.ImagePath}
}
function Wait-HyperWatchServiceAbsent([string]$Name,[int]$TimeoutSeconds=20){
    $watch=[Diagnostics.Stopwatch]::StartNew()
    do{if(-not(Get-Service -Name $Name -ErrorAction SilentlyContinue) -and -not(Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name")){return};Start-Sleep -Milliseconds 100}while($watch.Elapsed.TotalSeconds -lt $TimeoutSeconds)
    throw "Service $Name remained registered after removal."
}
function Get-Reversed([object[]]$Values){$copy=@($Values);[array]::Reverse($copy);return $copy}

$InstallPath=[IO.Path]::GetFullPath($InstallPath);$definitions=@(Get-HyperWatchDefinitions $InstallPath)
$expectedStartMode=switch($StartupType){'Automatic'{'Auto'}'Manual'{'Manual'}'Disabled'{'Disabled'}}
$scStart=switch($StartupType){'Automatic'{'auto'}'Manual'{'demand'}'Disabled'{'disabled'}}
if($Mode -eq 'Install' -and $StartupType -eq 'Disabled'){throw 'HyperWatch service installation cannot use Disabled startup type.'}

if($Mode -eq 'Status'){
    $statuses=@();foreach($definition in $definitions){$status=Get-HyperWatchOwnedService $definition $expectedStartMode;if(-not $status){throw "Managed service is not installed: $($definition.Name)"};$statuses+=$status}
    [pscustomobject]@{ok=$true;mode=$Mode;services=$statuses}|ConvertTo-Json -Depth 5 -Compress;exit 0
}
if($Mode -eq 'Install'){
    $created=New-Object System.Collections.Generic.List[string]
    try{
        foreach($definition in $definitions){$existing=Get-CimInstance -ClassName Win32_Service -Filter ("Name='"+$definition.Name+"'") -ErrorAction SilentlyContinue;if($existing){$null=Get-HyperWatchOwnedService $definition $expectedStartMode}}
        foreach($definition in $definitions){
            if(Get-Service -Name $definition.Name -ErrorAction SilentlyContinue){continue}
            $image=Get-HyperWatchExpectedImagePath $definition
            Invoke-HyperWatchScCreate -Definition $definition -StartType $scStart
            [void]$created.Add([string]$definition.Name)
            $null=Invoke-HyperWatchSc -Arguments @('sidtype',$definition.Name,'unrestricted')
            $null=Invoke-HyperWatchSc -Arguments @('description',$definition.Name,$definition.Description)
        }
        # HW-41: Core exits with a recovery code when its managed gateway latches
        # HOLD (and on any crash). The service manager restarts it; repeated
        # failures back off and the counter resets after an hour. Applied on
        # upgrade too, since existing services are kept.
        # The Collector gets the same actions: under a gMSA or domain account its
        # boot-time logon can precede domain controller reachability.
        foreach($recoverable in @('HyperWatchCore','HyperWatchCollector')){
            $null=Invoke-HyperWatchSc -Arguments @('failure',$recoverable,'reset=','3600','actions=','restart/10000/restart/30000/restart/120000')
        }
        $statuses=@();foreach($definition in $definitions){$statuses+=Get-HyperWatchOwnedService $definition $expectedStartMode}
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ServiceIpc.psm1') -Force -ErrorAction Stop
        Initialize-HyperWatchIpcTrust
        [pscustomobject]@{ok=$true;mode=$Mode;created=@($created);services=$statuses}|ConvertTo-Json -Depth 5 -Compress;exit 0
    }catch{
        $failure=$_.Exception
        foreach($name in @(Get-Reversed @($created))){try{$svc=Get-Service -Name $name -ErrorAction SilentlyContinue;if($svc -and $svc.Status -ne 'Stopped'){Stop-Service -Name $name -Force -ErrorAction SilentlyContinue;try{$svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(10))}catch{}};$null=Invoke-HyperWatchSc -Arguments @('delete',$name);Wait-HyperWatchServiceAbsent $name 10}catch{}}
        throw "HyperWatch service installation failed and created-service rollback was attempted: $($failure.Message)"
    }
}
$owned=@();foreach($definition in $definitions){$existing=Get-Service -Name $definition.Name -ErrorAction SilentlyContinue;if($existing){$owned+=Get-HyperWatchOwnedService $definition $expectedStartMode}}
foreach($status in @(Get-Reversed $owned)){$service=Get-Service -Name $status.Name -ErrorAction Stop;if($service.Status -ne 'Stopped'){Stop-Service -Name $status.Name -Force -ErrorAction Stop;$service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(20))}}
if(-not $PreserveTrustedHosts){
    # Also finish resumable cleanup after some owned service registrations have
    # already been removed. Every remaining registration was proven and stopped.
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.TrustedHosts.psm1') -Force -ErrorAction Stop
    Remove-HyperWatchOwnedTrustedHosts
}
if($owned.Count -eq 3){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ServiceIpc.psm1') -Force -ErrorAction Stop
    Remove-HyperWatchIpcTrust
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
    $journal=Join-Path (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-HostHelper') 'identity-operation.json'
    if(Test-Path -LiteralPath $journal){
        Assert-HyperWatchStateObject $journal
        $record=Get-Content -LiteralPath $journal -Raw -Encoding UTF8|ConvertFrom-Json
        if($record.installPath -ne $InstallPath){throw 'Identity journal belongs to another installation; refusing removal.'}
        Remove-Item -LiteralPath $journal -Force -ErrorAction Stop
    }
}
foreach($status in @(Get-Reversed $owned)){$null=Invoke-HyperWatchSc -Arguments @('delete',$status.Name);Wait-HyperWatchServiceAbsent $status.Name}
[pscustomobject]@{ok=$true;mode=$Mode;removed=@($owned|ForEach-Object{$_.Name})}|ConvertTo-Json -Depth 4 -Compress
