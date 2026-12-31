# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$InstallPath,[Parameter(Mandatory)][string]$DataPath,
    [Parameter(Mandatory)][string]$EvidenceRoot,[Parameter(Mandatory)][string]$ExpectedCommit,[Parameter(Mandatory)][string]$ExpectedTree)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$install=[IO.Path]::GetFullPath($InstallPath);$evidence=[IO.Path]::GetFullPath($EvidenceRoot)
$base=[Environment]::GetFolderPath('CommonApplicationData')
$pattern='\A'+[regex]::Escape($base)+'\\HyperWatchStep2Setup\.[0-9a-f]{32}\\'
if($install -notmatch $pattern -or $evidence -notmatch $pattern -or (Test-Path -LiteralPath $evidence)){throw 'Use a fresh owned native Setup fixture only'}
$work=Split-Path -Parent $install;$data=[IO.Path]::GetFullPath($DataPath)
if($work -notmatch ('\A'+[regex]::Escape($base)+'\\HyperWatchStep2Setup\.[0-9a-f]{32}\z') -or
   -not $evidence.StartsWith($work+'\',[StringComparison]::OrdinalIgnoreCase) -or -not $data.StartsWith($work+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'All fixture paths must belong to the same owned native work root'}
if($ExpectedCommit -cnotmatch '\A[0-9a-f]{40}\z' -or $ExpectedTree -cnotmatch '\A[0-9a-f]{40}\z'){throw 'Exact candidate identities required'}
Import-Module (Join-Path $install 'scripts/HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $install 'scripts/HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
Import-Module (Join-Path $install 'scripts/HyperWatch.Lifecycle.psm1') -ErrorAction Stop
Assert-HyperWatchNoGatewayResidue
Initialize-HyperWatchStateDirectory $evidence
$manifest=Get-Content -LiteralPath (Join-Path $install 'PACKAGE-MANIFEST.json') -Raw | ConvertFrom-Json
if($manifest.sourceCommit -cne $ExpectedCommit -or $manifest.gatewayOwner.sourceTree -cne $ExpectedTree){throw 'Installed source identity changed'}
$hostImage=Join-Path $install 'runtime/service/HyperWatch.ServiceHost.exe'
$services=@(Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore' OR Name='HyperWatchCollector' OR Name='HyperWatchHostHelper'")
if($services.Count -ne 3){throw 'The three owned native fixture services are required'}
foreach($service in $services){
    $role=switch($service.Name){'HyperWatchCore'{'core'} 'HyperWatchCollector'{'collector'} 'HyperWatchHostHelper'{'helper'} default{throw 'Unexpected service'}}
    if(-not [string]::Equals([string]$service.PathName,('"'+$hostImage+'" '+$role),[StringComparison]::OrdinalIgnoreCase)){throw 'Never change a foreign service'}
}
$helper=$services|Where-Object Name -eq 'HyperWatchHostHelper'
$helpers=@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" | Where-Object {
    $_.ParentProcessId -eq $helper.ProcessId -and [string]$_.CommandLine -like ('*'+(Join-Path $install 'scripts/Start-HyperWatchHostHelper.ps1')+'*')})
if($helpers.Count -ne 1){throw 'Exact owned HostHelper child identity unavailable'}
$helperProcess=[int]($helpers[0].ProcessId)
if(-not [Diagnostics.EventLog]::SourceExists('Application')){throw 'Existing native Application event source required; never register one for this test'}
$last=Get-WinEvent -LogName Application -MaxEvents 1 -ErrorAction Stop
$firstRecord=[long]$last.RecordId;$started=[DateTime]::Now
$usersBefore=@(Get-LocalUser -ErrorAction Stop | Where-Object Name -like 'HWG*' | ForEach-Object {$_.Name+'|'+$_.SID.Value} | Sort-Object)
$config=Join-Path $install 'config/hyperwatch.env.ps1'
$coreSid=([Security.Principal.NTAccount]::new('NT SERVICE','HyperWatchCore').Translate([Security.Principal.SecurityIdentifier])).Value
Assert-HyperWatchStateObject $config @($coreSid)
$original=[IO.File]::ReadAllBytes($config)
if([Text.Encoding]::UTF8.GetString($original) -match '\$env:HYPERWATCH_GATEWAY_(?:MODE|BUNDLE_SHA256|STARTUP)\s*='){throw 'Never replace a previously selected gateway'}
$sha=[Security.Cryptography.SHA256]::Create()
try{$missing=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([guid]::NewGuid().ToString('N')))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
$suffix="`r`n`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'`r`n`$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='$missing'`r`n`$env:HYPERWATCH_GATEWAY_STARTUP='install'`r`n"
[byte[]]$selected=$original+[Text.UTF8Encoding]::new($false).GetBytes($suffix)
$changed=$false;$observations=@();$closed=$null
function Stop-OwnedCore {
    Stop-Service -Name HyperWatchCore -ErrorAction Stop
    (Get-Service -Name HyperWatchCore).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30))
}
try{
    Stop-OwnedCore
    [IO.File]::WriteAllBytes($config,$selected);$changed=$true
    Start-Service -Name HyperWatchCore -ErrorAction Stop
    $until=[DateTimeOffset]::UtcNow.AddSeconds(45)
    $prefix='HW_GATEWAY_NATIVE\|1\.3\.9\|9\|'+$ExpectedCommit+'\|'+$ExpectedTree+'\|'+$helperProcess+'\|([0-9a-f-]{36})\|([A-Za-z]+)'
    do{
        $events=@(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application';Id=@(1361,1362,1363,1364,1365,1366);StartTime=$started} -ErrorAction SilentlyContinue | Where-Object RecordId -gt $firstRecord)
        $observations=@(foreach($event in $events){
            # Read the actual replacement string, independent of whether a
            # machine's classic provider can render this event ID as text.
            $message=if($event.Properties.Count -eq 1){[string]$event.Properties[0].Value}else{[string]$event.Message}
            $match=[regex]::Match($message.Trim(),('\A'+$prefix+'\z'))
            if($match.Success){[pscustomobject]@{recordId=[long]$event.RecordId;audit=$match.Groups[1].Value;stage=$match.Groups[2].Value;timeCreated=$event.TimeCreated;helperProcessId=$helperProcess}}
        })
        foreach($group in @($observations|Group-Object audit)){
            $stages=@($group.Group.stage)
            if($stages -contains 'BundleVerified' -or $stages -contains 'RuntimeStarted'){throw 'An absent bundle must never pass verification or start a runtime'}
            if(@('CoreAuthenticated','InstalledSelectionAccepted','BundleVerificationBeginning','OwnerClosed'|Where-Object {$_ -notin $stages}).Count -eq 0){$closed=$group;break}
        }
        if(-not $closed){Start-Sleep -Milliseconds 250}
    }while(-not $closed -and [DateTimeOffset]::UtcNow -lt $until)
    if(-not $closed){throw 'Actual native Core authentication, selected opening and owner closure were not all proven'}
}finally{
    $coreLog=Join-Path $data 'logs/hyperwatch.log'
    if(Test-Path -LiteralPath $coreLog){Copy-Item -LiteralPath $coreLog -Destination (Join-Path $evidence 'CORE.log') -ErrorAction Stop}
    $observations|Sort-Object recordId|ConvertTo-Json -Depth 4|Set-Content -LiteralPath (Join-Path $evidence 'NATIVE-EVENTS.json') -Encoding UTF8
    Stop-OwnedCore
    if($changed){
        $actual=[IO.File]::ReadAllBytes($config)
        if([Convert]::ToBase64String($actual) -cne [Convert]::ToBase64String($selected)){throw 'Fixture configuration changed unexpectedly; preserve it instead of overwriting'}
        [IO.File]::WriteAllBytes($config,$original)
        if([Convert]::ToBase64String([IO.File]::ReadAllBytes($config)) -cne [Convert]::ToBase64String($original)){throw 'Original configuration restoration failed'}
    }
    Assert-HyperWatchNoGatewayResidue
    $usersAfter=@(Get-LocalUser -ErrorAction Stop|Where-Object Name -like 'HWG*'|ForEach-Object {$_.Name+'|'+$_.SID.Value}|Sort-Object)
    if(($usersBefore -join "`n") -cne ($usersAfter -join "`n")){throw 'Owner account inventory changed; preserve evidence'}
    $lease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath -Action 'NativeRejectionProof'
    $lease.Dispose()
    Start-Service -Name HyperWatchCore -ErrorAction Stop
}
if(-not $closed){throw 'No successful native rejection proof'}
$ordered=@($closed.Group|Sort-Object recordId)
if(($ordered.stage -join ',') -cne 'CoreAuthenticated,InstalledSelectionAccepted,BundleVerificationBeginning,OwnerClosed'){throw 'Unexpected native evidence sequence'}
[ordered]@{verdict='PASS_NATIVE_INSTALLED_ADMISSION_REJECTION_ONLY';sourceCommit=$ExpectedCommit;sourceTree=$ExpectedTree;
    actualCoreLifetimeAuthenticated=$true;protectedSelectionConsumed=$true;missingBundleRejectedBeforePreparation=$true;
    exactOwnerClosureObserved=$true;kernelLifecycleGateReacquired=$true;originalConfigurationRestored=$true;
    gatewayNamespacesUnchanged=$true;ownerAccountsUnchanged=$true;nativeGatewayInstalled=$false;nativeQualified=$false;
    wslImported=$false;guestSessionExecuted=$false;helperProcessId=$helperProcess;audit=$closed.Name;events=$ordered} |
    ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $evidence 'RESULT.json') -Encoding UTF8
Get-Content -LiteralPath (Join-Path $evidence 'RESULT.json') -Raw
