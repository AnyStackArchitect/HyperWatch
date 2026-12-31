# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Publication.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewayPackage.psm1') -ErrorAction Stop
$script:Selections=[Runtime.CompilerServices.ConditionalWeakTable[object,object]]::new()

function Invoke-GatewaySelectionReplace([string]$Source,[string]$Destination,[int]$RetryMilliseconds=5000){
    # PowerShell converts a direct null string argument to an empty string.
    # File.Replace requires an actual null backup name to avoid creating a
    # second secret copy. Reflection preserves that exact null argument.
    $replace=[IO.File].GetMethod('Replace',[type[]]@([string],[string],[string],[bool]))
    $clock=[Diagnostics.Stopwatch]::StartNew()
    while($true){
        try{$null=$replace.Invoke($null,[object[]]@($Source,$Destination,$null,$false));return}catch{
            # A virus scanner or a backup can hold the file for a moment. With
            # these errors Windows has changed neither file.
            if(($_.Exception.GetBaseException().HResult -band 0xffff) -notin @(5,32,33,1175) -or $clock.ElapsedMilliseconds -ge $RetryMilliseconds){throw}
            Start-Sleep -Milliseconds 100
        }
    }
}
function Assert-GatewaySelectionPins([string]$Root,$Data){
    if((Get-GatewaySelectionHash (Read-GatewaySelectionBytes (Join-Path $Root 'PACKAGE-MANIFEST.json') 1048576)) -cne $Data.packageHash){throw 'GW_SELECTION_PACKAGE_CHANGED'}
    foreach($pin in $Data.pins){
        $path=Join-Path $Root $pin.path
        $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -ne $pin.bytes){throw 'GW_SELECTION_PACKAGE_CHANGED'}
        $file=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read);$sha=[Security.Cryptography.SHA256]::Create()
        try{
            if($file.Length -ne $pin.bytes -or [BitConverter]::ToString($sha.ComputeHash($file)).Replace('-','').ToLowerInvariant() -cne $pin.sha256 -or $file.Length -ne $pin.bytes){throw 'GW_SELECTION_PACKAGE_CHANGED'}
        }finally{$sha.Dispose();$file.Dispose()}
    }
}
function Invoke-GatewaySelectionVerification([string]$Root,[string]$Bundle,$Data){
    Assert-GatewaySelectionPins $Root $Data
    $relative='runtime/service/HyperWatch.GatewayBundleInspector.exe'
    $inspector=@($Data.pins|Where-Object path -ceq $relative)[0]
    $path=Join-Path $Root $relative
    $image=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $sha=[Security.Cryptography.SHA256]::Create()
    try{
        # Keep the verified image open through the read-only process. This
        # neither executes nor loads the candidate gateway's runtime DLL.
        $actual=[BitConverter]::ToString($sha.ComputeHash($image)).Replace('-','').ToLowerInvariant()
        if($image.Length -ne $inspector.bytes -or $actual -cne $inspector.sha256){throw 'GW_SELECTION_PACKAGE_CHANGED'}
        & $path $Bundle $Data.commit $Data.tree $Data.digest
        if($LASTEXITCODE -ne 0){throw 'GW_SELECTION_BUNDLE_INVALID'}
    }finally{$sha.Dispose();$image.Dispose()}
}
function Get-HyperWatchPackagedGatewaySelection {
    param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$PublicOrigin)
    $origin=ConvertTo-HyperWatchPublicationOrigin $PublicOrigin
    if($origin -ceq 'https://localhost'){throw 'GW_SELECTION_PUBLIC_ORIGIN'}
    $data=Get-HyperWatchGatewayPackageSelectionData -PackageRoot $PackageRoot -Origin $origin
    Invoke-GatewaySelectionVerification $data.root $data.bundle $data
    $receipt=[object]::new();$script:Selections.Add($receipt,$data);return $receipt
}
function Get-HyperWatchGatewaySelectionView {
    param([Parameter(Mandatory)]$Receipt)
    $data=$null;if(-not $script:Selections.TryGetValue($Receipt,[ref]$data)){throw 'GW_SELECTION_RECEIPT'}
    [pscustomobject]@{sourceCommit=$data.commit;sourceTree=$data.tree;bundleManifestSha256=$data.digest;publicOrigin=$data.origin;mode='LocalManagedWsl';nativeQualified=$false;installed=$false}
}
function Get-HyperWatchVerifiedGatewaySetupPlan {
    param([Parameter(Mandatory)]$Receipt,[Parameter(Mandatory)][ValidateSet('Install','Modify')][string]$Action)
    $view=Get-HyperWatchGatewaySelectionView $Receipt
    New-HyperWatchPreparedGatewaySetupPlan -Action $Action -Selection $view
}
function Assert-GatewayDiskReserve($Data){
    $directory=[Environment]::GetFolderPath('CommonApplicationData')
    $drive=[IO.Path]::GetPathRoot($directory).TrimEnd('\')
    $volume=Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='"+$drive+"'") -ErrorAction Stop
    $required=Get-HyperWatchGatewayReserveBytes $Data.members
    if($null -eq $volume -or [long]$volume.FreeSpace -lt $required){
        # The need is rounded up and the rest down, so it never looks like enough.
        $size={param($Bytes,$Round='Floor')([Math]::$Round([decimal]$Bytes/1GB*10)/10).ToString('0.0',[Globalization.CultureInfo]::InvariantCulture)+' GB'}
        $retained=''
        try{
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewayArchives.psm1') -ErrorAction Stop
            $inventory=Get-HyperWatchGatewayArchiveInventory
            if($inventory.completedLogicalBytes){$retained=" Gateways removed earlier are kept in HyperWatch-GatewayArchives and hold $(& $size $inventory.completedLogicalBytes) of files."}
        }catch{}
        $available=if($volume){"$(& $size $volume.FreeSpace) are free"}else{'the free space could not be read'}
        throw "GW_SELECTION_DISK_RESERVE: The local gateway needs $(& $size $required 'Ceiling') of free space on drive $drive, but $available. Make room and try again.$retained"
    }
}
function Assert-HyperWatchGatewayDiskReserve {
    param([Parameter(Mandatory)]$Receipt)
    $data=$null
    if(-not $script:Selections.TryGetValue($Receipt,[ref]$data)){throw 'GW_SELECTION_RECEIPT'}
    Assert-GatewayDiskReserve $data
}
function Publish-HyperWatchGatewaySelection {
    param([Parameter(Mandatory)]$Receipt,[Parameter(Mandatory)]$Lease,
        [Parameter(Mandatory)][string]$InstallPath,[Parameter(Mandatory)][string]$SetupStateRoot,[switch]$FreshProvisioning)
    if($Lease -isnot [HyperWatch.Lifecycle.NativeLease+SetupLease]){throw 'GW_SELECTION_SETUP_LEASE'}
    $mutation=$Lease.EnterMutation()
    try{
        $data=$null;if(-not $script:Selections.TryGetValue($Receipt,[ref]$data)){throw 'GW_SELECTION_RECEIPT'}
        if(-not $script:Selections.Remove($Receipt)){throw 'GW_SELECTION_RECEIPT'}
        $install=[IO.Path]::GetFullPath($InstallPath);$state=[IO.Path]::GetFullPath($SetupStateRoot)
        Assert-HyperWatchInstalledExecutionTrust $install;Assert-HyperWatchStateObject $state
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
        Assert-HyperWatchNoGatewayResidue
        Invoke-GatewaySelectionVerification $data.root $data.bundle $data
        Assert-GatewaySelectionPins $install $data
        $core=Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore'" -ErrorAction Stop
        $hostPath=Join-Path $install 'runtime/service/HyperWatch.ServiceHost.exe'
        if($null -eq $core -or $core.State -cne 'Stopped' -or $core.ProcessId -ne 0 -or -not ([string]$core.PathName).Equals(('"'+$hostPath+'" core'),[StringComparison]::OrdinalIgnoreCase)){throw 'GW_SELECTION_CORE_NOT_QUIESCENT'}
        $coreSid=([Security.Principal.NTAccount]::new('NT SERVICE','HyperWatchCore').Translate([Security.Principal.SecurityIdentifier])).Value
        $accountSid=if($core.StartName -in @('LocalSystem','NT AUTHORITY\SYSTEM')){'S-1-5-18'}else{([Security.Principal.NTAccount]::new([string]$core.StartName).Translate([Security.Principal.SecurityIdentifier])).Value}
        $readers=@($coreSid,$accountSid|Select-Object -Unique)
        $config=Join-Path $install 'config/hyperwatch.env.ps1';Assert-HyperWatchStateObject $config $readers
        $original=Read-GatewaySelectionBytes $config 65536;$text=[Text.UTF8Encoding]::new($false,$true).GetString($original).TrimStart([char]0xfeff)
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$actualOrigin=$null
        foreach($line in $text.Split("`n")){
            if(-not $line.Trim() -or $line.TrimStart().StartsWith('#')){continue}
            $match=[regex]::Match($line.TrimEnd("`r"),'\A\s*\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*''((?:[^'']|'''')*)''\s*(?:#.*)?\z')
            if(-not $match.Success -or -not $seen.Add($match.Groups[1].Value)){throw 'GW_SELECTION_CONFIG_LITERAL'}
            $name=$match.Groups[1].Value.ToUpperInvariant()
            if(($name -ne 'PORT' -and $name -ne 'NODE_ENV' -and $name -cnotmatch '\AHYPERWATCH_[A-Z0-9_]+\z') -or
                (-not $FreshProvisioning -and $name -cmatch '\AHYPERWATCH_GATEWAY_(MODE|BUNDLE_SHA256|STARTUP)\z')){throw 'GW_SELECTION_CONFIG_LITERAL'}
            if($name -ceq 'HYPERWATCH_PUBLIC_ORIGIN'){$actualOrigin=$match.Groups[2].Value.Replace("''","'")}
        }
        if($actualOrigin -cne $data.origin){throw 'GW_SELECTION_ORIGIN_MISMATCH'}
        $suffix="`r`n`$env:HYPERWATCH_GATEWAY_MODE='LocalManagedWsl'`r`n`$env:HYPERWATCH_GATEWAY_BUNDLE_SHA256='$($data.digest)'`r`n`$env:HYPERWATCH_GATEWAY_STARTUP='install'`r`n"
        [byte[]]$base=$original
        if($FreshProvisioning){
            $lines=@($text.Split("`n")|Where-Object {$_ -notmatch '^\s*\$env:HYPERWATCH_GATEWAY_(MODE|BUNDLE_SHA256|STARTUP)\s*='}|ForEach-Object {$_.TrimEnd("`r")})
            $base=[Text.UTF8Encoding]::new($false).GetBytes(($lines -join "`r`n")+"`r`n")
            $provisioning=Join-Path $state 'gateway-provisioning';Initialize-HyperWatchStateDirectory $provisioning
            $state=Join-Path $provisioning ([guid]::NewGuid().ToString('N'));Initialize-HyperWatchStateDirectory $state
        }
        [byte[]]$selected=$base+[Text.UTF8Encoding]::new($false).GetBytes($suffix)
        if($selected.Length -gt 65536){throw 'GW_SELECTION_CONFIG_BOUNDS'}
        $journal=Join-Path $state 'gateway-selection.json'
        if(Test-Path -LiteralPath $journal){throw 'GW_SELECTION_RECONCILIATION_REQUIRED'}
        $helper=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-HostHelper'
        $inbox=Join-Path $helper 'gateway-inbox';$target=Join-Path $inbox $data.digest
        Assert-HyperWatchStatePath $helper
        if(Test-Path -LiteralPath $inbox){throw 'GW_SELECTION_RECONCILIATION_REQUIRED'}
        Assert-GatewayDiskReserve $data
        $record=[ordered]@{formatVersion=1;sourceCommit=$data.commit;sourceTree=$data.tree;bundleManifestSha256=$data.digest;publicOrigin=$data.origin;phase='preparing-inbox';nativeQualified=$false;gatewayReady=$false;inbox=$target}
        Write-HyperWatchStateJson $journal $record
        Initialize-HyperWatchStateDirectory $inbox;Initialize-HyperWatchStateDirectory $target
        foreach($member in $data.members){
            $source=$null;$output=$null
            try{
                $source=[IO.File]::Open((Join-Path $data.bundle $member.path),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                if($source.Length -ne [long]$member.bytes){throw 'GW_SELECTION_BUNDLE_CHANGED'}
                $output=[IO.File]::Open((Join-Path $target $member.path),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                $buffer=New-Object byte[] 65536;$remaining=[long]$member.bytes
                while($remaining -gt 0){$count=$source.Read($buffer,0,[int][Math]::Min($remaining,$buffer.Length));if($count -lt 1){throw 'GW_SELECTION_BUNDLE_CHANGED'};$output.Write($buffer,0,$count);$remaining-=$count}
                if($source.ReadByte() -ne -1){throw 'GW_SELECTION_BUNDLE_CHANGED'};$output.Flush($true)
            }finally{if($output){$output.Dispose()};if($source){$source.Dispose()}}
        }
        Invoke-GatewaySelectionVerification $install $target $data
        $record.phase='inbox-verified';Write-HyperWatchStateJson $journal $record
        $backup=Join-Path $state 'gateway-original-config.bin';$saved=[IO.File]::Open($backup,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$saved.Write($original,0,$original.Length);$saved.Flush($true)}finally{$saved.Dispose()};Protect-HyperWatchStateObject $backup
        $record.originalConfigSha256=Get-GatewaySelectionHash $original;$record.selectedConfigSha256=Get-GatewaySelectionHash $selected
        $record.phase='publishing-selection';Write-HyperWatchStateJson $journal $record
        $currentCore=Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore'" -ErrorAction Stop
        if($null -eq $currentCore -or $currentCore.State -cne 'Stopped' -or $currentCore.ProcessId -ne 0 -or
            $currentCore.PathName -cne $core.PathName -or $currentCore.StartName -cne $core.StartName){throw 'GW_SELECTION_CORE_NOT_QUIESCENT'}
        $temporary=Join-Path (Split-Path -Parent $config) ([guid]::NewGuid().ToString('N')+'.gateway.tmp')
        $file=[IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try{$file.Write($selected,0,$selected.Length);$file.Flush($true)}finally{$file.Dispose()}
        Set-Acl -LiteralPath $temporary -AclObject (Get-Acl -LiteralPath $config)
        Assert-HyperWatchStateObject $temporary $readers
        if((Get-GatewaySelectionHash (Read-GatewaySelectionBytes $config 65536)) -cne $record.originalConfigSha256){throw 'GW_SELECTION_CONFIG_CHANGED'}
        Invoke-GatewaySelectionReplace $temporary $config
        Assert-HyperWatchStateObject $config $readers
        if((Get-GatewaySelectionHash (Read-GatewaySelectionBytes $config 65536)) -cne $record.selectedConfigSha256){throw 'GW_SELECTION_CONFIG_READBACK'}
        $record.phase='selection-published';Write-HyperWatchStateJson $journal $record
        [pscustomobject]@{sourceCommit=$data.commit;sourceTree=$data.tree;bundleManifestSha256=$data.digest;phase=$record.phase;gatewayReady=$false;nativeQualified=$false;journal=$journal}
    }finally{$mutation.Dispose()}
}
function Test-GatewayCoreStarting([string]$InstallPath){
    # Core opens its listener only after it has checked its whole database, which
    # takes minutes when that is large, and after its gateway attempt.
    $core=Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore'" -ErrorAction Stop
    if($null -eq $core -or $core.State -cne 'Running'){return $false}
    $setting=[regex]::Match([IO.File]::ReadAllText((Join-Path $InstallPath 'config/hyperwatch.env.ps1')),'(?m)^\s*\$env:PORT\s*=\s*''(\d{1,5})''')
    $port=if($setting.Success){[int]$setting.Groups[1].Value}else{8787}
    return @([Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties().GetActiveTcpListeners()|Where-Object Port -eq $port).Count -eq 0
}
function Wait-HyperWatchGatewaySettled([long]$AfterRecordId,[string]$InstallPath,[int]$TimeoutSeconds=600){
    # Lets a gateway that Core just started finish, so maintenance does not stop
    # it halfway. This proves nothing: maintenance checks the gateway itself.
    $clock=[Diagnostics.Stopwatch]::StartNew()
    while($clock.Elapsed.TotalSeconds -lt $TimeoutSeconds){
        $stages=@(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application';Id=@(1361,1362,1363,1364,1365,1366)} -MaxEvents 1024 -ErrorAction SilentlyContinue|Where-Object {
            $_.RecordId -gt $AfterRecordId}|ForEach-Object {if($_.Properties.Count -eq 1){[string]$_.Properties[0].Value}else{[string]$_.Message}}|Where-Object {$_ -clike 'HW_GATEWAY_NATIVE|*'}|ForEach-Object {$_.Trim().Split('|')[-1]})
        if($stages -ccontains 'RuntimeStarted' -or $stages -ccontains 'OwnerClosed'){return}
        if(-not $stages.Count -and $clock.Elapsed.TotalSeconds -ge 60 -and -not (Test-GatewayCoreStarting $InstallPath)){return}
        Start-Sleep -Seconds 1
    }
}
function New-GatewayStartupFailure([string]$Code,[long]$AfterRecordId,[int]$HelperProcessId){
    # The Host Helper records the original failure first and its cleanup later.
    $reason=''
    $pattern='\AHW_GATEWAY_FAILURE\|1\.3\.9\|9\|[0-9a-f]{40}\|[0-9a-f]{40}\|'+$HelperProcessId+'\|[0-9a-f-]{36}\|[a-z-]+\|(GW_[A-Z0-9_]+)\z'
    foreach($event in @(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application';Id=1368} -MaxEvents 256 -ErrorAction SilentlyContinue|Where-Object RecordId -gt $AfterRecordId|Sort-Object RecordId)){
        $match=[regex]::Match($(if($event.Properties.Count -eq 1){[string]$event.Properties[0].Value}else{[string]$event.Message}).Trim(),$pattern)
        if($match.Success){$reason=' Reason: '+$match.Groups[1].Value+'.';break}
    }
    return $Code+': The local gateway could not be started. This can happen when the server is very busy. Run Setup again and choose Repair. It builds the gateway again and keeps your data.'+$reason
}
function Wait-HyperWatchGatewayActivation {
    param([Parameter(Mandatory)][string]$InstallPath,[Parameter(Mandatory)]$SelectionView,
        [Parameter(Mandatory)][long]$AfterRecordId,[Parameter(Mandatory)][string]$SetupStateRoot)
    # Operational observations only: no metadata/event is a native claim or a
    # gateway-ready/guest-acceptance proof. Core performs actual native opening.
    $helper=Get-CimInstance Win32_Service -Filter "Name='HyperWatchHostHelper'" -ErrorAction Stop
    $hostPath=Join-Path ([IO.Path]::GetFullPath($InstallPath)) 'runtime/service/HyperWatch.ServiceHost.exe'
    if($null -eq $helper -or $helper.State -cne 'Running' -or -not ([string]$helper.PathName).Equals(('"'+$hostPath+'" helper'),[StringComparison]::OrdinalIgnoreCase)){throw 'GW_SELECTION_HELPER_IDENTITY'}
    $scriptPath=Join-Path ([IO.Path]::GetFullPath($InstallPath)) 'scripts/Start-HyperWatchHostHelper.ps1'
    $processes=@(Get-CimInstance Win32_Process -Filter "Name='powershell.exe'"|Where-Object {$_.ParentProcessId -eq $helper.ProcessId -and ([string]$_.CommandLine).IndexOf($scriptPath,[StringComparison]::OrdinalIgnoreCase) -ge 0})
    if($processes.Count -ne 1 -or $processes[0].SessionId -ne 0){throw 'GW_SELECTION_HELPER_IDENTITY'}
    $owner=Invoke-CimMethod -InputObject $processes[0] -MethodName GetOwnerSid -ErrorAction Stop
    if($owner.ReturnValue -ne 0 -or $owner.Sid -cne 'S-1-5-18'){throw 'GW_SELECTION_HELPER_IDENTITY'}
    $helperPid=[int]$processes[0].ProcessId
    if($SelectionView.sourceCommit -cnotmatch '\A[0-9a-f]{40}\z' -or $SelectionView.sourceTree -cnotmatch '\A[0-9a-f]{40}\z'){throw 'GW_SELECTION_SOURCE'}
    $pattern='\AHW_GATEWAY_NATIVE\|1\.3\.9\|9\|'+$SelectionView.sourceCommit+'\|'+$SelectionView.sourceTree+'\|'+$helperPid+'\|([0-9a-f-]{36})\|([A-Za-z]+)\z'
    $clock=[Diagnostics.Stopwatch]::StartNew();$observations=@();$completed=$null
    try{
        while($clock.ElapsedMilliseconds -lt 720000){
            $observations=@(foreach($event in @(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application';Id=@(1361,1362,1363,1364,1365,1366)} -MaxEvents 1024 -ErrorAction SilentlyContinue|Where-Object RecordId -gt $AfterRecordId)){
                $raw=if($event.Properties.Count -eq 1){[string]$event.Properties[0].Value}else{[string]$event.Message}
                $match=[regex]::Match($raw.Trim(),$pattern)
                if($match.Success){[pscustomobject]@{recordId=[long]$event.RecordId;audit=$match.Groups[1].Value;stage=$match.Groups[2].Value;helperProcessId=$helperPid;utc=$event.TimeCreated.ToUniversalTime().ToString('o')}}
            })
            foreach($group in @($observations|Group-Object audit)){
                $ordered=@($group.Group|Sort-Object recordId);$stages=@($ordered.stage)
                if($stages -contains 'OwnerClosed'){throw (New-GatewayStartupFailure 'GW_SELECTION_NATIVE_STARTUP_CLOSED' $AfterRecordId $helperPid)}
                if(($stages -join ',') -ceq 'CoreAuthenticated,InstalledSelectionAccepted,BundleVerificationBeginning,BundleVerified,RuntimeStarted'){$completed=$ordered;break}
            }
            if($completed){break}
            # Admission has a thirty-second request cap before the first
            # native authentication event. Do not spend the twelve-minute
            # runtime-start budget waiting after that stage failed closed.
            if($clock.ElapsedMilliseconds -ge 60000 -and $observations.Count -eq 0 -and -not (Test-GatewayCoreStarting $InstallPath)){throw 'GW_SELECTION_CORE_ADMISSION_UNCONFIRMED'}
            $core=Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore'" -ErrorAction Stop
            if($null -eq $core -or $core.State -cne 'Running'){throw (New-GatewayStartupFailure 'GW_SELECTION_NATIVE_STARTUP_FAILED' $AfterRecordId $helperPid)}
            Start-Sleep -Milliseconds 250
        }
        if(-not $completed){throw (New-GatewayStartupFailure 'GW_SELECTION_NATIVE_STARTUP_UNCONFIRMED' $AfterRecordId $helperPid)}
        $result=[ordered]@{formatVersion=1;sourceCommit=$SelectionView.sourceCommit;sourceTree=$SelectionView.sourceTree;bundleManifestSha256=$SelectionView.bundleManifestSha256;
            nativeRuntimeStarted=$true;gatewayReady=$false;nativeQualified=$false;guestSessionVerified=$false;events=$completed}
        Write-HyperWatchStateJson (Join-Path $SetupStateRoot 'gateway-startup-observations.json') $result
        return [pscustomobject]$result
    }finally{
        Write-HyperWatchStateJson (Join-Path $SetupStateRoot 'gateway-startup-events.json') ([ordered]@{sourceCommit=$SelectionView.sourceCommit;sourceTree=$SelectionView.sourceTree;events=$observations;elapsedMilliseconds=$clock.ElapsedMilliseconds;nativeQualified=$false})
    }
}
function Read-GatewayMaintenanceConfig([byte[]]$Bytes){
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($Bytes).TrimStart([char]0xfeff)
    $values=[Collections.Generic.Dictionary[string,string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($line in $text.Split("`n")){
        if(-not $line.Trim() -or $line.TrimStart().StartsWith('#')){continue}
        $match=[regex]::Match($line.TrimEnd("`r"),'\A\s*\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*''((?:[^'']|'''')*)''\s*(?:#.*)?\z')
        if(-not $match.Success){throw 'GW_MAINTENANCE_CONFIG_LITERAL'}
        $name=$match.Groups[1].Value.ToUpperInvariant()
        if(($name -ne 'PORT' -and $name -ne 'NODE_ENV' -and $name -cnotmatch '\AHYPERWATCH_[A-Z0-9_]+\z') -or $values.ContainsKey($name)){throw 'GW_MAINTENANCE_CONFIG_LITERAL'}
        $values.Add($name,$match.Groups[2].Value.Replace("''","'"))
    }
    foreach($name in @('HYPERWATCH_GATEWAY_MODE','HYPERWATCH_GATEWAY_STARTUP','HYPERWATCH_GATEWAY_BUNDLE_SHA256','HYPERWATCH_PUBLIC_ORIGIN')){
        if(-not $values.ContainsKey($name)){throw 'GW_MAINTENANCE_SELECTION_REQUIRED'}
    }
    if($values['HYPERWATCH_GATEWAY_MODE'] -cne 'LocalManagedWsl' -or $values['HYPERWATCH_GATEWAY_STARTUP'] -cnotin @('install','open','remove') -or
        $values['HYPERWATCH_GATEWAY_BUNDLE_SHA256'] -cnotmatch '\A[0-9a-f]{64}\z'){throw 'GW_MAINTENANCE_SELECTION_REQUIRED'}
    $origin=ConvertTo-HyperWatchPublicationOrigin $values['HYPERWATCH_PUBLIC_ORIGIN']
    if($origin -cne $values['HYPERWATCH_PUBLIC_ORIGIN'] -or $origin -ceq 'https://localhost'){throw 'GW_MAINTENANCE_ORIGIN'}
    $selected=[Collections.Generic.List[string]]::new()
    foreach($line in $text.Split("`n")){
        if($line -match '^\s*\$env:HYPERWATCH_GATEWAY_STARTUP\s*='){continue}
        $selected.Add($line.TrimEnd("`r"))
    }
    $removing=[Text.UTF8Encoding]::new($false).GetBytes((@($selected)+"`$env:HYPERWATCH_GATEWAY_STARTUP='remove'" -join "`r`n")+"`r`n")
    # A Setup that was cut off can leave its removal request here. The next run
    # continues that removal and must not write the request back afterwards.
    [byte[]]$kept=$Bytes;$continued=$values['HYPERWATCH_GATEWAY_STARTUP'] -ceq 'remove'
    if($continued){
        $kept=[Text.UTF8Encoding]::new($false).GetBytes((@($selected)+"`$env:HYPERWATCH_GATEWAY_STARTUP='install'" -join "`r`n")+"`r`n")
    }
    [pscustomobject]@{origin=$origin;digest=$values['HYPERWATCH_GATEWAY_BUNDLE_SHA256'];selected=$removing;kept=$kept;continued=$continued}
}
function Write-GatewayMaintenanceConfig([string]$Config,[byte[]]$Bytes,[string]$ExpectedSha256,[string[]]$Readers,[int]$RetryMilliseconds=5000){
    $temporary=Join-Path (Split-Path -Parent $Config) ([guid]::NewGuid().ToString('N')+'.gateway-maintenance.tmp')
    $file=[IO.File]::Open($temporary,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$file.Write($Bytes,0,$Bytes.Length);$file.Flush($true)}finally{$file.Dispose()}
    Set-Acl -LiteralPath $temporary -AclObject (Get-Acl -LiteralPath $Config);Assert-HyperWatchStateObject $temporary $Readers
    if((Get-GatewaySelectionHash (Read-GatewaySelectionBytes $Config 65536)) -cne $ExpectedSha256){throw 'GW_MAINTENANCE_CONFIG_CHANGED'}
    try{Invoke-GatewaySelectionReplace $temporary $Config $RetryMilliseconds}catch{Remove-Item -LiteralPath $temporary -Force -ErrorAction SilentlyContinue;throw}
    if((Get-GatewaySelectionHash (Read-GatewaySelectionBytes $Config 65536)) -cne (Get-GatewaySelectionHash $Bytes)){throw 'GW_MAINTENANCE_CONFIG_READBACK'}
}
function Test-GatewayConfigLine([string]$InstallPath,[string]$Line){
    # This only tells which path applies. Each path checks the file itself.
    $bytes=Read-GatewaySelectionBytes (Join-Path $InstallPath 'config/hyperwatch.env.ps1') 1048576
    [Text.UTF8Encoding]::new($false).GetString($bytes) -match ('(?m)^\s*\$env:HYPERWATCH_GATEWAY_'+$Line)
}
function Test-GatewayRemovalRequest([string]$InstallPath){
    # Only a Setup that was cut off leaves this line behind.
    Test-GatewayConfigLine $InstallPath 'STARTUP\s*=\s*''remove'''
}
function Test-HyperWatchLocalGatewaySelected {
    param([Parameter(Mandatory)][string]$InstallPath)
    # Core follows this file, also when the Setup ledger says something else.
    Test-GatewayConfigLine $InstallPath 'MODE\s*=\s*''LocalManagedWsl'''
}
function Test-HyperWatchFormerLocalGateway {
    param([Parameter(Mandatory)][string]$InstallPath,[Parameter(Mandatory)][string]$SetupStateRoot)
    # The first installation of a gateway leaves this journal, and a restore
    # without a gateway leaves a line in the configuration.
    (Test-Path -LiteralPath (Join-Path $SetupStateRoot 'gateway-selection.json')) -or
        (Test-GatewayConfigLine $InstallPath '(MODE|BUNDLE_SHA256|STARTUP)\s*=')
}
function Read-GatewayMaintenanceInspection([string]$InstallPath,[string]$StoppedRepairBundle){
    # The caller has admitted the installed tree and package pins. This is only
    # a redacted observation; the concrete native helper still proves removal.
    # Loading by file path would pin this DLL for the uninstall process lifetime.
    [byte[]]$bytes=Read-GatewaySelectionBytes (Join-Path $InstallPath 'runtime/service/HyperWatch.GatewayOwner.dll') 4194304
    $assembly=[Reflection.Assembly]::Load($bytes)
    $inspection=$assembly.GetType('HyperWatch.GatewayOwner.GatewayInspection',$true)
    if($StoppedRepairBundle){
        return $inspection.GetMethod('ReadForStoppedRepair').Invoke($null,@($StoppedRepairBundle))
    }
    return $inspection.GetMethod('ReadForMaintenance').Invoke($null,@())
}
# Bounded owned-Managed maintenance admission. This receipt verifies
# candidate bytes only; Invoke-HyperWatchGatewayRemoval remains native authority.
function Assert-GatewayMaintenanceRuntimeStates([object[]]$States){
    $names=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
    if($null-eq$States-or$States.Count-ne3-or@($States|Select-Object -ExpandProperty Name -Unique).Count-ne3-or
       @($States|Where-Object {$_.Name-cnotin$names-or$_.State-cnotin@('Running','Stopped')-or$_.Running-ne($_.State-ceq'Running')}).Count){throw 'GW_MAINTENANCE_SERVICES'}
    $core=@($States|Where-Object Name -ceq 'HyperWatchCore')[0]
    $helper=@($States|Where-Object Name -ceq 'HyperWatchHostHelper')[0]
    $collector=@($States|Where-Object Name -ceq 'HyperWatchCollector')[0]
    if($core.StartMode-ceq'Disabled'-or(-not$helper.Running-and$helper.StartMode-ceq'Disabled')-or
       (-not$collector.Running-and$collector.StartMode-ceq'Disabled')){throw 'GW_MAINTENANCE_SERVICE_DISABLED'}
    # A running managed Core cannot be restored without its required helper.
    if($core.Running-and-not$helper.Running){throw 'GW_MAINTENANCE_CORE_HELPER_STATE'}
}
function Get-HyperWatchManagedMaintenanceRuntime([string]$InstallPath){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    $definitions=@(Get-HyperWatchServiceDefinitions $InstallPath)
    if($definitions.Count-ne3){throw 'GW_MAINTENANCE_SERVICES'}
    $null=Start-HyperWatchFailedHostHelper $InstallPath
    $clock=[Diagnostics.Stopwatch]::StartNew()
    while($true){
        $states=@(foreach($definition in $definitions){Resolve-HyperWatchCrashedCoreState (Get-HyperWatchOwnedServiceState $definition $InstallPath)})
        # A Core that Windows keeps restarting is between two states for a moment.
        if(-not @($states|Where-Object {$_.State -cnotin @('Running','Stopped')}).Count -or $clock.ElapsedMilliseconds -ge 60000){break}
        Start-Sleep -Milliseconds 250
    }
    Assert-GatewayMaintenanceRuntimeStates $states
    return $states
}
function Get-HyperWatchInterruptedManagedRepairSelection {
    param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$InstallPath,
        [Parameter(Mandatory)][string]$SetupStateRoot,[Parameter(Mandatory)][string]$PublicOrigin)
    $install=[IO.Path]::GetFullPath($InstallPath);$state=[IO.Path]::GetFullPath($SetupStateRoot)
    Assert-HyperWatchInstalledExecutionTrust $install
    $ledgerPath=Join-Path $state 'setup-state.json';Assert-HyperWatchStateObject $ledgerPath
    $ledger=Get-Content -LiteralPath $ledgerPath -Raw -Encoding UTF8|ConvertFrom-Json
    # Setup or a restore can stop at any point after it removed the old gateway,
    # so the phase in the ledger does not show whether one has to be built.
    if(($ledger.PSObject.Properties['gateway'] -and $ledger.gateway.mode -cne 'LocalManagedWsl') -or
       -not (Test-HyperWatchLocalGatewaySelected $install)){return $null}
    if($ledger.packageVersion -cne '1.3.9' -or $ledger.pendingAction -or
       -not ([IO.Path]::GetFullPath([string]$ledger.installPath)).Equals($install,[StringComparison]::OrdinalIgnoreCase)){
        throw 'GW_SELECTION_RECOVERY_LEDGER'
    }
    # Only a gateway that is completely absent is eligible. Retained or partial
    # native resources stay fail-closed.
    Assert-HyperWatchNoGatewayResidue
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    $core=@(Get-HyperWatchServiceDefinitions $install|Where-Object Name -ceq 'HyperWatchCore')
    if($core.Count -ne 1){throw 'GW_MAINTENANCE_SERVICES'}
    $owned=Get-HyperWatchOwnedServiceState $core[0] $install
    $accountSid=if($owned.StartName -in @('LocalSystem','NT AUTHORITY\SYSTEM')){'S-1-5-18'}else{([Security.Principal.NTAccount]::new([string]$owned.StartName).Translate([Security.Principal.SecurityIdentifier])).Value}
    $config=Join-Path $install 'config/hyperwatch.env.ps1'
    Assert-HyperWatchStateObject $config @($owned.ServiceSid,$accountSid|Select-Object -Unique)
    $parsed=Read-GatewayMaintenanceConfig (Read-GatewaySelectionBytes $config 65536)
    if($parsed.origin -cne $PublicOrigin){throw 'GW_SELECTION_ORIGIN_MISMATCH'}
    # The old config digest is intent, never authority for an incoming payload.
    # Re-verify the actual selected package and its source-bound Linux bundle.
    return Get-HyperWatchPackagedGatewaySelection -PackageRoot $PackageRoot -PublicOrigin $PublicOrigin
}
function Get-HyperWatchManagedMaintenanceSelection {
    param([Parameter(Mandatory)]$Lease,[Parameter(Mandatory)][string]$PackageRoot,
        [Parameter(Mandatory)][string]$InstallPath,[Parameter(Mandatory)][string]$SetupStateRoot,[string]$PublicOrigin,[switch]$InstalledOnly,
        [hashtable]$ResumeContext,[string]$ResumeDataPath)
    if($Lease -isnot [HyperWatch.Lifecycle.NativeLease+SetupLease]){throw 'GW_MAINTENANCE_PARENT_REQUIRED'}
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    $install=[IO.Path]::GetFullPath($InstallPath);$state=[IO.Path]::GetFullPath($SetupStateRoot)
    Assert-HyperWatchInstalledExecutionTrust $install;Assert-HyperWatchStateObject $state
    $ledgerPath=Join-Path $state 'setup-state.json';Assert-HyperWatchStateObject $ledgerPath
    $ledger=Get-Content -LiteralPath $ledgerPath -Raw -Encoding UTF8|ConvertFrom-Json
    if($ledger.packageVersion-cne'1.3.9'-or-not([IO.Path]::GetFullPath([string]$ledger.installPath)).Equals($install,[StringComparison]::OrdinalIgnoreCase)-or
       -not$ledger.PSObject.Properties['gateway']-or$ledger.gateway.mode-cne'LocalManagedWsl'){throw 'GW_MAINTENANCE_INSTALLED_SELECTION_UNPROVEN'}
    if($ledger.pendingAction){
        if($null -eq $ResumeContext -or $ledger.pendingAction -cnotin @('Modify','Repair') -or
           $ledger.gateway.phase -cnotin @('runtime-started-acceptance-required','runtime-stopped-preserved-acceptance-required') -or
           -not ([IO.Path]::GetFullPath([string]$ledger.dataPath)).Equals($ResumeDataPath,[StringComparison]::OrdinalIgnoreCase)){
            throw 'GW_MAINTENANCE_INSTALLED_SELECTION_UNPROVEN'
        }
        # Recheck the protected ledger here under the lease. Only this package,
        # a later observed boot and the same reviewed plan admit pending state.
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupPrerequisites.psm1') -ErrorAction Stop
        $boot=Get-HyperWatchSetupBootRecord
        $manifest=(Get-FileHash -LiteralPath (Join-Path $PackageRoot 'PACKAGE-MANIFEST.json')).Hash.ToLowerInvariant()
        Assert-HyperWatchPrerequisiteResume -State $ledger -BootUtc $boot.Utc -BootRecordId $boot.RecordId -PackageManifestSha256 $manifest @ResumeContext
    }elseif($null -ne $ResumeContext){throw 'GW_MAINTENANCE_PREREQUISITE_CHECKPOINT_CHANGED'}
    # This waits while Windows starts a crashed Core again.
    $core=@(Get-HyperWatchManagedMaintenanceRuntime $install|Where-Object Name -ceq 'HyperWatchCore')[0]
    $accountSid=if($core.StartName-in@('LocalSystem','NT AUTHORITY\SYSTEM')){'S-1-5-18'}else{([Security.Principal.NTAccount]::new([string]$core.StartName).Translate([Security.Principal.SecurityIdentifier])).Value}
    $config=Join-Path $install 'config/hyperwatch.env.ps1';Assert-HyperWatchStateObject $config @($core.ServiceSid,$accountSid|Select-Object -Unique)
    $parsed=Read-GatewayMaintenanceConfig (Read-GatewaySelectionBytes $config 65536)
    $installed=Get-HyperWatchPackagedGatewaySelection -PackageRoot $install -PublicOrigin $parsed.origin
    $old=$null;if(-not$script:Selections.TryGetValue($installed,[ref]$old)-or$old.digest-cne$parsed.digest){throw 'GW_MAINTENANCE_PACKAGE_BINDING'}
    if($ledger.pendingAction -and ($ledger.gateway.sourceCommit -cne $old.commit -or
       $ledger.gateway.sourceTree -cne $old.tree -or $ledger.gateway.bundleManifestSha256 -cne $old.digest)){
        throw 'GW_MAINTENANCE_INSTALLED_SELECTION_UNPROVEN'
    }
    # Verify the new current package BEFORE destructive handoff. No inherited
    # native journal or metadata receipt can authorize removal or publication.
    if($InstalledOnly){return $installed}
    if(-not$PublicOrigin){throw 'GW_MAINTENANCE_FINAL_ORIGIN_REQUIRED'}
    return Get-HyperWatchPackagedGatewaySelection -PackageRoot $PackageRoot -PublicOrigin (ConvertTo-HyperWatchPublicationOrigin $PublicOrigin)
}
function Get-HyperWatchStoppedManagedRepairEvidence {
    param([Parameter(Mandatory)]$Lease,[Parameter(Mandatory)]$InstalledSelection,[Parameter(Mandatory)]$IncomingSelection,
        [Parameter(Mandatory)][string]$InstallPath,[Parameter(Mandatory)][string]$SetupStateRoot,
        [Parameter(Mandatory)][object[]]$ServicesBefore)
    if($Lease -isnot [HyperWatch.Lifecycle.NativeLease+SetupLease]){throw 'GW_MAINTENANCE_PARENT_REQUIRED'}
    Assert-GatewayMaintenanceRuntimeStates $ServicesBefore
    if(@($ServicesBefore|Where-Object State -cne 'Stopped').Count){return}
    $installed=$null;$incoming=$null
    if(-not $script:Selections.TryGetValue($InstalledSelection,[ref]$installed) -or
        -not $script:Selections.TryGetValue($IncomingSelection,[ref]$incoming)){throw 'GW_SELECTION_RECEIPT'}
    if($installed.packageHash -cne $incoming.packageHash -or $installed.origin -cne $incoming.origin -or
        $installed.digest -cne $incoming.digest){return}

    # The runtime exclusion remains captured through the repair child. Read
    # stopped ownership here without opening another WSL owner's logon.
    $mutation=$Lease.EnterMutation()
    try{
        Assert-GatewaySelectionPins $InstallPath $installed
        foreach($before in $ServicesBefore){
            $current=Assert-HyperWatchServiceLeaseIdentity $before $InstallPath
            if($current.State -cne 'Stopped' -or $current.StartMode -cne $before.StartMode){throw 'GW_MAINTENANCE_STOPPED_REPAIR_STATE'}
        }
        $path=Join-Path $SetupStateRoot 'setup-state.json'
        Assert-HyperWatchStateObject $path
        $ledger=Get-Content -LiteralPath $path -Raw -Encoding UTF8|ConvertFrom-Json
        if($ledger.pendingAction -or -not $ledger.PSObject.Properties['gateway'] -or
            $ledger.gateway.mode -cne 'LocalManagedWsl' -or
            $ledger.gateway.phase -cnotin @('runtime-started-acceptance-required','runtime-stopped-preserved-acceptance-required') -or
            $ledger.gateway.sourceCommit -cne $installed.commit -or $ledger.gateway.sourceTree -cne $installed.tree -or
            $ledger.gateway.bundleManifestSha256 -cne $installed.digest){
            throw 'GW_MAINTENANCE_STOPPED_REPAIR_STATE'
        }
        $native=Read-GatewayMaintenanceInspection $InstallPath -StoppedRepairBundle $installed.digest
        if($native.State -cne 'stopped' -or $native.PendingOperation -cne '' -or $native.PossiblyRunning -or
            $native.SourceCommit -cne $installed.commit -or $native.SourceTree -cne $installed.tree){
            throw 'GW_MAINTENANCE_STOPPED_REPAIR_STATE'
        }
        return [pscustomobject]@{installationId=$native.InstallationId}
    }finally{$mutation.Dispose()}
}
function Restore-GatewayUninstallHelper($Lease,$Core,$Helper,[string]$InstallPath,[bool]$RuntimeReleased){
    $currentCore=Assert-HyperWatchServiceLeaseIdentity $Core $InstallPath
    if($currentCore.State -cne 'Stopped'){throw 'GW_MAINTENANCE_UNINSTALL_CORE_NOT_STOPPED'}
    if($RuntimeReleased){$Lease.ReacquireAfterMaintenance()}
    $cleanup=$Lease.EnterMutation()
    try{
        if((Assert-HyperWatchServiceLeaseIdentity $Core $InstallPath).State -cne 'Stopped'){throw 'GW_MAINTENANCE_UNINSTALL_CORE_NOT_STOPPED'}
        $currentHelper=Assert-HyperWatchServiceLeaseIdentity $Helper $InstallPath
        if($currentHelper.StartMode -cne $Helper.StartMode){throw 'GW_MAINTENANCE_HELPER_CHANGED'}
        if($currentHelper.State -cne 'Stopped'){
            Stop-Service -Name $Helper.Name -ErrorAction Stop
            (Get-Service -Name $Helper.Name -ErrorAction Stop).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30))
        }
        if((Assert-HyperWatchServiceLeaseIdentity $Helper $InstallPath).State -cne 'Stopped'){throw 'GW_MAINTENANCE_UNINSTALL_HELPER_NOT_STOPPED'}
    }finally{$cleanup.Dispose()}
}
# A failed restore, or an interrupted Setup, can leave the copied gateway package
# without a gateway: Core never started to install it. There is no owner that
# could remove it, so Setup deletes the copy itself. The caller holds the
# runtime, so nothing can start to install the gateway meanwhile.
function Remove-GatewayStagedFiles($Lease,[string]$Install,[string]$Inbox){
    $mutation=$Lease.EnterMutation()
    try{
        if((Get-HyperWatchStagedGatewayInbox) -cne $Inbox){throw 'GW_MAINTENANCE_STAGED_PACKAGE_CHANGED'}
        # Only the file list matters here, so any origin will do.
        $data=Get-HyperWatchGatewayPackageSelectionData -PackageRoot $Install -Origin 'https://localhost'
        Assert-HyperWatchStateObject $Inbox
        # Check everything before deleting anything. A copy can be incomplete,
        # but it holds only files of the installed package.
        $directories=@(Get-ChildItem -LiteralPath $Inbox -Force)
        if($directories.Count -gt 1 -or @($directories|Where-Object {-not $_.PSIsContainer -or $_.Name -cne $data.digest}).Count){throw 'GW_MAINTENANCE_STAGED_PACKAGE_UNKNOWN'}
        $files=@(foreach($directory in $directories){Assert-HyperWatchStateObject $directory.FullName;Get-ChildItem -LiteralPath $directory.FullName -Force})
        foreach($file in $files){
            if($file.PSIsContainer -or $file.Name -cnotin @($data.members|ForEach-Object {$_.path})){throw 'GW_MAINTENANCE_STAGED_PACKAGE_UNKNOWN'}
            Assert-HyperWatchStateObject $file.FullName
        }
        foreach($file in $files){[IO.File]::Delete($file.FullName)}
        foreach($directory in $directories){[IO.Directory]::Delete($directory.FullName)}
        [IO.Directory]::Delete($Inbox)
        Assert-HyperWatchNoGatewayResidue
    }finally{$mutation.Dispose()}
}
# Returns false when the normal gateway removal is needed. That one stops Core.
function Remove-HyperWatchStagedGatewayPackage {
    param([Parameter(Mandatory)]$Lease,[Parameter(Mandatory)][string]$InstallPath)
    if($Lease -isnot [HyperWatch.Lifecycle.NativeLease+SetupLease]){throw 'GW_MAINTENANCE_PARENT_REQUIRED'}
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    $inbox=Get-HyperWatchStagedGatewayInbox
    if(-not $inbox){return $false}
    $install=[IO.Path]::GetFullPath($InstallPath);Assert-HyperWatchInstalledExecutionTrust $install
    # A service that is running may be installing the gateway at this moment. If
    # Setup was cut off while it copied a first gateway, nothing selects it yet.
    $services=@(Get-HyperWatchServiceDefinitions $install|ForEach-Object {Get-HyperWatchOwnedServiceState $_ $install})
    if(@($services|Where-Object {$_.State -cne 'Stopped'}).Count -and (Test-HyperWatchLocalGatewaySelected $install)){return $false}
    $Lease.CaptureRuntime()
    Remove-GatewayStagedFiles $Lease $install $inbox
    return $true
}
function Invoke-HyperWatchGatewayRemoval {
    param([Parameter(Mandatory)]$Lease,[Parameter(Mandatory)][string]$InstallPath,[Parameter(Mandatory)][string]$SetupStateRoot,[ref]$BeforeState,$CapturedCoreBefore,[object[]]$CapturedRuntimeBefore,[switch]$ForUninstall,
        [int]$WithdrawalRetryMilliseconds=600000)
    if($Lease -isnot [HyperWatch.Lifecycle.NativeLease+SetupLease]){throw 'GW_MAINTENANCE_PARENT_REQUIRED'}
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Lifecycle.psm1') -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -ErrorAction Stop
    $install=[IO.Path]::GetFullPath($InstallPath);$state=[IO.Path]::GetFullPath($SetupStateRoot)
    $config=Join-Path $install 'config/hyperwatch.env.ps1'
    $residue=Test-HyperWatchGatewayResidue
    if(-not $residue -and $null-eq$CapturedCoreBefore -and ($ForUninstall -or -not (Test-GatewayRemovalRequest $install))){
        $Lease.CaptureRuntime();return [pscustomobject]@{gatewayRemoved=$false;coreBefore=$null}
    }
    $staged=if($residue){Get-HyperWatchStagedGatewayInbox}
    # The uninstaller also runs without Setup, which tries this first.
    if($staged -and $null-eq$CapturedCoreBefore -and (Remove-HyperWatchStagedGatewayPackage -Lease $Lease -InstallPath $install)){
        return [pscustomobject]@{gatewayRemoved=$false;coreBefore=$null}
    }
    Assert-HyperWatchInstalledExecutionTrust $install;Assert-HyperWatchStateObject $state
    # Validate the existing Setup ownership ledger before changing any service.
    $ledgerPath=Join-Path $state 'setup-state.json';Assert-HyperWatchStateObject $ledgerPath
    $ledger=Get-Content -LiteralPath $ledgerPath -Raw -Encoding UTF8|ConvertFrom-Json
    if(-not $ledger.installPath -or -not ([IO.Path]::GetFullPath([string]$ledger.installPath)).Equals($install,[StringComparison]::OrdinalIgnoreCase) -or $ledger.packageVersion -cne '1.3.9'){throw 'GW_MAINTENANCE_SETUP_OWNERSHIP'}
    $coreDefinition=@(Get-HyperWatchServiceDefinitions $install|Where-Object Name -ceq 'HyperWatchCore')
    $helperDefinition=@(Get-HyperWatchServiceDefinitions $install|Where-Object Name -ceq 'HyperWatchHostHelper')
    if($coreDefinition.Count -ne 1 -or $helperDefinition.Count -ne 1){throw 'GW_MAINTENANCE_SERVICES'}
    # Setup has done this for Repair and Modify before it stopped Core.
    if($residue -and $null-eq$CapturedCoreBefore){$null=Start-HyperWatchFailedHostHelper $install}
    $core=Get-HyperWatchOwnedServiceState $coreDefinition[0] $install
    $helper=Get-HyperWatchOwnedServiceState $helperDefinition[0] $install
    if($helper.State-cnotin@('Running','Stopped')-or$core.StartMode-ceq'Disabled'){throw 'GW_MAINTENANCE_SERVICES'}
    $borrowHelperForUninstall=$ForUninstall -and -not $helper.Running
    if(-not$helper.Running -and ($residue -or $null-ne$CapturedCoreBefore)){
        # Uninstall takes its own owned-runtime snapshot. Modify and Repair
        # still need their caller's earlier captured restoration obligation.
        if($borrowHelperForUninstall){
            if($core.State -cne 'Stopped'){throw 'GW_MAINTENANCE_UNINSTALL_CORE_NOT_STOPPED'}
            $CapturedRuntimeBefore=@(Get-HyperWatchManagedMaintenanceRuntime $install)
        }
        Assert-GatewayMaintenanceRuntimeStates $CapturedRuntimeBefore
        if($null-eq$CapturedCoreBefore -and -not $borrowHelperForUninstall){throw 'GW_MAINTENANCE_CAPTURED_RUNTIME_REQUIRED'}
        foreach($before in $CapturedRuntimeBefore){$null=Assert-HyperWatchServiceLeaseIdentity $before $install}
        $beforeHelper=@($CapturedRuntimeBefore|Where-Object Name -ceq 'HyperWatchHostHelper')[0]
        if($beforeHelper.Running-or$beforeHelper.StartMode-ceq'Disabled'){throw 'GW_MAINTENANCE_CAPTURED_HELPER_STATE'}
    }
    $coreAccountSid=if($core.StartName -in @('LocalSystem','NT AUTHORITY\SYSTEM')){'S-1-5-18'}else{([Security.Principal.NTAccount]::new([string]$core.StartName).Translate([Security.Principal.SecurityIdentifier])).Value}
    $readers=@($core.ServiceSid,$coreAccountSid|Select-Object -Unique)
    Assert-HyperWatchStateObject $config $readers
    $original=Read-GatewaySelectionBytes $config 65536;$parsed=Read-GatewayMaintenanceConfig $original
    $receipt=Get-HyperWatchPackagedGatewaySelection -PackageRoot $install -PublicOrigin $parsed.origin
    $data=$null;if(-not $script:Selections.TryGetValue($receipt,[ref]$data) -or $data.digest -cne $parsed.digest){throw 'GW_MAINTENANCE_PACKAGE_BINDING'}
    $restoreBefore=if($null-ne$CapturedCoreBefore){$CapturedCoreBefore}else{$core}
    if($null-ne$BeforeState){$BeforeState.Value=$restoreBefore}
    if($null-ne$CapturedCoreBefore){
        # The snapshot preserves a service restoration obligation only. This
        # concrete native lease must independently prove current exclusive custody.
        $proof=$Lease.EnterMutation();$capturedFailure=$null;try{
            $current=Assert-HyperWatchServiceLeaseIdentity $CapturedCoreBefore $install
            if($current.State-cne'Stopped'){throw 'GW_MAINTENANCE_CAPTURED_CORE_NOT_STOPPED'}
        }catch{$capturedFailure=$_.Exception;throw}finally{
            try{$proof.Dispose()}catch{
                if($null-ne$capturedFailure){throw [AggregateException]::new('GW_MAINTENANCE_CAPTURED_PROOF_CLOSE_FAILED',[Exception[]]@($capturedFailure,$_.Exception))}
                throw
            }
        }
        $restoreBefore=$CapturedCoreBefore
    }else{
        $null=Suspend-HyperWatchCoreForLifecycle -Lease $Lease -InstallPath $install -BeforeState ([ref]$restoreBefore)
    }
    if(-not $residue -or $staged){
        # Only the request of a Setup that was cut off explains a missing gateway:
        # its removal was finished, but the request is still there.
        if(-not $staged -and -not $parsed.continued){throw 'GW_MAINTENANCE_EXPECTED_GATEWAY_DISAPPEARED'}
        if($staged){Remove-GatewayStagedFiles $Lease $install $staged}
        if($parsed.continued){
            $mutation=$Lease.EnterMutation()
            try{
                Assert-HyperWatchNoGatewayResidue
                Write-GatewayMaintenanceConfig $config $parsed.kept (Get-GatewaySelectionHash $original) $readers
            }finally{$mutation.Dispose()}
        }
        return [pscustomobject]@{gatewayRemoved=$true;coreBefore=$restoreBefore;sourceCommit=$data.commit;sourceTree=$data.tree;journal=$null}
    }
    $uninstallHelperStartAttempted=$false;$runtimeReleased=$false;$runtimeReacquireAttempted=$false;$removalFailure=$null;$requested=$false
    # For a Restore, Core was stopped above. The callers that stopped Core
    # themselves also start it again.
    $startCoreAgain=$null-eq$CapturedCoreBefore -and -not $ForUninstall
    try{
        # This is a redacted native read, never stopped/removed proof. The real
        # native opening revalidates every account/profile/registration and journal.
        $inspection=Read-GatewayMaintenanceInspection $install
        # A gateway that stopped while it was being built has a pending import. Its
        # removal is possible when its history can be read. The removal itself then
        # checks every object against that history before it deletes anything.
        $unfinished=$inspection.PendingOperation -ceq 'import' -and $inspection.RemovableUnfinishedBuild
        # An earlier removal that stopped after its first deletion. The Host Helper
        # continues it from its last recorded step, in the same way as a new one.
        $interrupted=$inspection.PendingOperation -ceq 'unregister' -and $inspection.ResumableRemoval
        if($inspection.SourceCommit -cne $data.commit -or $inspection.SourceTree -cne $data.tree -or (-not $unfinished -and -not $interrupted -and $inspection.PendingOperation -cnotin @('','start','stop')) -or
            ($inspection.PendingOperation -ceq '' -and $inspection.State -cnotin @('stopped','imported')) -or
            ($inspection.PendingOperation -cne '' -and $inspection.State -cne 'reconciliation-required')){throw 'GW_MAINTENANCE_RECONCILIATION_REQUIRED'}
        $mutation=$Lease.EnterMutation();$journal=$null;$record=$null
        try{
            Assert-GatewaySelectionPins $install $data
            $null=Assert-HyperWatchServiceLeaseIdentity $core $install
            $maintenanceRoot=Join-Path $state 'gateway-maintenance';Initialize-HyperWatchStateDirectory $maintenanceRoot
            $transaction=Join-Path $maintenanceRoot ([guid]::NewGuid().ToString('N'));Initialize-HyperWatchStateDirectory $transaction
            $journal=Join-Path $transaction 'transaction.json'
            $record=[ordered]@{formatVersion=1;sourceCommit=$data.commit;sourceTree=$data.tree;installationId=$inspection.InstallationId;
                bundleManifestSha256=$data.digest;phase='preparing';originalConfigSha256=(Get-GatewaySelectionHash $original);selectedConfigSha256=(Get-GatewaySelectionHash $parsed.selected);nativeQualified=$false;guestSessionVerified=$false;helperBefore=$helper;originalHelperRestorationObligation=(-not$helper.Running)}
            Write-HyperWatchStateJson $journal $record
            $saved=[IO.File]::Open((Join-Path $transaction 'original-config.bin'),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
            try{$saved.Write($original,0,$original.Length);$saved.Flush($true)}finally{$saved.Dispose()}
            Protect-HyperWatchStateObject (Join-Path $transaction 'original-config.bin')
            $requested=$true;$startCoreAgain=$false
            Write-GatewayMaintenanceConfig $config $parsed.selected $record.originalConfigSha256 $readers
            $record.phase='selection-published';Write-HyperWatchStateJson $journal $record
            if(-not$helper.Running){
                $currentHelper=Assert-HyperWatchServiceLeaseIdentity $helper $install
                if($currentHelper.State-cne'Stopped' -or ($borrowHelperForUninstall -and $currentHelper.StartMode -cne $helper.StartMode)){throw 'GW_MAINTENANCE_HELPER_CHANGED'}
                # Persist restoration ownership before the first temporary start.
                $record.phase='helper-starting-for-maintenance';Write-HyperWatchStateJson $journal $record
                $uninstallHelperStartAttempted=$borrowHelperForUninstall
                Start-Service HyperWatchHostHelper -ErrorAction Stop
                (Get-Service HyperWatchHostHelper).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(30))
            }
        }finally{$mutation.Dispose()}
        $baseline=@(Get-WinEvent -LogName Application -MaxEvents 1 -ErrorAction Stop)[0].RecordId
        $Lease.ReleaseForActivation();$runtimeReleased=$true;$started=$false
        try{
            $null=Assert-HyperWatchServiceLeaseIdentity $helper $install
            $current=Assert-HyperWatchServiceLeaseIdentity $core $install
            if($current.State -cne 'Stopped'){throw 'GW_MAINTENANCE_CORE_NOT_STOPPED'}
            # The Host Helper removes nothing without this permission. Windows
            # withdraws it when this process ends.
            $Lease.BeginGatewayRemoval()
            Start-Service HyperWatchCore -ErrorAction Stop;$started=$true
            $clock=[Diagnostics.Stopwatch]::StartNew();$closed=$false
            # The Host Helper allows eleven minutes to open the gateway for its
            # removal and eleven to remove it. Setup waits longer than both,
            # because stopping Core here would cut the removal off halfway.
            while($clock.ElapsedMilliseconds -lt 1440000){
                $events=@(Get-WinEvent -FilterHashtable @{LogName='Application';ProviderName='Application';Id=@(1366,1367)} -MaxEvents 1024 -ErrorAction SilentlyContinue|Where-Object RecordId -gt $baseline)
                $matches=@(foreach($event in $events){
                    $raw=if($event.Properties.Count -eq 1){[string]$event.Properties[0].Value}else{[string]$event.Message}
                    $match=[regex]::Match($raw.Trim(),('\AHW_GATEWAY_NATIVE\|1\.3\.9\|9\|'+$data.commit+'\|'+$data.tree+'\|([0-9]+)\|([0-9a-f-]{36})\|(OwnerRemoved|OwnerClosed)\z'))
                    if($match.Success){[pscustomobject]@{recordId=[long]$event.RecordId;helperPid=$match.Groups[1].Value;audit=$match.Groups[2].Value;stage=$match.Groups[3].Value}}
                })
                foreach($group in @($matches|Group-Object helperPid,audit)){
                    if((@($group.Group|Sort-Object recordId|Select-Object -ExpandProperty stage) -join ',') -ceq 'OwnerRemoved,OwnerClosed'){$closed=$true;break}
                }
                if($closed){break}
                if(@($matches|Where-Object stage -ceq 'OwnerClosed').Count){throw 'GW_MAINTENANCE_NATIVE_HOLD'}
                $current=Assert-HyperWatchServiceLeaseIdentity $core $install
                if(-not $current.Running){throw 'GW_MAINTENANCE_CORE_FAILED'}
                Start-Sleep -Milliseconds 250
            }
            if(-not $closed){throw 'GW_MAINTENANCE_NATIVE_UNCONFIRMED'}
            $record.phase='native-removal-observed';$record.events=$matches;Write-HyperWatchStateJson $journal $record
        }finally{
            try{
                if($started){
                    $null=Assert-HyperWatchServiceLeaseIdentity $core $install
                    Stop-Service HyperWatchCore -ErrorAction Stop
                    (Get-Service HyperWatchCore).WaitForStatus([ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(60))
                }
            }finally{$Lease.EndGatewayRemoval()}
        }
        $runtimeReacquireAttempted=$true
        $Lease.ReacquireAfterMaintenance()
        $runtimeReleased=$false
        Assert-HyperWatchNoGatewayResidue
        $mutation=$Lease.EnterMutation()
        try{
            Write-GatewayMaintenanceConfig $config $parsed.kept $record.selectedConfigSha256 $readers
            $requested=$false
            $record.phase='native-removed-namespaces-absent';Write-HyperWatchStateJson $journal $record
        }finally{$mutation.Dispose()}
        return [pscustomobject]@{gatewayRemoved=$true;coreBefore=$restoreBefore;sourceCommit=$data.commit;sourceTree=$data.tree;journal=$journal}
    }catch{
        $removalFailure=$_.Exception
        # A removal that failed takes its request back. If that fails as well,
        # the request does nothing without a running Setup, and the next one
        # continues it. Only the stopped Core and the exact bytes written above
        # admit this.
        if($requested){
            try{
                if((Assert-HyperWatchServiceLeaseIdentity $core $install).State -cne 'Stopped'){throw 'GW_MAINTENANCE_CORE_NOT_STOPPED'}
                if((Get-GatewaySelectionHash (Read-GatewaySelectionBytes $config 65536)) -ceq $record.selectedConfigSha256){
                    # The Host Helper keeps this file open until its own removal
                    # stops. It notices the stopped Core only between two files,
                    # and one large file can take minutes on a slow disk.
                    Write-GatewayMaintenanceConfig $config $parsed.kept $record.selectedConfigSha256 $readers $WithdrawalRetryMilliseconds
                }
            }catch{
                throw [AggregateException]::new(('GW_MAINTENANCE_REQUEST_NOT_WITHDRAWN: '+$removalFailure.Message),[Exception[]]@($removalFailure,$_.Exception))
            }
        }elseif($startCoreAgain){
            # Nothing was removed yet.
            try{$Lease.ReleaseForActivation();Resume-HyperWatchCoreAfterLifecycle -Before $restoreBefore -InstallPath $install}
            catch{throw [AggregateException]::new(('GW_MAINTENANCE_CORE_NOT_RESTARTED: '+$removalFailure.Message),[Exception[]]@($removalFailure,$_.Exception))}
        }
        throw
    }finally{
        # A rejected reacquisition can report abandoned ownership. Preserve
        # that terminal result without a second attempt or a service change.
        if($uninstallHelperStartAttempted -and -not ($runtimeReleased -and $runtimeReacquireAttempted)){
            try{Restore-GatewayUninstallHelper $Lease $core $helper $install $runtimeReleased}
            catch{
                if($null -ne $removalFailure){
                    throw [AggregateException]::new('GW_MAINTENANCE_UNINSTALL_HELPER_RESTORE_FAILED',[Exception[]]@($removalFailure,$_.Exception))
                }
                throw
            }
        }
    }
}
Export-ModuleMember -Function Get-HyperWatchPackagedGatewaySelection,Get-HyperWatchGatewaySelectionView,Get-HyperWatchVerifiedGatewaySetupPlan,Assert-HyperWatchGatewayDiskReserve,Publish-HyperWatchGatewaySelection,Wait-HyperWatchGatewayActivation,Wait-HyperWatchGatewaySettled,Get-HyperWatchManagedMaintenanceSelection,Get-HyperWatchManagedMaintenanceRuntime,Get-HyperWatchStoppedManagedRepairEvidence,Get-HyperWatchInterruptedManagedRepairSelection,Test-HyperWatchLocalGatewaySelected,Test-HyperWatchFormerLocalGateway,Remove-HyperWatchStagedGatewayPackage,Invoke-HyperWatchGatewayRemoval
