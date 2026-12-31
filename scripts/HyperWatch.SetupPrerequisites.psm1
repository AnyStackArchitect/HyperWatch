# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Use pinned official Microsoft MSI identities for both offline and online paths.
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.IisPrerequisiteDownloads.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.MsiIdentity.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetup.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Publication.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function New-HyperWatchSetupCheck {
    param(
        [Parameter(Mandatory=$true)][string]$Id,
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)][ValidateSet('ready','setup-action','blocking','external-review')][string]$State,
        [Parameter(Mandatory=$true)][string]$Current,
        [Parameter(Mandatory=$true)][string]$Required,
        [string]$Remediation=''
    )
    [pscustomobject]@{
        id=$Id
        name=$Name
        state=$State
        current=$Current
        required=$Required
        remediation=$Remediation
    }
}

function Get-HyperWatchSetupFreshPathCheck {
    param([string]$Id,[string]$Name,[string]$Path)
    $required='An absent or empty directory for a fresh Install'
    try{
        if(Test-Path -LiteralPath $Path -ErrorAction Stop){
            $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                return New-HyperWatchSetupCheck $Id $Name blocking ('Not a plain directory: '+$Path) $required 'Choose an empty, non-redirected directory. Setup will not replace existing files or follow reparse points.'
            }
            if(@(Get-ChildItem -LiteralPath $Path -Force -ErrorAction Stop).Count -gt 0){
                return New-HyperWatchSetupCheck $Id $Name blocking ('Existing files: '+$Path) $required 'Preserve any retained HyperWatch data and choose an empty path, or use the supported ownership-aware Uninstall with Delete HyperWatch application data selected before a fresh Install. Existing data is not automatically reused.'
            }
        }
        $null=Get-HyperWatchFreshRootCustody $Path -Application:($Id -ceq 'fresh-install-path')
        return New-HyperWatchSetupCheck $Id $Name ready ('Ready for fresh Install: '+$Path) $required
    }catch{
        return New-HyperWatchSetupCheck $Id $Name blocking ('Cannot approve '+$Path+': '+$_.Exception.Message) $required 'Choose a new path under a trusted parent or an empty administrator-controlled directory. Application data requires access limited to SYSTEM and local Administrators.'
    }
}

function Assert-HyperWatchCleanInstallRoots {
    # Refuses before any change, so existing content is never owned or removed.
    param([Parameter(Mandatory=$true)][string[]]$Path)
    foreach($ownedRoot in $Path){
        if(Test-Path -LiteralPath $ownedRoot){
            $item=Get-Item -LiteralPath $ownedRoot -Force -ErrorAction Stop
            if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
               @(Get-ChildItem -LiteralPath $ownedRoot -Force -ErrorAction Stop).Count){
                $refusal=[InvalidOperationException]::new("CLEAN_INSTALL_REFUSED: Expected an absent or empty plain directory at $ownedRoot. Preserve existing content for ownership review.")
                $refusal.Data['HyperWatchCleanInstallRefused']=$true
                throw $refusal
            }
        }
    }
}

function Assert-HyperWatchCleanSetupState {
    # An Uninstall that keeps its data also keeps records here, without the
    # ownership ledger. A new Install must not take them over.
    param([Parameter(Mandatory=$true)][string]$SetupStateRoot)
    if(-not(Test-Path -LiteralPath $SetupStateRoot -PathType Container) -or (Test-Path -LiteralPath (Join-Path $SetupStateRoot 'setup-state.json') -PathType Leaf)){return}
    $kept=@(Get-ChildItem -LiteralPath $SetupStateRoot -Force -ErrorAction Stop | Where-Object {$_.Name -notin @('logs','progress','setup.lock','certificates')})
    if(-not $kept.Count){return}
    $parent=Split-Path -Parent $SetupStateRoot
    $refusal=[InvalidOperationException]::new("CLEAN_INSTALL_REFUSED: $SetupStateRoot holds records of an earlier HyperWatch installation. Move the HyperWatch folder and every HyperWatch-* folder from $parent to one protected folder, then start Install again. They hold the earlier data, credentials and backups.")
    $refusal.Data['HyperWatchCleanInstallRefused']=$true
    throw $refusal
}

function Get-HyperWatchRefusedServerRoles {
    Import-Module ServerManager -ErrorAction Stop
    @(Get-WindowsFeature -Name Hyper-V,Failover-Clustering,AD-Domain-Services -ErrorAction Stop | Where-Object Installed | Select-Object -ExpandProperty Name)
}

function Assert-HyperWatchDedicatedServer {
    # Refuses before any change. Uninstall never asks, so HyperWatch can leave such a server.
    $roles=@(Get-HyperWatchRefusedServerRoles)
    if(-not $roles.Count){return}
    $refusal=[InvalidOperationException]::new('HyperWatch requires a dedicated management server and is not supported on a domain controller. Server roles found: '+($roles -join ', ')+'. Nothing was changed.')
    $refusal.Data['HyperWatchRefusedServerRoles']=$roles -join ', '
    throw $refusal
}

function Get-HyperWatchSetupRequiredWindowsFeatures {
    param([Parameter(Mandatory=$true)][ValidateSet('Standalone','Cluster','Both')][string]$MonitoringProfile)
    $features=@(
        'Web-Server',
        'Web-Static-Content',
        'Web-Default-Doc',
        'Web-Http-Errors',
        'Web-Windows-Auth',
        'Web-WebSockets',
        'Web-Mgmt-Tools',
        'Web-Scripting-Tools',
        'Web-Net-Ext45',
        'Web-Asp-Net45',
        'Web-ISAPI-Ext',
        'Web-ISAPI-Filter'
    )
    if($MonitoringProfile -in @('Cluster','Both')){
        $features+=@('Hyper-V-PowerShell','RSAT-Clustering','RSAT-Clustering-PowerShell')
    }
    return @($features | Select-Object -Unique)
}

function Get-HyperWatchSetupMonitoringCapabilities {
    param([Parameter(Mandatory=$true)][ValidateSet('Standalone','Cluster','Both')][string]$MonitoringProfile)
    if($MonitoringProfile -eq 'Standalone'){return @('standalone')}
    if($MonitoringProfile -eq 'Cluster'){return @('cluster')}
    return @('cluster','standalone')
}

function Get-HyperWatchSetupRequiredCommands {
    param([Parameter(Mandatory=$true)][ValidateSet('Standalone','Cluster','Both')][string]$MonitoringProfile)
    if($MonitoringProfile -notin @('Cluster','Both')){return @()}
    return @(
        'Get-VM','Get-VHD','Get-VMMemory','Get-CimInstance','Get-Counter',
        'Get-Cluster','Get-ClusterNode','Get-ClusterSharedVolume','Get-ClusterQuorum',
        'Get-CauClusterRole','Get-CauReport'
    )
}

# HW-13: WSL 2 needs a running Windows hypervisor. In a Hyper-V guest without
# exposed virtualization extensions the hypervisor fails to launch at boot,
# and a managed gateway import then leaves a native reconciliation hold that
# Repair and Uninstall refuse. Read the current boot's hypervisor launch
# result; only a recorded launch failure blocks, missing evidence is unknown.
function Get-HyperWatchHypervisorLaunchState {
    try{
        # LastBootUpTime is derived from the current clock minus uptime, so it moves
        # when a resumed VM resynchronizes its clock. The boot's own start event
        # was written with the same clock as the hypervisor events (HW-13).
        $started=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-General';Id=12} -MaxEvents 1 -ErrorAction SilentlyContinue)
        $boot=if($started.Count){$started[0].TimeCreated}else{(Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).LastBootUpTime}
        $events=@(Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Hyper-V-Hypervisor';StartTime=$boot.AddMinutes(-2)} -MaxEvents 64 -ErrorAction SilentlyContinue)
    }catch{return 'unknown'}
    if(@($events | Where-Object Id -eq 1).Count){return 'started'}
    if(@($events | Where-Object {$_.Id -in 41,42 -or $_.Level -in 1,2}).Count){return 'failed'}
    return 'unknown'
}
function Test-HyperWatchSetupPendingReboot {
    $keys=@(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    )
    foreach($key in $keys){
        if(Test-Path -LiteralPath $key){return $true}
    }
    try{
        $session=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction Stop
        if($null -ne $session.PendingFileRenameOperations -and @($session.PendingFileRenameOperations).Count -gt 0){return $true}
    }catch{}
    return $false
}

function Test-HyperWatchSetupPathWithin {
    param([Parameter(Mandatory=$true)][string]$Candidate,[Parameter(Mandatory=$true)][string]$Parent)
    $candidatePath=[IO.Path]::GetFullPath($Candidate).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    $parentPath=[IO.Path]::GetFullPath($Parent).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    return $candidatePath.Equals($parentPath,[StringComparison]::OrdinalIgnoreCase) -or
        $candidatePath.StartsWith($parentPath+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
}

function Test-HyperWatchSetupPathReparse {
    param([Parameter(Mandatory=$true)][string]$Path)
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    $current=$full
    while($current -and -not $current.Equals($root,[StringComparison]::OrdinalIgnoreCase)){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){return $true}
        }
        $parent=Split-Path -Parent $current
        if(-not $parent -or $parent.Equals($current,[StringComparison]::OrdinalIgnoreCase)){break}
        $current=$parent
    }
    return $false
}

function Get-HyperWatchSetupDriveFreeBytes {
    param([Parameter(Mandatory=$true)][string]$Path)
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    if(-not $root){return $null}
    try{
        $drive=New-Object IO.DriveInfo($root)
        return [int64]$drive.AvailableFreeSpace
    }catch{return $null}
}

function Format-HyperWatchSetupSize([int64]$Bytes,[string]$Round='Floor'){
    # The need is rounded up and the rest down, so it never looks like enough.
    ([Math]::$Round([decimal]$Bytes/1GB*10)/10).ToString('0.0',[Globalization.CultureInfo]::InvariantCulture)+' GB'
}

function Get-HyperWatchSetupDiskCheck {
    param(
        [Parameter(Mandatory=$true)][object[]]$Targets,
        [Parameter(Mandatory=$true)][int64]$RequiredBytes,
        [string]$GatewayPath='',
        [int64]$GatewayBytes=0,
        # Setup may keep the gateway that is there and then needs no room for it.
        [switch]$GatewayExists
    )
    $gatewayRoot=''
    if($GatewayBytes -gt 0){
        $gatewayRoot=[IO.Path]::GetPathRoot([IO.Path]::GetFullPath($GatewayPath)).TrimEnd('\').ToUpperInvariant()
        $Targets=@($Targets)+[pscustomobject]@{Name='local gateway';Path=$GatewayPath}
    }
    $volumes=@{}
    foreach($target in $Targets){
        try{$root=[IO.Path]::GetPathRoot([IO.Path]::GetFullPath([string]$target.Path))}
        catch{$root=''}
        if(-not $root){continue}
        $key=$root.TrimEnd('\').ToUpperInvariant()
        if(-not $volumes.ContainsKey($key)){
            $volumes[$key]=[pscustomobject]@{Key=$key;Root=$root;Labels=New-Object 'System.Collections.Generic.List[string]'}
        }
        if(-not $volumes[$key].Labels.Contains([string]$target.Name)){$volumes[$key].Labels.Add([string]$target.Name)}
    }
    $state='ready';$gatewayShort=$false
    $current=New-Object 'System.Collections.Generic.List[string]'
    foreach($entry in @($volumes.Values | Sort-Object Root)){
        $free=Get-HyperWatchSetupDriveFreeBytes -Path $entry.Root
        $label=$entry.Root+' ['+($entry.Labels -join ', ')+']: '
        if($null -eq $free){
            if($state -cne 'blocking'){$state='external-review'}
            $current.Add($label+'free space unavailable');continue
        }
        $current.Add($label+(Format-HyperWatchSetupSize $free)+' free')
        if($free -lt $RequiredBytes){$state='blocking'}
        if($entry.Key -ceq $gatewayRoot -and $free -lt $GatewayBytes){
            $gatewayShort=$true
            if(-not $GatewayExists){$state='blocking'}elseif($state -cne 'blocking'){$state='external-review'}
        }
    }
    $required='At least '+(Format-HyperWatchSetupSize $RequiredBytes 'Ceiling')+' free on every volume used by Setup'
    if($gatewayRoot){$required+=', and '+(Format-HyperWatchSetupSize $GatewayBytes 'Ceiling')+' on '+$gatewayRoot+' for the local gateway'}
    $remediation=if($gatewayShort -and $GatewayExists){
        'Make room on '+$gatewayRoot+' first. Setup needs this space when it has to build the local gateway again.'
    }elseif($gatewayShort){
        'Make room on '+$gatewayRoot+' for the local gateway, or choose no local gateway.'
    }elseif($state -ceq 'blocking'){
        'Free disk space on every volume HyperWatch Setup will write before continuing.'
    }elseif($state -ceq 'external-review'){
        'Confirm adequate free space on every listed volume before installation.'
    }else{''}
    New-HyperWatchSetupCheck 'disk-space' 'Managed-volume disk space' $state ($current -join '; ') $required $remediation
}

function Get-HyperWatchSetupDirectoryBytes {
    param([Parameter(Mandatory=$true)][string]$Path)
    if(-not(Test-Path -LiteralPath $Path -PathType Container)){return [int64]0}
    $total=[int64]0
    foreach($file in @(Get-ChildItem -LiteralPath $Path -File -Recurse -Force -ErrorAction Stop)){
        $total += [int64]$file.Length
    }
    return $total
}

function Read-HyperWatchDerLength([byte[]]$Bytes,[ref]$Offset){
    if($Offset.Value -ge $Bytes.Length){throw 'Certificate SAN DER length is truncated.'}
    $first=[int]$Bytes[$Offset.Value];$Offset.Value++
    if(($first -band 0x80) -eq 0){return $first}
    $count=$first -band 0x7F
    if($count -lt 1 -or $count -gt 4 -or $Offset.Value+$count -gt $Bytes.Length){throw 'Certificate SAN DER length is invalid.'}
    $length=0
    for($i=0;$i -lt $count;$i++){$length=($length -shl 8) -bor [int]$Bytes[$Offset.Value];$Offset.Value++}
    return $length
}

function Get-HyperWatchCertificateDnsNames($Certificate){
    $extension=@($Certificate.Extensions | Where-Object {[string]$_.Oid.Value -eq '2.5.29.17'} | Select-Object -First 1)
    if(-not $extension){return [pscustomobject]@{sanPresent=$false;dnsNames=@()}}
    $bytes=[byte[]]$extension[0].RawData
    if(-not $bytes.Length){throw 'Certificate Subject Alternative Name extension is empty.'}
    $offset=0
    if([int]$bytes[$offset] -ne 0x30){throw 'Certificate Subject Alternative Name extension is not a DER sequence.'}
    $offset++
    $outerLength=Read-HyperWatchDerLength $bytes ([ref]$offset)
    $end=$offset+$outerLength
    if($end -ne $bytes.Length){throw 'Certificate Subject Alternative Name DER sequence length is invalid.'}
    $names=New-Object 'System.Collections.Generic.List[string]'
    while($offset -lt $end){
        $tag=[int]$bytes[$offset];$offset++
        $length=Read-HyperWatchDerLength $bytes ([ref]$offset)
        if($length -lt 0 -or $offset+$length -gt $end){throw 'Certificate Subject Alternative Name entry is truncated.'}
        if($tag -eq 0x82 -and $length -gt 0){
            $name=[Text.Encoding]::ASCII.GetString($bytes,$offset,$length).Trim()
            if($name){$names.Add($name)}
        }
        $offset+=$length
    }
    return [pscustomobject]@{sanPresent=$true;dnsNames=@($names | Select-Object -Unique)}
}

function Test-HyperWatchSetupCertificateHostname {
    param([Parameter(Mandatory=$true)]$Certificate,[Parameter(Mandatory=$true)][string]$HostName)
    $hostValue=$HostName.Trim().ToLowerInvariant()
    $san=Get-HyperWatchCertificateDnsNames $Certificate
    $names=New-Object 'System.Collections.Generic.List[string]'
    if($san.sanPresent){
        foreach($dns in @($san.dnsNames)){if($dns){$names.Add([string]$dns)}}
    }else{
        $subject=[string]$Certificate.Subject
        foreach($match in [regex]::Matches($subject,'(?:^|,\s*)CN=([^,]+)')){
            $candidate=[string]$match.Groups[1].Value
            if($candidate){$names.Add($candidate)}
        }
    }
    foreach($raw in @($names | Select-Object -Unique)){
        $name=$raw.Trim().ToLowerInvariant()
        if($name -eq $hostValue){return $true}
        if($name.StartsWith('*.')){
            $suffix=$name.Substring(1)
            if($hostValue.EndsWith($suffix,[StringComparison]::OrdinalIgnoreCase)){
                $left=$hostValue.Substring(0,$hostValue.Length-$suffix.Length)
                if($left -and $left.IndexOf('.') -lt 0){return $true}
            }
        }
    }
    return $false
}

function Get-HyperWatchSetupIisBindingThumbprint($Binding){
    $raw=$Binding.certificateHash
    if($null -eq $raw){return ''}
    if($raw -is [byte[]]){return ([BitConverter]::ToString($raw)).Replace('-','').ToUpperInvariant()}
    return ([string]$raw).Replace(' ','').Replace('-','').ToUpperInvariant()
}

function Get-HyperWatchPrerequisiteResumePlan($State){
    $p=$State.prerequisites
    if($State.pendingAction -ceq 'Repair'){
        throw 'Repair requires preinstalled prerequisites. An earlier Repair restart cannot be resumed safely. Preserve this installation and its protected records. Recover the management VM from a verified pre-maintenance host backup, or restore a verified application backup on a separately prepared clean host. See the Windows deployment guide.'
    }
    if($State.pendingAction -cnotin @('Install','Modify') -or
       [string]$State.pendingRunId -cnotmatch '^[0-9a-fA-F]{32}\z' -or
       $p.rebootRequired -isnot [bool] -or -not $p.rebootRequired -or
       $p.restartGatewayMode -cnotin @('CoreOnly','Preserve','External','LocalManagedWsl') -or
       $p.restartMonitoringProfile -cnotin @('Cluster','Standalone','Both')){
        throw 'The prerequisite checkpoint does not identify a supported pending plan.'
    }
    $endpoint=[string]$p.restartExternalGatewayUrl
    if($p.restartGatewayMode -ceq 'External'){
        if((ConvertTo-HyperWatchExternalGatewayUrl $endpoint) -cne $endpoint){throw 'The recorded external gateway endpoint is invalid.'}
    }elseif($endpoint){throw 'The checkpoint contains an unexpected external endpoint.'}
    $fields=@('restartIisSitePath','restartHttpsThumbprint','restartBootstrapAdministrator')
    $present=@($fields | Where-Object {$p.PSObject.Properties[$_]})
    if($present.Count -ne $fields.Count){
        throw 'The checkpoint lacks the original reviewed choices. Preserve the ownership ledger and installation and follow the recovery procedure in the Windows deployment guide.'
    }
    foreach($field in $fields){
        if($p.$field -isnot [string]){throw 'The recorded prerequisite plan is incomplete.'}
    }
    $profile=$p.restartMonitoringProfile
    $site=$p.restartIisSitePath
    $thumb=$p.restartHttpsThumbprint
    $bootstrap=$p.restartBootstrapAdministrator
    $fixture=$env:HYPERWATCH_INSTALL_TEST_MODE -ceq 'true' -and $env:NODE_ENV -ceq 'test'
    if(((-not $thumb -or ($State.pendingAction -ceq 'Install' -and -not $bootstrap)) -and -not $fixture) -or
       ($bootstrap -and $bootstrap -cnotmatch '^S-1-[0-9]+(?:-[0-9]+)+\z') -or
       -not $site -or -not [IO.Path]::IsPathRooted($site) -or [IO.Path]::GetFullPath($site) -cne $site -or
       ($thumb -and $thumb -cnotmatch '^[0-9A-F]{40}\z') -or
       ($State.pendingAction -cne 'Install' -and $bootstrap)){
        throw 'The recorded prerequisite plan contains an invalid IIS or initial administrator selection.'
    }
    [pscustomobject]@{gatewayMode=[string]$p.restartGatewayMode;monitoringProfile=[string]$profile;externalGatewayUrl=$endpoint;
        iisSitePath=[string]$site;certificateThumbprint=[string]$thumb;bootstrapAdministrator=[string]$bootstrap}
}

function Get-HyperWatchSetupActionState {
    param(
        [Parameter(Mandatory=$true)][string]$SetupStateRoot,
        [Parameter(Mandatory=$true)][string]$InstallPath,
        [Parameter(Mandatory=$true)][string]$ExpectedVersion
    )
    $statePath=Join-Path ([IO.Path]::GetFullPath($SetupStateRoot)) 'setup-state.json'
    $serviceNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
    $presentServices=@($serviceNames | Where-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue})
    $hasState=Test-Path -LiteralPath $statePath -PathType Leaf

    if(-not $hasState){
        $candidatePackage=Join-Path ([IO.Path]::GetFullPath($InstallPath)) 'package.json'
        $hasCandidatePackage=Test-Path -LiteralPath $candidatePackage -PathType Leaf
        if(-not $hasCandidatePackage -and $presentServices.Count -eq 0){
            return [pscustomobject]@{
                state='clean'
                validActions=@('Install')
                pendingAction=''
                installedVersion=''
                installPath=''
                dataPath=''
                message='No managed HyperWatch installation was detected.'
            }
        }
        return [pscustomobject]@{
            state='blocked'
            validActions=@()
            pendingAction=''
            installedVersion=''
            installPath=''
            dataPath=''
            message='HyperWatch installation artifacts exist without the Setup ownership ledger. Recovery is required before Setup can continue.'
        }
    }

    try{
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
        Assert-HyperWatchStateObject $statePath
        $state=Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    }
    catch{
        return [pscustomobject]@{
            state='blocked'
            validActions=@()
            pendingAction=''
            installedVersion=''
            installPath=''
            dataPath=''
            message='The HyperWatch Setup ownership ledger is unreadable.'
        }
    }

    $recordedInstall=''
    $recordedData=''
    try{$recordedInstall=[IO.Path]::GetFullPath([string]$state.installPath)}catch{}
    try{$recordedData=[IO.Path]::GetFullPath([string]$state.dataPath)}catch{}
    if(-not $recordedInstall){
        return [pscustomobject]@{
            state='blocked'
            validActions=@()
            pendingAction=''
            installedVersion=''
            installPath=''
            dataPath=$recordedData
            message='The HyperWatch Setup ownership ledger does not contain a valid install path.'
        }
    }
    if(-not $recordedData){
        return [pscustomobject]@{
            state='blocked'
            validActions=@()
            pendingAction=''
            installedVersion=''
            installPath=$recordedInstall
            dataPath=''
            message='The HyperWatch Setup ownership ledger does not contain a valid data path.'
        }
    }
    $recordedProfile=[string]$state.monitoringProfile
    if($recordedProfile -notin @('Cluster','Standalone','Both')){
        return [pscustomobject]@{
            state='blocked'
            validActions=@()
            pendingAction=''
            installedVersion=''
            installPath=$recordedInstall
            dataPath=$recordedData
            message='The HyperWatch Setup ownership ledger does not contain a valid monitoring profile.'
        }
    }

    $installPackage=Join-Path $recordedInstall 'package.json'
    $hasPackage=Test-Path -LiteralPath $installPackage -PathType Leaf
    $installedVersion=''
    if($hasPackage){
        try{$installedVersion=[string]((Get-Content -LiteralPath $installPackage -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop).version)}catch{}
    }
    if(-not $installedVersion){$installedVersion=[string]$state.packageVersion}
    if(-not $installedVersion){
        return [pscustomobject]@{
            state='blocked'
            validActions=@()
            pendingAction=''
            installedVersion=''
            message='The installed HyperWatch version cannot be proven.'
        }
    }
    if($installedVersion -ne $ExpectedVersion){
        return [pscustomobject]@{
            state='blocked'
            validActions=@()
            pendingAction=''
            installedVersion=$installedVersion
            installPath=$recordedInstall
            dataPath=$recordedData
            message=("HyperWatch Setup {0} cannot modify or repair installed version {1}. Use the documented clean-install or future supported upgrade path." -f $ExpectedVersion,$installedVersion)
        }
    }

    if($state.PSObject.Properties['uninstall'] -and $state.uninstall){
        # Uninstall writes this before it removes anything. HyperWatch cannot run
        # any more, and only another Uninstall accepts what is already missing.
        return [pscustomobject]@{
            state='unfinished-uninstall'
            validActions=@('Uninstall')
            pendingAction=''
            installedVersion=$installedVersion
            installPath=$recordedInstall
            dataPath=$recordedData
            message='An earlier Uninstall stopped before it finished. Choose Uninstall to finish it, and select again what else to remove.'
        }
    }

    $pending=[string]$state.pendingAction
    if($pending){
        try{
            if($pending -cin @('Modify','Repair') -and (-not $hasPackage -or $presentServices.Count -ne $serviceNames.Count)){
                throw 'The installed prerequisite checkpoint requires the owned package and all three services.'
            }
            $plan=Get-HyperWatchPrerequisiteResumePlan $state
        }catch{
            return [pscustomobject]@{state='blocked';validActions=@();pendingAction=$pending;installedVersion=$installedVersion;
                message=('Cannot resume the recorded prerequisite action. '+$_.Exception.Message)}
        }
        return [pscustomobject]@{
            state='resume'
            validActions=@('Resume')
            resumePlan=$plan
            pendingAction=$pending
            installedVersion=$installedVersion
            installPath=$recordedInstall
            dataPath=$recordedData
            message=("Resume the pending {0} action after prerequisites are rechecked." -f $pending)
        }
    }

    if(-not $hasPackage -and $presentServices.Count -eq 0){
        try{
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupCleanup.psm1') -ErrorAction Stop
            $leftovers=Get-HyperWatchFailedInstallCleanupState $SetupStateRoot $recordedInstall $ExpectedVersion
            return [pscustomobject]@{
                state='failed-install'
                validActions=@('Uninstall')
                pendingAction=''
                installedVersion=$installedVersion
                installPath=$recordedInstall
                dataPath=$leftovers.dataPath
                message='A prior Install stopped before creating application files or services. Choose Clean up failed install to clear the verified Setup leftovers.'
            }
        }catch{
            # Unreadable or unproven ownership still requires separate recovery.
        }
        try{
            $leftovers=Get-HyperWatchRetainedFailedInstallState $SetupStateRoot $recordedInstall $ExpectedVersion
            return [pscustomobject]@{
                state='failed-install'
                validActions=@('Uninstall')
                pendingAction=''
                installedVersion=$installedVersion
                installPath=$recordedInstall
                dataPath=$leftovers.dataPath
                retainedData=$true
                message='A prior Install was rolled back after its services started. Choose Clean up failed install to move the retained data into protected uninstall evidence and clear the verified Setup leftovers.'
            }
        }catch{
            # Unproven ownership still requires separate recovery.
        }
    }
    if(-not $hasPackage -or $presentServices.Count -ne $serviceNames.Count){
        return [pscustomobject]@{
            state='blocked'
            validActions=@()
            pendingAction=''
            installedVersion=$installedVersion
            installPath=$recordedInstall
            dataPath=$recordedData
            message='Partial installation. Setup cannot verify all three services and ownership. Keep the logs and data. See Troubleshooting before recovery.'
        }
    }

    return [pscustomobject]@{
        state='installed'
        validActions=@('Modify','Repair','Uninstall')
        pendingAction=''
        installedVersion=$installedVersion
        installPath=$recordedInstall
        dataPath=$recordedData
        message='A recognized same-version HyperWatch installation was detected.'
    }
}

function Get-HyperWatchSetupBootRecord {
    # The kernel writes this record once for a boot. WMI LastBootUpTime can
    # vary between queries without a reboot.
    try{
        $record=Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Microsoft-Windows-Kernel-General';Id=12} -MaxEvents 1 -ErrorAction Stop
    }catch{
        throw [InvalidOperationException]::new('PREREQUISITE_RESUME_BOOT_UNPROVEN',$_.Exception)
    }
    if($null -eq $record){throw 'PREREQUISITE_RESUME_BOOT_UNPROVEN'}
    try{
        if($null -eq $record.TimeCreated -or $record.RecordId -lt 1){throw 'PREREQUISITE_RESUME_BOOT_UNPROVEN'}
        return [pscustomobject]@{Utc=$record.TimeCreated.ToUniversalTime();RecordId=[long]$record.RecordId}
    }finally{$record.Dispose()}
}

function Assert-HyperWatchPrerequisiteResume {
    param($State,[string]$Action,[string]$PackageManifestSha256,[datetime]$BootUtc,[string]$GatewayMode,[string]$MonitoringProfile,[string]$ExternalGatewayUrl='',[long]$BootRecordId,
        [string]$IisSitePath,[string]$CertificateThumbprint,[string]$BootstrapAdministrator)
    $plan=Get-HyperWatchPrerequisiteResumePlan $State
    if($plan.gatewayMode -cne $GatewayMode -or $plan.monitoringProfile -cne $MonitoringProfile -or
       $plan.externalGatewayUrl -cne $ExternalGatewayUrl -or
       -not [string]::Equals($plan.iisSitePath,$IisSitePath,[StringComparison]::OrdinalIgnoreCase) -or
       $plan.certificateThumbprint -cne $CertificateThumbprint -or $plan.bootstrapAdministrator -cne $BootstrapAdministrator){
        throw 'PREREQUISITE_RESUME_CONTEXT_CHANGED: Use the gateway, monitoring profile, IIS path, certificate and initial administrator from the recorded plan.'
    }
    if([string]$State.pendingAction -cne $Action -or
       -not $State.prerequisites.PSObject.Properties['restartBootUtc'] -or
       -not $State.prerequisites.PSObject.Properties['restartPackageManifestSha256'] -or
       $PackageManifestSha256 -cnotmatch '^[0-9a-f]{64}$' -or
       [string]$State.prerequisites.restartPackageManifestSha256 -cne $PackageManifestSha256){
        throw 'PREREQUISITE_RESUME_CONTEXT_CHANGED: Use the original action and exact verified package.'
    }
    $recorded=[datetime]::MinValue
    [long]$recordedId=0
    if(-not $State.prerequisites.PSObject.Properties['restartBootRecordId'] -or
       -not [long]::TryParse([string]$State.prerequisites.restartBootRecordId,[Globalization.NumberStyles]::None,[Globalization.CultureInfo]::InvariantCulture,[ref]$recordedId) -or
       $recordedId -lt 1 -or $BootRecordId -lt 1 -or
       -not [datetime]::TryParseExact([string]$State.prerequisites.restartBootUtc,'o',[Globalization.CultureInfo]::InvariantCulture,[Globalization.DateTimeStyles]::RoundtripKind,[ref]$recorded) -or
       $recorded.Kind -ne [DateTimeKind]::Utc -or $BootUtc.Kind -ne [DateTimeKind]::Utc){throw 'PREREQUISITE_RESUME_BOOT_UNPROVEN'}
    if($BootRecordId -le $recordedId -or $BootUtc -le $recorded){throw 'REBOOT_REQUIRED: The recorded prerequisite restart has not occurred.'}
    if($State.prerequisites.PSObject.Properties['wslPlatform'] -and $null -ne $State.prerequisites.wslPlatform -and
       $State.prerequisites.wslPlatform.msiExitCode -eq 3010){
        # Only this exact-context, later-boot proof may satisfy the retained MSI
        # restart request. Merely observing installed files is insufficient.
        $State.prerequisites.wslPlatform|Add-Member -NotePropertyName msiRestartSatisfied -NotePropertyValue $true -Force
    }
    if($State.prerequisites.PSObject.Properties['wslPlatform'] -and $null -ne $State.prerequisites.wslPlatform -and
       $State.prerequisites.wslPlatform.PSObject.Properties['featureRestartRequired'] -and
       $State.prerequisites.wslPlatform.featureRestartRequired -eq $true){
        $State.prerequisites.wslPlatform|Add-Member -NotePropertyName featureRestartSatisfied -NotePropertyValue $true -Force
    }
}

function Get-HyperWatchSetupResumeCertificate {
    param([string]$SetupStateRoot,[string]$HostName)
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
    $statePath=Join-Path $SetupStateRoot 'setup-state.json'
    Assert-HyperWatchStateObject $statePath
    $state=Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
    $thumb=([string]$state.iis.localSelfSignedThumbprint).ToUpperInvariant()
    if($state.pendingAction -cne 'Install' -or $state.prerequisites.rebootRequired -ne $true -or
       $state.iis.allowUntrustedSelfSignedCertificate -ne $true -or $thumb -cnotmatch '^[0-9A-F]{40}$' -or
       [string]$state.iis.certificateThumbprint -cne $thumb -or
       -not [string]::Equals([string]$state.iis.hostName,$HostName,[StringComparison]::OrdinalIgnoreCase)){
        throw 'PREREQUISITE_RESUME_CERTIFICATE_UNPROVEN'
    }
    $receiptPath=Join-Path $SetupStateRoot ('certificates\'+$thumb+'.json')
    Assert-HyperWatchStateObject $receiptPath
    $receipt=Get-Content -LiteralPath $receiptPath -Raw -Encoding UTF8 -ErrorAction Stop|ConvertFrom-Json -ErrorAction Stop
    $cert=Get-Item -LiteralPath ('Cert:\LocalMachine\My\'+$thumb) -ErrorAction Stop
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$actual=[BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-','')}finally{$sha.Dispose()}
    if($receipt.createdBySetup -ne $true -or [string]$receipt.thumbprint -cne $thumb -or
       -not [string]::Equals([string]$receipt.hostname,$HostName,[StringComparison]::OrdinalIgnoreCase) -or
       [string]$receipt.rawSha256 -cne $actual -or -not $cert.HasPrivateKey){throw 'PREREQUISITE_RESUME_CERTIFICATE_UNPROVEN'}
    return $thumb
}

function Get-HyperWatchSetupCertificateCheck {
    param([string]$Action,[string]$HostName,[string]$CertificateThumbprint,
        [switch]$AllowUntrustedSelfSignedCertificate,$OwnedState=$null)
    $checks=New-Object 'System.Collections.Generic.List[object]'
        $normalizedThumb=([string]$CertificateThumbprint).Replace(' ','').ToUpperInvariant()
        if($normalizedThumb -notmatch '^[0-9A-F]{40}$'){
            $checks.Add((New-HyperWatchSetupCheck 'https-certificate' 'HTTPS certificate' blocking 'No valid certificate selected' 'LocalMachine/My certificate with private key and Server Authentication EKU matching the HTTPS hostname' 'Select an appropriate LocalMachine certificate.'))
        }else{
            try{
                $cert=Get-Item -LiteralPath ("Cert:\LocalMachine\My\"+$normalizedThumb) -ErrorAction Stop
                $now=[DateTime]::UtcNow
                $eku=@($cert.EnhancedKeyUsageList | ForEach-Object {[string]$_.ObjectId})
                $valid=$cert.HasPrivateKey -and $cert.NotBefore.ToUniversalTime() -le $now -and $cert.NotAfter.ToUniversalTime() -gt $now -and $eku -contains '1.3.6.1.5.5.7.3.1'
                $hostMatch=$false
                if($valid -and $HostName){$hostMatch=Test-HyperWatchSetupCertificateHostname -Certificate $cert -HostName $HostName}
                if(-not $valid){
                    $checks.Add((New-HyperWatchSetupCheck 'https-certificate' 'HTTPS certificate' blocking 'Certificate lacks required key/validity/EKU properties' 'Valid LocalMachine/My Server Authentication certificate with private key' 'Select a currently valid certificate with a private key and Server Authentication EKU.'))
                }elseif(-not $hostMatch){
                    $checks.Add((New-HyperWatchSetupCheck 'https-certificate' 'HTTPS certificate' blocking 'Certificate does not match the selected HTTPS hostname' ('Certificate valid for '+$HostName) 'Select a certificate whose DNS identity matches the HyperWatch HTTPS hostname.'))
                }elseif($Action -eq 'Install' -and $AllowUntrustedSelfSignedCertificate -and
                    -not $cert.Subject.Equals($cert.Issuer,[StringComparison]::OrdinalIgnoreCase)){
                    $checks.Add((New-HyperWatchSetupCheck 'https-certificate' 'HTTPS certificate' blocking 'Self-signed certificate mode is selected, but the certificate is not self-signed' 'Uncheck the self-signed option for a trusted CA-issued certificate' 'Use the CA-issued certificate without the self-signed option, or generate a new local certificate.'))
                }else{
                    $chain=New-Object Security.Cryptography.X509Certificates.X509Chain
                    try{
                        $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                        $chain.ChainPolicy.UrlRetrievalTimeout=[TimeSpan]::FromSeconds(2)
                        if($chain.Build($cert)){
                            $checks.Add((New-HyperWatchSetupCheck 'https-certificate' 'HTTPS certificate' ready ($cert.Subject+' / '+$cert.Thumbprint) 'Valid trusted certificate for the selected hostname'))
                        }else{
                            $approvedLocal=$false
                            if($Action -eq 'Install' -and $AllowUntrustedSelfSignedCertificate){
                                $approvedLocal=$true
                            }elseif($Action -in @('Modify','Repair')){
                                # A previously selected evaluation certificate may be retained,
                                # but the opt-in may not authorize a different certificate.
                                try{
                                    if($ownedState.iis.allowUntrustedSelfSignedCertificate -and
                                       ([string]$ownedState.iis.localSelfSignedThumbprint).Replace(' ','').Equals($normalizedThumb,[StringComparison]::OrdinalIgnoreCase)){
                                        $approvedLocal=$true
                                    }
                                }catch{}
                            }
                            $onlyUnknownIssuer=@($chain.ChainStatus).Count -gt 0 -and
                                @($chain.ChainStatus | Where-Object {
                                    $_.Status -notin @(
                                        [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::UntrustedRoot,
                                        [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::PartialChain
                                    )
                                }).Count -eq 0
                            if($approvedLocal -and $onlyUnknownIssuer -and
                               $cert.Subject.Equals($cert.Issuer,[StringComparison]::OrdinalIgnoreCase)){
                                $checks.Add((New-HyperWatchSetupCheck 'https-certificate' 'HTTPS certificate' external-review 'Local self-signed certificate is not chain-trusted' 'Valid private-key certificate matching the HTTPS hostname' 'Client browsers must explicitly trust this certificate. Use a certificate trusted by your organization for production deployment.'))
                            }else{
                                $checks.Add((New-HyperWatchSetupCheck 'https-certificate' 'HTTPS certificate' blocking 'Local certificate chain is not trusted/usable' 'Valid trusted certificate for the selected hostname' 'Repair the local certificate chain or explicitly select the local self-signed option for a valid self-signed certificate.'))
                            }
                        }
                    }finally{$chain.Dispose()}
                }
            }catch{
                $checks.Add((New-HyperWatchSetupCheck 'https-certificate' 'HTTPS certificate' blocking 'Selected certificate could not be opened' 'Valid LocalMachine/My certificate' $_.Exception.Message))
            }
        }

    return $checks[0]
}

function Get-HyperWatchSetupPrerequisiteAssessment {
    param(
        [Parameter(Mandatory=$true)][ValidateSet('Install','Modify','Repair','Uninstall')][string]$Action,
        [Parameter(Mandatory=$true)][ValidateSet('Standalone','Cluster','Both')][string]$MonitoringProfile,
        [string]$GatewayMode='Preserve',
        [string]$ExternalGatewayUrl='',
        [string]$SnapshotGatewayBundleSha256='',
        [Parameter(Mandatory=$true)][string]$SourcePath,
        [Parameter(Mandatory=$true)][string]$InstallPath,
        [Parameter(Mandatory=$true)][string]$DataPath,
        [Parameter(Mandatory=$true)][string]$SetupStateRoot,
        [Parameter(Mandatory=$true)][string]$SiteName,
        [Parameter(Mandatory=$true)][string]$HostName,
        [string]$CertificateThumbprint='',
        [switch]$AllowUntrustedSelfSignedCertificate,
        [Parameter(Mandatory=$true)][string]$IisAppPoolName,
        [Parameter(Mandatory=$true)][string]$IisSitePath,
        [Parameter(Mandatory=$true)][string]$ExpectedVersion
    )

    $checks=New-Object 'System.Collections.Generic.List[object]'
    $gatewayPlan=Get-HyperWatchGatewaySetupPlan -Action $Action -GatewayMode $GatewayMode -ExternalGatewayUrl $ExternalGatewayUrl
    if($GatewayMode -ceq 'LocalManagedWsl' -and $Action -cin @('Install','Modify')){
        try{
            $origin=New-HyperWatchPublicationOrigin -HostName $HostName
            if($SnapshotGatewayBundleSha256){
                Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewayPackage.psm1') -ErrorAction Stop
                $gatewayPlan=Get-HyperWatchSnapshotGatewaySetupPlan -Action $Action -PackageRoot $SourcePath -Origin $origin -ManifestSha256 $SnapshotGatewayBundleSha256
            }else{
                # Standalone script consumers lack the bootstrapper's trust pin.
                Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
                $selection=Get-HyperWatchPackagedGatewaySelection -PackageRoot $SourcePath -PublicOrigin $origin
                $gatewayPlan=Get-HyperWatchVerifiedGatewaySetupPlan -Receipt $selection -Action $Action
            }
        }catch{} # Preserve the source-owned blocked plan; never enable on error.
    }
    if(-not $gatewayPlan.installationAllowed){
        $checks.Add((New-HyperWatchSetupCheck 'gateway-admission' 'Optional browser RDP gateway' blocking $gatewayPlan.diagnostic.message 'Supported gateway setup' $gatewayPlan.diagnostic.nextAction))
    }else{
        $expectedGateway=if($GatewayMode -ceq 'LocalManagedWsl'){'Verified gateway package; native transaction and acceptance still required'}elseif($GatewayMode -ceq 'External'){'Selected endpoint retained; Admin pairing, saved gateway check and explicit Enable required'}else{'No gateway changes requested'}
        $checks.Add((New-HyperWatchSetupCheck 'gateway-admission' 'Optional browser RDP gateway' ready $gatewayPlan.diagnostic.message $expectedGateway $gatewayPlan.diagnostic.nextAction))
    }
    $ownedState=$null
    $ledgerPath=Join-Path $SetupStateRoot 'setup-state.json'
    if($Action -cin @('Modify','Repair') -and (Test-Path -LiteralPath $ledgerPath -PathType Leaf)){
        try{
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
            Assert-HyperWatchStateObject $ledgerPath
            $ownedState=Get-Content -LiteralPath $ledgerPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        }catch{
            $checks.Add((New-HyperWatchSetupCheck 'setup-ownership' 'Setup ownership ledger' blocking $_.Exception.Message 'Verified Setup ownership'))
        }
    }
    $preservesManaged=$GatewayMode -ceq 'Preserve' -and $null -ne $ownedState -and $ownedState.PSObject.Properties['gateway'] -and $ownedState.gateway.mode -ceq 'LocalManagedWsl'
    if(($GatewayMode -ceq 'LocalManagedWsl' -or $preservesManaged) -and $gatewayPlan.installationAllowed){
        # Guest feature state cannot attest the parent VM processor setting.
        if($Action -ne 'Uninstall' -and (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Virtual Machine\Guest\Parameters')){
            if((Get-HyperWatchHypervisorLaunchState) -ceq 'failed'){
                $checks.Add((New-HyperWatchSetupCheck 'wsl-hypervisor' 'WSL 2 virtualization' blocking 'Windows reported that its hypervisor failed to start at the last boot' 'Hypervisor running' 'Ask the Hyper-V administrator to expose virtualization extensions to this VM while it is shut down, start it, then rerun System Check. Or choose no local gateway.'))
            }
            $checks.Add((New-HyperWatchSetupCheck 'wsl-hyperv' 'WSL 2 in a Hyper-V VM' external-review 'Nested virtualization requires a host check' 'Virtualization extensions exposed to this VM' 'Ask the Hyper-V administrator to verify nested virtualization for this VM before installing the local gateway.'))
        }
        try{
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.WslPrerequisites.psm1') -Force -ErrorAction Stop
            $wsl=Get-HyperWatchWslPrerequisiteState -SourcePath $SourcePath
            if($wsl.otherProviderPresent){
                $checks.Add((New-HyperWatchSetupCheck 'wsl-platform' 'Local gateway Windows runtime' blocking 'A different WSL provider is present' 'Selected Microsoft WSL runtime' 'Setup will not replace or downgrade an existing WSL provider. Review Microsoft''s supported maintenance flow for the exact selected WSL 3.0.5 runtime, complete any required restart, then rerun System Check. Managed setup remains blocked until the selected runtime is installed.'))
            }elseif($wsl.featureState -notin @('Enabled','Disabled','EnablePending')){
                throw 'WSL_PLATFORM_STATE_UNSUPPORTED'
            }elseif($Action -ceq 'Repair' -and -not $wsl.ready){
                $checks.Add((New-HyperWatchSetupCheck 'wsl-platform' 'Local gateway Windows runtime' blocking ('WSL installed: '+$wsl.runtimeInstalled+', Virtual Machine Platform: '+$wsl.featureState) 'Selected WSL and enabled Virtual Machine Platform' 'Install the selected WSL runtime and enable Virtual Machine Platform through Windows administration. Complete any required reboot, then run Repair.'))
            }elseif(-not $wsl.runtimeInstalled){
                $checks.Add((New-HyperWatchSetupCheck 'wsl-runtime' 'Microsoft WSL 3.0.5 (x64)' $(if($Action -ceq 'Repair'){'blocking'}else{'setup-action'}) 'Selected Microsoft runtime is missing' 'Verified WSL release' 'Approve Microsoft acquisition or select your independently acquired MSI. Review the included WSL license and notices. Setup opens the Microsoft installer and continues after successful installation.'))
                if($wsl.featureState -cne 'Enabled'){
                    $checks.Add((New-HyperWatchSetupCheck 'wsl-platform' 'Virtual Machine Platform' setup-action $wsl.featureState 'Enabled' 'Setup enables the required Windows feature and resumes after any required restart.'))
                }
            }elseif($wsl.ready){
                $checks.Add((New-HyperWatchSetupCheck 'wsl-platform' 'Local gateway Windows runtime' ready 'Selected WSL runtime and Virtual Machine Platform are installed' 'WSL 2 prerequisites ready'))
            }elseif($wsl.featureState -in @('Enabled','Disabled','EnablePending')){
                $checks.Add((New-HyperWatchSetupCheck 'wsl-platform' 'Local gateway Windows runtime' setup-action 'WSL runtime or Virtual Machine Platform needs installation' 'WSL 2 prerequisites before gateway ownership' 'Review the Windows Virtual Machine Platform change. Setup requires any pending restart to complete before application or gateway activation.'))
            }else{throw 'WSL_PLATFORM_STATE_UNSUPPORTED'}
        }catch{
            $checks.Add((New-HyperWatchSetupCheck 'wsl-platform' 'Local gateway Windows runtime' blocking 'The selected WSL prerequisite state could not be verified' 'Known compatible Windows runtime' 'Check WSL prerequisite access and the exact managed package, then run System Check again.'))
        }
    }
    $source=[IO.Path]::GetFullPath($SourcePath)
    $install=[IO.Path]::GetFullPath($InstallPath)
    $data=[IO.Path]::GetFullPath($DataPath)
    $setupRoot=[IO.Path]::GetFullPath($SetupStateRoot)
    $sitePath=[IO.Path]::GetFullPath($IisSitePath)
    if($Action -eq 'Install'){
        $checks.Add((Get-HyperWatchSetupFreshPathCheck 'fresh-install-path' 'Fresh application directory' $install))
        $checks.Add((Get-HyperWatchSetupFreshPathCheck 'fresh-data-path' 'Fresh application data directory' $data))
        try{Assert-HyperWatchCleanSetupState $setupRoot}
        catch{$checks.Add((New-HyperWatchSetupCheck 'earlier-installation' 'Records of an earlier installation' blocking ('Found in '+$setupRoot) 'No records of an earlier HyperWatch installation' ([string]$_.Exception.Message -replace '^CLEAN_INSTALL_REFUSED: ','')))}
    }

    if([Environment]::Is64BitOperatingSystem -and [Environment]::Is64BitProcess){
        $checks.Add((New-HyperWatchSetupCheck 'platform-architecture' 'Windows architecture' ready '64-bit Windows / 64-bit Setup' '64-bit Windows Server and 64-bit Setup'))
    }else{
        $checks.Add((New-HyperWatchSetupCheck 'platform-architecture' 'Windows architecture' blocking 'Unsupported process or operating-system architecture' '64-bit Windows Server and 64-bit Setup' 'Run HyperWatch Setup on supported 64-bit Windows Server.'))
    }

    try{
        $os=Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $caption=[string]$os.Caption
        if($caption -match 'Windows Server 2025'){
            $checks.Add((New-HyperWatchSetupCheck 'platform-os' 'Windows Server version' ready $caption 'Windows Server 2025 x64'))
        }else{
            $checks.Add((New-HyperWatchSetupCheck 'platform-os' 'Windows Server version' blocking $caption 'Windows Server 2025 x64' 'Use the currently qualified Windows Server 2025 x64 management platform.'))
        }
    }catch{
        $checks.Add((New-HyperWatchSetupCheck 'platform-os' 'Windows Server version' blocking 'Unable to read Windows version' 'Windows Server 2025 x64' $_.Exception.Message))
    }

    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin=(New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if($isAdmin){
        $checks.Add((New-HyperWatchSetupCheck 'elevation' 'Administrator elevation' ready 'Elevated administrator token' 'Elevated administrator token'))
    }else{
        $checks.Add((New-HyperWatchSetupCheck 'elevation' 'Administrator elevation' blocking 'Not elevated' 'Elevated administrator token' 'Restart HyperWatch Setup using an elevated administrator token.'))
    }

    if(Test-HyperWatchSetupPendingReboot){
        $checks.Add((New-HyperWatchSetupCheck 'pending-reboot' 'Pending Windows restart' blocking 'Restart pending' 'No pending restart before mutation' 'Restart Windows, then run System Check again.'))
    }else{
        $checks.Add((New-HyperWatchSetupCheck 'pending-reboot' 'Pending Windows restart' ready 'No pending restart detected' 'No pending restart before mutation'))
    }

    $manifest=Join-Path $source 'PACKAGE-MANIFEST.json'
    $packageJson=Join-Path $source 'package.json'
    if((Test-Path -LiteralPath $manifest -PathType Leaf) -and (Test-Path -LiteralPath $packageJson -PathType Leaf)){
        try{
            $package=Get-Content -LiteralPath $packageJson -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            if([string]$package.version -eq $ExpectedVersion){
                $checks.Add((New-HyperWatchSetupCheck 'package-identity' 'Package identity' ready ("HyperWatch "+[string]$package.version) ("HyperWatch "+$ExpectedVersion)))
            }else{
                $checks.Add((New-HyperWatchSetupCheck 'package-identity' 'Package identity' blocking ([string]$package.version) $ExpectedVersion 'Use the exact HyperWatch release package selected for this Setup run.'))
            }
        }catch{
            $checks.Add((New-HyperWatchSetupCheck 'package-identity' 'Package identity' blocking 'Unreadable package metadata' $ExpectedVersion $_.Exception.Message))
        }
    }else{
        $checks.Add((New-HyperWatchSetupCheck 'package-identity' 'Package identity' blocking 'Validated package manifest is missing' 'PACKAGE-MANIFEST.json and package.json present' 'Use the complete verified HyperWatch release package.'))
    }

    try{
        Import-Module ServerManager -ErrorAction Stop
        $forbidden=@(Get-HyperWatchRefusedServerRoles)
        if($forbidden.Count){
            $checks.Add((New-HyperWatchSetupCheck 'dedicated-host' 'Dedicated management VM' blocking ($forbidden -join ', ') 'Hyper-V, Failover-Clustering and AD-Domain-Services server roles absent locally' 'Use a dedicated management VM without these server roles. A domain controller is not supported.'))
        }else{
            $checks.Add((New-HyperWatchSetupCheck 'dedicated-host' 'Dedicated management VM' ready 'Hyper-V, Failover-Clustering and AD-Domain-Services server roles are absent' 'Dedicated management VM'))
        }

        foreach($featureName in @(Get-HyperWatchSetupRequiredWindowsFeatures -MonitoringProfile $MonitoringProfile)){
            $feature=Get-WindowsFeature -Name $featureName -ErrorAction Stop
            if($feature -and $feature.Installed){
                $checks.Add((New-HyperWatchSetupCheck ("feature-"+$featureName) ("Windows feature "+$featureName) ready 'Installed' 'Installed'))
            }elseif($Action -in @('Install','Modify')){
                $checks.Add((New-HyperWatchSetupCheck ("feature-"+$featureName) ("Windows feature "+$featureName) setup-action 'Not installed' 'Installed' 'HyperWatch Setup will install this reviewed Windows management prerequisite.'))
            }else{
                $checks.Add((New-HyperWatchSetupCheck ("feature-"+$featureName) ("Windows feature "+$featureName) blocking 'Not installed' 'Installed' ($Action+' does not add missing Windows prerequisites.')))
            }
        }
    }catch{
        $checks.Add((New-HyperWatchSetupCheck 'windows-features' 'Windows feature inventory' blocking 'Unavailable' 'ServerManager feature inventory available' $_.Exception.Message))
    }

    if($Action -in @('Modify','Repair')){
        $ledgerPath=Join-Path $setupRoot 'setup-state.json'
        try{
            if(-not(Test-Path -LiteralPath $ledgerPath -PathType Leaf)){throw 'Setup ownership ledger is missing.'}
            if($null -eq $ownedState){throw 'Setup ownership could not be verified.'}
            $currentProfile=[string]$ownedState.monitoringProfile
            if($currentProfile -notin @('Standalone','Cluster','Both')){throw 'Setup ownership ledger does not contain a valid monitoring profile.'}
            $currentCapabilities=@(Get-HyperWatchSetupMonitoringCapabilities -MonitoringProfile $currentProfile)
            $requestedCapabilities=@(Get-HyperWatchSetupMonitoringCapabilities -MonitoringProfile $MonitoringProfile)
            $removed=@($currentCapabilities | Where-Object {$requestedCapabilities -notcontains $_})
            if($Action -eq 'Modify' -and $removed.Count){
                $checks.Add((New-HyperWatchSetupCheck 'monitoring-capability-plan' 'Monitoring capability change' blocking ('Requested profile would remove: '+($removed -join ', ')) 'Modify may preserve or add monitoring capabilities only' 'Choose the installed profile or an additive expansion to Both. Capability removal is not supported.'))
            }elseif($Action -eq 'Repair' -and $MonitoringProfile -ne $currentProfile){
                $checks.Add((New-HyperWatchSetupCheck 'monitoring-capability-plan' 'Monitoring capability change' blocking ('Repair requested '+$MonitoringProfile+' but the installed profile is '+$currentProfile) ('Repair preserves '+$currentProfile) 'Use Repair without changing monitoring capabilities, or use Modify for an additive expansion.'))
            }else{
                $checks.Add((New-HyperWatchSetupCheck 'monitoring-capability-plan' 'Monitoring capability change' ready ($currentProfile+' -> '+$MonitoringProfile) 'Existing capabilities are preserved'))
            }
        }catch{
            $checks.Add((New-HyperWatchSetupCheck 'monitoring-capability-plan' 'Monitoring capability change' blocking $_.Exception.Message 'Installed monitoring capability state is readable and preserved' 'Repair the Setup ownership state before continuing.'))
        }
    }

    if($MonitoringProfile -in @('Cluster','Both')){
        $missing=@(Get-HyperWatchSetupRequiredCommands -MonitoringProfile $MonitoringProfile | Where-Object {-not(Get-Command $_ -ErrorAction SilentlyContinue)})
        if($missing.Count){
            $featureActions=@($checks | Where-Object {$_.id -like 'feature-*' -and $_.state -eq 'setup-action'})
            if($featureActions.Count){
                $checks.Add((New-HyperWatchSetupCheck 'cluster-command-surface' 'Cluster management command surface' setup-action ('Missing until reviewed features are installed: '+($missing -join ', ')) 'Required Hyper-V/Cluster/CAU cmdlets available' 'Setup will recheck command availability after prerequisite installation.'))
            }else{
                $checks.Add((New-HyperWatchSetupCheck 'cluster-command-surface' 'Cluster management command surface' blocking ($missing -join ', ') 'Required Hyper-V/Cluster/CAU cmdlets available' 'Repair the Windows management tooling before continuing.'))
            }
        }else{
            $checks.Add((New-HyperWatchSetupCheck 'cluster-command-surface' 'Cluster management command surface' ready 'Required cmdlets available' 'Required Hyper-V/Cluster/CAU cmdlets available'))
        }
    }else{
        $checks.Add((New-HyperWatchSetupCheck 'standalone-no-local-hyperv' 'Standalone local Hyper-V tooling' ready 'Not required by Standalone-only profile' 'No local Hyper-V management tooling required'))
    }

    foreach($pathCheck in @(
        [pscustomobject]@{Id='install-path';Name='Install path';Path=$install},
        [pscustomobject]@{Id='data-path';Name='Data path';Path=$data},
        [pscustomobject]@{Id='setup-state-path';Name='Setup state path';Path=$setupRoot},
        [pscustomobject]@{Id='iis-site-path';Name='IIS site path';Path=$sitePath}
    )){
        $root=[IO.Path]::GetPathRoot($pathCheck.Path)
        $windows=[IO.Path]::GetFullPath([Environment]::GetFolderPath('Windows'))
        $unsafe=$pathCheck.Path.TrimEnd('\','/').Equals($root.TrimEnd('\','/'),[StringComparison]::OrdinalIgnoreCase) -or
            (Test-HyperWatchSetupPathWithin -Candidate $pathCheck.Path -Parent $windows) -or
            (Test-HyperWatchSetupPathReparse -Path $pathCheck.Path)
        # PowerShell reads these characters in a path as part of a search pattern.
        if($pathCheck.Path -match '[\[\]`]'){
            $checks.Add((New-HyperWatchSetupCheck $pathCheck.Id $pathCheck.Name blocking $pathCheck.Path 'Path without square brackets or backticks' 'Choose a folder whose path has no square brackets and no backtick.'))
        }elseif($unsafe){
            $checks.Add((New-HyperWatchSetupCheck $pathCheck.Id $pathCheck.Name blocking $pathCheck.Path 'Dedicated non-redirected HyperWatch path outside Windows' 'Choose a dedicated path that is not a drive root, Windows directory, junction, or reparse path.'))
        }else{
            $checks.Add((New-HyperWatchSetupCheck $pathCheck.Id $pathCheck.Name ready $pathCheck.Path 'Dedicated non-redirected HyperWatch path outside Windows'))
        }
    }

    $overlap=(Test-HyperWatchSetupPathWithin -Candidate $install -Parent $data) -or
        (Test-HyperWatchSetupPathWithin -Candidate $data -Parent $install) -or
        (Test-HyperWatchSetupPathWithin -Candidate $setupRoot -Parent $install) -or
        (Test-HyperWatchSetupPathWithin -Candidate $install -Parent $setupRoot) -or
        (Test-HyperWatchSetupPathWithin -Candidate $setupRoot -Parent $data) -or
        (Test-HyperWatchSetupPathWithin -Candidate $data -Parent $setupRoot) -or
        (Test-HyperWatchSetupPathWithin -Candidate $sitePath -Parent $install) -or
        (Test-HyperWatchSetupPathWithin -Candidate $install -Parent $sitePath) -or
        (Test-HyperWatchSetupPathWithin -Candidate $sitePath -Parent $data) -or
        (Test-HyperWatchSetupPathWithin -Candidate $data -Parent $sitePath) -or
        (Test-HyperWatchSetupPathWithin -Candidate $sitePath -Parent $setupRoot) -or
        (Test-HyperWatchSetupPathWithin -Candidate $setupRoot -Parent $sitePath)
    if($Action -eq 'Install' -and ((Test-HyperWatchSetupPathWithin -Candidate $install -Parent $source) -or (Test-HyperWatchSetupPathWithin -Candidate $source -Parent $install) -or (Test-HyperWatchSetupPathWithin -Candidate $data -Parent $source) -or (Test-HyperWatchSetupPathWithin -Candidate $source -Parent $data))){$overlap=$true}
    if($overlap){
        $checks.Add((New-HyperWatchSetupCheck 'path-isolation' 'Managed path isolation' blocking 'One or more managed paths overlap' 'Source, application, data, IIS, and Setup-state roots are isolated' 'Choose separate non-overlapping paths.'))
    }else{
        $checks.Add((New-HyperWatchSetupCheck 'path-isolation' 'Managed path isolation' ready 'Managed paths are isolated' 'Source, application, data, IIS, and Setup-state roots are isolated'))
    }

    $sourceBytes=Get-HyperWatchSetupDirectoryBytes -Path $source
    $requiredBytes=[Math]::Max([int64](512MB),[int64]($sourceBytes*3))
    $programData=[Environment]::GetFolderPath('CommonApplicationData')
    $diskTargets=@(
        [pscustomobject]@{Name='protected package staging';Path=$programData},
        [pscustomobject]@{Name='application';Path=$install},
        [pscustomobject]@{Name='data';Path=$data},
        [pscustomobject]@{Name='IIS content';Path=$sitePath},
        [pscustomobject]@{Name='Setup state/logs';Path=$setupRoot}
    )
    $gatewayBytes=[int64]0
    if(($GatewayMode -ceq 'LocalManagedWsl' -or $preservesManaged) -and $gatewayPlan.installationAllowed -and $Action -cne 'Uninstall'){
        # Setup refuses to build the gateway without this space, so say so now.
        try{
            Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewayPackage.psm1') -ErrorAction Stop
            $members=@((Get-HyperWatchGatewayPackageSelectionData -PackageRoot $source -Origin (New-HyperWatchPublicationOrigin -HostName $HostName)).members)
            $payload=[int64]($members|Measure-Object -Property bytes -Sum).Sum
            $gatewayBytes=[Math]::Max([int64](512MB),[int64](($sourceBytes-$payload)*3))+(Get-HyperWatchGatewayReserveBytes $members)
        }catch{
            $checks.Add((New-HyperWatchSetupCheck 'gateway-disk-space' 'Local gateway disk space' external-review 'The size of the gateway package could not be read' 'Room for the local gateway' 'Check the package, then run System Check again.'))
        }
    }
    $checks.Add((Get-HyperWatchSetupDiskCheck -Targets $diskTargets -RequiredBytes $requiredBytes -GatewayPath $programData -GatewayBytes $gatewayBytes -GatewayExists:$preservesManaged))

    if($Action -eq 'Install'){
        try{
            $listener=Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue
            if($listener){
                $checks.Add((New-HyperWatchSetupCheck 'loopback-port' 'Loopback application port 8787' blocking 'Port 8787 already has a listening process' 'Port 8787 available for HyperWatch Core' 'Stop or move the conflicting local listener.'))
            }else{
                $checks.Add((New-HyperWatchSetupCheck 'loopback-port' 'Loopback application port 8787' ready 'Available' 'Port 8787 available for HyperWatch Core'))
            }
        }catch{
            $checks.Add((New-HyperWatchSetupCheck 'loopback-port' 'Loopback application port 8787' external-review 'Listener state could not be determined' 'Port 8787 available for HyperWatch Core' $_.Exception.Message))
        }
    }

    if($Action -eq 'Install'){
        try{
            $desktop=[Environment]::GetFolderPath('CommonDesktopDirectory')
            if([string]::IsNullOrWhiteSpace($desktop) -or -not(Test-Path -LiteralPath $desktop -PathType Container)){
                throw 'Windows Common Desktop is unavailable.'
            }
            $shortcut=Join-Path ([IO.Path]::GetFullPath($desktop)) 'HyperWatch.url'
            if(Test-Path -LiteralPath $shortcut){
                $checks.Add((New-HyperWatchSetupCheck 'desktop-shortcut' 'All-users HyperWatch desktop shortcut' blocking 'A HyperWatch shortcut already exists without Setup ownership' 'HyperWatch shortcut name is available in the Windows Common Desktop' 'Rename the unrelated desktop shortcut before installing. Setup never overwrites existing links.'))
            }else{
                $checks.Add((New-HyperWatchSetupCheck 'desktop-shortcut' 'All-users HyperWatch desktop shortcut' ready 'Available; Setup will create the branded HTTPS browser shortcut after successful installation' 'HyperWatch shortcut name is available in the Windows Common Desktop'))
            }
        }catch{
            $checks.Add((New-HyperWatchSetupCheck 'desktop-shortcut' 'All-users HyperWatch desktop shortcut' blocking 'Windows Common Desktop could not be examined' 'Available Windows Common Desktop' $_.Exception.Message))
        }
    }

    $accessState=Join-Path $setupRoot 'access-groups.json'
    foreach($role in @(
        [pscustomobject]@{Role='Admin';Name='HyperWatch Administrators'},
        [pscustomobject]@{Role='Operator';Name='HyperWatch Operators'},
        [pscustomobject]@{Role='Reader';Name='HyperWatch Readers'}
    )){
        try{
            $group=Get-LocalGroup -Name $role.Name -ErrorAction SilentlyContinue
            if($Action -eq 'Install' -and $group -and -not(Test-Path -LiteralPath $accessState -PathType Leaf)){
                $checks.Add((New-HyperWatchSetupCheck ("access-group-"+$role.Role.ToLowerInvariant()) ($role.Name+' ownership') blocking 'Group exists without HyperWatch ownership ledger' 'Group absent or proven HyperWatch-owned' 'Resolve the local group collision before clean installation.'))
            }else{
                $current=if($group){'Existing group is paired with Setup ownership state'}else{'No conflicting local group detected'}
                $checks.Add((New-HyperWatchSetupCheck ("access-group-"+$role.Role.ToLowerInvariant()) ($role.Name+' ownership') ready $current 'Group absent or proven HyperWatch-owned'))
            }
        }catch{
            $checks.Add((New-HyperWatchSetupCheck ("access-group-"+$role.Role.ToLowerInvariant()) ($role.Name+' ownership') blocking 'Unable to query LocalAccounts' 'LocalAccounts group inventory available' $_.Exception.Message))
        }
    }

    $webAdmin=Get-Module -ListAvailable -Name WebAdministration | Select-Object -First 1
    foreach($entry in @(@('iis-rewrite','IIS URL Rewrite 2.1','iis-url-rewrite.msi'),@('iis-arr','IIS Application Request Routing 3.0','iis-arr.msi'))){
        $spec=Get-HyperWatchIisMsiSpec $entry[2]
        $installed=$false
        try{
            if($webAdmin){
                Import-Module WebAdministration -ErrorAction Stop
                if($entry[0] -ceq 'iis-rewrite'){$installed=@(Get-WebGlobalModule -ErrorAction Stop | Select-Object -ExpandProperty Name) -contains 'RewriteModule'}
                else{$installed=$null -ne (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/proxy' -Name enabled -ErrorAction Stop)}
            }
        }catch{$installed=$false}
        if($installed){$installed=Test-HyperWatchInstalledMsiIdentity $spec.productCode $spec.productVersion}
        if($installed){
            $checks.Add((New-HyperWatchSetupCheck $entry[0] $entry[1] ready 'IIS registration detected' 'Required IIS module installed'))
        }elseif($Action -in @('Install','Modify')){
            $checks.Add((New-HyperWatchSetupCheck $entry[0] $entry[1] setup-action 'Required IIS module missing' $spec.productVersion 'Approve download from Microsoft or use independently acquired offline files. Setup verifies the pinned MSI and opens the Microsoft installer to let you review and accept or decline its terms. URL Rewrite installs before ARR.'))
        }else{
            $checks.Add((New-HyperWatchSetupCheck $entry[0] $entry[1] blocking 'Required IIS module missing' 'Required IIS module installed' 'Restore the IIS add-on before Repair. If Microsoft still lists it as installed but IIS registration is missing, use the supported Microsoft Repair/Change or exact official MSI maintenance UI. The acquisition helper skips registered products. Complete any vendor-required restart, then rerun System Check. If registration remains missing, keep HyperWatch blocked and follow Microsoft guidance.'))
        }
    }

    if($Action -in @('Modify','Repair')){
        $ledgerPath=Join-Path $setupRoot 'setup-state.json'
        try{
            if(-not(Test-Path -LiteralPath $ledgerPath -PathType Leaf)){throw 'Setup ownership ledger is missing.'}
            $ownedState=Get-Content -LiteralPath $ledgerPath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
            $recordedThumb=([string]$ownedState.iis.certificateThumbprint).Replace(' ','').ToUpperInvariant()
            if($recordedThumb -notmatch '^[0-9A-F]{40}$'){throw 'Setup ownership ledger does not contain a valid IIS certificate thumbprint.'}
            if(-not $webAdmin){throw 'IIS WebAdministration is unavailable for lifecycle ownership validation.'}
            Import-Module WebAdministration -ErrorAction Stop
            $ownedSiteName=[string]$ownedState.iis.siteName
            $ownedHostName=[string]$ownedState.iis.hostName
            if(-not $ownedSiteName -or -not $ownedHostName){throw 'Setup ownership ledger is missing IIS site or host identity.'}
            $bindings=@(Get-WebBinding -Name $ownedSiteName -Protocol https -ErrorAction Stop | Where-Object {
                [string]$_.bindingInformation -match ":443:$([regex]::Escape($ownedHostName))$"
            })
            if($bindings.Count -ne 1){throw 'Owned HyperWatch HTTPS binding is missing or ambiguous.'}
            $boundThumb=Get-HyperWatchSetupIisBindingThumbprint $bindings[0]
            if(-not $boundThumb.Equals($recordedThumb,[StringComparison]::OrdinalIgnoreCase)){
                throw 'Current HyperWatch HTTPS binding does not match the Setup ownership ledger.'
            }
            $rollbackCert=Get-Item -LiteralPath ("Cert:\LocalMachine\My\"+$recordedThumb) -ErrorAction Stop
            if(-not $rollbackCert.HasPrivateKey){throw 'The currently owned HyperWatch certificate is unavailable with its private key, so certificate rollback cannot be proven.'}
            $checks.Add((New-HyperWatchSetupCheck 'existing-https-ownership' 'Existing HTTPS ownership' ready ($ownedSiteName+' / '+$recordedThumb) 'Recorded IIS binding and rollback certificate remain provable'))
        }catch{
            $remediation=if($Action -eq 'Repair'){
                'Repair preserves the existing HTTPS certificate. Correct the owned IIS/certificate state or use Modify only after the current binding and rollback certificate can be proven.'
            }else{
                'Certificate renewal requires the current recorded binding and rollback certificate to remain provable before mutation.'
            }
            $checks.Add((New-HyperWatchSetupCheck 'existing-https-ownership' 'Existing HTTPS ownership' blocking $_.Exception.Message 'Recorded IIS binding and rollback certificate remain provable' $remediation))
        }
    }

    if($Action -ne 'Uninstall'){
        $checks.Add((Get-HyperWatchSetupCertificateCheck -Action $Action -HostName $HostName -CertificateThumbprint $CertificateThumbprint -AllowUntrustedSelfSignedCertificate:$AllowUntrustedSelfSignedCertificate -OwnedState $ownedState))

        if($HostName){
            try{
                if(Get-Command Resolve-DnsName -ErrorAction SilentlyContinue){
                    $resolved=Resolve-DnsName -Name $HostName -QuickTimeout -ErrorAction Stop | Select-Object -First 1
                    if($resolved){
                        $checks.Add((New-HyperWatchSetupCheck 'hostname-resolution' 'HTTPS hostname resolution' ready $HostName 'Hostname resolves from the management host'))
                    }
                }else{
                    $checks.Add((New-HyperWatchSetupCheck 'hostname-resolution' 'HTTPS hostname resolution' external-review 'Resolve-DnsName is unavailable' 'Hostname resolves from the management host' 'Confirm DNS before client access.'))
                }
            }catch{
                $checks.Add((New-HyperWatchSetupCheck 'hostname-resolution' 'HTTPS hostname resolution' external-review 'Hostname did not resolve during local preflight' 'Hostname resolves from the management host' 'Confirm DNS publication/resolution before client access.'))
            }
        }

        if($webAdmin){
            try{
                Import-Module WebAdministration -ErrorAction Stop
                $site=Get-Website -Name $SiteName -ErrorAction SilentlyContinue
                $pool=Get-Item ("IIS:\AppPools\"+$IisAppPoolName) -ErrorAction SilentlyContinue
                if($Action -eq 'Install' -and ($site -or $pool)){
                    $checks.Add((New-HyperWatchSetupCheck 'iis-ownership' 'IIS site/application-pool ownership' blocking 'Requested IIS name already exists on a clean install' 'Dedicated HyperWatch IIS names not already in use' 'Choose unused IIS names or resolve the conflicting objects.'))
                }else{
                    $checks.Add((New-HyperWatchSetupCheck 'iis-ownership' 'IIS site/application-pool ownership' ready 'No conflicting IIS ownership detected' 'Dedicated HyperWatch IIS topology'))
                }

                if($Action -eq 'Install'){
                    $bindingConflict=@(Get-WebBinding -Protocol https -ErrorAction SilentlyContinue | Where-Object {
                        [string]$_.bindingInformation -match (':443:'+([regex]::Escape($HostName))+'$')
                    })
                    # Orphan HTTP.SYS reservations can exist without an IIS site.
                    $sslReservation=@(Get-ChildItem -Path 'IIS:\SslBindings' -ErrorAction Stop | Where-Object {
                        ([string]$_.Host).Equals($HostName,[StringComparison]::OrdinalIgnoreCase) -and
                        [int]$_.Port -eq 443
                    })
                    if($bindingConflict.Count -or $sslReservation.Count){
                        $reason=if($sslReservation.Count){
                            'An existing HTTP.SYS SNI certificate reservation already owns this hostname/port'
                        }else{
                            'Another IIS HTTPS binding already owns this hostname/port'
                        }
                        $checks.Add((New-HyperWatchSetupCheck 'https-binding' 'HTTPS 443 hostname binding' blocking $reason ('Dedicated 443 binding for '+$HostName) 'Resolve the existing IIS/HTTP.SYS binding with its owner before clean installation. Setup will not replace an unowned certificate reservation.'))
                    }else{
                        $checks.Add((New-HyperWatchSetupCheck 'https-binding' 'HTTPS 443 hostname binding' ready 'No conflicting binding detected' ('Dedicated 443 binding for '+$HostName)))
                    }
                }
            }catch{
                $checks.Add((New-HyperWatchSetupCheck 'iis-ownership' 'IIS ownership/binding inventory' external-review 'IIS is not yet fully inspectable' 'No conflicting IIS site/pool/binding state' 'Setup will recheck after reviewed IIS prerequisites are present.'))
            }
        }
    }

    $checks.Add((New-HyperWatchSetupCheck 'external-client-trust' 'External client trust and firewall' external-review 'Not fully provable from local Setup' 'Clients trust the selected certificate and can reach HTTPS 443' 'Validate client trust, DNS publication, upstream firewall policy, and Kerberos/SPN behavior during deployment acceptance.'))

    $blocking=@($checks | Where-Object {$_.state -eq 'blocking'})
    $setupActions=@($checks | Where-Object {$_.state -eq 'setup-action'})
    $external=@($checks | Where-Object {$_.state -eq 'external-review'})
    [pscustomobject]@{
        ok=($blocking.Count -eq 0)
        action=$Action
        monitoringProfile=$MonitoringProfile
        gatewayPlan=$gatewayPlan
        packageVersion=$ExpectedVersion
        assessedAt=(Get-Date).ToUniversalTime().ToString('o')
        blockingCount=$blocking.Count
        setupActionCount=$setupActions.Count
        externalReviewCount=$external.Count
        checks=$checks.ToArray()
    }
}

Export-ModuleMember -Function Assert-HyperWatchDedicatedServer,Get-HyperWatchHypervisorLaunchState,Get-HyperWatchSetupBootRecord,Assert-HyperWatchPrerequisiteResume,Assert-HyperWatchCleanSetupState,Get-HyperWatchSetupResumeCertificate,Get-HyperWatchSetupCertificateCheck,Assert-HyperWatchCleanInstallRoots,Get-HyperWatchSetupRequiredWindowsFeatures,Get-HyperWatchSetupMonitoringCapabilities,Get-HyperWatchSetupRequiredCommands,Test-HyperWatchSetupPendingReboot,Get-HyperWatchSetupActionState,Get-HyperWatchSetupPrerequisiteAssessment
