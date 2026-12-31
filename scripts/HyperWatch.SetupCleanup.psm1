# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop

function Get-HyperWatchAuxiliaryRoot([string]$Name){
    if($Name -notin @('HyperWatch-Backups','HyperWatch-HostHelper','HyperWatch-Publication','HyperWatch-Repair')){throw 'Unknown auxiliary storage name.'}
    return Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $Name
}
function New-HyperWatchAuxiliaryOwnership([string]$InstallPath,[string]$DataPath){
    foreach($name in @('HyperWatch-Backups','HyperWatch-HostHelper','HyperWatch-Publication','HyperWatch-Repair')){
        $path=Get-HyperWatchAuxiliaryRoot $name
        # Never claim a directory left by another installation or an operator.
        if(Test-Path -LiteralPath $path){continue}
        Initialize-HyperWatchStateDirectory $path
        $marker=Join-Path $path '.hyperwatch-owner.json'
        Write-HyperWatchStateJson $marker @{formatVersion=1;installPath=$InstallPath;dataPath=$DataPath;id=[guid]::NewGuid().ToString('N')}
        [pscustomobject]@{name=$name;path=$path;markerSha256=(Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash}
    }
}
function Assert-HyperWatchAuxiliaryOwnership($Record,[string]$InstallPath,[string]$DataPath){
    $expected=Get-HyperWatchAuxiliaryRoot ([string]$Record.name)
    if(-not [string]::Equals([IO.Path]::GetFullPath([string]$Record.path),$expected,[StringComparison]::OrdinalIgnoreCase)){throw 'Auxiliary storage ownership points outside its fixed directory.'}
    if(-not(Test-Path -LiteralPath $expected)){return}
    Assert-HyperWatchStateTree $expected
    # A window that was open in the folder kept a removal from deleting the folder itself.
    if(-not @(Get-ChildItem -LiteralPath $expected -Force -ErrorAction Stop).Count){return}
    $marker=Join-Path $expected '.hyperwatch-owner.json'
    Assert-HyperWatchStateObject $marker
    if([string]$Record.markerSha256 -notmatch '^[0-9a-fA-F]{64}$' -or (Get-FileHash -LiteralPath $marker -Algorithm SHA256).Hash -ne [string]$Record.markerSha256){throw 'Auxiliary storage ownership marker changed.'}
    $owner=[IO.File]::ReadAllText($marker)|ConvertFrom-Json
    if($owner.formatVersion -ne 1 -or $owner.installPath -ne $InstallPath -or $owner.dataPath -ne $DataPath -or $owner.id -notmatch '^[0-9a-f]{32}$'){throw 'Auxiliary storage belongs to another installation.'}
}
function Remove-HyperWatchAuxiliaryStorage($Record,[string]$InstallPath,[string]$DataPath){
    Assert-HyperWatchAuxiliaryOwnership $Record $InstallPath $DataPath
    $path=Get-HyperWatchAuxiliaryRoot ([string]$Record.name)
    if(Test-Path -LiteralPath $path){
        # The marker goes last. Without it, no later run may remove what a file in use left behind.
        Get-ChildItem -LiteralPath $path -Force -ErrorAction Stop | Where-Object {$_.Name -cne '.hyperwatch-owner.json'} |
            ForEach-Object {Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop}
        Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
        if(Test-Path -LiteralPath $path){throw 'Owned auxiliary storage remained after removal.'}
    }
}
function Test-HyperWatchIisRoleAbsent {
    Import-Module ServerManager -ErrorAction Stop
    $role=Get-WindowsFeature -Name Web-Server -ErrorAction Stop
    $configuration=Join-Path ([Environment]::GetFolderPath('System')) 'inetsrv\config\applicationHost.config'
    return ($null -ne $role -and $role.InstallState -in @('Available','Removed') -and
        -not(Test-Path -LiteralPath $configuration -ErrorAction Stop))
}
function Get-HyperWatchIisCertificateConsumers([string]$Thumbprint){
    if(-not(Get-Module -ListAvailable -Name WebAdministration)){
        # The missing management module does not prove IIS absence.
        if(-not(Test-HyperWatchIisRoleAbsent)){throw 'Cannot prove IIS certificate consumers without WebAdministration.'}
        return
    }
    Import-Module WebAdministration -ErrorAction Stop
    foreach($binding in @(Get-WebBinding -Protocol https -ErrorAction Stop)){
        $hash=$binding.certificateHash
        if($hash -is [byte[]]){$hash=[BitConverter]::ToString($hash).Replace('-','')}
        if(([string]$hash).Replace(' ','') -eq $Thumbprint){'IIS'}
    }
}
function Get-HyperWatchCertificateConsumers([string]$Thumbprint){
    Get-HyperWatchIisCertificateConsumers $Thumbprint
    $http=@(& (Join-Path ([Environment]::GetFolderPath('System')) 'netsh.exe') http show sslcert 2>&1)
    if($LASTEXITCODE -ne 0){throw 'Cannot inspect HTTP.SYS certificate consumers.'}
    if(($http -join '' -replace '\s','').IndexOf($Thumbprint,[StringComparison]::OrdinalIgnoreCase) -ge 0){'HTTP.SYS'}
    foreach($listener in @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction Stop)){
        $value=Get-Item -LiteralPath ($listener.PSPath+'\CertificateThumbprint') -ErrorAction Stop
        if(([string]$value.Value).Replace(' ','') -eq $Thumbprint){'WinRM'}
    }
    foreach($rdp in @(Get-CimInstance -Namespace root/cimv2/TerminalServices -ClassName Win32_TSGeneralSetting -ErrorAction Stop)){
        if(([string]$rdp.SSLCertificateSHA1Hash).Replace(' ','') -eq $Thumbprint){'Remote Desktop'}
    }
}
function Remove-HyperWatchGeneratedCertificates([string]$SetupStateRoot){
    $root=Join-Path $SetupStateRoot 'certificates'
    if(-not(Test-Path -LiteralPath $root)){return}
    Assert-HyperWatchStateTree $root
    foreach($receipt in @(Get-ChildItem -LiteralPath $root -Force -ErrorAction Stop)){
        if($receipt.PSIsContainer -or $receipt.Name -notmatch '^([0-9A-F]{40})\.json$'){throw 'Unrecognized certificate ownership receipt.'}
        $thumb=$Matches[1]
        $record=[IO.File]::ReadAllText($receipt.FullName)|ConvertFrom-Json
        if($record.formatVersion -ne 1 -or $record.createdBySetup -ne $true -or $record.thumbprint -ne $thumb -or $record.rawSha256 -notmatch '^[0-9a-fA-F]{64}$'){throw 'Invalid certificate ownership receipt.'}
        $path='Cert:\LocalMachine\My\'+$thumb
        if(Test-Path -LiteralPath $path){
            $cert=Get-Item -LiteralPath $path -ErrorAction Stop
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$hash=[BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-','')}finally{$sha.Dispose()}
            if($hash -ne $record.rawSha256 -or $cert.Subject -ne $record.subject -or $cert.Subject -ne $cert.Issuer){throw 'Generated certificate identity changed.'}
            $consumers=@(Get-HyperWatchCertificateConsumers $thumb)
            if($consumers.Count){throw ('Generated certificate is still used by '+($consumers -join ', ')+'. Retaining its ownership receipt.')}
            Remove-Item -LiteralPath $path -Force -ErrorAction Stop
            if(Test-Path -LiteralPath $path){throw 'Generated certificate remained after removal.'}
        }
        Remove-Item -LiteralPath $receipt.FullName -Force -ErrorAction Stop
    }
    Remove-Item -LiteralPath $root -ErrorAction Stop
}
function Assert-HyperWatchFailedInstallAuxiliary($Record,[string]$InstallPath,[string]$DataPath){
    Assert-HyperWatchAuxiliaryOwnership $Record $InstallPath $DataPath
    if(Test-Path -LiteralPath $Record.path -ErrorAction Stop){
        $items=@(Get-ChildItem -LiteralPath $Record.path -Force -ErrorAction Stop)
        if($items.Count -ne 1 -or $items[0].Name -cne '.hyperwatch-owner.json' -or $items[0].PSIsContainer){
            throw 'A failed-Install auxiliary directory contains files other than its ownership marker.'
        }
    }
}
function Get-HyperWatchFailedInstallCleanupState([string]$SetupStateRoot,[string]$InstallPath,[string]$ExpectedVersion){
    $statePath=Join-Path $SetupStateRoot 'setup-state.json'
    Assert-HyperWatchStateObject $SetupStateRoot
    Assert-HyperWatchStateObject $statePath
    $state=Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $allowed=@('formatVersion','installPath','dataPath','monitoringProfile','packageVersion','pendingAction','pendingRunId',
        'prerequisites','iis','freshRootCustody','auxiliaryStorage','updatedAt')
    $known=@($state.PSObject.Properties.Name)
    if($state.formatVersion -ne 2 -or $state.packageVersion -cne $ExpectedVersion -or $state.installPath -ine $InstallPath -or
       $state.monitoringProfile -cnotin @('Standalone','Cluster','Both') -or
       @($known | Where-Object {$_ -cnotin $allowed}).Count -or $state.pendingAction -cne '' -or $state.pendingRunId -cne ''){
        throw 'The protected ledger is not a recognized same-version failed clean Install.'
    }
    if([string]::IsNullOrWhiteSpace($state.dataPath) -or
       $state.dataPath -ine [IO.Path]::GetFullPath($state.dataPath) -or $state.dataPath -ieq $InstallPath){
        throw 'The failed Install does not have a valid recorded data path.'
    }
    $prereq=$state.prerequisites
    if($prereq.rebootRequired -isnot [bool] -or $prereq.rebootRequired -or
       $prereq.addedFeatures -isnot [array] -or $prereq.addedFeatures.Count -or
       $prereq.addedPackages -isnot [array] -or $prereq.addedPackages.Count -or
       @($prereq.PSObject.Properties.Name | Where-Object {$_ -cnotin @('rebootRequired','addedFeatures','addedPackages')}).Count){
        throw 'A Windows prerequisite transaction or restart still requires recovery.'
    }
    $iis=$state.iis
    foreach($flag in @('siteCreated','appPoolCreated','sitePathCreated','sniReservationCreated','proxyEnabledBySetup')){
        if($iis.$flag -isnot [bool] -or $iis.$flag){throw 'The ledger records or cannot exclude an IIS publication change.'}
    }
    if($iis.sitePath -cne '' -or $iis.allowedServerVariablesAdded -isnot [array] -or $iis.allowedServerVariablesAdded.Count -or
       -not(Test-HyperWatchIisRoleAbsent)){throw 'IIS publication or existing IIS state prevents failed-Install cleanup.'}
    $roots=@{
        application=Get-HyperWatchFreshRootCustody $InstallPath -Application
        data=Get-HyperWatchFreshRootCustody $state.dataPath
        initiallyAbsent=@(Get-HyperWatchInitiallyAbsentDirectories @($InstallPath,$state.dataPath))
    }
    if($null -ne $roots.application -or $null -ne $roots.data -or -not(Test-HyperWatchFreshCustodyCheckpoint $state.freshRootCustody $roots)){
        throw 'Application or data paths do not match the originally absent fresh destinations.'
    }
    foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
        if(Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -ErrorAction Stop){
            throw 'A registered HyperWatch service prevents failed-Install cleanup.'
        }
    }
    if(@(Get-ScheduledTask -ErrorAction Stop | Where-Object {$_.TaskPath -eq '\' -and $_.TaskName -in @('HyperWatch','HyperWatch Identity Helper')}).Count){
        throw 'A legacy HyperWatch task prevents failed-Install cleanup.'
    }
    Assert-HyperWatchNoGatewayResidue
    $entries=@(Get-ChildItem -LiteralPath $SetupStateRoot -Force -ErrorAction Stop)
    if(@($entries | Where-Object {$_.Name -cnotin @('setup-state.json','setup.lock','logs','progress','certificates')}).Count){
        throw 'Unexpected Setup state requires ownership review.'
    }
    if($state.PSObject.Properties['auxiliaryStorage']){
        foreach($record in $state.auxiliaryStorage){Assert-HyperWatchFailedInstallAuxiliary $record $InstallPath $state.dataPath}
    }
    return $state
}
# HW-09: a clean Install that failed after its services started can leave an
# unregistered runtime, the IIS publication, local groups and a data folder
# whose runtime-created files were never claimed. Setup recovers it through
# the proven Uninstall removal (ledger-owned IIS, certificate, groups and
# auxiliary storage) but never deletes that data folder: it is moved intact
# into the protected uninstall evidence location. Prerequisites are kept.
function Assert-HyperWatchFailedInstallSystemResidue {
    foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
        if(Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -ErrorAction Stop){
            throw 'A registered HyperWatch service prevents failed-Install cleanup.'
        }
    }
    if(@(Get-ScheduledTask -ErrorAction Stop | Where-Object {$_.TaskPath -eq '\' -and $_.TaskName -in @('HyperWatch','HyperWatch Identity Helper')}).Count){
        throw 'A legacy HyperWatch task prevents failed-Install cleanup.'
    }
    Assert-HyperWatchNoGatewayResidue
}
function Get-HyperWatchRetainedFailedInstallState([string]$SetupStateRoot,[string]$InstallPath,[string]$ExpectedVersion){
    $statePath=Join-Path $SetupStateRoot 'setup-state.json'
    Assert-HyperWatchStateObject $SetupStateRoot
    Assert-HyperWatchStateObject $statePath
    $state=Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $allowed=@('formatVersion','installPath','dataPath','monitoringProfile','packageVersion','pendingAction','pendingRunId',
        'prerequisites','iis','freshRootCustody','auxiliaryStorage','accessGroups','updatedAt')
    $known=@($state.PSObject.Properties.Name)
    if($state.formatVersion -ne 2 -or $state.packageVersion -cne $ExpectedVersion -or $state.installPath -ine $InstallPath -or
       $state.monitoringProfile -cnotin @('Standalone','Cluster','Both') -or
       @($known | Where-Object {$_ -cnotin $allowed}).Count -or $state.pendingAction -cne '' -or $state.pendingRunId -cne '' -or
       $known -cnotcontains 'freshRootCustody' -or $known -cnotcontains 'iis' -or $known -cnotcontains 'prerequisites'){
        throw 'The protected ledger is not a recognized same-version failed clean Install.'
    }
    if([string]::IsNullOrWhiteSpace($state.dataPath) -or
       $state.dataPath -ine [IO.Path]::GetFullPath($state.dataPath) -or $state.dataPath -ieq $InstallPath){
        throw 'The failed Install does not have a valid recorded data path.'
    }
    if($state.prerequisites.PSObject.Properties.Name -cnotcontains 'rebootRequired' -or
       $state.prerequisites.rebootRequired -isnot [bool] -or $state.prerequisites.rebootRequired){
        throw 'A Windows prerequisite transaction or restart still requires recovery.'
    }
    # Both destinations were created by that Install, so everything in the
    # data folder is post-install content and can be preserved as one unit.
    $custody=$state.freshRootCustody
    if($null -eq $custody -or $custody.PSObject.Properties.Name -cnotcontains 'application' -or
       $custody.PSObject.Properties.Name -cnotcontains 'data' -or $null -ne $custody.application -or $null -ne $custody.data){
        throw 'Only destinations that the failed Install created can be preserved as a unit.'
    }
    if(Test-Path -LiteralPath $InstallPath -ErrorAction Stop){throw 'Application files remain; this is not a rolled-back failed Install.'}
    Assert-HyperWatchFailedInstallSystemResidue
    $entries=@(Get-ChildItem -LiteralPath $SetupStateRoot -Force -ErrorAction Stop)
    if(@($entries | Where-Object {$_.Name -cnotin @('setup-state.json','setup.lock','logs','progress','certificates','access-groups.json')}).Count){
        throw 'Unexpected Setup state requires ownership review.'
    }
    if(Test-Path -LiteralPath $state.dataPath -ErrorAction Stop){
        $item=Get-Item -LiteralPath $state.dataPath -Force -ErrorAction Stop
        if(-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)){throw 'The retained data path is not a plain folder.'}
        foreach($child in @(Get-ChildItem -LiteralPath $state.dataPath -Recurse -Force -ErrorAction Stop)){
            if($child.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'The retained data folder contains a link.'}
        }
    }
    if($state.PSObject.Properties['auxiliaryStorage']){
        foreach($record in $state.auxiliaryStorage){Assert-HyperWatchAuxiliaryOwnership $record $InstallPath $state.dataPath}
    }
    return $state
}
function Assert-HyperWatchRetainedEvidenceRoot([string]$EvidenceRoot){
    $base=Join-Path ([IO.Path]::GetPathRoot([Environment]::GetFolderPath('CommonApplicationData'))) 'HyperWatch-Uninstall-Evidence'
    if((Split-Path -Parent $EvidenceRoot) -ine $base -or (Split-Path -Leaf $EvidenceRoot) -cnotmatch '^[0-9a-f]{32}$' -or
       -not(Test-Path -LiteralPath $EvidenceRoot -PathType Container)){
        throw 'Retained data must be preserved in the protected Setup uninstall evidence location.'
    }
    Assert-HyperWatchStateObject $EvidenceRoot
}
function Move-HyperWatchRetainedFailedInstallData([string]$DataPath,[string]$EvidenceRoot){
    if(-not (Test-Path -LiteralPath $DataPath)){return ''}
    $destination=Join-Path $EvidenceRoot 'retained-data'
    if(Test-Path -LiteralPath $destination){throw 'The retained-data evidence destination is occupied.'}
    if([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($DataPath)) -ine [IO.Path]::GetPathRoot([IO.Path]::GetFullPath($EvidenceRoot))){
        throw 'Retained data is on another volume. Move it to protected storage manually, then rerun cleanup. Nothing was changed.'
    }
    $sourceLength=$DataPath.TrimEnd('\').Length
    $before=@(Get-ChildItem -LiteralPath $DataPath -Recurse -Force -ErrorAction Stop | ForEach-Object {$_.FullName.Substring($sourceLength)} | Sort-Object)
    # A same-volume rename keeps every byte, ACL and file identity unchanged.
    [IO.Directory]::Move($DataPath,$destination)
    $destinationLength=$destination.TrimEnd('\').Length
    $after=@(Get-ChildItem -LiteralPath $destination -Recurse -Force -ErrorAction Stop | ForEach-Object {$_.FullName.Substring($destinationLength)} | Sort-Object)
    if(($before -join "`n") -cne ($after -join "`n")){throw 'Retained data inventory changed during preservation.'}
    return $destination
}
function Remove-HyperWatchFailedInstallArtifacts([string]$SetupStateRoot,[string]$InstallPath,[string]$DataPath,
    [string]$ExpectedVersion,[string]$EvidenceRoot,[IO.FileStream]$SetupLock){
    $statePath=Join-Path $SetupStateRoot 'setup-state.json'
    if($null -eq $SetupLock -or -not $SetupLock.CanWrite -or $SetupLock.Name -ine (Join-Path $SetupStateRoot 'setup.lock')){
        throw 'Failed-Install cleanup requires an active Setup lock for the owned location.'
    }
    $base=Join-Path ([IO.Path]::GetPathRoot([Environment]::GetFolderPath('CommonApplicationData'))) 'HyperWatch-Uninstall-Evidence'
    if((Split-Path -Parent $EvidenceRoot) -ine $base -or (Split-Path -Leaf $EvidenceRoot) -cnotmatch '^[0-9a-f]{32}$'){
        throw 'Failed-Install evidence must use the protected Setup uninstall evidence location.'
    }
    $original=(Get-FileHash -LiteralPath $statePath -Algorithm SHA256).Hash
    $state=Get-HyperWatchFailedInstallCleanupState $SetupStateRoot $InstallPath $ExpectedVersion
    $null=Get-HyperWatchSetupDiagnosticFiles $SetupStateRoot -FailedInstallPreflight
    if($state.dataPath -ine $DataPath){throw 'The requested data path does not match the failed Install.'}
    $copy=Join-Path $EvidenceRoot 'failed-install-state.json'
    Initialize-HyperWatchStateDirectory $EvidenceRoot
    [IO.File]::Copy($statePath,$copy,$false)
    Assert-HyperWatchStateObject $copy
    if((Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash -cne $original){throw 'Failed-Install evidence bytes changed.'}
    Remove-HyperWatchGeneratedCertificates $SetupStateRoot
    if($state.PSObject.Properties['auxiliaryStorage']){
        foreach($record in $state.auxiliaryStorage){
            Assert-HyperWatchFailedInstallAuxiliary $record $InstallPath $DataPath
            if(Test-Path -LiteralPath $record.path -ErrorAction Stop){
                Remove-Item -LiteralPath (Join-Path $record.path '.hyperwatch-owner.json') -Force -ErrorAction Stop
                [IO.Directory]::Delete($record.path)
            }
        }
    }
    $null=Get-HyperWatchFailedInstallCleanupState $SetupStateRoot $InstallPath $ExpectedVersion
    if((Get-FileHash -LiteralPath $statePath -Algorithm SHA256).Hash -cne $original){throw 'The protected failed-Install ledger changed during cleanup.'}
    Remove-Item -LiteralPath $statePath -Force -ErrorAction Stop
}
# Repair-HyperWatchGatewayPublication.ps1 archives a publication together with the
# gateway package that was copied for it. The package is no evidence, its file list
# is. The list's hash is the folder name, so only files of that package count.
function Get-HyperWatchPublicationHistoryFiles($Transaction){
    $records='^(?:(?:original|selected|retired-original)-config\.bin|config-security\.sddl|(?:selection|setup-state)-before\.json|retired-selection\.json|complete\.json|replacement-attempt-[0-9a-f]{32}\.tmp|(?:pending-staging|completed-marker)\\pending\.json|inbox\\[0-9a-f]{64}\\MANAGED-GATEWAY-BUNDLE\.json)$'
    $packages=@{}
    foreach($item in @(Get-ChildItem -LiteralPath $Transaction.FullName -Recurse -Force -ErrorAction Stop)){
        $name=$item.FullName.Substring($Transaction.FullName.Length+1)
        if($item.PSIsContainer){
            if($name -cmatch '^(?:pending-staging|completed-marker|inbox(?:\\[0-9a-f]{64})?)$'){continue}
        }elseif($name -cmatch $records){
            if($item.Length -le 1048576){$item;continue}
        }elseif($name -cmatch '^inbox\\([0-9a-f]{64})\\[^\\]+$'){
            $digest=$Matches[1]
            if(-not $packages.ContainsKey($digest)){
                $list=Join-Path $item.DirectoryName 'MANAGED-GATEWAY-BUNDLE.json'
                if((Get-FileHash -LiteralPath $list -Algorithm SHA256 -ErrorAction Stop).Hash -ine $digest){throw 'The archived gateway package does not match its name; preserving it for ownership review.'}
                $packages[$digest]=@((Get-Content -LiteralPath $list -Raw -Encoding UTF8 -ErrorAction Stop|ConvertFrom-Json).files)
            }
            if(@($packages[$digest]|Where-Object {$_.path -ceq $item.Name -and $_.bytes -eq $item.Length}).Count -eq 1){continue}
        }
        throw 'Unrecognized member of an archived gateway publication; preserving it for ownership review.'
    }
}
function Get-HyperWatchSetupDiagnosticFiles([string]$SetupStateRoot,[switch]$FailedInstallPreflight){
    $files=[Collections.Generic.List[object]]::new();$gateway=$false
    $selection=@('gateway-selection.json','gateway-original-config.bin','gateway-startup-events.json','gateway-startup-observations.json')
    foreach($entry in @(Get-ChildItem -LiteralPath $SetupStateRoot -Force)){
        if($FailedInstallPreflight -and $entry.Name -cin @('setup-state.json','setup.lock','certificates')){continue}
        if($entry.Name -in @('logs','progress')){
            if(-not $entry.PSIsContainer){throw 'Unrecognized Setup diagnostics; preserving them for ownership review.'}
            $pattern=if($entry.Name -ceq 'logs'){'^setup-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}\.log$'}else{'^[0-9a-f]{32}\.(?:jsonl|download\.json(?:\.[0-9a-f]{32}\.tmp)?)$'}
            foreach($file in @(Get-ChildItem -LiteralPath $entry.FullName -Force)){
                if($file.PSIsContainer -or $file.Name -cnotmatch $pattern){throw 'Unrecognized Setup diagnostics; preserving them for ownership review.'}
                $files.Add($file)
            }
        }elseif($entry.Name -cin $selection){
            $gateway=$true
            $maximum=if($entry.Name -ceq 'gateway-original-config.bin'){65536}else{1048576}
            if($entry.PSIsContainer -or $entry.Length -gt $maximum){throw 'Unrecognized gateway Setup diagnostic; preserving it for ownership review.'}
            $files.Add($entry)
        }elseif($entry.Name -cin @('gateway-maintenance','gateway-provisioning','gateway-publication-history')){
            $gateway=$true
            if(-not $entry.PSIsContainer){throw 'Unrecognized gateway Setup diagnostic directory.'}
            $transactions=@(Get-ChildItem -LiteralPath $entry.FullName -Force)
            $allowed=if($entry.Name -ceq 'gateway-maintenance'){@('transaction.json','original-config.bin')}else{$selection}
            foreach($transaction in $transactions){
                if(-not $transaction.PSIsContainer -or $transaction.Name -cnotmatch '^[0-9a-f]{32}$'){throw 'Unrecognized gateway Setup diagnostic transaction.'}
                if($entry.Name -ceq 'gateway-publication-history'){foreach($file in @(Get-HyperWatchPublicationHistoryFiles $transaction)){$files.Add($file)};continue}
                foreach($file in @(Get-ChildItem -LiteralPath $transaction.FullName -Force)){
                    $maximum=if($file.Name -cin @('original-config.bin','gateway-original-config.bin')){65536}else{1048576}
                    if($file.PSIsContainer -or $file.Name -cnotin $allowed -or $file.Length -gt $maximum){throw 'Unrecognized gateway Setup transaction member; preserving it for ownership review.'}
                    $files.Add($file)
                }
            }
        }else{throw 'Unrecognized Setup residue; preserving it for ownership review.'}
    }
    # These files are opaque diagnostics, not removal receipts or replay input.
    # Retain them while any actual native namespace remains, regardless of their
    # serialized phase. Ordinary cleanup cannot settle native recovery.
    if($gateway){Assert-HyperWatchNoGatewayResidue}
    return $files.ToArray()
}
function Complete-HyperWatchSetupStorageRemoval([string]$SetupStateRoot,[string]$EvidenceRoot){
    $stateFull=[IO.Path]::GetFullPath($SetupStateRoot).TrimEnd('\')
    $evidenceFull=[IO.Path]::GetFullPath($EvidenceRoot).TrimEnd('\')
    if($stateFull.Equals($evidenceFull,[StringComparison]::OrdinalIgnoreCase) -or
       $stateFull.StartsWith($evidenceFull+'\',[StringComparison]::OrdinalIgnoreCase) -or
       $evidenceFull.StartsWith($stateFull+'\',[StringComparison]::OrdinalIgnoreCase)){
        throw 'Diagnostic evidence must be outside Setup storage.'
    }
    if(-not(Test-Path -LiteralPath $SetupStateRoot)){return}
    Assert-HyperWatchStateTree $SetupStateRoot
    if(Test-Path -LiteralPath (Join-Path $SetupStateRoot 'setup-state.json')){throw 'Cannot clear Setup storage while its ownership ledger remains.'}
    $files=@(Get-HyperWatchSetupDiagnosticFiles $SetupStateRoot)
    $archive=Join-Path $EvidenceRoot 'previous-setup'
    Initialize-HyperWatchStateDirectory $archive
    $hashes=@{}
    foreach($file in $files){
        $relative=$file.FullName.Substring($stateFull.Length+1)
        $copy=Join-Path $archive $relative
        Initialize-HyperWatchStateDirectory (Split-Path -Parent $copy)
        if(Test-Path -LiteralPath $copy){throw 'Diagnostic archive destination is occupied.'}
        Copy-Item -LiteralPath $file.FullName -Destination $copy -ErrorAction Stop
        Assert-HyperWatchStateObject $copy
        $hashes[$relative]=(Get-FileHash -LiteralPath $file.FullName).Hash
        if((Get-FileHash -LiteralPath $copy).Hash -cne $hashes[$relative]){throw 'Diagnostic preservation integrity check failed.'}
    }
    Assert-HyperWatchStateTree $SetupStateRoot
    $final=@(Get-HyperWatchSetupDiagnosticFiles $SetupStateRoot)
    if($final.Count -ne $files.Count){throw 'Setup diagnostics changed during preservation; retain original storage.'}
    foreach($file in $final){
        $relative=$file.FullName.Substring($stateFull.Length+1)
        if(-not $hashes.ContainsKey($relative) -or (Get-FileHash -LiteralPath $file.FullName).Hash -cne $hashes[$relative]){throw 'Setup diagnostic changed during preservation; retain original storage.'}
    }
    Remove-Item -LiteralPath $SetupStateRoot -Recurse -Force -ErrorAction Stop
    if(Test-Path -LiteralPath $SetupStateRoot){throw 'Setup storage remained after removal.'}
}
Export-ModuleMember -Function Assert-HyperWatchFailedInstallSystemResidue,Get-HyperWatchRetainedFailedInstallState,Assert-HyperWatchRetainedEvidenceRoot,Move-HyperWatchRetainedFailedInstallData,Get-HyperWatchFailedInstallCleanupState,Remove-HyperWatchFailedInstallArtifacts,New-HyperWatchAuxiliaryOwnership,Assert-HyperWatchAuxiliaryOwnership,Remove-HyperWatchAuxiliaryStorage,Remove-HyperWatchGeneratedCertificates,Complete-HyperWatchSetupStorageRemoval
