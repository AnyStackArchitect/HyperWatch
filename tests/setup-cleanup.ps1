# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([switch]$NativeAcl)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Utility')
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('hw-cleanup-'+[char]0xDC+'-'+[guid]::NewGuid().ToString('N'))
if($NativeAcl){$fixture=Join-Path ([IO.Path]::GetPathRoot($env:WINDIR)) ('HyperWatch-Cleanup-Fixture-'+[guid]::NewGuid().ToString('N'))}
$module=Import-Module (Join-Path $PSScriptRoot '..\scripts\HyperWatch.SetupCleanup.psm1') -Force -PassThru -DisableNameChecking
if($NativeAcl){& $module {param($Path) Initialize-HyperWatchStateDirectory $Path} $fixture}else{New-Item -ItemType Directory -Path $fixture|Out-Null}
try{
    & $module {
        param($Fixture,$NativeAcl)
        $script:fixture=$Fixture
        # Substitute only the fixed storage root and certificate provider. Never
        # point these fixtures at live ProgramData or a machine certificate store.
        function script:Get-HyperWatchAuxiliaryRoot([string]$Name){
            if($Name -notin @('HyperWatch-Backups','HyperWatch-HostHelper','HyperWatch-Publication','HyperWatch-Repair')){throw 'Unknown auxiliary storage name.'}
            Join-Path $script:fixture $Name
        }
        if(-not $NativeAcl){
            function script:Initialize-HyperWatchStateDirectory([string]$Path){[void][IO.Directory]::CreateDirectory($Path)}
            function script:Assert-HyperWatchStateObject([string]$Path){
                $item=Microsoft.PowerShell.Management\Get-Item -LiteralPath $Path -Force
                if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Fixture refuses reparse points'}
            }
            function script:Assert-HyperWatchStateTree([string]$Path){
                Assert-HyperWatchStateObject $Path
                Get-ChildItem -LiteralPath $Path -Force -Recurse|ForEach-Object {Assert-HyperWatchStateObject $_.FullName}
            }
            function script:Write-HyperWatchStateJson([string]$Path,$Value){
                Initialize-HyperWatchStateDirectory (Split-Path $Path -Parent)
                [IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
            }
        }
        $cases=0
        $script:gatewayResidue=$false
        function script:Assert-HyperWatchNoGatewayResidue {if($script:gatewayResidue){throw 'Fixture native gateway remains; preserve Setup recovery diagnostics'}}
        function Reject([scriptblock]$Operation,[string]$Label){
            $rejected=$false;try{& $Operation}catch{$rejected=$true}
            if(-not $rejected){throw ('Accepted '+$Label)}
            $script:rejections++
        }
        $script:rejections=0
        $install='C:\Fixture\Install';$data='C:\Fixture\Data'
        $records=@(New-HyperWatchAuxiliaryOwnership $install $data)
        if($records.Count -ne 4){throw 'Fresh storage was not recorded'};$cases++
        if(@(New-HyperWatchAuxiliaryOwnership $install $data).Count){throw 'Existing storage was adopted'};$cases++
        $r=$records[0]
        Reject {Assert-HyperWatchAuxiliaryOwnership $r 'C:\Other' $data} 'foreign installation'
        $changed=@{name=$r.name;path=$Fixture;markerSha256=$r.markerSha256}
        Reject {Remove-HyperWatchAuxiliaryStorage $changed $install $data} 'redirected ownership path'
        $marker=Join-Path $r.path '.hyperwatch-owner.json'
        $original=[IO.File]::ReadAllBytes($marker)
        [IO.File]::AppendAllText($marker,' ')
        Reject {Remove-HyperWatchAuxiliaryStorage $r $install $data} 'modified marker'
        [IO.File]::WriteAllBytes($marker,$original)
        # A backup that is being copied elsewhere stops the removal, not the next one.
        $busy=Join-Path $r.path 'copied-now.zip';[IO.File]::WriteAllText($busy,'backup')
        $open=[IO.File]::Open($busy,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{Reject {Remove-HyperWatchAuxiliaryStorage $r $install $data} 'a file in use'}finally{$open.Dispose()}
        Assert-HyperWatchAuxiliaryOwnership $r $install $data;$cases++
        # So does a window whose current folder it is, once everything in it is gone.
        $current=[IO.Directory]::GetCurrentDirectory();[IO.Directory]::SetCurrentDirectory($r.path)
        try{Reject {Remove-HyperWatchAuxiliaryStorage $r $install $data} 'a folder in use'}finally{[IO.Directory]::SetCurrentDirectory($current)}
        if(@(Get-ChildItem -LiteralPath $r.path -Force).Count){throw 'The fixture did not leave an empty folder'}
        foreach($record in $records){Remove-HyperWatchAuxiliaryStorage $record $install $data}
        if(@(Get-ChildItem -LiteralPath $Fixture -Force).Count){throw 'Owned auxiliary storage remained'};$cases++
        $unknown=Join-Path $Fixture 'HyperWatch-Backups'
        Initialize-HyperWatchStateDirectory $unknown
        [IO.File]::WriteAllText((Join-Path $unknown 'operator.txt'),'retain')
        $new=@(New-HyperWatchAuxiliaryOwnership $install $data)
        if(@($new|Where-Object name -eq 'HyperWatch-Backups').Count){throw 'Pre-existing operator backups were adopted'}
        foreach($record in $new){Remove-HyperWatchAuxiliaryStorage $record $install $data}
        if(-not(Test-Path -LiteralPath (Join-Path $unknown 'operator.txt'))){throw 'Operator file removed'};$cases++

        $script:iisTools=$false
        $script:iisRole='Available'
        $script:iisConfig=$false
        $script:iisBinding='A'*40
        function script:Get-Module {param([switch]$ListAvailable,$Name) if($script:iisTools){'WebAdministration'}}
        function script:Import-Module {[CmdletBinding()]param($Name)}
        function script:Get-WindowsFeature {[CmdletBinding()]param($Name) [pscustomobject]@{InstallState=$script:iisRole}}
        function script:Get-WebBinding {[CmdletBinding()]param($Protocol) [pscustomobject]@{certificateHash=$script:iisBinding}}
        function script:Test-Path {[CmdletBinding()]param($LiteralPath)
            if($LiteralPath -notlike '*\inetsrv\config\applicationHost.config'){throw 'Unexpected IIS inspection path.'}
            $script:iisConfig
        }
        if(@(Get-HyperWatchIisCertificateConsumers ('A'*40)).Count){throw 'Missing IIS role produced a certificate consumer'};$cases++
        $script:iisRole='Installed'
        Reject {Get-HyperWatchIisCertificateConsumers ('A'*40)} 'installed IIS without usable management tools'
        $script:iisRole='Available';$script:iisConfig=$true
        Reject {Get-HyperWatchIisCertificateConsumers ('A'*40)} 'IIS configuration present without usable management tools'
        $script:iisTools=$true
        if(@(Get-HyperWatchIisCertificateConsumers ('A'*40)) -cnotcontains 'IIS'){throw 'Known IIS binding was not reported'};$cases++
        foreach($name in @('Get-Module','Import-Module','Get-WindowsFeature','Get-WebBinding','Test-Path')){
            Microsoft.PowerShell.Management\Remove-Item ("Function:script:"+$name)
        }

        $stranded=Join-Path $Fixture 'Stranded-Setup'
        $statePath=Join-Path $stranded 'setup-state.json'
        $state=@{
            formatVersion=2;installPath=$install;dataPath=$data;monitoringProfile='Standalone';packageVersion='1.3.9'
            pendingAction='';pendingRunId='';prerequisites=@{addedFeatures=@();addedPackages=@();rebootRequired=$false}
            iis=@{siteCreated=$false;appPoolCreated=$false;sitePathCreated=$false;sniReservationCreated=$false;proxyEnabledBySetup=$false;sitePath='';allowedServerVariablesAdded=@()}
            freshRootCustody=@{application=$null;data=$null;initiallyAbsent=@($install,$data)}
            auxiliaryStorage=@()
        }
        $script:installedFolder=$null;$script:servicePresent=$false
        function script:Test-HyperWatchIisRoleAbsent {return $true}
        function script:Get-ScheduledTask {[CmdletBinding()]param()}
        function script:Get-HyperWatchFreshRootCustody {param([string]$Path,[switch]$Application) if($script:installedFolder -eq $Path){return @{path=$Path}}}
        function script:Get-HyperWatchInitiallyAbsentDirectories {param([string[]]$Paths) $Paths}
        function script:Test-Path {[CmdletBinding()]param($LiteralPath)
            if($LiteralPath -like 'HKLM:\SYSTEM\CurrentControlSet\Services\HyperWatch*'){return $script:servicePresent}
            Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
        }
        $state.auxiliaryStorage=@(New-HyperWatchAuxiliaryOwnership $install $data)
        Write-HyperWatchStateJson $statePath $state
        if((Get-HyperWatchFailedInstallCleanupState $stranded $install '1.3.9').dataPath -cne $data){throw 'Cleanup did not recognize the protected pre-IIS ledger'};$cases++
        Reject {Get-HyperWatchFailedInstallCleanupState $stranded $install '1.3.6'} 'cross-version cleanup'
        $script:installedFolder=$data
        Reject {Get-HyperWatchFailedInstallCleanupState $stranded $install '1.3.9'} 'data directory introduced after Setup'
        $script:installedFolder=$null;$script:servicePresent=$true
        Reject {Get-HyperWatchFailedInstallCleanupState $stranded $install '1.3.9'} 'remaining registered service'
        $script:servicePresent=$false
        $state.pendingAction='Install'
        Write-HyperWatchStateJson $statePath $state
        Reject {Get-HyperWatchFailedInstallCleanupState $stranded $install '1.3.9'} 'pending Install checkpoint'
        $state.pendingAction='';$state.iis.siteCreated=$true
        Write-HyperWatchStateJson $statePath $state
        Reject {Get-HyperWatchFailedInstallCleanupState $stranded $install '1.3.9'} 'owned IIS publication'
        $state.iis.siteCreated=$false
        Write-HyperWatchStateJson $statePath $state
        $foreign=Join-Path $state.auxiliaryStorage[0].path 'operator-data.txt'
        [IO.File]::WriteAllText($foreign,'keep')
        Reject {Get-HyperWatchFailedInstallCleanupState $stranded $install '1.3.9'} 'unrecognized contents in owned auxiliary storage'
        if(-not(Test-Path -LiteralPath $foreign)){throw 'A cleanup admission check modified operator data'}
        foreach($name in @('Test-HyperWatchIisRoleAbsent','Get-ScheduledTask','Get-HyperWatchFreshRootCustody','Get-HyperWatchInitiallyAbsentDirectories','Test-Path')){
            Microsoft.PowerShell.Management\Remove-Item ("Function:script:"+$name)
        }

        $script:certExists=$true;$script:shared=$false;$script:queryFails=$false;$script:deleted=0
        $script:certificate=[pscustomobject]@{RawData=[byte[]]@(1,2,3);Subject='CN=fixture';Issuer='CN=fixture'}
        function script:Test-Path {[CmdletBinding()]param($LiteralPath,$Path)
            $p=if($LiteralPath){$LiteralPath}else{$Path}
            if($p -like 'Cert:*'){return $script:certExists}
            Microsoft.PowerShell.Management\Test-Path -LiteralPath $p
        }
        function script:Get-Item {[CmdletBinding()]param($LiteralPath,[switch]$Force)
            if($LiteralPath -like 'Cert:*'){return $script:certificate}
            Microsoft.PowerShell.Management\Get-Item -LiteralPath $LiteralPath -Force:$Force
        }
        function script:Remove-Item {[CmdletBinding()]param($LiteralPath,[switch]$Recurse,[switch]$Force)
            if($LiteralPath -like 'Cert:*'){$script:certExists=$false;$script:deleted++;return}
            Microsoft.PowerShell.Management\Remove-Item -LiteralPath $LiteralPath -Recurse:$Recurse -Force:$Force
        }
        function script:Get-HyperWatchCertificateConsumers([string]$Thumbprint){
            if($script:queryFails){throw 'Unavailable consumer inventory'}
            if($script:shared){'Another service'}
        }
        $setup=Join-Path $Fixture 'Setup'
        $thumb='A'*40
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$hash=[BitConverter]::ToString($sha.ComputeHash($script:certificate.RawData)).Replace('-','')}finally{$sha.Dispose()}
        $receipt=Join-Path (Join-Path $setup 'certificates') ($thumb+'.json')
        $proof=@{formatVersion=1;createdBySetup=$true;thumbprint=$thumb;subject='CN=fixture';rawSha256=$hash}
        Write-HyperWatchStateJson $receipt $proof
        $script:shared=$true
        Reject {Remove-HyperWatchGeneratedCertificates $setup} 'shared certificate deletion'
        $script:shared=$false;$script:queryFails=$true
        Reject {Remove-HyperWatchGeneratedCertificates $setup} 'unknown consumers treated as unused'
        $script:queryFails=$false;$script:certificate.Subject='CN=changed'
        Reject {Remove-HyperWatchGeneratedCertificates $setup} 'changed certificate identity'
        $script:certificate.Subject='CN=fixture'
        if($script:deleted -ne 0 -or -not(Test-Path -LiteralPath $receipt)){throw 'Rejected certificate cleanup mutated owned state'};$cases++
        Remove-HyperWatchGeneratedCertificates $setup
        if($script:deleted -ne 1 -or (Test-Path -LiteralPath (Split-Path $receipt -Parent))){throw 'Unused generated leaf or receipt remained'};$cases++
        # A missing certificate permits clearing only its exact known receipt.
        Write-HyperWatchStateJson $receipt $proof
        Remove-HyperWatchGeneratedCertificates $setup
        if($script:deleted -ne 1){throw 'Missing certificate caused another deletion'};$cases++
        Remove-HyperWatchGeneratedCertificates $setup
        if($script:deleted -ne 1){throw 'Certificate without creation proof was removed'};$cases++

        $logs=Join-Path $setup 'logs';Initialize-HyperWatchStateDirectory $logs
        $logName='setup-20261015T000000Z-'+('b'*32)+'.log'
        $log=Join-Path $logs $logName
        [IO.File]::WriteAllText($log,'preserved diagnostic')
        # Setup leaves the wizard's download status beside the progress log.
        $progress=Join-Path $setup 'progress';Initialize-HyperWatchStateDirectory $progress
        $progressNames=@((('b'*32)+'.jsonl'),(('b'*32)+'.download.json'),(('b'*32)+'.download.json.'+('e'*32)+'.tmp'))
        foreach($name in $progressNames){[IO.File]::WriteAllText((Join-Path $progress $name),'{}')}
        $evidence=Join-Path $Fixture 'Evidence';Initialize-HyperWatchStateDirectory $evidence
        Reject {Complete-HyperWatchSetupStorageRemoval $setup (Join-Path $setup 'evidence')} 'overlapping evidence storage'
        [IO.File]::WriteAllText((Join-Path $setup 'setup-state.json'),'{}')
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'active Setup ledger cleanup'
        Remove-Item -LiteralPath (Join-Path $setup 'setup-state.json')
        [IO.File]::WriteAllText((Join-Path $setup 'unrelated.txt'),'retain')
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'unknown Setup content cleanup'
        Remove-Item -LiteralPath (Join-Path $setup 'unrelated.txt')
        $foreign=Join-Path $progress 'notes.download.json';[IO.File]::WriteAllText($foreign,'retain')
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'unknown progress file cleanup'
        Remove-Item -LiteralPath $foreign
        $gatewayFiles=@('gateway-selection.json','gateway-original-config.bin','gateway-startup-events.json','gateway-startup-observations.json',
            ('gateway-maintenance\'+('c'*32)+'\transaction.json'),('gateway-maintenance\'+('c'*32)+'\original-config.bin'),
            ('gateway-provisioning\'+('d'*32)+'\gateway-selection.json'),('gateway-provisioning\'+('d'*32)+'\gateway-original-config.bin'),
            ('gateway-provisioning\'+('d'*32)+'\gateway-startup-events.json'),('gateway-provisioning\'+('d'*32)+'\gateway-startup-observations.json'))
        # The recovery tool archived a publication, with the package copied for it.
        $history='gateway-publication-history\'+('e'*32)
        $list='{"files":[{"path":"rootfs.tar","bytes":7,"sha256":"unused"}]}'
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$digest=[BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($list))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
        $package="$history\inbox\$digest"
        $gatewayFiles+=@('original-config.bin','selected-config.bin','selection-before.json','setup-state-before.json','config-security.sddl','retired-selection.json',
            'retired-original-config.bin',('replacement-attempt-'+('f'*32)+'.tmp'),'complete.json','completed-marker\pending.json','pending-staging\pending.json'|ForEach-Object {"$history\$_"})
        foreach($relative in $gatewayFiles){
            $path=Join-Path $setup $relative;Initialize-HyperWatchStateDirectory (Split-Path -Parent $path)
            [IO.File]::WriteAllText($path,('opaque retained diagnostic '+$relative))
        }
        Initialize-HyperWatchStateDirectory (Join-Path $setup "$history\inbox");Initialize-HyperWatchStateDirectory (Join-Path $setup $package)
        [IO.File]::WriteAllText((Join-Path $setup "$package\MANAGED-GATEWAY-BUNDLE.json"),$list);$gatewayFiles+="$package\MANAGED-GATEWAY-BUNDLE.json"
        $payload=Join-Path $setup "$package\rootfs.tar";[IO.File]::WriteAllText($payload,'payload')
        $script:gatewayResidue=$true
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'live native gateway diagnostic deletion'
        if(-not(Test-Path -LiteralPath $log) -or (Test-Path -LiteralPath (Join-Path $evidence 'previous-setup'))){throw 'Rejected native gateway cleanup changed diagnostics'};$cases++
        $script:gatewayResidue=$false
        $unknown=Join-Path $setup ('gateway-maintenance\'+('c'*32)+'\unrelated.txt')
        [IO.File]::WriteAllText($unknown,'retain')
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'unknown gateway transaction member'
        Remove-Item -LiteralPath $unknown
        $large=Join-Path $setup 'gateway-original-config.bin';$originalConfig=[IO.File]::ReadAllBytes($large)
        [IO.File]::WriteAllBytes($large,(New-Object byte[] 65537))
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'oversized gateway configuration diagnostic'
        [IO.File]::WriteAllBytes($large,$originalConfig)
        $observation=Join-Path $setup ('gateway-provisioning\'+('d'*32)+'\gateway-startup-observations.json')
        $originalObservation=[IO.File]::ReadAllBytes($observation)
        [IO.File]::WriteAllBytes($observation,(New-Object byte[] 1048577))
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'oversized gateway startup observation'
        [IO.File]::WriteAllBytes($observation,$originalObservation)
        $unsupported=Join-Path $setup ('gateway-maintenance\'+('c'*32)+'\gateway-startup-observations.json')
        [IO.File]::WriteAllText($unsupported,'not produced by maintenance')
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'startup observation in unsupported maintenance namespace'
        Remove-Item -LiteralPath $unsupported
        foreach($foreign in "$history\notes.txt","$history\inbox\notes.txt","$package\notes.txt","$history\completed-marker\notes.txt"){
            $path=Join-Path $setup $foreign;[IO.File]::WriteAllText($path,'retain')
            Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} "unknown file $foreign"
            Remove-Item -LiteralPath $path
        }
        [IO.File]::WriteAllText($payload,'other payload')
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'archived package file of another size'
        [IO.File]::WriteAllText($payload,'payload')
        [IO.File]::WriteAllText((Join-Path $setup "$package\MANAGED-GATEWAY-BUNDLE.json"),($list+' '))
        Reject {Complete-HyperWatchSetupStorageRemoval $setup $evidence} 'archived package with a changed file list'
        [IO.File]::WriteAllText((Join-Path $setup "$package\MANAGED-GATEWAY-BUNDLE.json"),$list)
        $gatewayHashes=@{};foreach($relative in $gatewayFiles){$gatewayHashes[$relative]=(Get-FileHash -LiteralPath (Join-Path $setup $relative)).Hash}
        $before=(Get-FileHash -LiteralPath $log).Hash
        Complete-HyperWatchSetupStorageRemoval $setup $evidence
        $copy=Join-Path $evidence ('previous-setup\logs\'+$logName)
        if((Test-Path -LiteralPath $setup) -or (Get-FileHash -LiteralPath $copy).Hash -ne $before){throw 'Setup removal lost diagnostics or left storage'};$cases++
        foreach($name in $progressNames){if(-not(Test-Path -LiteralPath (Join-Path $evidence ('previous-setup\progress\'+$name)))){throw 'Setup removal lost the download status'}};$cases++
        foreach($relative in $gatewayFiles){if((Get-FileHash -LiteralPath (Join-Path (Join-Path $evidence 'previous-setup') $relative)).Hash -cne $gatewayHashes[$relative]){throw 'Gateway recovery diagnostic bytes were lost'}};$cases++
        if(Test-Path -LiteralPath (Join-Path $evidence "previous-setup\$package\rootfs.tar")){throw 'The uninstall evidence holds a copy of the gateway package'};$cases++
        @{verdict='PASS';cases=($cases+$script:rejections);nativeAcl=[bool]$NativeAcl;liveCertificateStoreTouched=$false}|ConvertTo-Json -Compress
    } $fixture ([bool]$NativeAcl)
}finally{
    Remove-Module $module
    $expectedParent=if($NativeAcl){([IO.Path]::GetPathRoot($env:WINDIR)).TrimEnd('\')}else{([IO.Path]::GetTempPath()).TrimEnd('\')}
    if((Split-Path $fixture -Parent).TrimEnd('\') -ne $expectedParent){throw 'Fixture cleanup escaped its dedicated parent'}
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
