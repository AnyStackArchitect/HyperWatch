# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# The managed gateway uses WSL 2, not WSL 1 or a default downloaded distro.
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.MsiIdentity.psm1') -ErrorAction Stop
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Get-HyperWatchWslMsiSpec {
    [pscustomobject]@{
        fileName='wsl.3.0.5.0.x64.msi';version='3.0.5.0';productName='Windows Subsystem for Linux'
        url='https://github.com/microsoft/WSL/releases/download/3.0.5/wsl.3.0.5.0.x64.msi'
        sha256='2313efc5873e3f8552f42e77f950fabd913c0289078fa89d2100f3421a525eaa';length=367788032L
        productCode='{8ACC61B3-7BB9-4E69-9382-B0F4AA8F2677}'
        featureName='VirtualMachinePlatform'
        licensePath='docs/third-party/WSL/LICENSE';licenseSha256='c2cfccb812fe482101a8f04597dfc5a9991a6b2748266c47ac91b6a5aae15383'
        noticePath='docs/third-party/WSL/NOTICE.txt';noticeSha256='a57ea6cfd6a9bc2dd690fee70ddc2a861ba34ebd78c3c43f6eb205a09b52178b'
    }
}
function Test-HyperWatchWslMsiExact {
    param([Parameter(Mandatory)][string]$Path)
    try{
        $s=Get-HyperWatchWslMsiSpec;$f=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if($f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $f.Length -ne $s.length){return $false}
        if((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $s.sha256){return $false}
        $signature=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
            [string]$signature.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation, O=Microsoft Corporation,'){return $false}
        $identity=Get-HyperWatchMsiIdentity -Path $Path
        return $identity['ProductCode'] -ieq $s.productCode -and $identity['ProductName'] -ceq $s.productName -and
            [version]$identity['ProductVersion'] -eq [version]$s.version
    }catch{return $false}
}
function Get-HyperWatchWslPrerequisiteState {
    param([Parameter(Mandatory)][string]$SourcePath)
    $s=Get-HyperWatchWslMsiSpec
    $feature=Get-WindowsOptionalFeature -Online -FeatureName $s.featureName -ErrorAction Stop
    $runtimePresent=$false
    foreach($base in @('HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')){
        $key=Join-Path $base $s.productCode
        if(Test-Path -LiteralPath $key){
            $properties=Get-ItemProperty -LiteralPath $key -ErrorAction Stop
            if([string]$properties.DisplayVersion -cne $s.version){throw 'WSL_PROVIDER_VERSION_MISMATCH'}
            $runtimePresent=$true
        }
    }
    $otherProvider=$false
    if(-not $runtimePresent){
        $otherProvider=(Test-Path -LiteralPath (Join-Path $env:ProgramFiles 'WSL'))
        if(@(Get-AppxPackage -AllUsers -Name MicrosoftCorporationII.WindowsSubsystemForLinux -ErrorAction Stop).Count){$otherProvider=$true}
    }
    [pscustomobject]@{featureState=[string]$feature.State;runtimeInstalled=$runtimePresent;otherProviderPresent=$otherProvider;
        runtimeVersion=$(if($runtimePresent){$s.version}else{$null});msiPath=(Join-Path $SourcePath ('prerequisites\'+$s.fileName));
        ready=($runtimePresent -and [string]$feature.State -ceq 'Enabled')}
}
function Install-HyperWatchWslPrerequisites {
    param([Parameter(Mandatory)][string]$SourcePath,[Parameter(Mandatory)][ValidateSet('Install','Modify','Repair')][string]$Action,
        [Parameter(Mandatory)]$State,[Parameter(Mandatory)][scriptblock]$Persist,[switch]$ConfirmPrerequisiteChanges)
    $s=Get-HyperWatchWslMsiSpec;$before=Get-HyperWatchWslPrerequisiteState $SourcePath
    if($before.otherProviderPresent){throw 'WSL_PROVIDER_NOT_SELECTED: Existing WSL is not the selected Microsoft runtime; no automatic replacement or downgrade is performed.'}
    if($before.featureState -notin @('Enabled','Disabled','EnablePending')){throw 'WSL_PLATFORM_STATE_UNSUPPORTED'}
    $record=if($State.prerequisites -is [Collections.IDictionary]){$State.prerequisites['wslPlatform']}elseif($State.prerequisites.PSObject.Properties['wslPlatform']){$State.prerequisites.wslPlatform}else{$null}
    if($null -ne $record -and $record.phase -in @('runtime-installing','runtime-install-uncertain')){
        throw 'WSL_MSI_OUTCOME_UNCERTAIN: Preserve the recorded Windows Installer client and reconcile its outcome before another installation.'
    }
    if($null -ne $record -and $record.phase -in @('platform-enabling','platform-enable-uncertain')){throw 'WSL_PLATFORM_OUTCOME_UNCERTAIN: Reconcile the recorded optional-feature operation before another installation.'}
    $msiRestart=$null -ne $record -and $record.msiExitCode -eq 3010 -and
        (-not $record.PSObject.Properties['msiRestartSatisfied'] -or $record.msiRestartSatisfied -ne $true)
    $retainedRestart=$msiRestart -or ($null -ne $record -and $record.PSObject.Properties['featureRestartRequired'] -and
        $record.featureRestartRequired -eq $true -and $record.featureRestartSatisfied -ne $true)
    if($Action -ceq 'Repair' -and (-not $before.ready -or $retainedRestart)){
        throw 'WSL_REPAIR_PREREQUISITES_REQUIRED: Install the selected Microsoft WSL runtime, enable Virtual Machine Platform through Windows administration, and complete any required restart before running Repair.'
    }
    if($before.ready){
        if($null -ne $record){
            if($record.version -cne $s.version -or $record.productCode -cne $s.productCode -or $record.featureName -cne $s.featureName){throw 'WSL_PREREQUISITE_OWNERSHIP_MISMATCH'}
            $record.phase=$(if($retainedRestart){'restart-required'}else{'ready'});& $Persist $State
        }
        return [pscustomobject]@{restartRequired=[bool]$retainedRestart;changed=$false}
    }
    if(-not $before.runtimeInstalled){throw 'WSL_ADMINISTRATOR_PREREQUISITE_REQUIRED: Independently acquire and install the exact Microsoft WSL runtime using scripts/Prepare-HyperWatchPrerequisites.ps1 and Microsoft installation UI, then rerun Setup. Generic machine-change confirmation is not vendor-license consent.'}
    if(-not $ConfirmPrerequisiteChanges){throw 'WSL_PREREQUISITES_CONFIRMATION_REQUIRED'}
    if($null -eq $record){
        $record=[pscustomobject]@{
            version=$s.version;productCode=$s.productCode;featureName=$s.featureName;phase='prepared';
            runtimePreexisting=[bool]$before.runtimeInstalled;featurePreexisting=($before.featureState -ceq 'Enabled');
            runtimeInstalledBySetup=$false;featureEnabledBySetup=$false;msiExitCode=$null;msiRestartSatisfied=$false;
            featureRestartRequired=($before.featureState -ceq 'EnablePending');featureRestartSatisfied=$false;
            msiClientPid=$null;msiClientStartedUtc=$null;msiClientExited=$false;sharedPlatformRetained=$true}
        if($State.prerequisites -is [Collections.IDictionary]){$State.prerequisites['wslPlatform']=$record}
        else{$State.prerequisites|Add-Member -NotePropertyName wslPlatform -NotePropertyValue $record}
        & $Persist $State
    }
    if($record.version -cne $s.version -or $record.productCode -cne $s.productCode -or $record.featureName -cne $s.featureName){throw 'WSL_PREREQUISITE_OWNERSHIP_MISMATCH'}
    $restart=($before.featureState -ceq 'EnablePending' -or $retainedRestart);$changed=$false
    if($before.featureState -ceq 'Disabled'){
        $record.phase='platform-enabling';& $Persist $State
        try{
            $enabled=Enable-WindowsOptionalFeature -Online -FeatureName $s.featureName -All -NoRestart -ErrorAction Stop
            $record.featureEnabledBySetup=$true;$changed=$true
            if($enabled.RestartNeeded){$restart=$true;$record.featureRestartRequired=$true;$record.featureRestartSatisfied=$false}
            $record.phase='platform-enabled';& $Persist $State
        }catch{
            $record.phase='platform-enable-uncertain'
            try{& $Persist $State}catch{}
            throw
        }
    }
    $after=Get-HyperWatchWslPrerequisiteState $SourcePath
    if(-not $after.runtimeInstalled -or $after.otherProviderPresent){throw 'WSL_PROVIDER_INSTALLATION_NOT_CONFIRMED'}
    if($after.featureState -ceq 'EnablePending'){$restart=$true}
    if(-not $restart -and -not $after.ready){throw 'WSL_PREREQUISITES_NOT_READY'}
    $record.phase=$(if($restart){'restart-required'}else{'ready'});& $Persist $State
    [pscustomobject]@{restartRequired=$restart;changed=$changed}
}
Export-ModuleMember -Function Get-HyperWatchWslMsiSpec,Test-HyperWatchWslMsiExact,Get-HyperWatchWslPrerequisiteState,Install-HyperWatchWslPrerequisites
