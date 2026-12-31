# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory=$true)][string]$PlanPath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$UnattendedPhase='PlanValidation'
$gatewayPolicyLoaded=$false
$createdThumbprint=''
function ConvertFrom-HyperWatchUnattendedPlanJson {
    param([Parameter(Mandatory=$true)][string]$Json)
    # The existing plan contract is one flat object of strings and booleans.
    # Inspect every decoded key before ConvertFrom-Json can collapse duplicates.
    if($Json.Length -gt 65536){throw 'Unattended plan exceeds its bounded JSON contract.'}
    $stringToken='"(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"'
    $space='[ \t\r\n]*'
    $property='(?<name>'+$stringToken+')'+$space+':'+$space+'(?:'+$stringToken+'|true|false)'
    $pattern='\A'+$space+'\{'+$space+'(?:'+$property+'(?:'+$space+','+$space+$property+')*)?'+$space+'\}'+$space+'\z'
    $grammar=[regex]::new($pattern,[Text.RegularExpressions.RegexOptions]::CultureInvariant,[TimeSpan]::FromMilliseconds(250))
    $match=$grammar.Match($Json)
    if(-not $match.Success){throw 'Unattended plan must be one JSON object containing only string and boolean values.'}
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($capture in $match.Groups['name'].Captures){
        $name=$capture.Value|ConvertFrom-Json
        if(-not $names.Add($name)){throw 'Unattended plan contains ambiguous duplicate settings.'}
    }
    return ($Json|ConvertFrom-Json)
}
try{
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetup.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Publication.psm1') -ErrorAction Stop
$gatewayPolicyLoaded=$true
# Treat the plan as protected operator input, never as executable PowerShell.
Assert-HyperWatchStateObject $PlanPath
$stream=[IO.File]::Open($PlanPath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::None)
try{
    if($stream.Length -gt 65536){throw 'Unattended plan exceeds 64 KiB.'}
    $reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8,$true,4096,$true)
    try{$plan=ConvertFrom-HyperWatchUnattendedPlanJson $reader.ReadToEnd()}finally{$reader.Dispose()}
}finally{$stream.Dispose()}
function ConvertTo-HyperWatchUnattendedParameters($Plan){
if($Plan -isnot [pscustomobject]){throw 'Unattended plan must be one JSON object.'}
$strings=@('Action','MonitoringProfile','GatewayMode','ExternalGatewayUrl','HostName','BootstrapAdministrator','InstallPath','DataPath','SiteName','IisAppPoolName','IisSitePath','SetupStateRoot','CertificateThumbprint')
$switches=@('AllowUntrustedSelfSignedCertificate','ConfirmPrerequisiteChanges','RemoveData','RemoveOwnedPrerequisites','RecoverRetainedData','CleanupFailedInstall')
$allowed=$strings+$switches+@('CreateLocalCertificate')
$parameters=@{}
foreach($property in $plan.PSObject.Properties){
    if($property.Name -cnotin $allowed){throw ('Unsupported unattended plan property: '+$property.Name)}
    if($property.Name -in $strings){
        if($property.Value -isnot [string] -or $property.Value.Length -gt 2048 -or $property.Value -match '[\x00-\x1f]'){throw ('Invalid unattended string: '+$property.Name)}
        $parameters[$property.Name]=$property.Value
    }else{
        if($property.Value -isnot [bool]){throw ('Unattended flag must be a JSON boolean: '+$property.Name)}
        if($property.Name -ne 'CreateLocalCertificate'){$parameters[$property.Name]=$property.Value}
    }
}
if(-not $parameters.ContainsKey('Action') -or $parameters.Action -cnotin @('Install','Modify','Repair','Uninstall')){throw 'Unattended Action must be Install, Modify, Repair or Uninstall. Upgrade is unsupported.'}
if($parameters.ContainsKey('MonitoringProfile') -and $parameters.MonitoringProfile -cnotin @('Standalone','Cluster','Both')){throw 'Invalid unattended monitoring profile.'}
if($parameters.Action -eq 'Install' -and (-not $parameters.ContainsKey('MonitoringProfile') -or -not $parameters.ContainsKey('BootstrapAdministrator') -or [string]::IsNullOrWhiteSpace($parameters.BootstrapAdministrator))){throw 'Unattended Install requires an explicit monitoring profile and bootstrap Windows administrator.'}
if($parameters.ContainsKey('CleanupFailedInstall') -and $parameters.CleanupFailedInstall -and ($parameters.Action -ne 'Uninstall' -or ($parameters.ContainsKey('RemoveData') -and $parameters.RemoveData) -or ($parameters.ContainsKey('RemoveOwnedPrerequisites') -and $parameters.RemoveOwnedPrerequisites) -or ($parameters.ContainsKey('RecoverRetainedData') -and $parameters.RecoverRetainedData))){throw 'Failed-Install cleanup is an Uninstall without data, prerequisite or retained-recovery options.'}
if($parameters.ContainsKey('RecoverRetainedData') -and $parameters.RecoverRetainedData -and ($parameters.Action -ne 'Uninstall' -or -not $parameters.ContainsKey('RemoveData') -or -not $parameters.RemoveData)){throw 'Retained recovery requires Uninstall and explicit RemoveData.'}
if($parameters.Action -eq 'Install'){
    # Setup refuses these folders too, but only after a local certificate was created.
    foreach($name in @('InstallPath','DataPath','SetupStateRoot','IisSitePath')){
        if($parameters.ContainsKey($name) -and $parameters[$name] -match '[\[\]`]'){throw ('Unattended folder has square brackets or a backtick in its path: '+$name)}
    }
}
$create=[bool]($Plan.PSObject.Properties['CreateLocalCertificate'] -and $Plan.CreateLocalCertificate)
if($create){
    if($parameters.Action -ne 'Install' -or -not $parameters.ContainsKey('HostName') -or [string]::IsNullOrWhiteSpace($parameters.HostName) -or -not $parameters.ContainsKey('AllowUntrustedSelfSignedCertificate') -or -not $parameters.AllowUntrustedSelfSignedCertificate -or ($parameters.ContainsKey('CertificateThumbprint') -and $parameters.CertificateThumbprint)){throw 'Local certificate creation requires fresh Install, hostname, explicit self-signed acknowledgment and no selected thumbprint.'}
}
$gatewayArguments=@{Action=$parameters.Action}
foreach($name in @('GatewayMode','ExternalGatewayUrl')){if($parameters.ContainsKey($name)){$gatewayArguments[$name]=$parameters[$name]}}
# Validation must precede the optional certificate action as well as Setup.
if($gatewayArguments.ContainsKey('GatewayMode') -and $gatewayArguments.GatewayMode -ceq 'LocalManagedWsl'){
    $null=Get-HyperWatchGatewaySetupPlan @gatewayArguments
    try{
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
        $selection=Get-HyperWatchPackagedGatewaySelection -PackageRoot (Split-Path -Parent $PSScriptRoot) -PublicOrigin (New-HyperWatchPublicationOrigin -HostName $parameters.HostName)
        $gatewayPlan=Get-HyperWatchVerifiedGatewaySetupPlan -Receipt $selection -Action $parameters.Action
    }catch{
        $missing=[InvalidOperationException]::new('LOCAL_GATEWAY_UNQUALIFIED: Exact-source packaged gateway files and a canonical publication origin are required before unattended changes.',$_.Exception)
        $missing.Data['HyperWatchGatewayMode']='LocalManagedWsl';throw $missing
    }
}else{
    $gatewayPlan=Assert-HyperWatchGatewaySetupAdmission @gatewayArguments
}
return @{Parameters=$parameters;CreateLocalCertificate=$create;GatewayPlan=$gatewayPlan}
}
$validated=ConvertTo-HyperWatchUnattendedParameters $plan
$parameters=$validated.Parameters
if($validated.CreateLocalCertificate){
    $UnattendedPhase='Certificate'
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupPrerequisites.psm1') -Force
    $stateRoot=if($parameters.ContainsKey('SetupStateRoot')){$parameters.SetupStateRoot}else{Join-Path $env:ProgramData 'HyperWatch-Setup'}
    $installRoot=if($parameters.ContainsKey('InstallPath')){$parameters.InstallPath}else{'C:\Program Files\HyperWatch'}
    $action=Get-HyperWatchSetupActionState -SetupStateRoot $stateRoot -InstallPath $installRoot -ExpectedVersion '1.3.9'
    if($action.state -eq 'resume' -and $action.pendingAction -ceq 'Install'){
        # Reuse only this protected prerequisite transaction's exact certificate.
        # Setup still validates its key, DNS identity, validity and chain policy.
        $parameters.CertificateThumbprint=Get-HyperWatchSetupResumeCertificate -SetupStateRoot $stateRoot -HostName $parameters.HostName
    }else{
        if($action.state -ne 'clean' -or 'Install' -notin @($action.validActions)){throw 'Local certificate creation requires a proven clean Install baseline.'}
        # Setup repeats this check. It comes first here so that a refused Install
        # leaves no certificate behind.
        $dataRoot=if($parameters.ContainsKey('DataPath')){$parameters.DataPath}else{'C:\ProgramData\HyperWatch'}
        Assert-HyperWatchCleanInstallRoots @([IO.Path]::GetFullPath($installRoot),[IO.Path]::GetFullPath($dataRoot))
        Assert-HyperWatchCleanSetupState $stateRoot
        Assert-HyperWatchDedicatedServer
        # The certificate step refuses this too, but as an unnamed failure.
        if(Test-HyperWatchSetupPendingReboot){
            $refusal=[InvalidOperationException]::new('Windows has a pending restart. Nothing was changed.')
            $refusal.Data['HyperWatchPendingRestart']=$true
            throw $refusal
        }
        $certificateArguments=@{HostName=$parameters.HostName}
        if($parameters.ContainsKey('SetupStateRoot')){$certificateArguments.SetupStateRoot=$parameters.SetupStateRoot}
        $created=@(& (Join-Path $PSScriptRoot 'New-HyperWatchLocalCertificate.ps1') @certificateArguments)|Select-Object -Last 1|ConvertFrom-Json
        if(-not $created.ok -or [string]$created.thumbprint -notmatch '^[A-Fa-f0-9]{40}$'){throw 'Local certificate creation returned unproven ownership.'}
        $createdThumbprint=([string]$created.thumbprint).ToUpperInvariant()
        $parameters.CertificateThumbprint=$createdThumbprint
    }
}
$parameters.SourcePath=Split-Path -Parent $PSScriptRoot
# Fixed shipped lifecycle entry point. No arbitrary script, test-mode switches,
# credentials, command text, or upgrade path can be supplied by the plan.
$UnattendedPhase='Lifecycle'
    & (Join-Path $PSScriptRoot 'Setup-HyperWatch.ps1') @parameters
}catch{
    if($UnattendedPhase -eq 'Lifecycle' -and $_.Exception.Data['HyperWatchSetupUnsupportedInstalledVersion'] -eq $true){
        [pscustomobject]@{
            formatVersion=1;kind='SetupAdmissionDiagnostic';ok=$false;result='BLOCKED';phase='InstalledVersion'
            coreStatus='NotStarted';gatewayStatus='Unverified';gatewayReady=$false;installationChangesStarted=$false
            restartRequired=$false;resumeAvailable=$false
            message='Repair and Modify require the same HyperWatch version as the installed application.'
        }|ConvertTo-Json -Compress
        exit 1
    }
    if($UnattendedPhase -eq 'Lifecycle' -and $_.Exception.Data['HyperWatchServicesDisabled'] -eq $true){
        [pscustomobject]@{
            formatVersion=1;kind='SetupAdmissionDiagnostic';ok=$false;result='BLOCKED';phase='ServicesDisabled'
            coreStatus='NotStarted';gatewayStatus='Unverified';gatewayReady=$false;installationChangesStarted=$false
            restartRequired=$false;resumeAvailable=$false
            message='HyperWatch services are disabled. Nothing was changed.'
            nextAction='Set the HyperWatch services to Automatic, then run Setup again. After a failed restore, run Repair instead, or the restore again if Repair is refused.'
        }|ConvertTo-Json -Compress
        [Console]::Error.WriteLine($_.Exception.Message)
        exit 1
    }
    if($UnattendedPhase -eq 'Certificate' -and $_.Exception.Data['HyperWatchPendingRestart'] -eq $true){
        [pscustomobject]@{
            formatVersion=1;kind='SetupAdmissionDiagnostic';ok=$false;result='BLOCKED';phase='PendingRestart'
            coreStatus='NotStarted';gatewayStatus='Unverified';gatewayReady=$false;installationChangesStarted=$false
            restartRequired=$true;resumeAvailable=$false
            message='Windows has a pending restart. Nothing was changed.'
            nextAction='Restart Windows, then run the same Install again.'
        }|ConvertTo-Json -Compress
        [Console]::Error.WriteLine($_.Exception.Message)
        exit 1
    }
    if($UnattendedPhase -in @('Certificate','Lifecycle') -and $_.Exception.Data['HyperWatchRefusedServerRoles'] -and -not $createdThumbprint){
        [pscustomobject]@{
            formatVersion=1;kind='SetupAdmissionDiagnostic';ok=$false;result='BLOCKED';phase='ServerRole'
            coreStatus='NotStarted';gatewayStatus='Unverified';gatewayReady=$false;installationChangesStarted=$false
            restartRequired=$false;resumeAvailable=$false;serverRoles=[string]$_.Exception.Data['HyperWatchRefusedServerRoles']
            message='This server has a server role that HyperWatch does not support. Nothing was changed.'
            nextAction='Install HyperWatch on a dedicated server without the Hyper-V, Failover Clustering and Active Directory Domain Services roles. A domain controller is not supported.'
        }|ConvertTo-Json -Compress
        [Console]::Error.WriteLine($_.Exception.Message)
        exit 1
    }
    if($UnattendedPhase -in @('Certificate','Lifecycle') -and $_.Exception.Data['HyperWatchCleanInstallRefused'] -eq $true){
        # Refused before any installation change: report the fixed reason, and the exact path on stderr for the runner's log.
        # Setup can still refuse after the certificate step, when the folders changed in between.
        $refusal=[ordered]@{
            formatVersion=1;kind='SetupAdmissionDiagnostic';ok=$false;result='BLOCKED';phase='CleanInstall'
            coreStatus='NotStarted';gatewayStatus='Unverified';gatewayReady=$false;installationChangesStarted=$false
            restartRequired=$false;resumeAvailable=$false
            message='A clean Install needs absent or empty install and data folders and no existing HyperWatch installation. Nothing was changed.'
            nextAction='Use Repair or restore for the existing installation or data. After an Uninstall that kept its data, move C:\ProgramData\HyperWatch and every C:\ProgramData\HyperWatch-* folder to one protected folder, then install again.'
        }
        if($createdThumbprint){
            $refusal.createdCertificateThumbprint=$createdThumbprint
            $refusal.message='A clean Install needs absent or empty install and data folders and no existing HyperWatch installation. Installation did not start, but a local certificate was created.'
            $refusal.nextAction+=' Remove the created certificate from the Local Computer Personal store if you do not need it.'
        }
        $refusal|ConvertTo-Json -Compress
        [Console]::Error.WriteLine($_.Exception.Message)
        exit 1
    }
    $blocked=$null
    # Gateway tags are meaningful here only before any mutation-capable phase.
    if($gatewayPolicyLoaded -and $UnattendedPhase -eq 'PlanValidation'){$blocked=Get-HyperWatchGatewayBlockedResult $_.Exception}
    if($null -ne $blocked){$blocked|ConvertTo-Json -Depth 8 -Compress;[Console]::Error.WriteLine($blocked.message)}
    else{
        $beforeMutation=$UnattendedPhase -eq 'PlanValidation'
        [pscustomobject]@{formatVersion=1;kind='SetupFailureDiagnostic';ok=$false;result='FAILED';phase=$UnattendedPhase;coreStatus=$(if($beforeMutation -or $UnattendedPhase -eq 'Certificate'){'NotStarted'}else{'Unknown'});gatewayStatus='Unverified';gatewayReady=$false;installationChangesStarted=$(if($beforeMutation){$false}else{$null});exceptionType=$_.Exception.GetType().Name;message='Setup could not continue. Check the protected plan and any setup logs before retrying.';restartRequired=$(if($UnattendedPhase -eq 'Lifecycle'){$null}else{$false});resumeAvailable=$(if($UnattendedPhase -eq 'Lifecycle'){$null}else{$false})}|ConvertTo-Json -Depth 8 -Compress
        [Console]::Error.WriteLine('HyperWatch unattended Setup failed during '+$UnattendedPhase+'. No successful completion is claimed.')
    }
    exit 1
}
