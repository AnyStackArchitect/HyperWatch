# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Execute actual production certificate and publication functions with mocked
# certificate/provider/IIS operations. No certificate or host state is changed.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent
function Definitions([string]$File,[string[]]$Names){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root $File),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'Production source does not parse'}
    foreach($name in $Names){
        $definition=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
        if(-not $definition){throw ('Missing production boundary: '+$name)}
        $definition.Extent.Text
    }
}
foreach($definition in @(Definitions 'scripts\HyperWatch.SetupPrerequisites.psm1' @('New-HyperWatchSetupCheck','Get-HyperWatchCertificateDnsNames','Test-HyperWatchSetupCertificateHostname','Get-HyperWatchSetupCertificateCheck'))){. ([scriptblock]::Create($definition))}
foreach($definition in @(Definitions 'scripts\Setup-HyperWatch.ps1' @('Assert-HyperWatchSetupHttpsCertificate','Ensure-IisSite','Set-StateProperty'))){. ([scriptblock]::Create($definition))}
$script:events=New-Object 'System.Collections.Generic.List[string]'
function Import-Module {}
function Get-Item {return $script:certificate}
function New-Object {
    [CmdletBinding()]param([Parameter(Position=0)][string]$TypeName)
    if($TypeName -eq 'Security.Cryptography.X509Certificates.X509Chain'){
        $chain=[pscustomobject]@{ChainPolicy=[pscustomobject]@{RevocationMode=$null;UrlRetrievalTimeout=$null};ChainStatus=@($script:chainFlags|ForEach-Object {[pscustomobject]@{Status=$_}})}
        $chain|Add-Member ScriptMethod Build {param($Certificate)return $script:chainTrusted}
        $chain|Add-Member ScriptMethod Dispose {$script:chainDisposals++}
        return $chain
    }
    Microsoft.PowerShell.Utility\New-Object -TypeName $TypeName
}
function Get-Website {return $null}
function Test-Path {return $false}
function Assert-NoExistingIisSniReservation {}
function Assert-SafeIisSitePath {}
function Initialize-HyperWatchStateDirectory {$script:events.Add('publication-directory')}
function Save-State {}
function New-WebAppPool {$script:events.Add('app-pool')}
function Set-ItemProperty {}
function New-Website {$script:events.Add('HTTPS-site')}
function Set-WebBinding {}
function Get-WebBinding {return [pscustomobject]@{bindingInformation=('*:443:'+$HostName);sslFlags=1}}
function Push-Location {}
function Pop-Location {}
function New-Item {$script:events.Add('bind-certificate')}
function Save-HyperWatchCreatedSniReservation {}
function Get-IisBindingThumbprint {return $CertificateThumbprint}
$TestLocalSystem=$false;$HostName='management.example.invalid';$CertificateThumbprint='A'*40
$SiteName='Fixture';$IisAppPoolName='Fixture';$IisSitePath='C:\CertificatePolicyFixture\Web'
$script:chainDisposals=0;$cases=0
function Reset-Case {
    $script:events.Clear();$script:chainTrusted=$false
    $script:chainFlags=@([Security.Cryptography.X509Certificates.X509ChainStatusFlags]::UntrustedRoot)
    $script:Action='Install';$script:AllowUntrustedSelfSignedCertificate=$false
    $script:certificate=[pscustomobject]@{
        Subject=('CN='+$HostName);Issuer=('CN='+$HostName);Thumbprint=$CertificateThumbprint
        Extensions=@();HasPrivateKey=$true;NotBefore=[DateTime]::UtcNow.AddDays(-1);NotAfter=[DateTime]::UtcNow.AddDays(30)
        EnhancedKeyUsageList=@([pscustomobject]@{ObjectId='1.3.6.1.5.5.7.3.1'})
    }
    $script:state=[pscustomobject]@{iis=[pscustomobject]@{siteCreated=$false;sitePathCreated=$false;appPoolCreated=$false;allowUntrustedSelfSignedCertificate=$false;localSelfSignedThumbprint=''}}
}
function Reject-Publication {
    $rejected=$false
    try{Ensure-IisSite $state}catch{
        if($_.Exception.Message -notmatch '^HTTPS certificate validation failed:'){throw}
        $rejected=$true
    }
    if(-not $rejected -or $script:events.Count){throw 'Invalid HTTPS certificate reached publication mutation'}
    $script:cases++
}
Reset-Case;$script:certificate.Subject='CN=wrong.example.invalid';$script:certificate.Issuer=$script:certificate.Subject;Reject-Publication
Reset-Case;Reject-Publication
Reset-Case;$AllowUntrustedSelfSignedCertificate=$true;$script:certificate.Subject='CN=wrong.example.invalid';$script:certificate.Issuer=$script:certificate.Subject;Reject-Publication
foreach($flag in @('Revoked','NotTimeValid','NotValidForUsage')){
    Reset-Case;$AllowUntrustedSelfSignedCertificate=$true
    $script:chainFlags=@([Security.Cryptography.X509Certificates.X509ChainStatusFlags]::$flag)
    Reject-Publication
}
Reset-Case;$AllowUntrustedSelfSignedCertificate=$true;$script:certificate.Issuer='CN=Untrusted CA';Reject-Publication
Reset-Case;$script:certificate.HasPrivateKey=$false;Reject-Publication
Reset-Case;$script:certificate.NotAfter=[DateTime]::UtcNow.AddDays(-1);Reject-Publication
Reset-Case;$script:certificate.EnhancedKeyUsageList=@();Reject-Publication
foreach($acknowledged in @($false,$true)){
    Reset-Case
    $script:chainTrusted=-not $acknowledged;$AllowUntrustedSelfSignedCertificate=$acknowledged
    Ensure-IisSite $state
    if(-not $script:events.Contains('bind-certificate')){throw 'Valid trusted/acknowledged certificate failed publication'}
    $cases++
}
foreach($operation in @('Modify','Repair')){
    Reset-Case;$Action=$operation
    $state.iis.allowUntrustedSelfSignedCertificate=$true;$state.iis.localSelfSignedThumbprint=$CertificateThumbprint
    Assert-HyperWatchSetupHttpsCertificate $state;$cases++
    $state.iis.localSelfSignedThumbprint='B'*40;$rejected=$false
    try{Assert-HyperWatchSetupHttpsCertificate $state}catch{$rejected=$true}
    if(-not $rejected){throw 'Recorded self-signed consent authorized a different certificate'}
    $cases++
}
# The real orchestration must run admission before prerequisite mutation and
# publication must independently revalidate before its first IIS operation.
$setup=Get-Content (Join-Path $root 'scripts\Setup-HyperWatch.ps1') -Raw
$early=$setup.IndexOf('Assert-HyperWatchSetupHttpsCertificate $state',$setup.IndexOf('# Revalidate effective IIS values'))
$mutation=$setup.IndexOf('Ensure-ManagementPrerequisites $effectiveMonitoringProfile')
if($early -lt 0 -or $early -ge $mutation){throw 'Certificate admission is not before prerequisite mutation'}
$module=Get-Content (Join-Path $root 'scripts\HyperWatch.SetupPrerequisites.psm1') -Raw
if($module -notmatch '\$checks.Add\(\(Get-HyperWatchSetupCertificateCheck -Action \$Action'){throw 'System Check does not use the same certificate policy'}
# Exercise the contiguous production ledger/DataPath/certificate/profile/runtime
# admission through the actual late native-removal caller. Platform operations
# and native removal are mocked; these cases grant no native custody authority.
& {
 $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseInput($setup,[ref]$tokens,[ref]$errors)
 $handoff=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.IfStatementAst]-and$n.Extent.Text.Contains('$managedRemovalAttempted=$true')-and$n.Clauses.Count-eq1-and$n.Clauses[0].Item1.Extent.Text-ceq'$managedMaintenance'},$true))
 if($errors.Count-or$handoff.Count-ne1){throw 'Unique actual maintenance handoff missing'}
 $begin=$setup.IndexOf('$state=Load-State');$end=$setup.IndexOf("`$owned=New-Object 'System.Collections.Generic.List[string]'",$begin)
 $lock=$setup.IndexOf('$script:SetupLock=[IO.File]::Open');$firstConfig=$setup.IndexOf('Copy-Item $config $backup -Force',$end)
 if($begin-lt0-or$end-le$begin-or$lock-lt0-or$lock-ge$begin-or$handoff[0].Extent.StartOffset-le$end-or$handoff[0].Extent.EndOffset-ge$firstConfig){throw 'Full admission/SetupLock/removal/application mutation order regressed'}
 $quiesce=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses[0].Item1.Extent.Text -ceq '$managedMaintenance' -and $n.Extent.Text.Contains('$managedCaptured=$true')},$true))
 if($quiesce.Count -ne 1 -or $quiesce[0].Extent.StartOffset -le $setup.LastIndexOf('Stop-HyperWatchForPrerequisiteRestart $state') -or $quiesce[0].Extent.EndOffset -ge $handoff[0].Extent.StartOffset){throw 'Core quiescence must follow all prerequisite restart boundaries and precede native handoff.'}
 $suspend=[scriptblock]::Create($quiesce[0].Extent.Text)
 $admission=[scriptblock]::Create($setup.Substring($begin,$end-$begin));$remove=[scriptblock]::Create($handoff[0].Extent.Text)
 function Load-State {return $script:maintenanceLedger}
 function Assert-HyperWatchIisObjectName {param($Name,$Kind)}
 function Assert-HyperWatchDnsHostName {param($Name)}
 function Normalize-HyperWatchCertificateThumbprint {param($Value)return $Value}
 function Test-StateProperty {param($Object,$Name)return $null-ne$Object.PSObject.Properties[$Name]}
 function Read-InstalledCapabilities {if($scenario-ceq'nonadditive'){return @('cluster','standalone')};return @('standalone')}
 function Profile-Capabilities {param($Profile)if($Profile-ceq'Both'){return @('cluster','standalone')};return @('standalone')}
 function Capabilities-Profile {param($Capabilities)if(@($Capabilities).Count-eq2){return 'Both'};return 'Standalone'}
 function Get-Service {param($Name,[string]$ErrorAction)if($scenario-ceq'partial-service'-and$Name-ceq'HyperWatchCollector'){throw 'fixture-service-missing'};[pscustomobject]@{Name=$Name;Status='Running'}}
 function Get-HyperWatchManagedMaintenanceRuntime {param($InstallPath)
  foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
   $service=Get-Service -Name $name -ErrorAction Stop
   [pscustomobject]@{Name=$service.Name;State='Running';Running=$true;StartMode='Auto';fixtureOnly=$true}
  }
 }
 function Resolve-HyperWatchDisabledServices {param($InstallPath,$DataPath,$Action,[switch]$Start)if(-not $Start){throw 'Managed maintenance must start recovered services'};$script:maintenanceEvents.Add('disabled-services')}
 function Invoke-MaintenanceAccessFixture {$script:maintenanceEvents.Add('access');$global:LASTEXITCODE=0;@{ok=$true;groups=@(@{role='Admin'},@{role='Operator'},@{role='Reader'})}|ConvertTo-Json -Compress}
 function New-HyperWatchPublicationOrigin {param($HostName)return 'https://'+$HostName.ToLowerInvariant()}
 function Get-HyperWatchManagedMaintenanceSelection {param($Lease,$PackageRoot,$InstallPath,$SetupStateRoot,$PublicOrigin,[switch]$InstalledOnly,$ResumeContext,$ResumeDataPath)
  if($InstalledOnly){$script:maintenanceEvents.Add('installed-selection');return 'installed'}
  $script:maintenanceEvents.Add('candidate:'+ $PublicOrigin);return [pscustomobject]@{publicOrigin=$PublicOrigin;fixtureOnly=$true}
 }
 function Suspend-HyperWatchCoreForLifecycle {param($Lease,$InstallPath,[ref]$BeforeState)
  $BeforeState.Value=[pscustomobject]@{Running=$true;fixtureOnly=$true};$script:maintenanceEvents.Add('stop-capture');if($scenario-ceq'capture-after-stop'){throw [InvalidOperationException]::new('fixture-capture-after-stop')}
 }
 function Assert-HyperWatchGatewayDiskReserve {param($Receipt)
  if(-not $Receipt.fixtureOnly){throw 'Expected the admitted candidate receipt'}
  $script:maintenanceEvents.Add('disk-reserve')
  if($scenario -ceq 'low-disk'){throw 'GW_SELECTION_DISK_RESERVE'}
 }
 function Invoke-HyperWatchGatewayRemoval {param($Lease,$InstallPath,$SetupStateRoot,$CapturedCoreBefore,$CapturedRuntimeBefore)
  if(-not$CapturedCoreBefore.Running-or@($CapturedRuntimeBefore).Count-ne3){throw 'Original before-state lost'};$script:maintenanceEvents.Add('native-removal');return [pscustomobject]@{gatewayRemoved=$true;fixtureOnly=$true}
 }
 function Assert-HyperWatchNoGatewayResidue {$script:maintenanceEvents.Add('absent-after-removal')}
 function Get-HyperWatchStagedGatewayInbox {}
 function Test-HyperWatchGatewayRemovalBegun {$false}
 foreach($scenario in @('valid-final-origin','valid-repair','wrong-datapath','invalid-certificate','partial-service','nonadditive','capture-after-stop','low-disk')){
  Reset-Case;$script:chainTrusted=$true;$Action=if($scenario-ceq'valid-repair'){'Repair'}else{'Modify'};$AllowUntrustedSelfSignedCertificate=$false
  $InstallPath='C:\MaintenanceFixture\Install';$DataPath='C:\MaintenanceFixture\Data';$SourcePath='C:\MaintenanceFixture\Package';$SetupStateRoot='C:\MaintenanceFixture\Setup';$HostName=if($scenario-ceq'valid-repair'){'old.management.invalid'}else{'new.management.invalid'};$CertificateThumbprint='A'*40;$script:certificate.Subject='CN='+$HostName;$script:certificate.Issuer=$script:certificate.Subject
  if($scenario-ceq'invalid-certificate'){$script:certificate.HasPrivateKey=$false}
  $MonitoringProfile='Standalone';$IisSitePath='C:\MaintenanceFixture\Iis';$IisAppPoolName='Fixture';$SiteName='Fixture';$GatewayMode='Preserve';$AccessGroupStatePath='C:\MaintenanceFixture\Setup\groups.json';$PowerShellExe='Invoke-MaintenanceAccessFixture';$SourcePackageVersion='1.3.9'
  $script:maintenanceLedger=[pscustomobject]@{installPath=$InstallPath;dataPath=$(if($scenario-ceq'wrong-datapath'){'C:\OtherData'}else{$DataPath});packageVersion='1.3.9';pendingAction='';prerequisites=[pscustomobject]@{addedPackages=@();rebootRequired=$false};iis=[pscustomobject]@{sitePath=$IisSitePath;hostName='old.management.invalid';certificateThumbprint=$CertificateThumbprint;appPoolName=$IisAppPoolName;siteName=$SiteName;sitePathCreated=$true;proxyEnabledBySetup=$false;allowedServerVariablesAdded=@();allowUntrustedSelfSignedCertificate=$false;localSelfSignedThumbprint=''}}
  $managedMaintenance=$true;$managedResumeContext=$null;$managedCoreBefore=$null;$managedCaptured=$false;$managedRemovalAttempted=$false;$managedFreshProvisioning=$false;$preservedGateway=$null;$HyperWatchLifecycleLease=[object]::new();$script:maintenanceEvents=[Collections.Generic.List[string]]::new();$caught=$null
  try{. $admission;$script:maintenanceEvents.Add('prerequisites-complete');. $suspend;$script:maintenanceEvents.Add('iis-complete');$current=@($currentCapabilities);$requested=Profile-Capabilities $effectiveMonitoringProfile;. $remove}catch{$caught=$_.Exception}
  if($scenario-in@('valid-final-origin','valid-repair')){
   $expectedOrigin='https://'+$HostName
   if($caught-or-not$managedFreshProvisioning-or$GatewaySelection.publicOrigin-cne$expectedOrigin-or($script:maintenanceEvents-join',')-cne('disabled-services,access,installed-selection,candidate:'+$expectedOrigin+',prerequisites-complete,stop-capture,iis-complete,access,disk-reserve,native-removal,absent-after-removal')){throw 'Full admitted maintenance did not retain final-origin/capture/removal ordering'}
  }else{
   if(-not$caught-or$managedRemovalAttempted-or$script:maintenanceEvents.Contains('native-removal')){throw ('Rejected admission reached destructive removal: '+$scenario)}
   if($scenario-ceq'capture-after-stop'-and($null-eq$managedCoreBefore-or-not$managedCoreBefore.Running-or$caught.Message-cne'fixture-capture-after-stop')){throw 'Capture failure lost original before-state/cause'}
   if($scenario -ceq 'low-disk' -and $caught.Message -cne 'GW_SELECTION_DISK_RESERVE'){throw 'Low storage did not fail at the admission check'}
  }
  $script:cases++
 }
}
if($script:chainDisposals -lt 10){throw 'Certificate chains were not disposed'}
@{verdict='PASS';cases=$cases;productionFunctionsExecuted=$true;hostStateMutated=$false;sharedWizardAndLifecyclePolicy=$true}|ConvertTo-Json -Compress
