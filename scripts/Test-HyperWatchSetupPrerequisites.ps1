# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [ValidateSet('Install','Modify','Repair','Uninstall')][string]$Action='Install',
    [ValidateSet('Standalone','Cluster','Both')][string]$MonitoringProfile='Cluster',
    [ValidateSet('Preserve','CoreOnly','External','LocalManagedWsl')][string]$GatewayMode='Preserve',
    [string]$ExternalGatewayUrl='',
    [ValidatePattern('\A(?:none|[0-9a-f]{64})\z')][string]$SnapshotGatewayBundleSha256,
    [string]$SourcePath='',
    [string]$InstallPath='C:\Program Files\HyperWatch',
    [string]$DataPath='C:\ProgramData\HyperWatch',
    [string]$SetupStateRoot='',
    [string]$SiteName='HyperWatch',
    [string]$HostName='',
    [string]$CertificateThumbprint='',
    [switch]$AllowUntrustedSelfSignedCertificate,
    [string]$IisAppPoolName='HyperWatch',
    [string]$IisSitePath='C:\ProgramData\HyperWatch-Web',
    [string]$ExpectedVersion='',
    [switch]$ActionStateOnly,
    [switch]$GatewayPlanOnly
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# The wizard decodes this output with another code page than this console writes. ASCII escapes keep every path unchanged.
filter ConvertTo-AsciiJson {[regex]::Replace(($_|ConvertTo-Json -Depth 8 -Compress),'[^\x00-\x7f]',{'\u{0:x4}' -f [int][char]$args[0].Value})}

if(-not $SourcePath){$SourcePath=Split-Path -Parent $PSScriptRoot}
$SourcePath=(Resolve-Path -LiteralPath $SourcePath -ErrorAction Stop).Path
if(-not $SetupStateRoot){$SetupStateRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup'}

$packagePath=Join-Path $SourcePath 'package.json'
if(-not(Test-Path -LiteralPath $packagePath -PathType Leaf)){throw 'HyperWatch package.json is missing from SourcePath.'}
$package=Get-Content -LiteralPath $packagePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
if(-not $ExpectedVersion){$ExpectedVersion=[string]$package.version}
if([string]$package.version -ne $ExpectedVersion){throw "Package version $($package.version) does not match ExpectedVersion $ExpectedVersion."}

$module=Join-Path $SourcePath 'scripts\HyperWatch.SetupPrerequisites.psm1'
if(-not(Test-Path -LiteralPath $module -PathType Leaf)){throw 'HyperWatch Setup prerequisite module is missing.'}
Import-Module $module -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Publication.psm1') -ErrorAction Stop
if($GatewayPlanOnly){
    Import-Module (Join-Path $SourcePath 'scripts\HyperWatch.GatewaySetup.psm1') -Force -ErrorAction Stop
    $gatewayPlan=Get-HyperWatchGatewaySetupPlan -Action $Action -GatewayMode $GatewayMode -ExternalGatewayUrl $ExternalGatewayUrl
    if($GatewayMode -ceq 'LocalManagedWsl' -and $Action -cin @('Install','Modify')){
        try{
            Import-Module (Join-Path $SourcePath 'scripts/HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
            $origin=if($HostName){New-HyperWatchPublicationOrigin -HostName $HostName}else{'https://package-plan.invalid'}
            $selection=Get-HyperWatchPackagedGatewaySelection -PackageRoot $SourcePath -PublicOrigin $origin
            $gatewayPlan=Get-HyperWatchVerifiedGatewaySetupPlan -Receipt $selection -Action $Action
        }catch{} # Missing/invalid bytes retain the blocked plan.
    }
    [pscustomobject]@{ok=$gatewayPlan.installationAllowed;gatewayPlan=$gatewayPlan}|ConvertTo-Json -Depth 8 -Compress
    return
}

$actionState=Get-HyperWatchSetupActionState -SetupStateRoot $SetupStateRoot -InstallPath $InstallPath -ExpectedVersion $ExpectedVersion
if($ActionStateOnly){
    [pscustomobject]@{ok=($actionState.state -ne 'blocked');actionState=$actionState} | ConvertTo-AsciiJson
    return
}
$assessment=Get-HyperWatchSetupPrerequisiteAssessment `
    -Action $Action `
    -MonitoringProfile $MonitoringProfile `
    -GatewayMode $GatewayMode `
    -SnapshotGatewayBundleSha256 $SnapshotGatewayBundleSha256 `
    -ExternalGatewayUrl $ExternalGatewayUrl `
    -SourcePath $SourcePath `
    -InstallPath $InstallPath `
    -DataPath $DataPath `
    -SetupStateRoot $SetupStateRoot `
    -SiteName $SiteName `
    -HostName $HostName `
    -CertificateThumbprint $CertificateThumbprint `
    -AllowUntrustedSelfSignedCertificate:$AllowUntrustedSelfSignedCertificate `
    -IisAppPoolName $IisAppPoolName `
    -IisSitePath $IisSitePath `
    -ExpectedVersion $ExpectedVersion

[pscustomobject]@{
    ok=[bool]$assessment.ok
    actionState=$actionState
    assessment=$assessment
} | ConvertTo-AsciiJson
