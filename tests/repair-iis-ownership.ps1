# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([string]$SetupSource=(Join-Path $PSScriptRoot '..\scripts\Setup-HyperWatch.ps1'))
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($SetupSource,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Setup source parse failed'}
$definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Ensure-IisSite'},$true)
. ([scriptblock]::Create($definition.Extent.Text))
$certificateBoundary=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-HyperWatchSetupHttpsCertificate'},$true)
. ([scriptblock]::Create($certificateBoundary.Extent.Text))
# This fixture isolates IIS ownership using an already-admitted certificate;
# setup-certificate-admission.ps1 exercises actual shared certificate policy.
function Get-HyperWatchSetupCertificateCheck {return [pscustomobject]@{state='ready'}}
$AllowUntrustedSelfSignedCertificate=$false
$TestLocalSystem=$false;$HostName='fixture.example';$SiteName='Fixture';$IisAppPoolName='Fixture';$script:IisSitePath='C:\Fixture\Web'
$CertificateThumbprint='A'*40
function Import-Module {[CmdletBinding()]param($Name)}
function Get-Item {[CmdletBinding()]param($Path)
    if($Path -like 'Cert:*'){return [pscustomobject]@{HasPrivateKey=$true;NotBefore=[DateTime]::UtcNow.AddDays(-1);NotAfter=[DateTime]::UtcNow.AddDays(10);EnhancedKeyUsageList=@([pscustomobject]@{ObjectId='1.3.6.1.5.5.7.3.1'})}}
    return [pscustomobject]@{managedRuntimeVersion='v4.0';managedPipelineMode='Integrated'}
}
function Get-Website {[CmdletBinding()]param($Name) return [pscustomobject]@{Name=$SiteName;PhysicalPath=$script:actualPath;ApplicationPool=$IisAppPoolName}}
function Get-WebBinding {[CmdletBinding()]param($Name,$Protocol) return [pscustomobject]@{protocol='https';bindingInformation='*:443:fixture.example'}}
function Get-IisBindingThumbprint($Binding){return $CertificateThumbprint}
function Get-WebApplication {[CmdletBinding()]param($Site,$Name) return [pscustomobject]@{PhysicalPath='C:\Fixture\Web\app'}}
function Test-Path {[CmdletBinding()]param($Path,$PathType) return $true}
function Select-String {[CmdletBinding()]param($LiteralPath,$Pattern,[switch]$Quiet) return $true}
function Assert-SafeIisSitePath($Path){}
function Set-StateProperty($Object,$Name,$Value){$Object[$Name]=$Value}
function Save-State($State){$script:saved=$State|ConvertTo-Json -Depth 6|ConvertFrom-Json}
$cases=0
foreach($Action in @('Repair','Modify')){
    foreach($flags in @(@($true,$true,$true),@($false,$false,$false),@($true,$false,$true))){
        $script:actualPath='C:\Fixture\Web'
        $state=@{iis=@{siteCreated=$flags[0];appPoolCreated=$flags[1];sitePathCreated=$flags[2];sniReservationCreated=$true;certificateThumbprint=$CertificateThumbprint}}
        Ensure-IisSite $state
        if($script:saved.iis.siteCreated -ne $flags[0] -or $script:saved.iis.appPoolCreated -ne $flags[1] -or $script:saved.iis.sitePathCreated -ne $flags[2] -or -not $script:saved.iis.sniReservationCreated){throw "$Action changed lifetime IIS ownership"}
        $cases++
    }
}
$Action='Install';$rejected=$false
try{Ensure-IisSite $state}catch{if($_.Exception.Message -notmatch 'will not adopt'){throw};$rejected=$true}
if(-not $rejected){throw 'Clean Install adopted an existing IIS site'};$cases++
$Action='Repair';$script:actualPath='C:\SomeoneElse';$rejected=$false
try{Ensure-IisSite $state}catch{if($_.Exception.Message -notmatch 'different physical path'){throw};$rejected=$true}
if(-not $rejected){throw 'Repair accepted a changed site path'};$cases++
@{verdict='PASS';cases=$cases;productionFunctionExecuted=$true;systemResourcesMutated=$false}|ConvertTo-Json -Compress
