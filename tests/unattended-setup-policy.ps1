# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '..\scripts\HyperWatch.GatewaySetup.psm1') -Force -ErrorAction Stop
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Invoke-HyperWatchUnattended.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Unattended entry point does not parse'}
$function=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'ConvertTo-HyperWatchUnattendedParameters'},$true)
. ([scriptblock]::Create($function.Extent.Text))
$jsonFunction=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'ConvertFrom-HyperWatchUnattendedPlanJson'},$true)
if($null -eq $jsonFunction){throw 'Actual unattended JSON reader is missing'}
. ([scriptblock]::Create($jsonFunction.Extent.Text))
$cases=0
function Accept($Plan){$script:cases++;ConvertTo-HyperWatchUnattendedParameters $Plan}
function Reject($Plan){
    $rejected=$false
    try{$null=ConvertTo-HyperWatchUnattendedParameters $Plan}catch{$rejected=$true}
    if(-not $rejected){throw ('Unsafe unattended plan accepted: '+($Plan|ConvertTo-Json -Compress))}
    $script:cases++
}
foreach($profile in @('Standalone','Cluster','Both')){
    $result=Accept ([pscustomobject]@{Action='Install';MonitoringProfile=$profile;HostName='management.example.invalid';BootstrapAdministrator='FIXTURE\admin';CreateLocalCertificate=$true;AllowUntrustedSelfSignedCertificate=$true})
    if($result.Parameters.MonitoringProfile -ne $profile -or -not $result.CreateLocalCertificate -or $result.Parameters.ContainsKey('CreateLocalCertificate')){throw 'Certificate option leaked to lifecycle or profile changed'}
}
foreach($action in @('Modify','Repair','Uninstall')){$result=Accept ([pscustomobject]@{Action=$action});if($result.Parameters.Action -ne $action){throw 'Lifecycle action changed'}}
$result=Accept ([pscustomobject]@{Action='Uninstall';RemoveData=$true;RemoveOwnedPrerequisites=$true;RecoverRetainedData=$true})
if(-not $result.Parameters.RemoveData){throw 'Explicit disposal option lost'}
$result=Accept ([pscustomobject]@{Action='Uninstall';CleanupFailedInstall=$true})
if(-not $result.Parameters.CleanupFailedInstall){throw 'Failed-Install cleanup option lost'}
foreach($plan in @(
    [pscustomobject]@{Action='Repair';CleanupFailedInstall=$true},
    [pscustomobject]@{Action='Uninstall';CleanupFailedInstall=$true;RemoveData=$true},
    [pscustomobject]@{Action='Uninstall';CleanupFailedInstall=$true;RemoveOwnedPrerequisites=$true},
    [pscustomobject]@{Action='Uninstall';CleanupFailedInstall='true'}
)){Reject $plan}
foreach($property in @('SourcePath','Script','Command','ServicePassword','ServicePasswordFile','TestLocalSystem','TestNativeService')){Reject ([pscustomobject]@{Action='Repair';$property='untrusted'})}
foreach($plan in @(
    [pscustomobject]@{Action='Upgrade'},[pscustomobject]@{Action='install'},[pscustomobject]@{Action='Repair';actionTypo='Install'},
    [pscustomobject]@{Action='Install';MonitoringProfile='Both'},[pscustomobject]@{Action='Install';MonitoringProfile='All';BootstrapAdministrator='FIXTURE\admin'},
    [pscustomobject]@{Action='Uninstall';RemoveData='true'},[pscustomobject]@{Action='Uninstall';RemoveData=1},
    [pscustomobject]@{Action='Repair';HostName="bad`nhost"},[pscustomobject]@{Action='Repair';HostName=@('one','two')},
    [pscustomobject]@{Action='Repair';CreateLocalCertificate=$true},
    [pscustomobject]@{Action='Install';MonitoringProfile='Both';BootstrapAdministrator='FIXTURE\admin';HostName='fixture.invalid';CreateLocalCertificate=$true},
    [pscustomobject]@{Action='Uninstall';RecoverRetainedData=$true},@(),$null
)){Reject $plan}
foreach($text in @(
    '{"Action":"Repair"}',
    " `t{`r`n `"Action`" : `"Repair`", `"RemoveData`" : false } `n",
    '{"Act\u0069on":"Repair","InstallPath":"C:\\Program Files\\HyperWatch"}',
    '{"Action":"Modify","SiteName":"braces{}:comma,quote\"slash\\unicode\u0041","RemoveData":false}'
)){
    $parsed=ConvertFrom-HyperWatchUnattendedPlanJson $text
    $null=Accept $parsed
}
$decoded=ConvertFrom-HyperWatchUnattendedPlanJson '{"Act\u0069on":"Repair","InstallPath":"C:\\Program Files\\HyperWatch"}'
if($decoded.Action -cne 'Repair' -or $decoded.InstallPath -cne 'C:\Program Files\HyperWatch'){throw 'JSON escapes changed valid plan values'}
foreach($text in @(
    '{"Action":"Uninstall","Action":"Repair"}',
    '{"Action":"Uninstall","Act\u0069on":"Repair"}',
    '{"action":"Uninstall","Action":"Repair"}',
    '{"Action":"Repair","RemoveData":true,"RemoveData":false}',
    '{"Action":"Repair","GatewayMode":"LocalManagedWsl","GatewayMode":"CoreOnly"}',
    '{"Action":"Repair","HostName":{"value":"host"}}',
    '{"Action":"Repair","HostName":["host"]}',
    '{"Action":"Repair","RemoveData":null}',
    '{"Action":"Repair","RemoveData":1}',
    '{"Action":"Repair",}',
    '[{"Action":"Repair"}]',
    '{"Action":"Repair"} trailing',
    '{"Action":"Repair","HostName":"bad\q"}',
    ('{"Action":"Repair","SiteName":"'+('x'*65536)+'"}')
)){
    $rejected=$false
    try{$null=ConvertFrom-HyperWatchUnattendedPlanJson $text}catch{$rejected=$true}
    if(-not $rejected){throw 'Ambiguous or invalid raw unattended JSON was accepted'}
    $cases++
}
# Keep the managed converter in a fresh caller scope: publication helpers loaded
# inside GatewaySelection do not become visible to the unattended caller.
if(Get-Command New-HyperWatchPublicationOrigin -ErrorAction SilentlyContinue){throw 'Managed origin regression requires an unpolluted caller scope'}
$packageRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$expectedPackageRoot=$packageRoot
$scriptsRoot=Join-Path $packageRoot 'scripts'
$converterSource=$function.Extent.Text.Replace('$PSScriptRoot',("'"+$scriptsRoot.Replace("'","''")+"'"))
$entryImports=@($ast.FindAll({param($n)$n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -ceq 'Import-Module' -and $n.Extent.StartOffset -lt $function.Extent.StartOffset},$true))
foreach($entryImport in $entryImports){
    . ([scriptblock]::Create($entryImport.Extent.Text.Replace('$PSScriptRoot',("'"+$scriptsRoot.Replace("'","''")+"'"))))
}
$script:managedOriginObserved=$null
& {
    # The gateway artifact provider is inert; origin canonicalization and the
    # actual converter's dependency imports execute from the production source.
    function Import-Module {
        [CmdletBinding()]param([string]$Name)
        if($Name -ceq (Join-Path $scriptsRoot 'HyperWatch.GatewaySelection.psm1')){return}
        throw 'Unexpected managed converter dependency'
    }
    function Get-HyperWatchPackagedGatewaySelection($PackageRoot,$PublicOrigin){
        if($PackageRoot -cne $expectedPackageRoot){throw 'Managed package root changed'}
        $script:managedOriginObserved=$PublicOrigin
        return [pscustomobject]@{inertSelection=$true}
    }
    function Get-HyperWatchVerifiedGatewaySetupPlan($Receipt,$Action){
        if(-not$Receipt.inertSelection -or $Action -cne 'Modify'){throw 'Unexpected managed selection'}
        return [pscustomobject]@{installationAllowed=$true;effectiveMode='LocalManagedWsl'}
    }
    . ([scriptblock]::Create($converterSource))
    $result=ConvertTo-HyperWatchUnattendedParameters ([pscustomobject]@{Action='Modify';GatewayMode='LocalManagedWsl';HostName='Management.Example.Invalid'})
    if($script:managedOriginObserved -cne 'https://management.example.invalid' -or -not$result.GatewayPlan.installationAllowed){throw 'Managed caller origin was not resolved canonically'}
    $wrongRootRejected=$false
    try{$null=Get-HyperWatchPackagedGatewaySelection -PackageRoot (Join-Path $expectedPackageRoot 'foreign') -PublicOrigin 'https://management.example.invalid'}catch{$wrongRootRejected=$true}
    if(-not$wrongRootRejected){throw 'Inert managed provider accepted a different package root'}
}
$cases+=2
@{state='PASS_UNATTENDED_PLAN_POLICY';cases=$cases}|ConvertTo-Json -Compress
