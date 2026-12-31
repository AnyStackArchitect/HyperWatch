# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Uninstall-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Uninstall source did not parse.'}
foreach($name in @('Assert-NoManagedReparsePoint','Assert-NoManagedReparseDescendants','Assert-HyperWatchInstalledApplication','Remove-PackageOwnedFile','Assert-HyperWatchOwnedIisRemovalComplete')){
    $definition=$ast.Find({param($node) $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name},$true)
    if(-not $definition){throw "Missing production function $name"}
    . ([scriptblock]::Create($definition.Extent.Text))
}
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('hw-uninstall-identity-'+[guid]::NewGuid().ToString('N'))
$required=@('scripts\Start-HyperWatchCore.ps1','scripts\Start-HyperWatchCollector.ps1','scripts\Start-HyperWatchHostHelper.ps1','scripts\Manage-HyperWatchServices.ps1','runtime\service\HyperWatch.ServiceHost.exe','runtime\node\node.exe','src\bootstrap.mjs')
function Assert-Rejected([string]$Expected){
    try{Assert-HyperWatchInstalledApplication $fixture '1.3.0'}catch{
        if($_.Exception.Message -notlike "*$Expected*"){throw}
        return
    }
    throw "Uninstall accepted invalid installed identity: $Expected"
}
try{
    New-Item -ItemType Directory -Path $fixture | Out-Null
    foreach($relative in $required){
        $file=Join-Path $fixture $relative
        New-Item -ItemType Directory -Path (Split-Path $file -Parent) -Force | Out-Null
        Set-Content -LiteralPath $file -Value 'fixture' -Encoding UTF8
    }
    $package=Join-Path $fixture 'package.json'
    Set-Content -LiteralPath $package -Value '{"name":"hyperwatch","version":"1.3.0"}' -Encoding UTF8
    Assert-HyperWatchInstalledApplication $fixture '1.3.0'
    foreach($relative in $required){
        $file=Join-Path $fixture $relative
        Remove-Item -LiteralPath $file -Force
        Assert-Rejected "missing required HyperWatch-owned file $relative"
        Set-Content -LiteralPath $file -Value 'fixture' -Encoding UTF8
    }
    Set-Content -LiteralPath $package -Value '{"name":"another-product","version":"1.3.0"}' -Encoding UTF8
    Assert-Rejected 'package identity is not HyperWatch'
    Set-Content -LiteralPath $package -Value '{"name":"hyperwatch","version":"1.2.0"}' -Encoding UTF8
    Assert-Rejected 'version does not match'
    Set-Content -LiteralPath (Join-Path $fixture 'scripts\Start-HyperWatch.ps1') -Value 'legacy fixture' -Encoding UTF8
    Assert-HyperWatchInstalledApplication $fixture '1.2.0'
    $script:PublicationPackageRoot=Join-Path $fixture 'installed-reference'
    $script:PackageRoot=Join-Path $fixture 'different-caller-build'
    $relative='iis\bin\HyperWatch.WindowsAuthBridge.dll'
    foreach($reference in @($script:PublicationPackageRoot,$script:PackageRoot)){
        New-Item -ItemType Directory -Path (Split-Path (Join-Path $reference $relative) -Parent) -Force|Out-Null
    }
    Set-Content -LiteralPath (Join-Path $script:PublicationPackageRoot $relative) -Value 'original compiled build' -Encoding UTF8
    Set-Content -LiteralPath (Join-Path $script:PackageRoot $relative) -Value 'different compiled build of same version' -Encoding UTF8
    $live=Join-Path $fixture 'published-bridge.dll'
    Copy-Item -LiteralPath (Join-Path $script:PublicationPackageRoot $relative) -Destination $live
    Remove-PackageOwnedFile $live $relative
    if(Test-Path -LiteralPath $live){throw 'Different caller build prevented removal of exact installed publication bytes.'}
    Set-Content -LiteralPath $live -Value 'unowned modified DLL' -Encoding UTF8
    Remove-PackageOwnedFile $live $relative
    if(-not(Test-Path -LiteralPath $live)){throw 'Modified publication was deleted without ownership proof.'}
    function Get-Website { [CmdletBinding()]param(); return [pscustomobject]@{Name='owned-fixture-site'} }
    $iis=[pscustomobject]@{siteCreated=$true;siteName='owned-fixture-site';appPoolCreated=$false;sitePathCreated=$false}
    $rejected=$false
    try{Assert-HyperWatchOwnedIisRemovalComplete $iis}catch{
        if($_.Exception.Message -notlike '*retaining application and Setup ownership ledger*'){throw}
        $rejected=$true
    }
    if(-not $rejected){throw 'Retained owned IIS site was incorrectly reported as complete cleanup.'}
    $iis.siteCreated=$false;$iis.sitePathCreated=$true;$iis|Add-Member -NotePropertyName sitePath -NotePropertyValue $fixture
    $rejected=$false
    try{Assert-HyperWatchOwnedIisRemovalComplete $iis}catch{
        if($_.Exception.Message -notlike '*publication directory remains*'){throw}
        $rejected=$true
    }
    if(-not $rejected){throw 'Retained owned publication directory was incorrectly reported as complete cleanup.'}
    Write-Host 'Uninstall installed identity validation passed: native payload, seven missing-file refusals, name/version refusals, legacy payload.'
    Write-Host 'Publication ownership regression passed: different caller build, modified DLL refusal, retained IIS site/directory failures.'
}finally{
    if((Split-Path $fixture -Parent) -ne ([IO.Path]::GetTempPath()).TrimEnd('\')){throw 'Fixture cleanup escaped temporary directory.'}
    Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction Stop
}
