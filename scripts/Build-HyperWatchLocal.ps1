#Requires -Version 5.1
# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SourcePath,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$SourceCommit,
    [Parameter(Mandatory=$true)][string]$OutputDirectory,
    [Parameter(Mandatory=$true)][string]$StoreDirectory,
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$')][string]$RunIdentity,
    [string]$GatewayBundleDirectory='',
    [string]$PrerequisiteDirectory=''
)
$ErrorActionPreference='Stop'
$output=[IO.Path]::GetFullPath($OutputDirectory)
if(Test-Path -LiteralPath $output){throw 'Local build output must be a new directory; prior builds are never overwritten.'}
$store=[IO.Path]::GetFullPath($StoreDirectory).TrimEnd('\')
if($store.Equals($output.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase) -or $store.StartsWith($output.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase) -or $output.StartsWith($store+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Build output and retained store must be separate trees.'}
foreach($path in @($output,$store)){
    $current=$path
    while($current){
        if(Test-Path -LiteralPath $current){if(((Get-Item -LiteralPath $current -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Linked local output/store refused.'}}
        $parent=[IO.Path]::GetDirectoryName($current);if($parent -eq $current){break};$current=$parent
    }
}
$source=(Resolve-Path -LiteralPath $SourcePath).Path
$git=Join-Path $env:ProgramFiles 'Git\cmd\git.exe'
$tree=(& $git --no-replace-objects -c "safe.directory=$source" -C $source rev-parse ($SourceCommit+'^{tree}')).Trim()
if($LASTEXITCODE -ne 0 -or $tree -cnotmatch '^[0-9a-f]{40}$'){throw 'Cannot establish exact source tree.'}
[void][IO.Directory]::CreateDirectory($output)
$state='BUILDING';$failure=$null
try{
    & (Join-Path $PSScriptRoot 'Build-HyperWatchPackage.ps1') -SourcePath $source -SourceCommit $SourceCommit -OutputDirectory (Join-Path $output 'package') -GatewayBundleDirectory $GatewayBundleDirectory -PrerequisiteDirectory $PrerequisiteDirectory *> (Join-Path $output 'build.log')
    $build=(Get-Content -LiteralPath (Join-Path $output 'build.log')|Select-Object -Last 1)|ConvertFrom-Json
    & (Join-Path $PSScriptRoot 'Test-HyperWatchRelease.ps1') -PackagePath $build.zipPath -ReleaseManifestPath $build.releaseManifestPath -ExpectedSourceCommit $SourceCommit -ExpectedSourceTree $tree *> (Join-Path $output 'package-verification.log')
    if($LASTEXITCODE -ne 0){throw 'Local release/package verifier failed.'}
    $state='PACKAGE_VERIFIED_NATIVE_QUALIFICATION_NOT_RUN'
}catch{$failure=$_.Exception.Message;$state='FAILED';$failure|Out-File (Join-Path $output 'failure.txt') -Encoding utf8}
@{sourceCommit=$SourceCommit;sourceTree=$tree;status=$state;setupExecutableInvoked=$false;nativeQualificationRun=$false;utc=[DateTime]::UtcNow.ToString('o')}|ConvertTo-Json|Set-Content -LiteralPath (Join-Path $output 'LOCAL-BUILD.json') -Encoding utf8
& (Join-Path $PSScriptRoot 'Save-HyperWatchLocalEvidence.ps1') -InputDirectory $output -SourceCommit $SourceCommit -SourceTree $tree -RunIdentity $RunIdentity -Kind package -StoreDirectory $StoreDirectory -ReceiptPath (Join-Path $output 'LOCAL-RETENTION.json')
if($failure){throw $failure}
