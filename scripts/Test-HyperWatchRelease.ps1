# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)][string]$PackagePath,
    [Parameter(Mandatory=$true)][string]$ReleaseManifestPath,
    [string]$ExpectedSourceCommit = '',
    [ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedSourceTree = ''
)
$ErrorActionPreference='Stop'
$PowerShellExe=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
if(-not(Test-Path -LiteralPath $PowerShellExe -PathType Leaf)){throw 'Windows PowerShell was not found in System32.'}

if($PSVersionTable.PSEdition -ne 'Desktop'){
    # Archives are read with Windows PowerShell's own .NET.
    $arguments=@(foreach($name in $PSBoundParameters.Keys){"-$name";[string]$PSBoundParameters[$name]})
    & $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath @arguments
    if($LASTEXITCODE -ne 0){throw 'Release verification failed in Windows PowerShell.'}
    return
}

$package=(Resolve-Path -LiteralPath $PackagePath).ProviderPath
$release=(Resolve-Path -LiteralPath $ReleaseManifestPath).ProviderPath
if([IO.Path]::GetExtension($package) -ne '.zip'){ throw 'PackagePath must be the release ZIP archive.' }

Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ReleaseArchive.psm1') -ErrorAction Stop

# Read once, so every check uses the same release manifest.
if((Get-Item -LiteralPath $release -Force).Length -gt 1MB){throw 'Release manifest is too large.'}
$releaseBytes=[IO.File]::ReadAllBytes($release)
$releaseReader=[IO.StreamReader]::new([IO.MemoryStream]::new($releaseBytes),[Text.Encoding]::UTF8,$true)
try{$manifest=$releaseReader.ReadToEnd() | ConvertFrom-Json}finally{$releaseReader.Dispose()}
if($manifest.formatVersion -ne 1){ throw 'Release manifest format is unsupported.' }
if(-not $manifest.packageVersion){ throw 'Release manifest packageVersion is missing.' }
if([string]$manifest.sourceCommit -notmatch '^[0-9a-f]{40}$'){ throw 'Release manifest sourceCommit is invalid.' }
if($ExpectedSourceCommit -and [string]$manifest.sourceCommit -ne $ExpectedSourceCommit.ToLowerInvariant()){
    throw "Release manifest source commit $($manifest.sourceCommit) does not match expected $ExpectedSourceCommit."
}
$packageName=[IO.Path]::GetFileName($package)
if([string]$manifest.packageFile -ne $packageName){
    throw "Release manifest packageFile $($manifest.packageFile) does not match $packageName."
}

$validator=Join-Path $PSScriptRoot 'Test-HyperWatchPackage.ps1'
$limits=New-HyperWatchArchiveLimits
$staging=$null
$archive=$null
$failure=$null
try{
    # The download can be replaced at any time. Copy it into private staging and
    # keep that copy open, without write or delete sharing, until validation ends.
    $staging=New-HyperWatchVerificationDirectory
    $stagedPackage=Join-Path $staging.path $packageName
    $archive=[HyperWatch.ReleaseArchive]::Stage($package,$stagedPackage,$limits)
    $packageBytes=$archive.Length
    $actualZip=[HyperWatch.ReleaseArchive]::Sha256($archive)
    if($actualZip -ne [string]$manifest.packageSha256){
        throw 'Release package SHA-256 does not match the external release manifest.'
    }
    if ($manifest.packageManifestSha256 -isnot [string] -or $manifest.packageManifestSha256 -notmatch '\A[0-9a-f]{64}\z') {
        throw 'Release manifest packageManifestSha256 is missing or invalid.'
    }
    $innerHash=[HyperWatch.ReleaseArchive]::EntrySha256($archive,'PACKAGE-MANIFEST.json',$limits)
    if(-not $innerHash){throw 'Expected one root PACKAGE-MANIFEST.json in the release ZIP.'}
    if ($innerHash -ne $manifest.packageManifestSha256) {
        throw 'Embedded PACKAGE-MANIFEST.json SHA-256 does not match the external release manifest.'
    }

    # The validator checks both digests again on the bytes it extracts.
    $validationArgs=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$validator,'-PackagePath',$stagedPackage,'-StagingParent',$staging.path,'-ExpectedPackageSha256',$actualZip,'-ExpectedPackageManifestSha256',$innerHash,'-ExpectedVersion',[string]$manifest.packageVersion,'-ExpectedSourceCommit',[string]$manifest.sourceCommit)
    if($ExpectedSourceTree){$validationArgs+=@('-ExpectedSourceTree',$ExpectedSourceTree)}
    & $PowerShellExe @validationArgs
    if($LASTEXITCODE -ne 0){ throw 'Internal package validation failed after external release digest verification.' }
}
catch{$failure=$_;throw}
finally{
    if($archive){$archive.Dispose()}
    if($staging){
        try{Remove-HyperWatchVerificationDirectory $staging}
        catch{if($failure){Write-Warning $_.Exception.Message}else{throw}}
    }
}

[pscustomobject]@{
    ok=$true
    packageVersion=[string]$manifest.packageVersion
    sourceCommit=[string]$manifest.sourceCommit
    packageFile=$packageName
    packageBytes=$packageBytes
    packageSha256=$actualZip
    packageManifestSha256=$innerHash
    releaseManifest=$release
    releaseManifestSha256=[HyperWatch.ReleaseArchive]::Sha256([IO.MemoryStream]::new($releaseBytes))
} | ConvertTo-Json -Compress
