# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PackagePath,
    [Parameter(Mandatory=$true)][string]$SetupStatePath,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{32}$')][string]$RunId,
    [Parameter(Mandatory=$true)][ValidatePattern('^S-1-[0-9]+(?:-[0-9]+)+$')][string]$TaskUserSid,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedManifestSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedLauncherSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedModuleSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedSetupSha256,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-fA-F]{64}$')][string]$ExpectedTrustSha256,
    [Parameter(Mandatory=$true)][ValidateSet('signed','unsigned')][string]$SigningMode
)

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$child=$null
try{
# This runs once. If it cannot reopen Setup, it must not try at every sign-in.
$ErrorActionPreference='Continue'
$null=& (Join-Path ([Environment]::SystemDirectory) 'schtasks.exe') /Delete /F /TN 'HyperWatch Setup Resume' 2>&1
$ErrorActionPreference='Stop'

$package=[IO.Path]::GetFullPath($PackagePath).TrimEnd('\','/')
$statePath=[IO.Path]::GetFullPath($SetupStatePath)
$programData=[IO.Path]::GetFullPath([Environment]::GetFolderPath('CommonApplicationData')).TrimEnd('\','/')
$expectedPackage=Join-Path $programData ('HyperWatch-Resume-'+$RunId.ToLowerInvariant())
$expectedState=Join-Path $programData 'HyperWatch-Setup\setup-state.json'
if(-not $package.Equals($expectedPackage,[StringComparison]::OrdinalIgnoreCase) -or
   -not $statePath.Equals($expectedState,[StringComparison]::OrdinalIgnoreCase)){
    throw 'Protected resume paths do not match the pending prerequisite checkpoint.'
}

$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
if(-not $identity.User -or $identity.User.Value -cne $TaskUserSid -or
   -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
    throw 'Protected resume requires the original elevated administrator identity.'
}

$launcher=[IO.Path]::GetFullPath($PSCommandPath)
$module=Join-Path $package 'scripts\HyperWatch.ProtectedState.psm1'
$setup=Join-Path $package 'HyperWatch-Setup.exe'
$trust=Join-Path $package 'HyperWatch.PackageTrust.ps1'
$manifestPath=Join-Path $package 'PACKAGE-MANIFEST.json'
if(-not $launcher.Equals((Join-Path $package 'scripts\HyperWatch.SetupResume.ps1'),[StringComparison]::OrdinalIgnoreCase)){
    throw 'Protected resume launcher path is invalid.'
}

function Get-HyperWatchResumeSha256([string]$Path){
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
}

$expected=@{}
$expected[$launcher]=$ExpectedLauncherSha256.ToLowerInvariant()
$expected[$module]=$ExpectedModuleSha256.ToLowerInvariant()
$expected[$setup]=$ExpectedSetupSha256.ToLowerInvariant()
$expected[$trust]=$ExpectedTrustSha256.ToLowerInvariant()
$expected[$manifestPath]=$ExpectedManifestSha256.ToLowerInvariant()
foreach($entry in $expected.GetEnumerator()){
    if((Get-HyperWatchResumeSha256 $entry.Key) -cne $entry.Value){
        throw ('Protected resume file hash changed: '+[IO.Path]::GetFileName($entry.Key))
    }
}

# The scheduled task was created only after native custody checks on this path.
# Recheck the complete retained tree, its ancestry, owners, mutable ACEs,
# reparse status, regular-file identities, and single-link files before use.
Import-Module $module -Force -ErrorAction Stop
Assert-HyperWatchInstalledExecutionTrust -Path $package

function Remove-HyperWatchResumeTree([string]$Path,[string]$Expected){
    if(-not(Test-Path -LiteralPath $Path -PathType Container)){return}
    $full=[IO.Path]::GetFullPath($Path).TrimEnd('\','/')
    if(-not $full.Equals($Expected,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Protected resume cleanup path changed.'
    }
    Assert-HyperWatchInstalledExecutionTrust -Path $full
    Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction Stop
}

# Setup may have finished, or removed HyperWatch, without this task, for example
# from the command line. Then nothing is left to resume and nothing to say.
$checkpoint=$null
$pending=Test-Path -LiteralPath $statePath
if($pending){
    Assert-HyperWatchStateObject -Path $statePath
    $checkpoint=Get-Content -LiteralPath $statePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $pending=$checkpoint -isnot [pscustomobject] -or [string]$checkpoint.pendingRunId -ceq $RunId
}
if(-not $pending){
    try{Remove-HyperWatchResumeTree $package $expectedPackage}catch{}
    exit 0
}
if($checkpoint -isnot [pscustomobject] -or [string]$checkpoint.pendingRunId -cne $RunId -or
   [string]$checkpoint.pendingAction -cnotin @('Install','Modify') -or
   $checkpoint.prerequisites.rebootRequired -ne $true -or
   [string]$checkpoint.prerequisites.restartPackageManifestSha256 -cne $ExpectedManifestSha256.ToLowerInvariant()){
    throw 'Protected resume checkpoint no longer authorizes this package and action.'
}

$manifest=Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
if($manifest -isnot [pscustomobject] -or [string]$checkpoint.packageVersion -cne [string]$manifest.packageVersion -or
   [string]$manifest.setupBootstrapper.path -cne 'HyperWatch-Setup.exe' -or
   -not [string]::Equals([string]$manifest.setupBootstrapper.sha256,$ExpectedSetupSha256,[StringComparison]::OrdinalIgnoreCase)){
    throw 'Protected resume package identity does not match its build manifest.'
}

if($SigningMode -ceq 'signed'){
    $setupSignature=Get-AuthenticodeSignature -LiteralPath $setup
    $trustSignature=Get-AuthenticodeSignature -LiteralPath $trust
    $manifestThumbprint=[string]$manifest.signing.certificateThumbprint
    if($setupSignature.Status -ne 'Valid' -or $trustSignature.Status -ne 'Valid' -or
       -not $setupSignature.SignerCertificate -or -not $trustSignature.SignerCertificate -or
       -not [string]::Equals($setupSignature.SignerCertificate.Thumbprint,$trustSignature.SignerCertificate.Thumbprint,[StringComparison]::OrdinalIgnoreCase) -or
       -not [string]::Equals($setupSignature.SignerCertificate.Thumbprint,$manifestThumbprint,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Protected resume Authenticode identity is invalid.'
    }
}elseif($manifest.signing.signed -eq $true){
    throw 'Protected resume signing policy differs from the package manifest.'
}

$stage=''
$child=$null
try{
    # Setup is a windowed program: PowerShell waits for it, and reads its output
    # and exit code, only when it is piped to another command.
    $stageLines=@(& $setup '--stage-package-for-resume' | ForEach-Object {[string]$_} | Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
    if($LASTEXITCODE -ne 0){throw 'Protected resume package revalidation failed.'}
    if($stageLines.Count -ne 1){throw 'Protected resume staging returned an invalid path.'}
    $stage=[IO.Path]::GetFullPath($stageLines[0]).TrimEnd('\','/')
    if(-not [string]::Equals((Split-Path -Parent $stage),$programData,[StringComparison]::OrdinalIgnoreCase) -or
       (Split-Path -Leaf $stage) -cnotmatch '^HyperWatch-Bootstrap-[0-9a-f]{32}$'){
        throw 'Protected resume staging escaped Windows ProgramData.'
    }
    Assert-HyperWatchInstalledExecutionTrust -Path $stage
    $stagedSetup=Join-Path $stage 'HyperWatch-Setup.exe'
    if((Get-HyperWatchResumeSha256 $stagedSetup) -cne $ExpectedSetupSha256.ToLowerInvariant()){
        throw 'Revalidated resume bootstrapper identity changed.'
    }

    $child=Start-Process -FilePath $stagedSetup -WorkingDirectory $stage -PassThru -ErrorAction Stop
    # Setup now runs from a fresh verified copy. It may keep a new package for a
    # second restart before it exits, so remove this one now and not afterwards.
    try{Remove-HyperWatchResumeTree $package $expectedPackage}catch{}
    $child.WaitForExit()
}
finally{
    if($stage -and ($null -eq $child -or $child.HasExited)){
        try{Remove-HyperWatchResumeTree $stage $stage}catch{}
    }
}
}catch{
    if($null -eq $child){
        # Nobody sees this hidden window, and the person expects Setup to reopen.
        Add-Type -AssemblyName System.Windows.Forms
        $null=[Windows.Forms.MessageBox]::Show(
            'HyperWatch Setup could not reopen by itself. Open HyperWatch Setup, select Resume and choose Next.'+[Environment]::NewLine+[Environment]::NewLine+$_.Exception.Message,
            'HyperWatch Setup')
    }
    exit 1
}
