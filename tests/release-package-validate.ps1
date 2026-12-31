# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$RepoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$work=Join-Path $env:TEMP ("HyperWatchReleaseGate." + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
    $sourceCommit=(& git -c "safe.directory=$RepoRoot" -C $RepoRoot rev-parse HEAD | Select-Object -Last 1).Trim().ToLowerInvariant()
    if ($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$') {
        throw 'Unable to resolve exact release candidate commit.'
    }

    $artifactDir=Join-Path $work 'artifacts'
    $buildRaw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Build-HyperWatchPackage.ps1') -SourcePath $RepoRoot -OutputDirectory $artifactDir -SourceCommit $sourceCommit
    if ($LASTEXITCODE -ne 0) { throw '1.3.9 release package build failed.' }
    $build=$buildRaw | Select-Object -Last 1 | ConvertFrom-Json

    if (-not (Test-Path ([string]$build.zipPath) -PathType Leaf)) { throw 'Release ZIP was not produced.' }
    if (-not (Test-Path ([string]$build.releaseManifestPath) -PathType Leaf)) { throw 'External release manifest was not produced.' }

    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Test-HyperWatchRelease.ps1') -PackagePath ([string]$build.zipPath) -ReleaseManifestPath ([string]$build.releaseManifestPath) -ExpectedSourceCommit $sourceCommit | Out-Host
    if ($LASTEXITCODE -ne 0) { throw 'Exact release ZIP and external release manifest did not validate.' }

    $validManifest=Get-Content -LiteralPath $build.releaseManifestPath -Raw | ConvertFrom-Json
    foreach($case in @('incorrect','array')){
        $sidecar=$validManifest.PSObject.Copy()
        if($case -ceq 'incorrect'){
            $sidecar.packageManifestSha256='0'*64
            $expectedError='Embedded PACKAGE-MANIFEST.json SHA-256'
        }else{
            $sidecar.packageManifestSha256=@($validManifest.packageManifestSha256)
            $expectedError='packageManifestSha256 is missing or invalid'
        }
        $sidecarPath=Join-Path $work ($case+'-inner-manifest.release.json')
        $sidecar | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $sidecarPath -Encoding UTF8
        $savedErrorActionPreference=$ErrorActionPreference
        try{
            $ErrorActionPreference='Continue'
            $verifierOutput=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Test-HyperWatchRelease.ps1') -PackagePath $build.zipPath -ReleaseManifestPath $sidecarPath 2>&1
            $innerDigestExit=$LASTEXITCODE
        }finally{$ErrorActionPreference=$savedErrorActionPreference}
        if($innerDigestExit -eq 0 -or ($verifierOutput -join ' ') -notmatch [regex]::Escape($expectedError)){
            throw "Verifier failed to reject the $case digest for the expected reason."
        }
    }

    # Exercise the real package through filesystem path aliases without changing
    # system short-name policy, services, tasks, or any installed application.
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class HyperWatchPackagePathFixture {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern uint GetLongPathName(string input, StringBuilder output, uint size);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern uint GetShortPathName(string input, StringBuilder output, uint size);
}
'@
    $stage=[string]$build.stagePath
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'gateway-owner-package-validate.ps1') -PackagePath $stage | Out-Host
    if($LASTEXITCODE -ne 0){throw 'Gateway owner library package regression failed.'}
    # Execute the compiled EXE's same protected snapshot verifier used by GUI
    # Install. Metadata-only validation missed the unsigned installer failure.
    function Assert-ExecutablePackageVerification([bool]$ExpectedSuccess,[string]$Case){
        $before=@(Get-ChildItem ([Environment]::GetFolderPath('CommonApplicationData')) -Directory -Filter 'HyperWatch-Bootstrap-*' | ForEach-Object {$_.FullName})
        $start=New-Object Diagnostics.ProcessStartInfo
        $start.FileName=(Join-Path $stage 'HyperWatch-Setup.exe')
        $start.Arguments='--verify-package'
        $start.UseShellExecute=$false
        $start.CreateNoWindow=$true
        $process=[Diagnostics.Process]::Start($start)
        $null=$process.Handle
        try{
            if(-not $process.WaitForExit(90000)){ $process.Kill(); throw "Setup verification timed out: $Case" }
            if(($process.ExitCode -eq 0) -ne $ExpectedSuccess){throw "Setup EXE verification case failed: $Case Exit=$($process.ExitCode)"}
        }finally{$process.Dispose()}
        $leaked=@(Get-ChildItem ([Environment]::GetFolderPath('CommonApplicationData')) -Directory -Filter 'HyperWatch-Bootstrap-*' | Where-Object {$before -notcontains $_.FullName})
        if($leaked.Count){throw "Setup verification leaked protected staging: $Case"}
    }
    Assert-ExecutablePackageVerification $true 'clean unsigned package'
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'unattended-setup-native.ps1') -PackagePath $stage
    if($LASTEXITCODE -ne 0){throw 'Production unattended EXE validation failed'}
    $nodeNotice=Join-Path $stage 'THIRD-PARTY-NOTICES\Node.js-24.24.0-LICENSE.txt'
    $nodeNoticeOriginal=[IO.File]::ReadAllBytes($nodeNotice)
    try{
        Add-Content -LiteralPath $nodeNotice -Value '# altered license content'
        Assert-ExecutablePackageVerification $false 'tampered Node.js license/third-party notices'
        $savedErrorActionPreference=$ErrorActionPreference
        try{
            $ErrorActionPreference='Continue'
            & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Test-HyperWatchPackage.ps1') -PackagePath $stage -ExpectedSourceCommit $sourceCommit 2>$null | Out-Null
            $tamperedNoticeExit=[int]$LASTEXITCODE
        }finally{$ErrorActionPreference=$savedErrorActionPreference}
        if($tamperedNoticeExit -eq 0){throw 'Tampered Node.js license unexpectedly passed package verification.'}
    }finally{[IO.File]::WriteAllBytes($nodeNotice,$nodeNoticeOriginal)}
    $movedNodeNotice=Join-Path $work 'missing-node-license.txt'
    Move-Item -LiteralPath $nodeNotice -Destination $movedNodeNotice
    try{
        Assert-ExecutablePackageVerification $false 'missing Node.js license/third-party notices'
    }finally{Move-Item -LiteralPath $movedNodeNotice -Destination $nodeNotice}
    Assert-ExecutablePackageVerification $true 'restored Node.js license'
    $nested=Join-Path $stage 'scripts\Setup-HyperWatch.ps1'
    $original=[IO.File]::ReadAllBytes($nested)
    try{
        Add-Content -LiteralPath $nested -Value '# altered payload'
        Assert-ExecutablePackageVerification $false 'modified nested installer payload'
    }finally{[IO.File]::WriteAllBytes($nested,$original)}
    $trust=Join-Path $stage 'HyperWatch.PackageTrust.ps1'
    $original=[IO.File]::ReadAllBytes($trust)
    try{
        Add-Content -LiteralPath $trust -Value '# altered allowlist'
        Assert-ExecutablePackageVerification $false 'modified hash-bound trust script'
    }finally{[IO.File]::WriteAllBytes($trust,$original)}
    $missing=Join-Path $work 'missing-installer.ps1'
    Move-Item -LiteralPath $nested -Destination $missing
    try{Assert-ExecutablePackageVerification $false 'missing nested payload'}finally{Move-Item -LiteralPath $missing -Destination $nested}
    $extra=Join-Path $stage 'unexpected-payload.txt'
    try{
        'unexpected' | Set-Content -LiteralPath $extra
        Assert-ExecutablePackageVerification $false 'extra payload'
    }finally{Remove-Item -LiteralPath $extra}
    $junction=Join-Path $stage 'redirected-payload'
    $outside=Join-Path $work 'junction-target'
    New-Item -ItemType Directory -Path $outside | Out-Null
    try{
        New-Item -ItemType Junction -Path $junction -Target $outside | Out-Null
        Assert-ExecutablePackageVerification $false 'redirected payload directory'
    }finally{if(Test-Path -LiteralPath $junction){[IO.Directory]::Delete($junction)}}
    Assert-ExecutablePackageVerification $true 'restored clean unsigned package'
    $pathCases=@($stage)
    foreach($kind in @('long','short')) {
        $buffer=New-Object Text.StringBuilder 32768
        $length=if($kind -eq 'long') {
            [HyperWatchPackagePathFixture]::GetLongPathName($stage,$buffer,32768)
        } else {
            [HyperWatchPackagePathFixture]::GetShortPathName($stage,$buffer,32768)
        }
        if($length -eq 0 -or $length -ge 32768){throw ('Unable to obtain package path fixture: '+$kind)}
        $pathCases+=$buffer.ToString()
    }
    $pathCases=@($pathCases | Select-Object -Unique)
    $manifest=Get-Content (Join-Path $stage 'PACKAGE-MANIFEST.json') -Raw | ConvertFrom-Json
    if(@($manifest.files | Where-Object {$_.path -eq 'CHANGELOG.md'}).Count -ne 1){throw 'Top-level manifest path was not preserved.'}
    if(@($manifest.files | Where-Object {$_.path -eq 'scripts/Install-HyperWatch.ps1'}).Count -ne 1){throw 'Nested manifest path was not preserved.'}
    if(@($manifest.files | Where-Object {$_.path -eq 'HyperWatch-Setup.exe'}).Count -ne 1){throw 'Setup bootstrapper was not preserved in the package manifest.'}
    if(@($manifest.files | Where-Object {$_.path -eq 'THIRD-PARTY-NOTICES/Node.js-24.24.0-LICENSE.txt'}).Count -ne 1){throw 'Node.js 24.24.0 license/third-party notices were not preserved in the package manifest.'}
    foreach($case in $pathCases) {
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Test-HyperWatchPackage.ps1') -PackagePath $case -ExpectedSourceCommit $sourceCommit | Out-Host
        if($LASTEXITCODE -ne 0){throw 'Package validation failed through a filesystem path fixture.'}
    }
    Write-Host ('Package path representations validated: '+$pathCases.Count+'. Short-name availability is filesystem-dependent; no policy was changed.')

    $release=Get-Content ([string]$build.releaseManifestPath) -Raw | ConvertFrom-Json
    if ($release.packageVersion -ne '1.3.9') { throw "Release manifest version is $($release.packageVersion), expected 1.3.9." }
    if ($release.sourceCommit -ne $sourceCommit) { throw 'Release manifest source commit does not match the exact candidate.' }
    if ($release.packageSha256 -ne [string]$build.zipSha256) { throw 'Release manifest ZIP digest does not match build output.' }
    if (-not [string]$release.packageManifestSha256) { throw 'Release manifest does not record the in-package manifest digest.' }

    # An annotated-tag object ID must be peeled to its commit before provenance is recorded.
    $tagName='hyperwatch-ci-provenance-' + [guid]::NewGuid().ToString('N')
    try {
        & git -c "safe.directory=$RepoRoot" -C $RepoRoot -c user.name='HyperWatch CI' -c user.email='hyperwatch-ci@example.invalid' tag -a $tagName -m 'temporary provenance test' $sourceCommit
        if ($LASTEXITCODE -ne 0) { throw 'Unable to create annotated tag provenance fixture.' }

        $tagObject=(& git -c "safe.directory=$RepoRoot" -C $RepoRoot rev-parse ("refs/tags/" + $tagName) | Select-Object -Last 1).Trim().ToLowerInvariant()
        if ($LASTEXITCODE -ne 0 -or $tagObject -notmatch '^[0-9a-f]{40}$' -or $tagObject -eq $sourceCommit) {
            throw 'Annotated tag provenance fixture did not produce a distinct tag object ID.'
        }

        $tagArtifacts=Join-Path $work 'tag-artifacts'
        $tagRaw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Build-HyperWatchPackage.ps1') -SourcePath $RepoRoot -OutputDirectory $tagArtifacts -SourceCommit $tagObject
        if ($LASTEXITCODE -ne 0) { throw 'Annotated tag object package build failed.' }
        $tagBuild=$tagRaw | Select-Object -Last 1 | ConvertFrom-Json
        if ([string]$tagBuild.sourceCommit -ne $sourceCommit) {
            throw "Annotated tag object provenance was not peeled to candidate commit. Recorded=$($tagBuild.sourceCommit) Expected=$sourceCommit"
        }
        $tagRelease=Get-Content ([string]$tagBuild.releaseManifestPath) -Raw | ConvertFrom-Json
        if ([string]$tagRelease.sourceCommit -ne $sourceCommit) {
            throw 'External release manifest recorded an annotated tag object SHA instead of the peeled commit SHA.'
        }
    }
    finally {
        & git -c "safe.directory=$RepoRoot" -C $RepoRoot tag -d $tagName 2>$null | Out-Null
    }

    # A changed archive with the same release-manifest filename must be rejected
    # before internal package validation is trusted.
    $tamperedDir=Join-Path $work 'tampered'
    New-Item -ItemType Directory -Path $tamperedDir -Force | Out-Null
    $tamperedZip=Join-Path $tamperedDir (Split-Path ([string]$build.zipPath) -Leaf)
    $tamperedRelease=Join-Path $tamperedDir (Split-Path ([string]$build.releaseManifestPath) -Leaf)
    Copy-Item ([string]$build.zipPath) $tamperedZip -Force
    Copy-Item ([string]$build.releaseManifestPath) $tamperedRelease -Force
    Add-Content -Path $tamperedZip -Value 'tampered-release-bytes'

    $savedErrorActionPreference=$ErrorActionPreference
    try {
        $ErrorActionPreference='Continue'
        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Test-HyperWatchRelease.ps1') -PackagePath $tamperedZip -ReleaseManifestPath $tamperedRelease -ExpectedSourceCommit $sourceCommit 2>$null | Out-Null
        $tamperedExit=[int]$LASTEXITCODE
    }
    finally {
        $ErrorActionPreference=$savedErrorActionPreference
    }
    if ($tamperedExit -eq 0) { throw 'Tampered release ZIP unexpectedly passed external digest validation.' }

    Write-Host "1.3.9 release package validation passed: source=$sourceCommit zipSha256=$($build.zipSha256)"
}
finally {
    Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue
}

# The expected tamper-negative check can leave LASTEXITCODE nonzero after all assertions pass.
exit 0
