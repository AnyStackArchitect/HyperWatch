# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the archive cases that release-archive.test.mjs writes, and the staging cases.
param([Parameter(Mandatory=$true)][string]$WorkPath)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '..\scripts\HyperWatch.ReleaseArchive.psm1') -ErrorAction Stop

$archives=@(foreach($case in (Get-Content -LiteralPath (Join-Path $WorkPath 'cases.json') -Raw|ConvertFrom-Json)){
    $limits=New-HyperWatchArchiveLimits
    foreach($limit in $case.limits.PSObject.Properties){
        $limits.($limit.Name)=if($limit.Name -ceq 'MaxDuration'){[TimeSpan]::FromMilliseconds($limit.Value)}else{$limit.Value}
    }
    $directory=New-HyperWatchVerificationDirectory;$file=$null;$message='';$partial=0;$content=@{}
    try{
        $file=[HyperWatch.ReleaseArchive]::Hold((Join-Path $WorkPath $case.file),$limits)
        [HyperWatch.ReleaseArchive]::Extract($file,$directory.path,$limits)
        foreach($item in Get-ChildItem -LiteralPath $directory.path -Recurse -File){
            $content[$item.FullName.Substring($directory.path.Length+1).Replace('\','/')]=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        }
    }catch{$message=$_.Exception.InnerException.Message}
    finally{
        if($file){$file.Dispose()}
        $partial=@(Get-ChildItem -LiteralPath $directory.path -Recurse -Force).Count
        Remove-HyperWatchVerificationDirectory $directory
    }
    [pscustomobject]@{name=$case.name;error=$message;partial=$partial;content=$content;removed=-not (Test-Path -LiteralPath $directory.path)}
})

$staging=[ordered]@{}
function Get-Refusal([scriptblock]$Action){try{& $Action|Out-Null;return ''}catch{return [string]$_.Exception.Message}}

$directory=New-HyperWatchVerificationDirectory
$acl=[IO.Directory]::GetAccessControl($directory.path)
$allowed=@('S-1-5-18','S-1-5-32-544',$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value)
$staging.protected=$acl.AreAccessRulesProtected
$staging.strangers=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.IdentityReference.Value -notin $allowed}).Count
# The same account owns the parent, so only the open handle stops these.
$staging.rename=Get-Refusal {[IO.Directory]::Move($directory.path,$directory.path+'.moved')}
$staging.delete=Get-Refusal {[IO.Directory]::Delete($directory.path)}
$source=Join-Path $WorkPath 'source.bin';[IO.File]::WriteAllText($source,'original')
$copy=Join-Path $directory.path 'copy.zip'
$limits=New-HyperWatchArchiveLimits
$held=[HyperWatch.ReleaseArchive]::Stage($source,$copy,$limits)
[IO.File]::WriteAllText($source,'replaced')
$staging.copy=[HyperWatch.ReleaseArchive]::Sha256($held)
$staging.overwrite=Get-Refusal {[IO.File]::WriteAllText($copy,'replaced')}
$staging.remove=Get-Refusal {[IO.File]::Delete($copy)}
$staging.createNew=Get-Refusal {[HyperWatch.ReleaseArchive]::Stage($source,$copy,$limits)}
$staging.used=Get-Refusal {[HyperWatch.ReleaseArchive]::Extract($held,$directory.path,$limits)}
$small=New-HyperWatchArchiveLimits;$small.MaxArchiveBytes=4
$staging.size=Get-Refusal {[HyperWatch.ReleaseArchive]::Stage($source,(Join-Path $directory.path 'third.zip'),$small)}
$small=New-HyperWatchArchiveLimits;$small.MaxDuration=[TimeSpan]::Zero
$staging.time=Get-Refusal {[HyperWatch.ReleaseArchive]::Stage($source,(Join-Path $directory.path 'fourth.zip'),$small)}
$limits.ReserveBytes=[long]::MaxValue/2
$staging.space=Get-Refusal {[HyperWatch.ReleaseArchive]::Stage($source,(Join-Path $directory.path 'second.zip'),$limits)}
# Cleanup that cannot finish is an error that names the path, never silence.
$staging.cleanup=Get-Refusal {Remove-HyperWatchVerificationDirectory $directory}
$staging.cleanupNamesPath=$staging.cleanup.Contains($directory.path)
$held.Dispose()
Remove-HyperWatchVerificationDirectory $directory
$staging.removed=-not (Test-Path -LiteralPath $directory.path)

# A validator that was stopped leaves its files inside the verifier's directory.
$directory=New-HyperWatchVerificationDirectory
$nested=New-HyperWatchVerificationDirectory -Parent $directory.path -Nested
$staging.nested=$nested.path -ceq (Join-Path $directory.path 'package')
[void][IO.Directory]::CreateDirectory((Join-Path $nested.path 'docs'));[IO.File]::WriteAllText((Join-Path $nested.path 'docs\a.txt'),'left')
$nested.hold.Dispose()
Remove-HyperWatchVerificationDirectory $directory
$staging.nestedRemoved=-not (Test-Path -LiteralPath $directory.path)

$target=Join-Path $WorkPath 'target';$link=Join-Path $WorkPath 'link'
[void][IO.Directory]::CreateDirectory($target)
New-Item -ItemType Junction -Path $link -Target $target|Out-Null
try{
    $staging.junction=Get-Refusal {New-HyperWatchVerificationDirectory -Parent $link}
    $staging.junctionLeft=@(Get-ChildItem -LiteralPath $target -Force).Count
    $staging.junctionSource=Get-Refusal {[HyperWatch.ReleaseArchive]::Hold($link,(New-HyperWatchArchiveLimits))}
}finally{[IO.Directory]::Delete($link)}

# A directory that was swapped after release of the handle is never removed.
$directory=New-HyperWatchVerificationDirectory -Parent $target
$directory.hold.Dispose();$directory.hold=$null
[IO.Directory]::Delete($directory.path);[void][IO.Directory]::CreateDirectory($directory.path)
$staging.swapped=Get-Refusal {Remove-HyperWatchVerificationDirectory $directory}
$staging.swappedKept=Test-Path -LiteralPath $directory.path
# Nor is it emptied when the handle turns out to hold that other directory.
[IO.File]::WriteAllText((Join-Path $directory.path 'foreign.txt'),'keep')
$directory.hold=[HyperWatch.ReleaseArchive]::HoldDirectory($directory.path)
$staging.foreign=Get-Refusal {Remove-HyperWatchVerificationDirectory $directory}
$staging.foreignKept=Test-Path -LiteralPath (Join-Path $directory.path 'foreign.txt')
$directory.hold.Dispose()

[ordered]@{archives=$archives;staging=$staging}|ConvertTo-Json -Depth 6 -Compress
