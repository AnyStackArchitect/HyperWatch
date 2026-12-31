#Requires -Version 5.1
# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$InputDirectory,
    [Parameter(Mandatory=$true)][string]$SourceCommit,
    [Parameter(Mandatory=$true)][string]$SourceTree,
    [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$')][string]$RunIdentity,
    [Parameter(Mandatory=$true)][ValidateSet('package','browser','qualification','diagnostic')][string]$Kind,
    [string]$StoreDirectory = '',
    [string]$ReceiptPath = ''
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if($SourceCommit -cnotmatch '^[0-9a-f]{40}$' -or $SourceTree -cnotmatch '^[0-9a-f]{40}$'){throw 'Full lowercase commit and tree identities required.'}
if(-not $StoreDirectory){
    $local=[Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
    if(-not $local){throw 'No local application-data directory; pass StoreDirectory explicitly.'}
    $StoreDirectory=Join-Path $local 'HyperWatch\BuildEvidence'
}
function Assert-NoReparse([string]$Path){
    $current=[IO.Path]::GetFullPath($Path)
    while($current){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "Reparse path refused: $current"}
        }
        $parent=[IO.Path]::GetDirectoryName($current)
        if($parent -eq $current){break};$current=$parent
    }
}
function Write-NewJson([string]$Path,$Value){
    $bytes=[Text.UTF8Encoding]::new($false).GetBytes(($Value|ConvertTo-Json -Depth 12)+"`n")
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)}finally{$stream.Dispose()}
}
$inputRoot=[IO.Path]::GetFullPath((Resolve-Path -LiteralPath $InputDirectory).Path).TrimEnd('\')
$storeRoot=[IO.Path]::GetFullPath($StoreDirectory).TrimEnd('\')
Assert-NoReparse $inputRoot;Assert-NoReparse $storeRoot
if(-not(Test-Path -LiteralPath $inputRoot -PathType Container)){throw 'Input must be a directory.'}
if($storeRoot.Equals($inputRoot,[StringComparison]::OrdinalIgnoreCase) -or $storeRoot.StartsWith($inputRoot+'\',[StringComparison]::OrdinalIgnoreCase) -or $inputRoot.StartsWith($storeRoot+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Input and store must be separate directory trees.'}
$target=Join-Path (Join-Path $storeRoot $SourceCommit) ($Kind+'-'+$RunIdentity)
if(Test-Path -LiteralPath $target){throw 'Evidence destination already exists; never overwrite or adopt it.'}
if($ReceiptPath -and (Test-Path -LiteralPath $ReceiptPath)){throw 'Receipt already exists; never overwrite it.'}
# Enumerate without following links, before creating the destination. No pruning.
$pending=[Collections.Generic.Stack[string]]::new();$pending.Push($inputRoot)
$files=[Collections.Generic.List[string]]::new()
while($pending.Count){
    $directory=$pending.Pop();Assert-NoReparse $directory
    foreach($item in @(Get-ChildItem -LiteralPath $directory -Force)){
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Linked evidence refused.'}
        if($item.PSIsContainer){$pending.Push($item.FullName)}else{$files.Add($item.FullName)}
    }
}
if($files.Count -eq 0){throw 'No evidence files found.'}
[void][IO.Directory]::CreateDirectory((Split-Path -Parent $target))
Assert-NoReparse (Split-Path -Parent $target)
# Reserve this run atomically; failed reservations/copies remain for diagnosis.
Write-NewJson ($target+'.reservation.json') @{sourceCommit=$SourceCommit;sourceTree=$SourceTree;runIdentity=$RunIdentity}
if(Test-Path -LiteralPath $target){throw 'Evidence destination appeared during preparation.'}
[void][IO.Directory]::CreateDirectory($target);Assert-NoReparse $target
$intent=@{formatVersion=1;sourceCommit=$SourceCommit;sourceTree=$SourceTree;runIdentity=$RunIdentity;kind=$Kind;status='COPY_STARTED_NOT_VERIFIED';createdUtc=[DateTime]::UtcNow.ToString('o')}
Write-NewJson (Join-Path $target 'INTENT.json') $intent
$payload=Join-Path $target 'payload';[void][IO.Directory]::CreateDirectory($payload)
$entries=@();[long]$total=0
foreach($file in @($files|Sort-Object)){
    Assert-NoReparse $file
    $relative=$file.Substring($inputRoot.Length+1)
    $destination=Join-Path $payload $relative
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $destination));Assert-NoReparse (Split-Path -Parent $destination)
    $before=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::Copy($file,$destination,$false)
    $copied=(Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
    $after=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if($before -cne $copied -or $before -cne $after){throw 'Evidence changed during copying; no COMPLETE receipt written.'}
    $length=(Get-Item -LiteralPath $destination -Force).Length;$total+=$length
    $entries+=@{path=$relative.Replace('\','/');bytes=$length;sha256=$copied}
}
$manifest=@{formatVersion=1;status='LOCAL_COPY_VERIFIED_NOT_QUALIFICATION_OR_DELETION_APPROVAL';sourceCommit=$SourceCommit;sourceTree=$SourceTree;runIdentity=$RunIdentity;kind=$Kind;files=$entries;fileCount=$entries.Count;bytes=$total;completedUtc=[DateTime]::UtcNow.ToString('o')}
$manifestPath=Join-Path $target 'COMPLETE.json';Write-NewJson $manifestPath $manifest
$receipt=@{formatVersion=1;status=$manifest.status;sourceCommit=$SourceCommit;sourceTree=$SourceTree;runIdentity=$RunIdentity;kind=$Kind;manifestPath=$manifestPath;manifestSha256=(Get-FileHash -LiteralPath $manifestPath).Hash.ToLowerInvariant();fileCount=$entries.Count;bytes=$total;cloudDeletionAuthorized=$false}
if($ReceiptPath){Assert-NoReparse $ReceiptPath;Write-NewJson $ReceiptPath $receipt}
$receipt|ConvertTo-Json -Compress
