#Requires -Version 5.1
# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ManifestPath,
    [Parameter(Mandatory=$true)][string]$ExpectedSourceCommit,
    [Parameter(Mandatory=$true)][string]$ExpectedSourceTree
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
function Assert-NoLink([string]$Path){
    $current=[IO.Path]::GetFullPath($Path)
    while($current){
        $item=Get-Item -LiteralPath $current -Force
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Linked retained evidence refused.'}
        $parent=[IO.Path]::GetDirectoryName($current);if($current -eq $parent){break};$current=$parent
    }
}
Assert-NoLink $ManifestPath
if((Split-Path -Leaf $ManifestPath) -cne 'COMPLETE.json'){throw 'Only a COMPLETE manifest is verifiable.'}
$manifest=Get-Content -LiteralPath $ManifestPath -Raw|ConvertFrom-Json
if($manifest.formatVersion -ne 1 -or $manifest.status -cne 'LOCAL_COPY_VERIFIED_NOT_QUALIFICATION_OR_DELETION_APPROVAL'){throw 'Incomplete or unsupported copy.'}
if($ExpectedSourceCommit -cnotmatch '^[0-9a-f]{40}$' -or $ExpectedSourceTree -cnotmatch '^[0-9a-f]{40}$' -or $manifest.sourceCommit -cne $ExpectedSourceCommit -or $manifest.sourceTree -cne $ExpectedSourceTree){throw 'Source identity mismatch.'}
$payload=Join-Path (Split-Path -Parent ([IO.Path]::GetFullPath($ManifestPath))) 'payload'
Assert-NoLink $payload
$seen=@{};[long]$total=0
foreach($entry in @($manifest.files)){
    $relative=[string]$entry.path
    if(-not $relative -or $relative.StartsWith('/') -or $relative.Contains('\') -or $relative.Contains(':') -or @($relative.Split('/')|Where-Object {$_ -in @('','..','.')}).Count -or $seen.ContainsKey($relative)){throw 'Invalid or duplicate retained member path.'}
    if($entry.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $entry.bytes -lt 0){throw 'Invalid member digest or length.'}
    $seen[$relative]=$true;$file=Join-Path $payload $relative
    Assert-NoLink $file
    if(-not(Test-Path -LiteralPath $file -PathType Leaf) -or (Get-Item -LiteralPath $file -Force).Length -ne $entry.bytes -or (Get-FileHash -LiteralPath $file).Hash.ToLowerInvariant() -cne $entry.sha256){throw 'Retained evidence digest/length mismatch.'}
    $total+=$entry.bytes
}
if($seen.Count -eq 0 -or $seen.Count -ne $manifest.fileCount -or $total -ne $manifest.bytes){throw 'Retained manifest totals mismatch.'}
# A successful receipt certifies the listed files. Refuse later injected files too.
$pending=[Collections.Generic.Stack[string]]::new();$pending.Push($payload);$actual=0
while($pending.Count){foreach($item in @(Get-ChildItem -LiteralPath $pending.Pop() -Force)){
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Linked retained member refused.'}
    if($item.PSIsContainer){$pending.Push($item.FullName)}else{
        $relative=$item.FullName.Substring($payload.Length+1).Replace('\','/')
        if(-not $seen.ContainsKey($relative)){throw 'Unexpected retained member.'};$actual++
    }
}}
if($actual -ne $seen.Count){throw 'Retained member coverage mismatch.'}
@{status='VERIFIED_LOCAL_COPY';sourceCommit=$manifest.sourceCommit;sourceTree=$manifest.sourceTree;files=$actual;bytes=$total;cloudDeletionAuthorized=$false}|ConvertTo-Json -Compress
