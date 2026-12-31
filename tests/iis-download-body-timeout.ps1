# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '..\scripts\HyperWatch.IisPrerequisiteDownloads.psm1') -Force
Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
public sealed class HyperWatchDownloadFixtureStream : MemoryStream {
    public bool Stall;
    public int DelayMilliseconds;
    public int ChunkSize = 65536;
    public bool CancellationObserved;
    public HyperWatchDownloadFixtureStream(byte[] bytes) : base(bytes) {}
    public override int Read(byte[] buffer, int offset, int count) {
        throw new InvalidOperationException("Synchronous body reads are unbounded.");
    }
    public override async Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken token) {
        if (Stall) {
            // Deliberately ignore cancellation: the caller must bound its wait.
            token.Register(() => { CancellationObserved = true; });
            return await new TaskCompletionSource<int>().Task;
        }
        if (DelayMilliseconds > 0) await Task.Delay(DelayMilliseconds, token);
        return base.Read(buffer, offset, Math.Min(count, ChunkSize));
    }
}
'@
$module=Get-Module HyperWatch.IisPrerequisiteDownloads
function Copy-Body($InputBody,$OutputBody,[long]$Length,[int]$Deadline=1000){
    & $module {param($i,$o,$n,$t) Copy-HyperWatchIisMsiBody -InputStream $i -OutputStream $o -ExpectedLength $n -TimeoutMilliseconds $t} $InputBody $OutputBody $Length $Deadline
}
$cases=0
$inputBody=[HyperWatchDownloadFixtureStream]::new([byte[]](1,2,3,4));$outputBody=[IO.MemoryStream]::new()
try{
    Copy-Body $inputBody $outputBody 4
    if([BitConverter]::ToString($outputBody.ToArray()) -ne '01-02-03-04'){throw 'Exact bytes were not copied.'};$cases++
}finally{$inputBody.Dispose();$outputBody.Dispose()}
foreach($case in @(@{length=5;error='incomplete'},@{length=3;error='exceeded'})){
    $inputBody=[HyperWatchDownloadFixtureStream]::new([byte[]](1,2,3,4));$outputBody=[IO.MemoryStream]::new();$rejected=$false
    try{Copy-Body $inputBody $outputBody $case.length}catch{if($_.Exception.Message -notmatch $case.error){throw};$rejected=$true}
    finally{$inputBody.Dispose();$outputBody.Dispose()}
    if(-not $rejected){throw 'Incorrect body length was accepted.'};$cases++
}
$inputBody=[HyperWatchDownloadFixtureStream]::new([byte[]](1));$inputBody.Stall=$true;$outputBody=[IO.MemoryStream]::new()
$elapsed=[Diagnostics.Stopwatch]::StartNew();$rejected=$false
try{Copy-Body $inputBody $outputBody 1 100}catch{if($_.Exception.Message -notmatch 'timed out'){throw};$rejected=$true}
finally{$inputBody.Dispose();$outputBody.Dispose();$elapsed.Stop()}
if(-not $rejected -or $elapsed.ElapsedMilliseconds -gt 2000){throw 'Stalled cancellation-ignoring body was not bounded.'};$cases++
if(-not $inputBody.CancellationObserved){throw 'Timed-out read was not cancelled.'};$cases++
$inputBody=[HyperWatchDownloadFixtureStream]::new([byte[]](1));$inputBody.Stall=$true;$outputBody=[IO.MemoryStream]::new()
$elapsed=[Diagnostics.Stopwatch]::StartNew();$rejected=$false
try{& $module {param($i,$o) Copy-HyperWatchIisMsiBody -InputStream $i -OutputStream $o -ExpectedLength 1 -TimeoutMilliseconds 60000 -StallMilliseconds 150} $inputBody $outputBody}catch{if($_.Exception.Message -notmatch 'stalled'){throw};$rejected=$true}
finally{$inputBody.Dispose();$outputBody.Dispose();$elapsed.Stop()}
if(-not $rejected -or $elapsed.ElapsedMilliseconds -gt 5000){throw 'A stalled body was not stopped before the whole-body deadline.'};$cases++
$inputBody=[HyperWatchDownloadFixtureStream]::new([byte[]](1,2,3,4,5,6,7,8));$inputBody.ChunkSize=1;$inputBody.DelayMilliseconds=40
$outputBody=[IO.MemoryStream]::new();$rejected=$false
try{Copy-Body $inputBody $outputBody 8 120}catch{if($_.Exception.Message -notmatch 'timed out'){throw};$rejected=$true}
finally{$inputBody.Dispose();$outputBody.Dispose()}
if(-not $rejected){throw 'Trickling data reset the whole-body deadline.'};$cases++
@{verdict='PASS';cases=$cases;productionFunctionExecuted=$true;externalDownloads=$false}|ConvertTo-Json -Compress
