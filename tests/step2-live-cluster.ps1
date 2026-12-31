# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
  [Parameter(Mandatory=$true)][ValidatePattern('^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$')][string]$Cluster,
  [Parameter(Mandatory=$true)][string]$CandidatePath,
  [Parameter(Mandatory=$true)][string]$OutputPath,
  [Parameter(Mandatory=$true)][string]$ExpectedCommit
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
New-Item -ItemType Directory -Path $OutputPath -Force|Out-Null

$commit=(git -C $CandidatePath rev-parse HEAD).Trim().ToLowerInvariant()
$tree=(git -C $CandidatePath rev-parse 'HEAD^{tree}').Trim().ToLowerInvariant()
if($commit-ne$ExpectedCommit.ToLowerInvariant() -or @(git -C $CandidatePath status --porcelain).Count){throw 'Candidate identity mismatch before cluster acceptance.'}

$report=[ordered]@{
  candidate=$commit
  tree=$tree
  runner=$env:RUNNER_NAME
  cluster=$Cluster
  modules=@{state='NOT_RUN'}
  diagnostics=@{state='NOT_RUN'}
  snapshot=@{state='NOT_RUN'}
  candidateUnchanged=$false
}
try{
  if($env:RUNNER_NAME -ine 'win2025'){throw "Cluster acceptance is authorized only on win2025; runner=$env:RUNNER_NAME"}

  $required=@('FailoverClusters','Hyper-V')
  $missing=@($required|Where-Object{-not(Get-Module -ListAvailable $_)})
  if($missing.Count){throw ('Required management modules are missing: '+($missing-join', '))}
  $report.modules=@{state='PASS';required=$required;cauAvailable=[bool](Get-Module -ListAvailable ClusterAwareUpdating)}

  $diagOut=Join-Path $OutputPath 'diagnostics.json'
  $diagErr=Join-Path $OutputPath 'diagnostics.stderr.txt'
  & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $CandidatePath 'collector\Test-HyperWatchClusterAccess.ps1') -Cluster $Cluster 1> $diagOut 2> $diagErr
  if($LASTEXITCODE-ne0){throw ('Cluster diagnostic process failed: '+(Get-Content $diagErr -Raw))}
  $diagnostics=Get-Content $diagOut -Raw|ConvertFrom-Json
  if(-not$diagnostics.ok){throw 'Cluster diagnostic returned ok=false under the positive collection identity.'}
  foreach($id in @('cluster','nodeIdentity','hyperv','cim','remoteHostState','performance','quorum')){
    $check=@($diagnostics.checks|Where-Object id -eq $id)
    if($check.Count-ne1 -or $check[0].status-ne'ok'){throw "Required diagnostic '$id' did not pass."}
  }
  foreach($id in @('vmMetadata','cau')){
    $check=@($diagnostics.checks|Where-Object id -eq $id)
    if($check.Count-ne1 -or $check[0].status-notin@('ok','notApplicable')){throw "Diagnostic '$id' returned an unexpected state."}
  }
  $report.diagnostics=@{state='PASS';ok=[bool]$diagnostics.ok;identity=[string]$diagnostics.identity;checks=@($diagnostics.checks)}

  $snapshotOut=Join-Path $OutputPath 'snapshot.json'
  $snapshotErr=Join-Path $OutputPath 'snapshot.stderr.txt'
  & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $CandidatePath 'collector\Get-HyperWatchSnapshot.ps1') -Cluster $Cluster -CauHistoryDays 60 1> $snapshotOut 2> $snapshotErr
  if($LASTEXITCODE-ne0){throw ('Live cluster snapshot collector failed: '+(Get-Content $snapshotErr -Raw))}
  $snapshot=Get-Content $snapshotOut -Raw|ConvertFrom-Json

  if(@($snapshot.nodes).Count-lt1){throw 'Live cluster snapshot returned no nodes.'}
  if(-not$snapshot.nodeInventory.complete -or -not$snapshot.csvInventory.complete){throw 'Live cluster snapshot did not prove node/CSV inventory completeness.'}
  if(-not$snapshot.vmInventory.complete -or -not$snapshot.vmInventory.identityVerified){throw 'Live cluster snapshot did not prove stable clustered-VM identity completeness.'}
  if([int]$snapshot.vmInventory.expectedCount-ne[int]$snapshot.vmInventory.collectedCount){throw 'Live cluster VM expected/collected counts differ.'}
  $collectionSignals=@($snapshot.signals|Where-Object category -eq 'collection')
  if($collectionSignals.Count){throw ('Positive live cluster collection returned collection warnings: '+(($collectionSignals|ForEach-Object{$_.title})-join'; '))}
  if(-not$snapshot.quorum -or $snapshot.quorum.healthy-ne$true){throw 'Live cluster snapshot did not report healthy readable quorum state.'}
  if($snapshot.cau.available -and $snapshot.cau.collectionError){throw ('CAU is available but collection returned an error: '+$snapshot.cau.collectionError)}

  $reachable=@($snapshot.nodes|Where-Object{$_.state -in @('Up','Paused')})
  $nodeIds=@($reachable|ForEach-Object{[string]$_.stableIdentity}|Where-Object{$_})
  if($nodeIds.Count-ne$reachable.Count){throw 'Step 2 cluster snapshot did not collect stable identity for every reachable cluster node.'}
  if(@($nodeIds|Select-Object -Unique).Count-ne$nodeIds.Count){throw 'Cluster node stable identities are not unique.'}

  $report.snapshot=@{
    state='PASS'
    nodes=@($snapshot.nodes).Count
    csvs=@($snapshot.csvs).Count
    vms=@($snapshot.vms).Count
    reachableStableNodeIdentities=$nodeIds
    quorumHealthy=[bool]$snapshot.quorum.healthy
    cauAvailable=[bool]$snapshot.cau.available
    collectionSignalCount=$collectionSignals.Count
  }
}
catch{
  $report.error=$_.Exception.Message
  $report.stack=$_.ScriptStackTrace
}
finally{
  $afterCommit=(git -C $CandidatePath rev-parse HEAD).Trim().ToLowerInvariant()
  $afterTree=(git -C $CandidatePath rev-parse 'HEAD^{tree}').Trim().ToLowerInvariant()
  $report.candidateUnchanged=($afterCommit-eq$commit -and $afterTree-eq$tree -and @(git -C $CandidatePath status --porcelain).Count-eq0)
  $report|ConvertTo-Json -Depth 10|Set-Content (Join-Path $OutputPath 'result.json') -Encoding utf8
  $report|ConvertTo-Json -Depth 10|Write-Output
}
if($report.modules.state-ne'PASS' -or $report.diagnostics.state-ne'PASS' -or $report.snapshot.state-ne'PASS' -or -not$report.candidateUnchanged -or $report.error){exit 1}
exit 0
