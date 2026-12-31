# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
  [Parameter(Mandatory=$true)][string]$CandidatePath,
  [Parameter(Mandatory=$true)][string]$OutputPath,
  [Parameter(Mandatory=$true)][string]$ExpectedCommit,
  [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ComputerName
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
New-Item -ItemType Directory -Path $OutputPath -Force|Out-Null

$commit=(git -C $CandidatePath rev-parse HEAD).Trim().ToLowerInvariant()
$tree=(git -C $CandidatePath rev-parse 'HEAD^{tree}').Trim().ToLowerInvariant()
if($commit-ne$ExpectedCommit.ToLowerInvariant() -or @(git -C $CandidatePath status --porcelain).Count){throw 'Candidate identity mismatch before standalone acceptance.'}

$report=[ordered]@{
  candidate=$commit
  tree=$tree
  runner=$env:RUNNER_NAME
  host=$ComputerName
  hostEvidence=@{state='NOT_RUN'}
  diagnostics=@{state='NOT_RUN'}
  snapshot=@{state='NOT_RUN'}
  semantics=@{state='NOT_RUN'}
  candidateUnchanged=$false
}

try{
  if($env:RUNNER_NAME -ine 'win2025'){throw "Standalone acceptance is authorized only from win2025; runner=$env:RUNNER_NAME"}

  $cs=Get-CimInstance -ComputerName $ComputerName -ClassName Win32_ComputerSystem -ErrorAction Stop
  if(-not[bool]$cs.PartOfDomain){throw 'Standalone target is not domain-connected; Step 2 workgroup monitoring is intentionally unsupported.'}
  $clusterService=Get-CimInstance -ComputerName $ComputerName -ClassName Win32_Service -Filter "Name='ClusSvc'" -ErrorAction Stop
  if($clusterService -and $clusterService.State -eq 'Running'){throw 'Standalone acceptance requires a host outside an active failover cluster.'}
  $vmRows=@(Get-VM -ComputerName $ComputerName -ErrorAction Stop)
  $report.hostEvidence=@{state='PASS';domain=[string]$cs.Domain;vmCount=$vmRows.Count;hyperVCommand='Get-VM'}

  $diagOut=Join-Path $OutputPath 'diagnostics.json'
  $diagErr=Join-Path $OutputPath 'diagnostics.stderr.txt'
  & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $CandidatePath 'collector\Test-HyperWatchStandaloneAccess.ps1') -ComputerName $ComputerName 1> $diagOut 2> $diagErr
  if($LASTEXITCODE-ne0){throw ('Standalone diagnostic process failed: '+(Get-Content $diagErr -Raw))}
  $diagnostics=Get-Content $diagOut -Raw|ConvertFrom-Json
  if(-not$diagnostics.ok -or $diagnostics.targetType-ne'standalone' -or -not$diagnostics.stableIdentity){throw 'Standalone diagnostic did not return ok=true with stable identity.'}
  # The real WinRM probe reports an 'identity' check, not the mock-only
  # 'domain' check. Prove domain membership from its structured fields.
  if(-not[bool]$diagnostics.partOfDomain -or
     -not([string]$diagnostics.domain).Equals([string]$cs.Domain,[StringComparison]::OrdinalIgnoreCase)){
    throw 'Standalone diagnostic domain membership does not match host preflight.'
  }
  foreach($id in @('identity','hyperv','cim','remoteHostState','performance','vmMetadata')){
    $check=@($diagnostics.checks|Where-Object id -eq $id)
    if($check.Count-ne1 -or $check[0].status-ne'ok'){throw "Standalone diagnostic '$id' did not pass."}
  }
  $report.diagnostics=@{state='PASS';stableIdentity=[string]$diagnostics.stableIdentity;identity=[string]$diagnostics.identity;checks=@($diagnostics.checks)}

  $snapshotOut=Join-Path $OutputPath 'snapshot.json'
  $snapshotErr=Join-Path $OutputPath 'snapshot.stderr.txt'
  & powershell.exe -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $CandidatePath 'collector\Get-HyperWatchStandaloneSnapshot.ps1') -ComputerName $ComputerName 1> $snapshotOut 2> $snapshotErr
  if($LASTEXITCODE-ne0){throw ('Standalone snapshot process failed: '+(Get-Content $snapshotErr -Raw))}
  $snapshot=Get-Content $snapshotOut -Raw|ConvertFrom-Json
  if($snapshot.targetType-ne'standalone' -or -not$snapshot.stableIdentity){throw 'Standalone snapshot did not identify itself and the host stably.'}
  if(-not([string]$snapshot.stableIdentity).Equals([string]$diagnostics.stableIdentity,[StringComparison]::OrdinalIgnoreCase)){throw 'Standalone diagnostic and snapshot stable identities differ.'}
  if(@($snapshot.nodes).Count-ne1){throw 'Standalone snapshot must contain exactly one host.'}
  if(-not$snapshot.vmInventory.complete -or -not$snapshot.vmInventory.identityVerified){throw 'Standalone VM inventory completeness or stable identity could not be proven.'}
  if([int]$snapshot.vmInventory.expectedCount-ne[int]$snapshot.vmInventory.collectedCount){throw 'Standalone VM expected and collected counts differ.'}
  foreach($clusterOnly in @('quorum','cau','capacity','placement','csvs')){
    if($snapshot.PSObject.Properties.Name -contains $clusterOnly){throw "Standalone raw collector exposed cluster-only property '$clusterOnly'."}
  }
  $report.snapshot=@{
    state='PASS'
    hosts=@($snapshot.nodes).Count
    vms=@($snapshot.vms).Count
    storageRows=@($snapshot.storage).Count
    vmInventoryComplete=[bool]$snapshot.vmInventory.complete
    vmIdentityVerified=[bool]$snapshot.vmInventory.identityVerified
    collectionSignals=@($snapshot.signals)
  }

  $semanticOut=Join-Path $OutputPath 'standalone-semantics.json'
  Push-Location $CandidatePath
  try{
    & node.exe (Join-Path $CandidatePath 'tests\step2-live-standalone.mjs') $ComputerName 1> $semanticOut
  } finally { Pop-Location }
  if($LASTEXITCODE-ne0){throw 'Standalone JavaScript collector/health semantic acceptance failed.'}
  $semantic=Get-Content $semanticOut -Raw|ConvertFrom-Json
  if(-not$semantic.ok){throw 'Standalone semantic proof did not report ok=true.'}
  $report.semantics=@{state='PASS';health=$semantic.health;alerts=@($semantic.alerts);csvs=[int]$semantic.csvs}
}
catch{
  $report.error=$_.Exception.Message
  $report.stack=$_.ScriptStackTrace
}
finally{
  $afterCommit=(git -C $CandidatePath rev-parse HEAD).Trim().ToLowerInvariant()
  $afterTree=(git -C $CandidatePath rev-parse 'HEAD^{tree}').Trim().ToLowerInvariant()
  $report.candidateUnchanged=($afterCommit-eq$commit -and $afterTree-eq$tree -and @(git -C $CandidatePath status --porcelain).Count-eq0)
  $report|ConvertTo-Json -Depth 12|Set-Content (Join-Path $OutputPath 'result.json') -Encoding utf8
  $report|ConvertTo-Json -Depth 12|Write-Output
}
if($report.hostEvidence.state-ne'PASS' -or $report.diagnostics.state-ne'PASS' -or $report.snapshot.state-ne'PASS' -or $report.semantics.state-ne'PASS' -or -not$report.candidateUnchanged -or $report.error){exit 1}
exit 0
