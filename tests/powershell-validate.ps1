# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference = 'Stop'

$files = @(
    'scripts\Invoke-LocalValidation.ps1',
    'scripts\HyperWatch.Validation.psm1',
    'scripts\HyperWatch.CollectorWorker.psm1',
    'collector\Get-HyperWatchSnapshot.ps1',
    'collector\Test-HyperWatchClusterAccess.ps1',
    'collector\HyperWatch.Helpers.psm1',
    'collector\HyperWatch.VmIdentity.psm1',
    'scripts\HyperWatch.Offline.psm1',
    'scripts\HyperWatch.TrustedHosts.psm1',
    'scripts\HyperWatch.ProtectedState.psm1',
    'scripts\HyperWatch.SetupResume.ps1',
    'scripts\HyperWatch.GatewayArchives.psm1',
    'scripts\Manage-HyperWatchGatewayArchives.ps1',
    'tests\review-offline.ps1',
    'tests\helpers\Assert-TestTaskOwnership.ps1',

    'tests\review-vm-identity.ps1',
    'scripts\Enable-HyperWatchFirewall.ps1',
    'scripts\Get-HyperWatchUserGroups.ps1',
    'scripts\Install-HyperWatchIisAuthBridge.ps1',
    'scripts\Install-HyperWatchTask.ps1',
    'scripts\Install-HyperWatch.ps1',
    'scripts\Setup-HyperWatch.ps1',
    'scripts\Invoke-HyperWatchUnattended.ps1',
    'scripts\Backup-HyperWatch.ps1',
    'scripts\Restore-HyperWatchBackup.ps1',
    'scripts\Build-HyperWatchPackage.ps1',
    'scripts\Test-HyperWatchPackage.ps1',
    'scripts\Test-HyperWatchPublicReadiness.ps1',
    'scripts\Test-HyperWatchRelease.ps1',
    'scripts\Test-HyperWatchInstallation.ps1',
    'scripts\Manage-HyperWatchCollectionIdentity.ps1',
    'scripts\Start-HyperWatch.ps1',
    'tests\iis-auth-bridge-validate.ps1',
    'tests\deployment-lifecycle-validate.ps1',
    'tests\release-package-validate.ps1'
)

foreach ($file in $files) {
    $tokens = $null
    $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseFile(
        (Resolve-Path $file),
        [ref]$tokens,
        [ref]$errors
    )
    if ($errors.Count -gt 0) {
        $messages = ($errors | ForEach-Object { $_.Message }) -join '; '
        throw "PowerShell parse failed for $($file): $messages"
    }
}

# The installed package publishes its source tree in the native owner record.
& {
    $tokens=$null;$errors=$null
    $installTest=[Management.Automation.Language.Parser]::ParseFile((Resolve-Path 'scripts/Test-HyperWatchInstallation.ps1'),[ref]$tokens,[ref]$errors)
    $binding=$installTest.Find({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Assert-HyperWatchManagedPublication'},$true)
    . ([scriptblock]::Create($binding.Extent.Text))
    Import-Module (Resolve-Path 'scripts/HyperWatch.Publication.psm1') -ErrorAction Stop
    $install='C:\Program Files\HyperWatch';$data='C:\ProgramData\HyperWatch';$bundle='b'*64
    $owner=[pscustomobject]@{sourceCommit=('a'*40);sourceTree=('c'*40)}
    $manifest=[pscustomobject]@{packageVersion='1.3.9';sourceCommit=$owner.sourceCommit;gatewayOwner=$owner}
    $ledger=[pscustomobject]@{pendingAction='';packageVersion='1.3.9';installPath=$install;dataPath=$data;
        iis=@{hostName='management.example.invalid'};gateway=@{mode='LocalManagedWsl';sourceCommit=$owner.sourceCommit;sourceTree=$owner.sourceTree;bundleManifestSha256=$bundle}}
    Assert-HyperWatchManagedPublication $ledger $manifest $install $data 'https://management.example.invalid' $bundle
    $owner.sourceTree='d'*40
    $rejected=$false
    try{Assert-HyperWatchManagedPublication $ledger $manifest $install $data 'https://management.example.invalid' $bundle}
    catch{$rejected=$_.Exception.Message -ceq 'Managed gateway Setup ownership and the installed HTTPS publication do not match.'}
    if(-not $rejected){throw 'Managed online verification accepted a different installed owner tree.'}
}

# Bind the retired payload inventory to the native completed receipt format.
$archiveModule=Import-Module (Resolve-Path 'scripts\HyperWatch.GatewayArchives.psm1') -Force -PassThru
$archiveFixture=Join-Path ([IO.Path]::GetTempPath()) ('hw-archive-receipt-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $archiveFixture | Out-Null
$archiveMarker=Join-Path $archiveFixture 'ARCHIVE-COMPLETE.bin'
try {
    & $archiveModule {
        param($Fixture,$Marker)
        function Assert-HyperWatchStateObject($Path,$OpenStream){}
        $writer=[IO.BinaryWriter]::new([IO.File]::Open($Marker,[IO.FileMode]::CreateNew))
        try {
            $writer.Write('HyperWatch/removed-gateway-metadata/1.3.7/schema9')
            $writer.Write('ALL_ORIGINAL_OBJECTS_PRESERVED_NO_RESTORE_AUTHORITY')
            $writer.Write([int]1);$writer.Write([byte]0)
            $writer.Write(('a'*64));$writer.Write(('b'*64));$writer.Write([int]$script:archiveSections.Count)
            foreach($section in $script:archiveSections){
                $relative=switch($section){
                    'gateway-bundles' { ('c'*64)+'\hyperwatch-gateway-rootfs.tar' }
                    'gateway-inbox' { ('c'*64)+'\hyperwatch-gateway-rootfs.tar' }
                    'gateway-import' { '11111111-1111-1111-1111-111111111111.22222222-2222-2222-2222-222222222222\rootfs.tar' }
                }
                $writer.Write([int](1+[bool]$relative));$writer.Write('D|.|identity|security||')
                if($relative){$writer.Write(('F|'+$relative+'|identity|'+('e'*64)+'|1024|'+('d'*64)))}
            }
        }finally{$writer.Dispose()}
        $receipt=Read-GatewayArchiveReceipt $Fixture
        if($receipt.logicalBytes -ne 3072 -or $receipt.payloads.Count -ne 3 -or
           @($receipt.payloads|Where-Object aclSha256 -cne ('e'*64)).Count){throw 'Retired gateway receipt did not bind three payloads and their ACLs.'}
        $suffix=[IO.File]::Open($Marker,[IO.FileMode]::Append)
        try{$suffix.WriteByte(0)}finally{$suffix.Dispose()}
        $rejected=$false
        try{$null=Read-GatewayArchiveReceipt $Fixture}catch{$rejected=$_.Exception.Message -ceq 'GW_ARCHIVE_RECEIPT_FORMAT'}
        if(-not $rejected){throw 'A malformed retired gateway receipt was accepted.'}
    } $archiveFixture $archiveMarker
}finally{
    Remove-Item -LiteralPath $archiveMarker -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $archiveFixture -ErrorAction SilentlyContinue
}

Import-Module (Resolve-Path 'collector\HyperWatch.Helpers.psm1') -Force
$withoutCau = @([pscustomobject]@{ GroupType = 1 }, [pscustomobject]@{ GroupType = 2 })
if (-not (Test-HyperWatchCauRoleAbsent -ClusterGroups $withoutCau)) {
    throw 'A complete stock cluster group inventory did not prove the optional CAU role absent.'
}
foreach ($unprovenType in 117, 9999, 'Cluster', $null) {
    $group = [pscustomobject]@{ GroupType = $unprovenType }
    if (Test-HyperWatchCauRoleAbsent -ClusterGroups ($withoutCau + $group)) {
        throw 'CAU role absence was inferred from a configured or unknown group type.'
    }
}
if (Test-HyperWatchCauRoleAbsent -ClusterGroups @()) {
    throw 'An empty group inventory does not prove CAU role absence.'
}


$roleRows = @(
    [pscustomobject]@{ Name = 'Status'; Value = 'Online' },
    [pscustomobject]@{ Name = 'DaysOfWeek'; Value = 'Tuesday' },
    [pscustomobject]@{ Name = 'WeeksOfMonth'; Value = @(2,4) },
    [pscustomobject]@{ Name = 'StartDate'; Value = '2026-09-01 02:00:00' }
)
$map = Convert-HyperWatchCauParameterMap $roleRows
if ($map['Status'] -ne 'Online') { throw 'CAU Status parameter was not parsed' }
if ($map['DaysOfWeek'] -ne 'Tuesday') { throw 'CAU DaysOfWeek parameter was not parsed' }
if (@($map['WeeksOfMonth']).Count -ne 2) { throw 'CAU WeeksOfMonth parameter was not parsed' }

$report = [pscustomobject]@{
    StartTimestamp = [datetime]'2026-09-10T02:00:00Z'
    EndTimestamp = [datetime]'2026-09-10T02:45:00Z'
    NodeResults = @(
        [pscustomobject]@{ Status = 'Succeeded'; NumberOfSucceededUpdates = 2; NumberOfFailedUpdates = 0 },
        [pscustomobject]@{ Status = 'Succeeded'; NumberOfSucceededUpdates = 1; NumberOfFailedUpdates = 0 }
    )
}
$summary = Convert-HyperWatchCauReportSummary $report
if (-not $summary.successful) { throw 'Successful CAU report was not classified as successful' }
if ($summary.nodesSucceeded -ne 2 -or $summary.nodesFailed -ne 0) { throw 'CAU node counts were parsed incorrectly' }
if (-not $summary.updateCountsKnown -or $summary.updatesSucceeded -ne 3 -or $summary.updatesFailed -ne 0) {
    throw 'CAU installed-update counts were parsed incorrectly'
}

$explicitFailure = [pscustomobject]@{
    Result = 'Failed'
    StartTimestamp = [datetime]'2026-09-11T02:00:00Z'
    EndTimestamp = [datetime]'2026-09-11T02:45:00Z'
    NodeResults = @(
        [pscustomobject]@{ Status = 'Succeeded'; NumberOfSucceededUpdates = 1; NumberOfFailedUpdates = 0 },
        [pscustomobject]@{ Status = 'Succeeded'; NumberOfSucceededUpdates = 1; NumberOfFailedUpdates = 0 }
    )
}
$failedSummary = Convert-HyperWatchCauReportSummary $explicitFailure
if ($failedSummary.successful) { throw 'Explicit failed CAU report was incorrectly overridden by node success' }

$unsuccessful = [pscustomobject]@{
    Result = 'Unsuccessful'
    StartTimestamp = [datetime]'2026-09-12T02:00:00Z'
    EndTimestamp = [datetime]'2026-09-12T02:45:00Z'
    NodeResults = @()
}
$unsuccessfulSummary = Convert-HyperWatchCauReportSummary $unsuccessful
if ($unsuccessfulSummary.successful) { throw 'Unsuccessful CAU result matched the success classifier' }

$packageBuilderText = Get-Content 'scripts\Build-HyperWatchPackage.ps1' -Raw
if ($packageBuilderText -notmatch '&\s+\$GitExe\s+--no-replace-objects\s+-c\s+"safe\.directory=\$GitRoot"\s+-C\s+\$GitRoot\s+archive' -or
    $packageBuilderText -notmatch '(?s)&\s+\$GitExe\s+--no-replace-objects.*?ls-tree\s+-r\s+--name-only\s+\$SourceCommit') {
    throw 'Package builder does not materialize release inputs from the exact recorded Git commit without replacement objects'
}
if ($packageBuilderText -notmatch 'Assert-HyperWatchCleanGitEnvironment' -or
    $packageBuilderText -notmatch '''GIT_DIR'',''GIT_WORK_TREE'',''GIT_COMMON_DIR'',''GIT_INDEX_FILE''' -or
    $packageBuilderText -notmatch '''GIT_OBJECT_DIRECTORY'',''GIT_ALTERNATE_OBJECT_DIRECTORIES''' -or
    $packageBuilderText -notmatch 'refuses inherited Git repository override') {
    throw 'Package builder does not reject inherited Git repository redirection state'
}
if ($packageBuilderText -notmatch 'rev-parse\s+HEAD' -or $packageBuilderText -match 'GITHUB_SHA') {
    throw 'Package provenance must derive from checked-out Git HEAD unless SourceCommit is explicitly supplied'
}
if ($packageBuilderText -notmatch '\$commitRevision\s*=\s*\$SourceCommit\s*\+\s*''\^\{commit\}''' -or
    $packageBuilderText -notmatch 'rev-parse\s+\$commitRevision') {
    throw 'Package provenance does not peel annotated tag/object IDs to the exact commit SHA'
}
if ($packageBuilderText -notmatch 'rev-parse\s+''HEAD\^\{commit\}''' -or
    $packageBuilderText -notmatch '\$containsArg="--contains=\$SourceCommit"' -or
    $packageBuilderText -notmatch 'for-each-ref[\s\S]{0,220}\$containsArg[\s\S]{0,220}refs/remotes[\s\S]{0,120}refs/tags' -or
    $packageBuilderText -notmatch 'neither checked-out HEAD nor reachable from a remote or tag ref') {
    throw 'Package provenance does not reject dangling source commits outside checked-out or named repository history'
}

$headReachabilityIndex=$packageBuilderText.IndexOf("$" + "headRevision=")
$materializedIndex=$packageBuilderText.IndexOf("$" + "materialized=Join-Path")
if ($headReachabilityIndex -lt 0 -or $materializedIndex -lt 0 -or $headReachabilityIndex -ge $materializedIndex -or
    ([regex]::Matches($packageBuilderText,[regex]::Escape("$" + "materialized=Join-Path"))).Count -ne 1 -or
    $packageBuilderText -match '\[0-9a-f\]\{40\} \("HyperWatchPackageSource') {
    throw 'Package provenance guard is structurally corrupted or duplicated before package materialization'
}

if ($packageBuilderText -match 'Copy-Item\s+\$source\s+-Destination\s+\$stage\s+-Recurse') {
    throw 'Package builder can recursively copy untracked workspace files into the release payload'
}
$packageValidatorText = Get-Content 'scripts\Test-HyperWatchPackage.ps1' -Raw
if ($packageValidatorText -match "\(backup\|backups\|tmp\|temp\|debug\)\(\[-_\.\]\|/\|\$\)") {
    throw 'Package disclosure filter can falsely reject required Backup-HyperWatch lifecycle scripts by filename'
}
if ('scripts/Backup-HyperWatch.ps1' -match '(^|/)(backup|backups|tmp|temp|debug)(/|$)') {
    throw 'Package non-release path rule incorrectly classifies the supported backup script as an artifact directory'
}

$publicReadinessText = Get-Content 'scripts\Test-HyperWatchPublicReadiness.ps1' -Raw
if ($publicReadinessText -notmatch 'sqlite\|sqlite3\|pfx\|p12\|key\|pem') {
    throw 'Reachable-history disclosure scanning can omit private-key file extensions'
}
if ($publicReadinessText -notmatch 'Split-HyperWatchNulList' -or
    $publicReadinessText -notmatch "'ls-files','-z'" -or
    $publicReadinessText -notmatch "'log','--all','-m','--name-only','-z'" -or
    $publicReadinessText -notmatch "'log','--all','-m','-p'") {
    throw 'Public-readiness scanning must use raw NUL-delimited path inventories and include merge-result diffs'
}
if ($publicReadinessText -notmatch 'function ConvertTo-HyperWatchProcessArgument' -or
    $publicReadinessText -notmatch 'ConvertTo-HyperWatchProcessArgument \(\[string\]\$_\)' -or
    $publicReadinessText -match '\$psi\.Arguments=\(\$Arguments -join '' ''\)') {
    throw 'Public-readiness Git process arguments are not safely quoted for repository paths containing whitespace or quotes'
}


$accessDiagnosticText = Get-Content 'collector\Test-HyperWatchClusterAccess.ps1' -Raw
foreach($requiredAccessPattern in @(
    'Get-ClusterGroup',
    'Get-ClusterResource',
    'Get-ClusterSharedVolume',
    'Get-ClusterSharedVolumeState',
    'Win32_ComputerSystem',
    'Invoke-Command',
    'Network Interface',
    'Cluster CSVFS',
    'Get-VMMemory',
    'Get-VMNetworkAdapter',
    'Get-CauRun'
)) {
    if ($accessDiagnosticText -notmatch [regex]::Escape($requiredAccessPattern)) {
        throw "Least-privilege diagnostics do not cover collector read surface: $requiredAccessPattern"
    }
}

if ($accessDiagnosticText -notmatch '\$csvStates\s*=\s*@\(Get-ClusterSharedVolumeState' -or
    $accessDiagnosticText -notmatch '\$script:csvCount\s+-gt\s+0\s+-and\s+\$csvStates\.Count\s+-lt\s+1' -or
    $accessDiagnosticText -notmatch 'CSV state rows are missing for') {
    throw 'Least-privilege diagnostics can approve CSV access without proving required CSV state rows'
}
if ($accessDiagnosticText -notmatch '\$validGroups\s*=\s*0' -or
    $accessDiagnosticText -notmatch 'CSVFS counters returned no complete usable instance sample' -or
    $accessDiagnosticText -notmatch '\$null\s+-eq\s+\$readSample\.CookedValue') {
    throw 'Least-privilege diagnostics can approve incomplete or unusable CSVFS counter groups'
}
if ($accessDiagnosticText -notmatch '\$memoryRows\s*=\s*@\(Get-VMMemory' -or
    $accessDiagnosticText -notmatch 'Running VM .* returned no memory configuration row') {
    throw 'Least-privilege diagnostics can approve a running VM with no memory configuration evidence'
}

$collectorText = Get-Content 'collector\Get-HyperWatchSnapshot.ps1' -Raw
$clusterHelperText = Get-Content 'collector\HyperWatch.Helpers.psm1' -Raw
if ($collectorText -notmatch 'OutputEncoding\s*=\s*\[Console\]::OutputEncoding') {
    throw 'HyperWatch collector does not force deterministic UTF-8 output'
}
if (-not (Test-HyperWatchReachableNodeState 'Up')) { throw 'Up node must be remotely collectible' }
if (-not (Test-HyperWatchReachableNodeState 'Paused')) { throw 'Paused node must be remotely collectible' }
if (Test-HyperWatchReachableNodeState 'Down') { throw 'Down node must not receive remote telemetry calls' }
if (Test-HyperWatchReachableNodeState 'Joining') { throw 'Joining node must not receive remote telemetry calls' }
if ($collectorText -notmatch '\$reachable\s*=\s*Test-HyperWatchReachableNodeState\s+\$node\.State') {
    throw 'Host telemetry is not gated by reachable cluster-node state'
}
if ($collectorText -notmatch '\$WarningPreference\s*=\s*''SilentlyContinue''' -or $collectorText -notmatch '\$InformationPreference\s*=\s*''SilentlyContinue''') {
    throw 'Collector non-data streams are not suppressed from JSON stdout'
}

if ($clusterHelperText -notmatch 'System\.DirectoryServices\.DirectorySearcher' -or
    $clusterHelperText -notmatch 'AuthenticationTypes\]::Signing' -or
    $clusterHelperText -notmatch 'AuthenticationTypes\]::Sealing' -or
    $clusterHelperText -notmatch 'GC://\$forestRootNamingContext' -or
    $clusterHelperText -notmatch 'System\.Net\.IPAddress\]::TryParse' -or
    $clusterHelperText -notmatch '\$searcher\.SizeLimit\s*=\s*2' -or
    $clusterHelperText -notmatch '\$results\.Count\s+-ne\s+1' -or
    $clusterHelperText -notmatch 'userAccountControl' -or
    $clusterHelperText -notmatch 'HOST/\$canonicalName' -or
    $clusterHelperText -notmatch 'HTTP/\$canonicalName' -or
    $clusterHelperText -notmatch 'WSMAN/\$canonicalName' -or
    $clusterHelperText -notmatch 'servicePrincipalName=\$escapedSpn' -or
    $clusterHelperText -notmatch 'not safely bound to AD computer') {
    throw 'Cluster-node approval no longer rejects IP, ambiguous, disabled, or non-unique AD/SPN identities'
}
if ($clusterHelperText -notmatch 'New-CimSession[^\r\n]+-Authentication\s+Kerberos' -or
    $clusterHelperText -notmatch 'New-PSSession[^\r\n]+-Authentication\s+Kerberos') {
    throw 'Approved cluster-node sessions can fall back from Kerberos authentication'
}
$collectorIdentityProofIndex = $collectorText.IndexOf('Resolve-HyperWatchClusterNodeIdentities -ClusterNodes $clusterNodes')
$collectorSessionIndex = $collectorText.IndexOf('New-HyperWatchKerberosCimSession -Identity $identity')
if ($collectorIdentityProofIndex -lt 0 -or $collectorSessionIndex -le $collectorIdentityProofIndex) {
    throw 'Collector can open a cluster-node session before approving every discovered AD identity'
}
if ($collectorText -match '(Get-Counter|Get-CimInstance|Invoke-Command|Get-VM|Get-VMSnapshot|Get-VMHardDiskDrive|Get-VMNetworkAdapter|Get-VHD)[^\r\n]*-ComputerName' -or
    $collectorText -notmatch 'Get-CimInstance\s+-CimSession\s+\$CimSession' -or
    $collectorText -notmatch 'Get-VM\s+-CimSession\s+\$connection\.CimSession' -or
    $collectorText -notmatch 'Invoke-Command\s+-Session\s+\$connection\.PSSession' -or
    $collectorText -notmatch 'Get-VMSnapshot\s+-VM\s+\$vm' -or
    $collectorText -notmatch 'Get-VMHardDiskDrive\s+-VM\s+\$vm' -or
    $collectorText -notmatch 'Get-VMNetworkAdapter\s+-VM\s+\$vm' -or
    $collectorText -notmatch 'Get-HyperWatchVhd\s+-CimSession\s+\$connection\.CimSession' -or
    $clusterHelperText -match 'Get-VHD[^\r\n]*-ComputerName' -or
    [regex]::Matches($clusterHelperText, 'Get-VHD\s+-CimSession\s+\$CimSession').Count -ne 2) {
    throw 'Collector remote telemetry can bypass the approved Kerberos sessions'
}

if ($collectorText -notmatch 'Get-CauReport\s+-ClusterName\s+\$ClusterName\s+-StartDate\s+\$historyStart\s+-Detailed') {
    throw 'CAU report collection is not bounded by the configured history window'
}
if ($collectorText -match 'Get-CauReport\s+-ClusterName\s+\$ClusterName\s+-Detailed\s+-ErrorAction\s+Stop') {
    throw 'CAU report collection regressed to scanning all known reports every poll'
}

if ($collectorText -notmatch '\$vhdComplete\s*=\s*\$true') {
    throw 'VM VHD aggregation no longer tracks incomplete disk telemetry'
}
if ($collectorText -match '\$vhdBytes\s*\+=') {
    throw 'VM VHD aggregation can mask a failed disk query after a later success'
}
if ($collectorText -notmatch '\$stateEvidence\s*=\s*Get-HyperWatchCsvStateEvidence\s+-StateRows\s+\$states' -or
    $collectorText -notmatch '\$csvStateAvailable\s*=\s*\$csvStateKnown\s+-and\s+\$stateEvidence\.known') {
    throw 'CSV state collection can no longer prove missing state rows remain unknown'
}
# Check the real helper contract rather than assuming nonempty state rows are usable.
Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'collector\HyperWatch.Helpers.psm1') -Force
foreach ($rows in @(@(), @([pscustomobject]@{StateInfo='Unavailable'}), @([pscustomobject]@{}))) {
    $csvEvidence = Get-HyperWatchCsvStateEvidence -StateRows $rows
    if ($csvEvidence.known -or $null -ne $csvEvidence.redirected) {
        throw 'Missing or unavailable native CSV state must remain unknown'
    }
}

$jsonOutputs = ([regex]::Matches($collectorText, 'ConvertTo-Json\s+-Depth\s+10\s+-Compress')).Count
if ($jsonOutputs -ne 1) {
    throw "HyperWatch collector must emit exactly one JSON document; found $jsonOutputs output blocks"
}
if (-not $collectorText.TrimEnd().EndsWith('} | ConvertTo-Json -Depth 10 -Compress')) {
    throw 'HyperWatch collector contains executable or orphaned source after its final JSON output'
}
# HW-04 now proves membership with stable resource VM IDs, not matching names.
$vmInventoryBlocks = ([regex]::Matches($collectorText, '\$expectedVmIdentity\s*=\s*Get-HyperWatchClusterVmIdentity')).Count
if ($vmInventoryBlocks -ne 1) { throw 'Collector must build exactly one authoritative VM identity inventory.' }
if ($collectorText -match '\$clusterVmNames' -or $collectorText -notmatch 'Test-HyperWatchVmIdSet' -or $collectorText -notmatch 'Clustered VM inventory incomplete') {
    throw 'Clustered VM inventory must preserve identity-set verification and explicit partial state.'
}
if ($collectorText -notmatch 'expectedCount\s*=\s*\[int\]\$expectedVmCount' -or $collectorText -notmatch 'collectedCount\s*=\s*\[int\]\$vms\.Count') {
    throw 'Collector does not emit VM inventory expected/collected counts'
}

if ($collectorText -notmatch 'Get-VMMemory\s+-VM\s+\$hostClusterVms' -or $collectorText -notmatch 'memoryStartupBytes\s*=\s*\$memoryStartupBytes') {
    throw 'Collector does not capture VM startup memory for failover-capacity modeling'
}
if ($collectorText -notmatch 'VM memory configuration telemetry incomplete') {
    throw 'Collector does not surface incomplete VM startup-memory telemetry'
}

if ($collectorText -notmatch '\$rawValue\s*=\s*\$sample\.CounterSamples\[0\]\.CookedValue' -or
    $collectorText -notmatch 'CPU counter returned an empty value') {
    throw 'CPU telemetry can regress to null-to-zero coercion'
}
if ($collectorText -notmatch 'Convert-HyperWatchPositiveInt64\s+\$partition\.Size' -or
    $collectorText -notmatch 'Convert-HyperWatchNonNegativeInt64\s+\$partition\.FreeSpace') {
    throw 'CSV capacity fields can regress to null-to-zero coercion'
}
if ($collectorText -notmatch 'Convert-HyperWatchPositiveInt64\s+\$os\.TotalVisibleMemorySize' -or
    $collectorText -notmatch 'Convert-HyperWatchNonNegativeInt64\s+\$os\.FreePhysicalMemory') {
    throw 'Host memory fields can regress to null-to-zero coercion'
}
if ($collectorText -notmatch '\$null\s+-eq\s+\$readSample\.CookedValue' -or
    $collectorText -notmatch '\$null\s+-eq\s+\$writeLatencySample\.CookedValue') {
    throw 'CSVFS counter null values are not explicitly rejected'
}
if ($collectorText -notmatch 'Win32_ComputerSystem' -or
    $collectorText -notmatch 'NumberOfLogicalProcessors' -or
    $collectorText -notmatch 'logicalProcessorCount\s*=\s*if') {
    throw '0.8 collector does not capture explicit logical-processor capacity for CPU failure modeling'
}
if ($collectorText -notmatch 'SampledNodes\s*=\s*@\(\)' -or
    $collectorText -notmatch 'performanceSampledNodeCount' -or
    $collectorText -notmatch 'performanceExpectedNodeCount' -or
    $collectorText -notmatch 'performanceCoveragePercent' -or
    $collectorText -notmatch 'performanceComplete') {
    throw '0.8 CSVFS aggregation does not expose sampled-node coverage provenance'
}
if ($collectorText -notmatch 'CSV performance coverage partial') {
    throw '0.8 collector does not surface partial CSVFS node coverage as explicit collection evidence'
}
if ($collectorText -notmatch '\$clusterCsvs\s*=\s*@\(Get-ClusterSharedVolume\s+-Cluster\s+\$Cluster\s+-ErrorAction\s+Stop\)' -or
    $collectorText -notmatch 'if\s*\(\$clusterCsvs\.Count\s+-gt\s+0\)\s*\{\s*foreach\s*\(\$node\s+in\s+\$reachableNodes\)' -or
    $collectorText -notmatch '\$clusterCsvs\.Count\s+-gt\s+0\s+-and\s+\$reachableNodes\.Count\s+-gt\s+0\s+-and\s+\$csvPerfFailures') {
    throw 'Collector can regress to treating absent CSV inventory as failed CSVFS telemetry'
}
if ($collectorText -notmatch "\(\?i\)not configured\.\*Cluster-Aware Updating\.\*clustered role" -or
    $collectorText -notmatch '\$status\.configured\s*=\s*\$false' -or
    $collectorText -notmatch 'if\s*\(\$status\.configured\s+-eq\s+\$false\)\s*\{\s*\$manualReportErrors\s*=\s*@\(\)\s*\$lastOnly\s*=\s*Get-CauReport\s+-ClusterName\s+\$ClusterName\s+-Last') {
    throw 'Collector can regress to treating an unconfigured optional CAU role as a collection failure'
}
if ($collectorText -notmatch 'cpuPercent\s*=\s*if\s*\(\$null\s+-ne\s+\$vm\.CPUUsage\)' -or
    $collectorText -notmatch 'memoryAssignedBytes\s*=\s*if\s*\(\$null\s+-ne\s+\$vm\.MemoryAssigned\)') {
    throw 'VM numeric telemetry can regress to null-to-zero coercion'
}

$authGroupText = Get-Content 'scripts\Get-HyperWatchUserGroups.ps1' -Raw
if ($authGroupText -notmatch 'System\.DirectoryServices\.AccountManagement') {
    throw 'AD authorization-group resolver does not use AccountManagement'
}
if ($authGroupText -notmatch 'GetAuthorizationGroups\(\)') {
    throw 'AD authorization-group resolver does not request transitive authorization groups'
}
if ($authGroupText -notmatch 'ConvertTo-Json\s+-Depth\s+4\s+-Compress') {
    throw 'AD authorization-group resolver does not emit deterministic compact JSON'
}
if ($authGroupText -notmatch 'OutputEncoding\s*=\s*\[System\.Text\.UTF8Encoding\]') {
    throw 'AD authorization-group resolver does not force UTF-8 output'
}
if ($authGroupText -notmatch 'System\.Security\.Principal\.NTAccount' -or
    $authGroupText -notmatch 'qualifiedName\s*=\s*\$qualifiedName') {
    throw 'AD authorization-group resolver does not emit SID-translated qualified group identity'
}

$unexpectedAuthLookupSuccess = $false
try {
    & 'scripts\Get-HyperWatchUserGroups.ps1' -Identity 'hyperwatch-ci-user-that-must-not-exist' | Out-Null
    $unexpectedAuthLookupSuccess = $true
}
catch {
    # Expected on the hosted runner: an unresolved/non-domain identity must fail closed.
}
if ($unexpectedAuthLookupSuccess) {
    throw 'AD authorization-group resolver unexpectedly succeeded for a nonexistent identity'
}

$bridgeText = Get-Content 'iis\HyperWatch.WindowsAuthBridge.cs' -Raw
if ($bridgeText -notmatch 'PostAuthenticateRequest') {
    throw 'IIS identity bridge is not attached after Windows Authentication'
}
if ($bridgeText -notmatch 'IsAuthenticated' -or $bridgeText -notmatch 'identity\.Name') {
    throw 'IIS identity bridge does not require an authenticated Windows identity'
}
if ($bridgeText -notmatch 'ServerVariables\.Set\("HTTP_X_HYPERWATCH_USER"' -or
    $bridgeText -notmatch 'ServerVariables\.Set\("HTTP_X_HYPERWATCH_PROXY_SECRET"') {
    throw 'IIS identity bridge does not overwrite both trusted handoff headers'
}
if ($bridgeText -notmatch 'ConfigurationManager\.AppSettings\[SecretSetting\]') {
    throw 'IIS identity bridge does not read its proxy trust secret from server-side configuration'
}
if ($bridgeText -notmatch 'HMACSHA256' -or $bridgeText -notmatch 'CreateProxyAssertion' -or
    $bridgeText -match 'ServerVariables\.Set\("HTTP_X_HYPERWATCH_PROXY_SECRET",\s*secret\)') {
    throw 'IIS identity bridge must forward a signed assertion without forwarding its signing key'
}

$taskText = Get-Content 'scripts\Install-HyperWatchTask.ps1' -Raw
$taskActionCount=([regex]::Matches($taskText,'\$ActionArguments\s*=')).Count
$taskHelperRegistrationCount=([regex]::Matches($taskText,'Register-ScheduledTask -TaskName \$IdentityHelperTaskName')).Count
$taskSuccessFooterCount=([regex]::Matches($taskText,'HyperWatch scheduled tasks installed and verified running\.')).Count
$taskTestModeCount=([regex]::Matches($taskText,'TestLocalSystem is available only when')).Count
$taskGmsaGuardCount=([regex]::Matches($taskText,'A gMSA service identity must end with')).Count
$taskCredentialPromptCount=([regex]::Matches($taskText,'Get-Credential -UserName \$ServiceUser')).Count
if($taskActionCount -ne 1 -or $taskHelperRegistrationCount -ne 1 -or $taskSuccessFooterCount -ne 1 -or
   $taskTestModeCount -ne 1 -or $taskGmsaGuardCount -ne 1 -or $taskCredentialPromptCount -ne 1){
    throw "HyperWatch task installer contains duplicate or missing registration pipeline blocks. action=$taskActionCount helper=$taskHelperRegistrationCount footer=$taskSuccessFooterCount test=$taskTestModeCount gmsa=$taskGmsaGuardCount credential=$taskCredentialPromptCount"
}

if ($taskText -notmatch 'Production config must identify the HyperWatch data directory' -or
    $taskText -notmatch '\$ConfiguredDataPath=\[IO\.Path\]::GetFullPath\(\[string\]\$env:HYPERWATCH_DATA_DIR\)' -or
    $taskText -notmatch 'DataPath does not match HYPERWATCH_DATA_DIR in the installed production config' -or
    $taskText -notmatch '\$DataPath=\$ConfiguredDataPath' -or
    $taskText -notmatch '\$LogPath=\[IO\.Path\]::GetFullPath\(\$ConfiguredLogPath\)') {
    throw 'HyperWatch task installer can mutate filesystem paths that differ from the installed production config'
}

$taskPreflightIndex=$taskText.IndexOf('$TaskPrincipal=$null')
$taskProtectedCredentialIndex=$taskText.IndexOf('Get-HyperWatchProtectedCredential -Path $ServicePasswordFile -UserName $ServiceUser')
$taskInteractiveCredentialIndex=$taskText.IndexOf('Get-Credential -UserName $ServiceUser')
$taskGmsaIndex=$taskText.IndexOf('Test-ADServiceAccount')
$taskDataMutationIndex=$taskText.IndexOf('New-Item -ItemType Directory -Path $DataPath')
$taskAclMutationIndex=$taskText.IndexOf('Set-HyperWatchExactRuntimeAcl -Path $ConfigPath')
if($taskPreflightIndex -lt 0 -or $taskProtectedCredentialIndex -lt 0 -or
   $taskInteractiveCredentialIndex -lt 0 -or $taskGmsaIndex -lt 0 -or
   $taskDataMutationIndex -lt 0 -or $taskAclMutationIndex -lt 0 -or
   $taskProtectedCredentialIndex -gt $taskDataMutationIndex -or
   $taskInteractiveCredentialIndex -gt $taskDataMutationIndex -or
   $taskGmsaIndex -gt $taskDataMutationIndex -or
   $taskPreflightIndex -gt $taskDataMutationIndex -or $taskDataMutationIndex -gt $taskAclMutationIndex){
    throw 'HyperWatch task identity/credential preflight does not complete before filesystem and ACL mutation'
}

if ($taskText -notmatch 'ExecutionTimeLimit\s+\(\[TimeSpan\]::Zero\)') {
    throw 'HyperWatch scheduled task does not disable the default execution time limit'
}

if ($taskText -notmatch 'MultipleInstances\s+IgnoreNew') {
    throw 'HyperWatch scheduled task does not prevent duplicate service instances'
}
if ($taskText -notmatch 'function Set-HyperWatchExactRuntimeAcl' -or
    $taskText -notmatch 'Set-HyperWatchExactRuntimeAcl -Path \$ConfigPath -ServiceSid \$ServiceSid -Kind Config' -or
    $taskText -notmatch 'Set-HyperWatchExactRuntimeAcl -Path \$DataPath -ServiceSid \$ServiceSid -Kind MutableDirectory' -or
    $taskText -notmatch 'RemoveAccessRuleSpecific' -or
    $taskText -notmatch 'Managed ACL contains an unexpected ACE' -or
    $taskText -notmatch 'Managed ACL owner is not local Administrators' -or
    $taskText -notmatch 'unexpected inheritance or propagation flags' -or
    $taskText -notmatch 'grants ownership or ACL-control rights') {
    throw 'HyperWatch installer does not normalize config/data ACLs to the exact managed SID boundary'
}
if ($taskText -notmatch 'HYPERWATCH_LOG_DIR' -or $taskText -notmatch 'HYPERWATCH_NODE_EXE') {
    throw 'HyperWatch installer does not honor configured log and Node paths'
}
if ($taskText -notmatch 'hyperwatch\.env\.ps1') {
    throw 'HyperWatch installer does not require an explicit production config'
}
if ($taskText -notmatch '\$task\.State\s+-ne\s+''Running''' -or $taskText -notmatch 'LastTaskResult') {
    throw 'HyperWatch installer does not verify that the scheduled task remains running'
}


if ($taskText -notmatch "ValidateSet\('gmsa','service-account'\)" -or
    $taskText -notmatch 'New-ScheduledTaskPrincipal' -or
    $taskText -notmatch 'LogonType\s+ServiceAccount') {
    throw 'HyperWatch installer does not support passwordless gMSA task bootstrap'
}
if ($taskText -notmatch 'Test-ADServiceAccount') {
    throw 'HyperWatch installer does not prevalidate gMSA password retrieval when AD tooling is available'
}
$installText = Get-Content 'scripts\Install-HyperWatch.ps1' -Raw
if ($installText -notmatch 'function Assert-HyperWatchExecutionAcl' -or
    $installText -notmatch 'Assert-HyperWatchExecutionAcl -Path \$existingConfig .* -Label ''Existing HyperWatch config''' -or
    $installText -notmatch 'Assert-HyperWatchExecutionAcl -Path \$InstallPath .* -Label ''HyperWatch application directory''' -or
    $installText -notmatch '\$Label grants access to an unexpected SID' -or
    $installText -notmatch '\$Label grants mutable access to collection SID') {
    throw 'HyperWatch parent installer does not verify executable ACL trust before privileged sourcing'
}


if ($taskText -notmatch 'function Set-HyperWatchExactRuntimeAcl' -or
    $taskText -notmatch 'Set-HyperWatchExactRuntimeAcl -Path \$ConfigPath -ServiceSid \$ServiceSid -Kind Config' -or
    $taskText -notmatch 'Set-HyperWatchExactRuntimeAcl -Path \$DataPath -ServiceSid \$ServiceSid -Kind MutableDirectory' -or
    $taskText -notmatch '\$acl\.SetAccessRuleProtection\(\$true,\$false\)' -or
    $taskText -notmatch 'RemoveAccessRuleSpecific' -or
    $taskText -notmatch 'Managed ACL owner is not local Administrators' -or
    $taskText -notmatch 'unexpected inheritance or propagation flags') {
    throw 'HyperWatch installer does not pin exact initial runtime ACLs to the pre-resolved service SID'
}
if ($taskText -notmatch '\$credentialSid=.*Translate\(\[System\.Security\.Principal\.SecurityIdentifier\]\)\.Value' -or
    $taskText -notmatch 'supplied credential resolves to a different SID') {
    throw 'HyperWatch installer does not prove interactive credentials match the selected service SID'
}
if ($taskText -notmatch '\$TaskPath\s*=\s*''\\''' -or
    $taskText -notmatch 'Register-ScheduledTask -TaskName \$TaskName -TaskPath \$TaskPath' -or
    $taskText -notmatch 'Get-ScheduledTask -TaskName \$TaskName -TaskPath \$TaskPath' -or
    $taskText -notmatch 'scheduled task principal SID does not match the selected service identity') {
    throw 'HyperWatch installer does not pin and verify the owned root runtime task by SID'
}
if ($taskText -notmatch 'Register-ScheduledTask -TaskName \$IdentityHelperTaskName -TaskPath \$TaskPath' -or
    $taskText -notmatch 'HyperWatch Identity Helper is not registered as LocalSystem') {
    throw 'HyperWatch installer does not pin and verify the root LocalSystem identity-helper task'
}


$startText = Get-Content 'scripts\Start-HyperWatch.ps1' -Raw
$identityHelperText = Get-Content 'scripts\\Manage-HyperWatchCollectionIdentity.ps1' -Raw
$identitySurrogateText = Get-Content 'tests\\native-collection-identity-surrogate.ps1' -Raw



if (($identityHelperText | Select-String -Pattern 'function Invoke-HyperWatchIdentityOperation' -AllMatches).Matches.Count -ne 1 -or
    ($identityHelperText | Select-String -Pattern 'function Start-HyperWatchIdentityPipeServer' -AllMatches).Matches.Count -ne 1 -or
    ($identityHelperText | Select-String -Pattern 'function Assert-HyperWatchManagedPipeClient' -AllMatches).Matches.Count -ne 1 -or
    ($identityHelperText | Select-String -Pattern 'if \(\$Mode -eq ''Server''\)' -AllMatches).Matches.Count -ne 1) {
    throw 'Collection identity helper contains duplicated or concatenated executable script bodies'
}
foreach ($pattern in @(
    'NamedPipeServerStream',
    'PipeSecurity',
    'S-1-5-18',
    'S-1-5-2',
    'AccessControlType\]::Deny',
    'Read-HyperWatchBoundedPipeLine',
    'ReadAsync',
    'Wait\(\$remaining\)',
    '\.hyperwatch-identity-grace\.json',
    'Write-HyperWatchGraceAccounts',
    'Set-ScheduledTask',
    'New-ScheduledTaskPrincipal',
    'LogonType\s+Password',
    'Grant-HyperWatchRuntimeAccess',
    'Remove-HyperWatchRuntimeAccess',
    'Stop-ScheduledTask',
    'Start-ScheduledTask'
)) {
    if ($identityHelperText -notmatch $pattern) {
        throw "Collection identity helper is missing hardened operation pattern: $pattern"
    }
}
if ($identityHelperText -notmatch 'pipe server must run as LocalSystem') {
    throw 'Collection identity helper does not enforce the LocalSystem privilege boundary'
}
if ($identityHelperText -notmatch 'PipeOptions\]::Asynchronous' -or
    $identityHelperText -match 'PipeOptions\]::None') {
    throw 'Collection identity helper does not use cancellable asynchronous named-pipe I/O for bounded request reads'
}
if ($identityHelperText -notmatch 'GetNamedPipeClientProcessId' -or
    $identityHelperText -notmatch 'Assert-HyperWatchManagedPipeClient -Pipe \$pipe -Configuration \$Configuration -TaskName \$TargetTaskName' -or
    $identityHelperText -notmatch 'runtime\\node\\node\.exe' -or
    $identityHelperText -notmatch 'src\\bootstrap\.mjs' -or
    $identityHelperText -notmatch 'rejected a pipe client outside the private HyperWatch Node runtime' -or
    $identityHelperText -notmatch 'not the managed HyperWatch bootstrap runtime') {
    throw 'Collection identity helper does not bind privileged pipe requests to the exact managed runtime process'
}
if ($identityHelperText -notmatch 'Test-HyperWatchProcessDescendant -Parent \$parent -Child \$process' -or
    $identityHelperText -notmatch 'Get-HyperWatchOwnedRuntimeTask -Name \$TaskName -Configuration \$Configuration' -or
    $identityHelperText -notmatch '\$PowerShellExe=Join-Path \(\[Environment\]::GetFolderPath\(''System''\)\) ''WindowsPowerShell\\v1\.0\\powershell\.exe''' -or
    $identityHelperText -notmatch '\$trustedParentExecutable=\[IO\.Path\]::GetFullPath\(\[string\]\$PowerShellExe\)' -or
    $identityHelperText -notmatch 'not launched by the trusted PowerShell task executable' -or
    $identityHelperText -notmatch 'parent command does not match the owned HyperWatch task action' -or
    $identityHelperText -notmatch 'extra or untrusted arguments before the owned HyperWatch task action' -or
    $identityHelperText -notmatch 'Schedule\.Service' -or
    -not $identityHelperText.Contains('$folder=$service.GetFolder(''\'')') -or
    $identityHelperText.Contains('$folder=$service.GetFolder(''\\'')') -or
    $identityHelperText -notmatch 'GetInstances\(0\)' -or
    $identityHelperText -notmatch 'EnginePID' -or
    $identityHelperText -notmatch 'not bound to a running HyperWatch Task Scheduler instance') {
    throw 'Collection identity helper does not bind the managed Node client to the exact running scheduled-task instance'
}

$managedPipeVerifier=[regex]::Match(
    $identityHelperText,
    '(?s)function Assert-HyperWatchManagedPipeClient \{.*?(?=\r?\nfunction Get-HyperWatchOwnedRuntimeTask \{)'
).Value
if ([string]::IsNullOrWhiteSpace($managedPipeVerifier) -or
    $managedPipeVerifier -match 'Get-CimInstance -ClassName Win32_Process' -or
    $managedPipeVerifier -notmatch '\[HyperWatch\.NativeProcess\]::GetSnapshot\(\[uint32\]\$clientPid\)' -or
    $managedPipeVerifier -notmatch '\[HyperWatch\.NativeProcess\]::GetSnapshot\(\[uint32\]\$parentPid\)' -or
    $managedPipeVerifier -notmatch '\[HyperWatch\.NativeProcess\]::GetSnapshot\(\[uint32\]\$engineParentPid\)' -or
    $identityHelperText -notmatch 'NtQueryInformationProcess' -or
    $identityHelperText -notmatch 'QueryFullProcessImageName' -or
    $identityHelperText -notmatch 'GetProcessTimes') {
    throw 'Collection identity helper must verify the managed pipe client with local native process metadata and no WMI/CIM dependency'
}

if ($identityHelperText -notmatch 'function Write-HyperWatchIdentityHelperLog' -or
    $identityHelperText -notmatch 'hyperwatch-identity-helper\.log' -or
    $identityHelperText -notmatch '1048576' -or
    $identityHelperText -notmatch 'server entering accept loop' -or
    $identityHelperText -notmatch 'request/server-loop error:' -or
    $identityHelperText -notmatch 'fatal server error:' -or
    $identitySurrogateText -notmatch 'Collector IPC did not attest the new runtime SID' -or
    $identitySurrogateText -notmatch 'Collector handoff restarted Core or HostHelper' -or
    $identitySurrogateText -notmatch 'Invalid credentials changed the live Collector identity') {
    throw 'Collection identity helper failures are not durably logged and surfaced by the Windows surrogate gate'
}



if ($startText -notmatch 'NODE_OPTIONS' -or
    $startText -notmatch 'NODE_PATH' -or
    -not $startText.Contains('[Environment]::SetEnvironmentVariable($name,$null,''Process'')')) {
    throw 'HyperWatch managed launcher does not clear Node preload/search-path environment injection'
}
if ($startText -notmatch 'WindowsIdentity\]::GetCurrent\(\)' -or
    $startText -notmatch 'HYPERWATCH_RUNTIME_SID=\[string\]\$runtimeIdentity\.User\.Value' -or
    $startText -notmatch 'HYPERWATCH_RUNTIME_ACCOUNT=\[string\]\$runtimeIdentity\.Name') {
    throw 'HyperWatch managed launcher does not stamp the authoritative Windows token identity into the runtime'
}
if ($startText -notmatch 'WindowsPrincipal\]::new\(\$runtimeIdentity\)' -or
    $startText -notmatch 'WindowsBuiltInRole\]::Administrator' -or
    $startText -notmatch 'HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE -eq ''true''' -or
    $startText -notmatch 'HYPERWATCH_COLLECTOR_MODE -eq ''mock''' -or
    $startText -notmatch 'HYPERWATCH_AUTH_MODE -eq ''disabled''' -or
    $startText -notmatch 'HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK -eq ''true''' -or
    $startText -notmatch 'HyperWatch collection identity must not be a member of the local Administrators group') {
    throw 'HyperWatch managed launcher does not refuse effective local-administrator collection tokens outside the explicit CI surrogate'
}
if ($startText -notmatch 'SetEnvironmentVariable\(''NODE_ENV'',''production'',''Process''\)' -or
    $startText -notmatch '\^HYPERWATCH_\(\?:TEST_\|\.\*_TEST\(\?:_\|\$\)\|\.\*_INJECT\(\?:_\|\$\)\)') {
    throw 'HyperWatch managed launcher does not scrub inherited test/fault-injection environment state in production'
}
if ($startText -notmatch 'GetFolderPath\(''System''\)\) ''whoami\.exe''' -or
    $startText -notmatch 'SeBackupPrivilege' -or
    $startText -notmatch 'SeRestorePrivilege' -or
    $startText -notmatch 'SeTakeOwnershipPrivilege' -or
    $startText -notmatch 'SeDebugPrivilege' -or
    $startText -notmatch 'SeTcbPrivilege' -or
    $startText -notmatch 'SeLoadDriverPrivilege' -or
    $startText -notmatch 'SeAssignPrimaryTokenPrivilege' -or
    $startText -notmatch 'SeCreateTokenPrivilege' -or
    $startText -notmatch 'SeTrustedCredManAccessPrivilege' -or
    $startText -notmatch 'collection identity carries forbidden Windows privilege') {
    throw 'HyperWatch managed launcher does not refuse ACL-bypass or takeover privileges in the collection token'
}
$managedClientProofIndex=$identityHelperText.IndexOf('$managedClient=Assert-HyperWatchManagedPipeClient')
$boundedReadIndex=$identityHelperText.IndexOf('$line=Read-HyperWatchBoundedPipeLine')
$jsonParseIndex=$identityHelperText.IndexOf('$message=$line | ConvertFrom-Json')
if($boundedReadIndex -lt 0 -or $managedClientProofIndex -le $boundedReadIndex -or $jsonParseIndex -le $managedClientProofIndex){
    throw 'Collection identity helper must bound the request before expensive managed-client proof and must complete proof before parsing the request'
}

$pipeReadIndex = $identityHelperText.IndexOf('$line=Read-HyperWatchBoundedPipeLine')
$pipeImpersonationIndex = $identityHelperText.IndexOf('$pipe.RunAsClient(')
if ($pipeReadIndex -lt 0 -or $pipeImpersonationIndex -lt 0 -or $pipeReadIndex -gt $pipeImpersonationIndex) {
    throw 'Collection identity helper must finish one bounded pipe request before impersonating the client SID'
}
if ($identityHelperText -match 'ReadLineAsync' -or
    $identityHelperText -notmatch '\$buffer=New-Object char\[\] 1024' -or
    $identityHelperText -notmatch '\$builder\.Length -ge \$MaxChars' -or
    $identityHelperText -notmatch '\[void\]\$builder\.Append\(\$ch\)') {
    throw 'Collection identity helper request reader is not memory-bounded before line completion'
}
if ($identityHelperText -notmatch 'try \{ \$pipe\.Dispose\(\) \} catch \{\}' -or
    $identityHelperText -notmatch 'foreach \(\$resource in @\(\$writer,\$reader,\$pipe\)\)' -or
    $identityHelperText -notmatch '\$pipe\.IsConnected') {
    throw 'Collection identity helper does not recover safely from a stalled or disconnected pipe client'
}
if ($identityHelperText -match 'Write-(Host|Output).*\$password') {
    throw 'Collection identity helper writes the one-time fallback password'
}
if ($identityHelperText -notmatch 'Grace-state authorized flag must be a JSON boolean' -or
    $identityHelperText -notmatch 'Grace-state contains a duplicate SID') {
    throw 'Collection identity helper does not fail closed on malformed grace authorization state'
}

if ($identityHelperText -notmatch '\$principal=''\*''\+\$Sid' -or
    $identityHelperText -notmatch 'Invoke-HyperWatchIcacls\s+-Arguments\s+@\(\$target,''/remove:g'',\$principal\)') {
    throw 'Collection identity helper does not remove previous-identity ACLs by persisted SID'
}
if ($identityHelperText -notmatch 'function Grant-HyperWatchRuntimeAccess' -or
    $identityHelperText -notmatch 'Grant-HyperWatchRuntimeAccess -Sid \$resolved\.sid' -or
    $identityHelperText -match 'Grant-HyperWatchRuntimeAccess -Account') {
    throw 'Collection identity helper does not grant new runtime ACLs by the pre-resolved immutable SID'
}
if ($identityHelperText -notmatch 'FileSystemRights\]::ReadAndExecute' -or
    $identityHelperText -notmatch 'read/execute access to the HyperWatch application directory') {
    throw 'Collection identity helper does not grant replacement identities application-directory execution access'
}
if ($identityHelperText -notmatch 'SYSTEM and local Administrators are permanent HyperWatch recovery principals' -or
    $identityHelperText -notmatch '\$Sid -in @\(''S-1-5-18'',''S-1-5-32-544''\)' -or
    $identityHelperText -notmatch '\$aclOwnership\[''S-1-5-18''\]=@\(\)') {
    throw 'Collection identity helper can remove permanent recovery-principal ACLs'
}
if ($identityHelperText -notmatch 'function Get-HyperWatchAclOwnershipStatePath' -or
    $identityHelperText -notmatch 'function Read-HyperWatchAclOwnership' -or
    $identityHelperText -notmatch 'function Write-HyperWatchAclOwnership' -or
    $identityHelperText -notmatch 'ACL ownership state contains an unmanaged path') {
    throw 'Collection identity helper does not persist a bounded ACL ownership ledger'
}
if ($identityHelperText -notmatch '\[IO\.File\]::Replace\(\$temp,\$StatePath,\$backup,\$true\)' -or
    $identityHelperText -notmatch '\$temp="\$StatePath\.grace\.\$token\.tmp"' -or
    $identityHelperText -notmatch '\$backup="\$StatePath\.grace\.\$token\.bak"') {
    throw 'Collection identity grace authorization updates are not atomically replaced'
}
if ($identityHelperText -notmatch 'Write-HyperWatchAclOwnership -Owners \$AclOwnership -StatePath \$AclOwnershipStatePath' -or
    $identityHelperText -notmatch '\$ownedPaths=\$\(if\(\$aclOwnership\.ContainsKey' -or
    $identityHelperText -notmatch 'Remove-HyperWatchRuntimeAccessFromPaths -Sid \(\[string\]\$entry\.sid\) -Paths \$ownedPaths' -or
    $identityHelperText -notmatch '\$retiredOwnership=@\{\}') {
    throw 'Collection identity helper cleanup is not limited to operation-owned ACL paths'
}
if ($identityHelperText -notmatch 'function Remove-HyperWatchRuntimeAccessFromPaths' -or
    $identityHelperText -notmatch '\$grantedPaths=@\(Grant-HyperWatchRuntimeAccess' -or
    $identityHelperText -notmatch 'Remove-HyperWatchRuntimeAccessFromPaths -Sid \$resolved\.sid -Paths \$grantedPaths' -or
    $identityHelperText -notmatch 'partial ACL rollback was incomplete') {
    throw 'Collection identity ACL grant transaction does not rollback only operation-owned ACEs'
}
if ($identityHelperText -notmatch 'function Test-HyperWatchGrantedSidAccess' -or
    $identityHelperText -notmatch 'FileSystemRights\]::Read' -or
    $identityHelperText -notmatch 'FileSystemRights\]::Modify' -or
    $identityHelperText -notmatch 'RequireInheritance' -or
    $identityHelperText -notmatch 'does not satisfy HyperWatch required access') {
    throw 'Collection identity ACL grant preflight does not require the managed rights and inheritance shape'
}
if ($identityHelperText -notmatch 'function Test-HyperWatchExplicitSidRule' -or
    $identityHelperText -notmatch 'AccessControlType\]::Deny' -or
    $identityHelperText -notmatch 'FileSystemRights -band \$RequiredRights\) -ne 0' -or
    $identityHelperText -notmatch 'Test-HyperWatchExplicitSidRule -Path \$path -Sid \$Sid') {
    throw 'Collection identity ACL preflight does not fail closed on conflicting explicit SID rules'
}
$aclRollbackRegisterIndex=$identityHelperText.IndexOf('[void]$added.Add($path)')
$aclGrantMutationIndex=$identityHelperText.IndexOf('Invoke-HyperWatchIcacls -Arguments @($path,''/grant:r''')
if($aclRollbackRegisterIndex -lt 0 -or $aclGrantMutationIndex -lt 0 -or $aclRollbackRegisterIndex -gt $aclGrantMutationIndex){
    throw 'Collection identity ACL rollback ownership is registered after the external grant mutation'
}
if ($identityHelperText -notmatch 'function Test-HyperWatchGrantedSid' -or
    $identityHelperText -notmatch 'GetAccessRules\(\$true,\$false,\[System\.Security\.Principal\.SecurityIdentifier\]\)') {
    throw 'Collection identity ACL inspection does not enumerate explicit SID rules safely'
}
if ($identityHelperText -notmatch 'function Get-HyperWatchManagedAclRemovalSpecs' -or
    $identityHelperText -notmatch 'function Test-HyperWatchOwnedSidRemovalShape' -or
    $identityHelperText -notmatch 'multiple or ambiguous explicit allow ACEs; refusing destructive cleanup' -or
    $identityHelperText -notmatch 'no longer matches the HyperWatch-owned rights shape; refusing destructive cleanup' -or
    $identityHelperText -notmatch 'no longer matches the HyperWatch-owned inheritance shape; refusing destructive cleanup' -or
    $identityHelperText -notmatch 'Test-HyperWatchOwnedSidRemovalShape -Path \$target -Sid \$Sid -Specs \$specs') {
    throw 'Collection identity ACL cleanup can remove explicit access whose ownership shape changed after grant'
}
$startupOwnershipIndex=$identityHelperText.IndexOf('Do not destructively reconcile orphan ownership during helper startup')
$startupLoopIndex=$identityHelperText.IndexOf('while ($true)',[Math]::Max(0,$startupOwnershipIndex))
$startupOwnershipBlock=$(if($startupOwnershipIndex -ge 0 -and $startupLoopIndex -gt $startupOwnershipIndex){
    $identityHelperText.Substring($startupOwnershipIndex,$startupLoopIndex-$startupOwnershipIndex)
}else{''})
if (-not $startupOwnershipBlock -or $startupOwnershipBlock -match 'Remove-HyperWatchRuntimeAccessFromPaths') {
    throw 'Collection identity helper performs destructive orphan ACL cleanup before current-runtime proof'
}
if ($identityHelperText -notmatch '\$orphanOwnershipPending=\[bool\]\(@\(\$aclOwnership\.Keys' -or
    $identityHelperText -notmatch '\$cleanupBySid=@\{\}' -or
    $identityHelperText -notmatch 'Ownership-only rows are interrupted Apply grants' -or
    $identityHelperText -notmatch '\$cleanupBySid\[\$ownedSidText\]=\[pscustomobject\]@\{') {
    throw 'Collection identity helper does not defer orphan ACL cleanup until authenticated current-runtime Status proof'
}


if (($identityHelperText | Select-String -Pattern 'Write-HyperWatchGraceAccounts -Accounts \$graceAccounts -StatePath \$graceStatePath' -AllMatches).Matches.Count -lt 3) {
    throw 'Collection identity helper does not persist grace state across apply and cleanup paths'
}
$restartBlock = [regex]::Match(
    $identityHelperText,
    '(?s)if \(\$requestedMode -eq ''Restart'' -and \$result\.restartScheduled\) \{.*?\n            \}'
).Value
if (-not $restartBlock -or
    $restartBlock -match 'Remove-HyperWatchRuntimeAccess' -or
    $restartBlock -match 'Write-HyperWatchGraceAccounts') {
    throw 'Collection identity helper performs premature ACL/grace cleanup during restart'
}
if ($restartBlock -notmatch 'Stop-ScheduledTask[\s\S]*-TaskPath\s+''\\''[\s\S]*-ErrorAction\s+Stop' -or
    $restartBlock -notmatch 'Stop-HyperWatchManagedProcess' -or
    $restartBlock -notmatch 'Find-HyperWatchManagedProcess' -or
    $restartBlock -notmatch 'owned descendants did not stop before the scheduled identity restart' -or
    $restartBlock -notmatch 'replacement runtime did not remain running after identity restart') {
    throw 'Collection identity helper does not prove owned task/process stop-start sequencing before replacement runtime activation'
}

$statusCommitPattern = '(?s)if \(\$requestedMode -eq ''Status'' -and \$clientIsCurrent -and \(\$graceAccounts\.Count -gt 0 -or \$orphanOwnershipPending\)\).*?\$commitStatus=Get-HyperWatchTaskStatus -Name \$TargetTaskName.*?HyperWatchPipeClientSid -ne \[string\]\$commitStatus\.configuredSid.*?\$cleanupBySid=@\{\}.*?Remove-HyperWatchRuntimeAccessFromPaths.*?Write-HyperWatchGraceAccounts -Accounts \$graceAccounts -StatePath \$graceStatePath'
if ($identityHelperText -notmatch $statusCommitPattern -or
    $identityHelperText -notmatch 'Collection identity changed while runtime proof was in progress; grace cleanup was not committed') {
    throw 'Collection identity helper does not re-prove the current runtime SID before committing grace cleanup'
}
if ($identityHelperText -notmatch '\$cleanupStatus=Get-HyperWatchTaskStatus -Name \$TargetTaskName' -or
    $identityHelperText -notmatch 'Collection identity changed during grace ACL cleanup; destructive cleanup stopped' -or
    $identityHelperText -notmatch '\$postCleanupStatus=Get-HyperWatchTaskStatus -Name \$TargetTaskName' -or
    $identityHelperText -notmatch 'Grant-HyperWatchRuntimeAccess -Sid \(\[string\]\$postCleanupStatus\.configuredSid\)' -or
    $identityHelperText -notmatch 'current runtime access was restored and cleanup was not committed') {
    throw 'Collection identity helper does not re-prove and recover around destructive grace ACL cleanup'
}
$authIndex=$identityHelperText.IndexOf('$currentStatus = Get-HyperWatchTaskStatus -Name $TargetTaskName')
$parseIndex=$identityHelperText.IndexOf('$message=$line | ConvertFrom-Json -ErrorAction Stop')
if($authIndex -lt 0 -or $parseIndex -le $authIndex){
    throw 'Collection identity helper request-authentication ordering could not be proven'
}
$preParse=$identityHelperText.Substring($authIndex,$parseIndex-$authIndex)
if($preParse -match 'Remove-HyperWatchRuntimeAccess|Write-HyperWatchGraceAccounts|\$graceAccounts\.Remove'){
    throw 'Collection identity helper mutates grace state before a valid request has been parsed'
}

if ($identityHelperText -notmatch '\$clientIsGrace' -or
    $identityHelperText -notmatch '\$requestedMode\s+-notin\s+@\(''Status'',''Restart''\)' -or
    $identityHelperText -notmatch 'Previous collection identity is limited to status and restart during handoff') {
    throw 'Previous collection identity can perform more than status/restart during handoff'
}
if ($identityHelperText -notmatch 'no resolvable principal and no recovery SID' -or
    $identityHelperText -notmatch 'if \(\$status\.configuredSid\) \{ \$sidValues\.Add' -or
    $identityHelperText -notmatch 'Configured collection identity can no longer be resolved\. Restart is refused') {
    throw 'Collection identity helper does not preserve grace-only recovery while refusing unsafe restart'
}

if ($taskText -notmatch 'HyperWatch Identity Helper' -or
    $taskText -notmatch "New-ScheduledTaskPrincipal\s+-UserId\s+'SYSTEM'" -or
    $taskText -notmatch '\-Mode Server' -or
    $taskText -notmatch '\-ConfigPath' -or
    $taskText -notmatch '\-DataPath') {
    throw 'HyperWatch installer does not register the privileged LocalSystem identity helper'
}

if ($taskText -notmatch 'New-ScheduledTaskPrincipal\s+-UserId\s+\$ServiceUser\s+-LogonType\s+Password\s+-RunLevel\s+Highest') {
    throw 'HyperWatch installer does not use the supported Task Scheduler gMSA Password logon type'
}
if ($identityHelperText -notmatch 'New-ScheduledTaskPrincipal\s+-UserId\s+\$account\s+-LogonType\s+Password\s+-RunLevel\s+Highest') {
    throw 'Collection identity replacement does not use the supported Task Scheduler gMSA Password logon type'
}
if ($identityHelperText -match 'Set-ScheduledTask[^\r\n]*-User\s+\$account[^\r\n]*-Password\s+\$password[^\r\n]*-RunLevel') {
    throw 'Collection identity replacement uses unsupported Set-ScheduledTask -RunLevel syntax for service accounts'
}
if ($identityHelperText -notmatch 'Set-ScheduledTask\s+-TaskName\s+\$TargetTaskName\s+-TaskPath\s+''\\''\s+-User\s+\$account\s+-Password\s+\$password\s+-ErrorAction\s+Stop') {
    throw 'Collection identity replacement does not update conventional service-account credentials on the owned root task'
}
if ($identityHelperText -notmatch 'Get-ScheduledTask\s+-TaskName\s+\$Name\s+-TaskPath\s+''\\''') {
    throw 'Collection identity task status lookup is not pinned to the owned root task path'
}
if ($identityHelperText -notmatch '\$updated\.runLevel\s+-ne\s+''Highest''') {
    throw 'Collection identity replacement does not verify that Highest run level survives identity changes'
}
if ($identityHelperText -notmatch 'Direct collection identity Apply/Restart is not supported\. Use the HyperWatch Connections workflow\.') {
    throw 'Collection identity helper still permits direct mutation outside the transactional pipe path'
}
if ($identityHelperText -notmatch 'task mutation may have committed and cannot be safely rolled back automatically') {
    throw 'Collection identity helper does not preserve recovery access when task mutation outcome is uncertain'
}
if ($identityHelperText -notmatch 'Import-Module \(Join-Path \$PSScriptRoot ''HyperWatch\.Offline\.psm1''\)' -or
    $identityHelperText -notmatch 'Assert-HyperWatchTaskOwner' -or
    $identityHelperText -notmatch 'AllowedRelativeScripts' -or
    $identityHelperText -notmatch 'Stop-HyperWatchManagedProcess' -or
    $identityHelperText -notmatch 'Find-HyperWatchManagedProcess') {
    throw 'Collection identity helper does not reuse the proven task/process ownership guard during identity mutation and restart'
}
$offlineModuleText = Get-Content 'scripts\HyperWatch.Offline.psm1' -Raw
if ($offlineModuleText -notmatch 'Export-ModuleMember[\s\S]*Assert-HyperWatchTaskOwner[\s\S]*Find-HyperWatchManagedProcess[\s\S]*Stop-HyperWatchManagedProcess[\s\S]*Test-HyperWatchProcessDescendant') {
    throw 'Offline lifecycle module does not export the ownership/process guards required by the identity helper'
}


if ($identityHelperText -notmatch 'target ACL cleanup state could not be persisted' -or
    $identityHelperText -notmatch '\$graceAccounts\[\$targetGraceSid\]=\[pscustomobject\]@\{[\s\S]{0,180}account=\[string\]\$targetResolved\.qualifiedName[\s\S]{0,180}authorized=\$true' -or
    $identityHelperText -notmatch '\$graceAccounts\.Count -ge 15') {
    throw 'Collection identity helper does not track both possible ACL owners after an indeterminate task mutation'
}
if ($identityHelperText -notmatch '\$entry\.Value\.authorized=\$false' -or
    $identityHelperText -notmatch '\$cleanupBySid=@\{\}' -or
    $identityHelperText -notmatch 'Ownership-only rows are interrupted Apply grants' -or
    $identityHelperText -notmatch '\$cleanupRows=@\(\$cleanupBySid\.Values\)' -or
    $identityHelperText -notmatch 'authorized=\$false') {
    throw 'Collection identity helper does not durably revoke grace pipe authorization before filesystem ACL cleanup'
}
if ($identityHelperText -notmatch '\[IO\.File\]::Replace\(\$emptyTemp,\$StatePath,\$emptyBackup,\$true\)' -or
    $identityHelperText -notmatch '''\[\]'' \| Set-Content \$emptyTemp -Encoding UTF8' -or
    $identityHelperText -notmatch 'Read-HyperWatchGraceAccounts -StatePath \$StatePath') {
    throw 'Collection identity helper does not neutralize stale grace authorization before deleting state'
}

if ($identityHelperText -notmatch 'Remove-Item \$StatePath -Force -ErrorAction Stop' -or
    $identityHelperText -notmatch 'Collection identity grace state could not be cleared') {
    throw 'Collection identity helper can silently leave stale grace authorization on disk'
}



if ($taskText -notmatch "New-ScheduledTaskPrincipal\s+-UserId\s+'SYSTEM'\s+-LogonType\s+ServiceAccount\s+-RunLevel\s+Highest") {
    throw 'HyperWatch identity helper no longer uses the LocalSystem ServiceAccount logon type'
}
if ($taskText -notmatch '\$helperTask\.State\s+-ne\s+''Running''') {
    throw 'HyperWatch installer does not verify that the identity helper remains running'
}

$identityModuleText = Get-Content 'src\\collection-identity.mjs' -Raw
if ($identityModuleText -notmatch 'net\.createConnection\(pipePath\)' -or
    $identityModuleText -notmatch 'HyperWatchCollectionIdentity' -or
    $identityModuleText -match 'spawn\(' -or
    $identityModuleText -match '-Password') {
    throw 'Collection identity service does not use the bounded in-memory named-pipe helper contract'
}

$statusJson = & 'scripts\\Manage-HyperWatchCollectionIdentity.ps1' -Mode Status -TaskName 'HyperWatch-CI-Task-That-Must-Not-Exist'
$status = $statusJson | ConvertFrom-Json -ErrorAction Stop
if ($status.ok -ne $true -or $status.status.taskConfigured -ne $false) {
    throw 'Collection identity helper Status path did not fail safely for a missing task'
}

$diagnosticText = Get-Content 'collector\Test-HyperWatchClusterAccess.ps1' -Raw
foreach ($pattern in @(
    'Get-Cluster\s+-Name',
    'Get-VM\s+-CimSession',
    'New-HyperWatchKerberosCimSession',
    'Invoke-Command\s+-Session',
    'Get-Counter\s+-Counter',
    'Get-VMSnapshot',
    'Get-VMHardDiskDrive',
    'Get-HyperWatchVhd',
    'Get-ClusterQuorum',
    'Get-CauReport'
)) {
    if ($diagnosticText -notmatch $pattern) {
        throw "Cluster permission diagnostic is missing required probe pattern: $pattern"
    }
}

$diagnosticIdentityProofIndex = $diagnosticText.IndexOf('Resolve-HyperWatchClusterNodeIdentities -ClusterNodes $nodes')
$diagnosticSessionIndex = $diagnosticText.IndexOf('New-HyperWatchKerberosCimSession -Identity $identity')
if ($diagnosticIdentityProofIndex -lt 0 -or $diagnosticSessionIndex -le $diagnosticIdentityProofIndex -or
    $diagnosticText -match '(Get-Counter|Get-CimInstance|Invoke-Command|Get-VM|Get-VMSnapshot|Get-VMHardDiskDrive|Get-VMNetworkAdapter|Get-VHD)[^\r\n]*-ComputerName' -or
    $diagnosticText -notmatch 'Get-VMSnapshot\s+-VM\s+\$item\.vm' -or
    $diagnosticText -notmatch 'Get-VMHardDiskDrive\s+-VM\s+\$item\.vm' -or
    $diagnosticText -notmatch 'Get-VMNetworkAdapter\s+-VM\s+\$item\.vm' -or
    $diagnosticText -notmatch 'Get-HyperWatchVhd\s+-CimSession\s+\$item\.cimSession') {
    throw 'Cluster diagnostics can authenticate to a discovered node before AD/SPN approval or outside Kerberos sessions'
}

if ($diagnosticText -notmatch 'Get-CauReport[^\r\n]+-ErrorAction\s+Stop') {
    throw 'Cluster permission diagnostic does not fail closed when CAU report access is denied'
}
if ($diagnosticText -notmatch 'Get-CauClusterRole[^\r\n]+-ErrorAction\s+Stop' -or
    $diagnosticText -notmatch '\(\?i\)not configured\.\*Cluster-Aware Updating\.\*clustered role' -or
    $diagnosticText -notmatch "Status 'notApplicable'.+does not have the CAU clustered role configured") {
    throw 'Cluster permission diagnostic does not distinguish an unconfigured optional CAU role from a CAU access failure'
}
if ($diagnosticText -match 'New-Object\s+System\.Collections\.Generic\.List\[object\]' -or
    $diagnosticText -notmatch '\$checks\.ToArray\(\)') {
    throw 'Cluster permission diagnostic uses a Windows PowerShell-incompatible generic-list serialization path'
}

$diagnosticJson = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File 'collector\Test-HyperWatchClusterAccess.ps1' -Cluster 'hyperwatch-ci-invalid.local'
if ($LASTEXITCODE -ne 0) {
    throw "Cluster permission diagnostic exited with code $LASTEXITCODE instead of returning structured failed checks"
}
$diagnosticResult = $diagnosticJson | ConvertFrom-Json -ErrorAction Stop
$diagnosticChecks = @($diagnosticResult.checks)
if ($diagnosticResult.ok -ne $false -or $diagnosticChecks.Count -lt 5) {
    throw 'Cluster permission diagnostic did not return a fail-closed structured result on a host without cluster prerequisites'
}
foreach ($requiredId in @('cluster','nodeIdentity','hyperv','cim','performance','vmMetadata','quorum','cau')) {
    if (-not @($diagnosticChecks | Where-Object { $_.id -eq $requiredId }).Count) {
        throw "Cluster permission diagnostic omitted required check $requiredId"
    }
}
if (-not @($diagnosticChecks | Where-Object { $_.status -eq 'failed' }).Count) {
    throw 'Cluster permission diagnostic reported no failed checks for an invalid cluster on this host'
}

if ($startText -notmatch 'HYPERWATCH_NODE_EXE' -or $startText -notmatch 'configuration file not found') {
    throw 'HyperWatch startup script does not validate config and Node path'
}
if ($startText -notmatch 'hyperwatch-bootstrap\.log' -or $startText -notmatch 'src\\bootstrap\.mjs') {
    throw 'HyperWatch launcher does not use the logged bootstrap entrypoint'
}
if ($startText -match 'Tee-Object') {
    throw 'HyperWatch launcher must not duplicate unbounded runtime output into the bootstrap log'
}


$firewallText = Get-Content 'scripts\Enable-HyperWatchFirewall.ps1' -Raw
if ($firewallText -notmatch '\[switch\]\$AllowDirectListener' -or $firewallText -notmatch 'if\s*\(-not\s+\$AllowDirectListener\)') {
    throw 'Direct HTTP firewall exposure is not protected by an explicit opt-in switch'
}
if ($firewallText -notmatch '\[ValidateSet\(''Domain'',''Private'',''Public'',''Any''\)\]' -or $firewallText -notmatch '\$Profile\s*=\s*''Domain''') {
    throw 'HyperWatch firewall helper does not default to the Domain profile'
}
if ($firewallText -notmatch '\[ValidateRange\(1,65535\)\]') {
    throw 'HyperWatch firewall helper does not validate the TCP port range'
}

$configText = Get-Content 'config\hyperwatch.env.example.ps1' -Raw
if ($configText -notmatch "HYPERWATCH_BIND\s*=\s*'127\.0\.0\.1'") {
    throw 'Production configuration example does not default to a loopback listener'
}
if ($configText -match "HYPERWATCH_BIND\s*=\s*'0\.0\.0\.0'") {
    throw 'Production configuration example still exposes the built-in HTTP listener on all interfaces'
}
if ($configText -notmatch "HYPERWATCH_AUTH_MODE\s*=\s*'windows-proxy'" -or
    $configText -notmatch "HYPERWATCH_GROUP_SOURCE\s*=\s*'bridge-role'" -or
    $configText -notmatch 'HYPERWATCH_PROXY_SECRET') {
    throw 'Production configuration example does not bootstrap Windows proxy plus bridge-role authorization'
}
if ($configText -match 'HYPERWATCH_AD_(?:READER|OPERATOR|ADMIN)_GROUPS' -or
    $configText -match 'HYPERWATCH_BREAKGLASS_(?:ENABLED|USER|PASSWORD)' -or
    $configText -match 'HYPERWATCH_ADMIN_USER' -or $configText -match 'HYPERWATCH_ADMIN_PASSWORD') {
    throw 'Legacy AD/Basic authorization configuration remains in the production example'
}
if ($configText -match 'HYPERWATCH_ALLOW_UNAUTHENTICATED_LAN') {
    throw 'Legacy unauthenticated LAN override remains in the production example'
}

$iisExample = Get-Content 'config\iis-hyperwatch.web.config.example' -Raw
try {
    [xml]$iisXml = $iisExample
}
catch {
    throw "IIS reverse-proxy example is not valid XML: $($_.Exception.Message)"
}
if ($iisExample -match '<security\b' -or
    $iisExample -match '<access\s+sslFlags=' -or
    $iisExample -match '<anonymousAuthentication\b' -or
    $iisExample -match '<windowsAuthentication\b') {
    throw 'IIS application web.config must leave HTTPS and authentication settings at the IIS site/server level'
}
if ($iisExample -notmatch 'Configure SSL and\s+Windows Authentication at the IIS site/server level') {
    throw 'IIS example does not document the site/server-level HTTPS and Windows Authentication requirement'
}
if ($iisExample -notmatch 'HTTP_X_HYPERWATCH_USER' -or
    $iisExample -notmatch 'HTTP_X_HYPERWATCH_PROXY_SECRET' -or
    $iisExample -notmatch 'http://127\.0\.0\.1:8787/') {
    throw 'IIS example does not enforce the loopback signed-identity handoff'
}
if ($iisExample -match '\{LOGON_USER\}' -or $iisExample -match '\{AUTH_USER\}') {
    throw 'IIS rewrite rules must not read Windows identity before authentication completes'
}
if ($iisExample -notmatch 'HyperWatchWindowsAuthBridge' -or
    $iisExample -notmatch 'HyperWatch\.Iis\.WindowsAuthBridgeModule') {
    throw 'IIS example does not register the post-authentication identity bridge'
}
if ($iisExample -notmatch '<set name="HTTP_X_HYPERWATCH_USER" value=""\s*/>' -or
    $iisExample -notmatch '<set name="HTTP_X_HYPERWATCH_PROXY_SECRET" value=""\s*/>') {
    throw 'IIS example does not clear untrusted incoming identity headers before authentication'
}
if ($iisExample -notmatch '<set name="HTTP_X_HYPERWATCH_PROXY_REQUEST" value="1"\s*/>') {
    throw 'IIS example does not mark proxied requests for break-glass isolation'
}
if ($iisExample -notmatch 'REPLACE_WITH_THE_HYPERWATCH_PROXY_SECRET') {
    throw 'IIS example does not expose an explicit proxy-secret placeholder'
}
if ($iisExample -match '<proxy\b') {
    throw 'ARR proxy enablement must remain a server-level IIS setting, not a site web.config setting'
}


$installerText = Get-Content 'scripts\Install-HyperWatch.ps1' -Raw
if ($installerText -notmatch 'Node\.js 22\.23\.5\+ within 22\.x or 24\.24\.0\+ within 24\.x' -or
    $installerText -notmatch 'HYPERWATCH_PROXY_SECRET' -or
    $installerText -notmatch 'Install-HyperWatchTask\.ps1' -or
    $installerText -notmatch 'Test-HyperWatchInstallation\.ps1') {
    throw '0.7 guided installer is missing prerequisite, auth bootstrap, managed-runtime, or completion self-test boundaries'
}
if ($installerText -notmatch 'CI-only surrogate' -or $installerText -notmatch 'HYPERWATCH_INSTALL_TEST_MODE') {
    throw 'CI LocalSystem installation surrogate is not explicitly test-gated'
}
if ($installerText -notmatch 'HyperWatch production prerequisites are missing' -or
    $installerText -notmatch "'Get-Cluster'" -or
    $installerText -notmatch "'Get-VM'" -or
    $installerText -notmatch "'Get-CauReport'" -or
    $installerText -notmatch "'Get-CimInstance'" -or
    $installerText -notmatch "'Get-Counter'") {
    throw '0.7 installer does not fail before mutation when production Hyper-V management prerequisites are missing'
}

if ($installerText -notmatch '\$prerequisiteGuidance=if\(\$MonitoringProfile -eq ''Standalone''\)' -or
    $installerText -notmatch 'Install the Hyper-V PowerShell management components before installation\.' -or
    $installerText -notmatch 'Install the Failover Clustering, Hyper-V, and Cluster-Aware Updating PowerShell management components before installation\.') {
    throw 'Step 2 installer prerequisite guidance does not distinguish standalone from cluster monitoring profiles'
}
if ($installerText -notmatch 'HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS' -or
    $installerText -notmatch 'Unregister-ScheduledTask') {
    throw '0.7 clean installer does not have testable failure cleanup'
}
if ($installerText -notmatch 'Clean installation requires an absent or empty InstallPath' -or
    $installerText -notmatch 'Clean installation requires an absent or empty DataPath' -or
    $installerText -notmatch 'Clean installation requires an absent or empty external LogPath' -or
    $installerText -notmatch 'Remove-HyperWatchRollbackPath' -or
    $installerText -notmatch 'Managed runtime task remained registered after clean-install rollback' -or
    $installerText -notmatch '\$installExisted' -or
    $installerText -notmatch '\$installAclBefore' -or
    $installerText -notmatch 'Remove-HyperWatchRollbackPath ''application path'' \$installClaim' -or
    $installerText -notmatch 'Clean-install rollback was incomplete after installation failure') {
    throw '0.7 clean installer does not bound pre-existing destinations, deterministically remove failed-install state, restore the original install ACL, and fail closed on incomplete rollback'
}

$freshDirectoryModule=Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\scripts\HyperWatch.ProtectedState.psm1') -Raw
if ($installerText -notmatch 'Remove-HyperWatchRollbackPath ''data path'' \$dataClaim' -or
    $installerText -notmatch 'Remove-HyperWatchRollbackPath ''external log path'' \$logClaim' -or
    $freshDirectoryModule -notmatch 'Assert-HyperWatchRootIdentity \$Claim.path \$Claim' -or
    $freshDirectoryModule -notmatch 'Restore-HyperWatchFreshRootSecurity \$Claim.path \$Claim.original') {
    throw 'Clean-install rollback does not restore ACLs for pre-existing empty data/external-log paths'
}
if ($installerText -notmatch '\$configAclBefore=if \(\$Repair\)' -or
    $installerText -notmatch '\$repairAclRestoreFailures=@\(\)' -or
    $installerText -notmatch '\[pscustomobject\]@\{path=\$InstallPath;acl=\$installAclBefore' -or
    $installerText -notmatch '\[pscustomobject\]@\{path=\$existingConfig;acl=\$configAclBefore' -or
    $installerText -notmatch '\[pscustomobject\]@\{path=\$DataPath;acl=\$dataAclBefore' -or
    $installerText -notmatch 'Set-Acl -LiteralPath \$restore\.path -AclObject \$restore\.acl' -or
    $installerText -notmatch 'Set-Acl -LiteralPath \$LogPath -AclObject \$logAclBefore' -or
    $installerText -notmatch 'Repair rollback ACL restoration failed; managed HyperWatch runtime remains stopped') {
    throw 'Repair rollback does not restore pre-repair install/config/data/log ACL state before runtime recovery'
}
$repairAclRestoreIndex=$installerText.IndexOf('$repairAclRestoreFailures=@()')
$repairRuntimeRestoreIndex=$installerText.IndexOf('Exit-HyperWatchOffline -Lease $offlineLease -RestoreStates $originalRuntimeState',[Math]::Max(0,$repairAclRestoreIndex))
if($repairAclRestoreIndex -lt 0 -or $repairRuntimeRestoreIndex -le $repairAclRestoreIndex){
    throw 'Repair rollback ACL restoration is not ordered before managed runtime restart'
}
if ($installerText -notmatch 'HYPERWATCH_TEST_FAIL_REPAIR_AFTER_FILES' -or
    $installerText -notmatch 'Repair requires the same application version' -or
    $installerText -notmatch 'Repair cannot change the collection identity' -or
    $installerText -notmatch 'Repair cannot change the data path' -or
    $installerText -notmatch 'repair-package-' -or
    $installerText -notmatch '\$repairRunningBefore') {
    throw '0.7 same-version repair is not bounded to existing identity/paths with package rollback and runtime recovery'
}
if ($installerText -notmatch 'function Set-HyperWatchExactManagedAcl' -or
    $installerText -notmatch 'Set-HyperWatchExactManagedAcl -Path \$ConfigPath -ServiceSid \$ServiceSid -Kind Config' -or
    $installerText -notmatch 'Set-HyperWatchExactManagedAcl -Path \$DataPath -ServiceSid \$ServiceSid -Kind MutableDirectory') {
    throw '0.7 repair does not explicitly normalize the config/data/log ACL boundary'
}
$repairConfigImportIndex=$installerText.IndexOf('Import-HyperWatchLiteralEnvConfig -Path $existingConfig')
$repairProfileNormalizeIndex=$installerText.IndexOf("`$MonitoringProfile='Standalone'",$repairConfigImportIndex)
$repairPrerequisiteIndex=$installerText.IndexOf("`$requiredCommands=@('Get-VM'")
if($repairConfigImportIndex -lt 0 -or $repairProfileNormalizeIndex -le $repairConfigImportIndex -or
   $repairPrerequisiteIndex -le $repairProfileNormalizeIndex){
    throw 'Repair does not derive the installed monitoring capability profile before prerequisite validation'
}

if ($installerText -notmatch 'function Assert-HyperWatchRepairDataTrust' -or
    $installerText -notmatch 'repair cannot establish data integrity' -or
    $installerText -notmatch 'repair refuses potentially tampered data' -or
    $installerText -notmatch 'Assert-HyperWatchRepairDataTrust -Path \$DataPath -Label ''HyperWatch DataPath'' -ServiceSid \$ServiceSid') {
    throw 'Repair can normalize ACLs without first rejecting potentially mutable existing data'
}

if ($installerText -notmatch 'function Set-HyperWatchExactManagedAcl' -or
    $installerText -notmatch 'Protect-HyperWatchApplicationPath -Path \$InstallPath -ServiceSid \$ServiceSid' -or
    $installerText -notmatch 'Set-HyperWatchExactManagedAcl -Path \$ConfigPath -ServiceSid \$ServiceSid -Kind Config' -or
    $installerText -notmatch 'Set-HyperWatchExactManagedAcl -Path \$DataPath -ServiceSid \$ServiceSid -Kind MutableDirectory' -or
    $installerText -notmatch 'RemoveAccessRuleSpecific' -or
    $installerText -notmatch 'Managed ACL owner is not local Administrators' -or
    $installerText -notmatch 'unexpected inheritance or propagation flags' -or
    $installerText -notmatch 'grants mutable rights to collection SID') {
    throw 'Installer and repair ACL normalization is not pinned to the pre-resolved collection identity SID'
}
if ($installerText -notmatch '\$TaskPath\s*=\s*''\\''' -or
    $installerText -notmatch 'Get-ScheduledTask -TaskName ''HyperWatch'' -TaskPath \$TaskPath' -or
    $installerText -notmatch '\$existingServiceSid=.*Translate\(\[System\.Security\.Principal\.SecurityIdentifier\]\)\.Value' -or
    $installerText -notmatch '\$existingServiceSid -ne \$ServiceSid') {
    throw 'Repair does not prove the existing root task identity by SID before mutation'
}
if ($installerText -notmatch 'Get-ScheduledTask -TaskName \$taskName -TaskPath \$TaskPath -ErrorAction SilentlyContinue' -or
    $installerText -notmatch 'Unregister-ScheduledTask -TaskName \$taskName -TaskPath \$TaskPath') {
    throw 'Clean install and rollback task ownership is not constrained to the root HyperWatch tasks'
}
$iisPublishingText = Get-Content 'scripts\Install-HyperWatchIisPublishing.ps1' -Raw

if ($iisPublishingText -notmatch 'Protected IIS web\.config owner is not local Administrators' -or
    $iisPublishingText -notmatch 'FileSystemRights\]::FullControl' -or
    $iisPublishingText -notmatch 'FileSystemRights\]::Read' -or
    $iisPublishingText -notmatch 'Protected IIS web\.config grants mutable access to app-pool SID' -or
    $iisPublishingText -notmatch 'InheritanceFlags\]::None' -or
    $iisPublishingText -notmatch 'PropagationFlags\]::None') {
    throw 'IIS protected web.config post-write verifier does not prove exact rights'
}
if ($installerText -notmatch 'HYPERWATCH_TEST_FAIL_INSTALL_AFTER_IIS' -or
    $installerText -notmatch 'HyperWatchIisRollback' -or
    $installerText -notmatch 'Install-HyperWatchIisPublishing\.ps1' -or
    $installerText -notmatch '\$iisRestoreArgs\s*=\s*@\(' -or
    $installerText -notmatch "'-Restore'," -or
    -not $installerText.Contains("'-StatePath',`$iisPublishingStatePath") -or
    $installerText -notmatch 'Injected installer failure after IIS publishing changes' -or
    $iisPublishingText -notmatch 'Restore-State' -or
    $iisPublishingText -notmatch 'bindingFingerprint') {
    throw '0.7 installer does not have testable transactional rollback for external IIS publishing mutations'
}
if ($iisPublishingText -notmatch 'StaticFileModule' -or
    $iisPublishingText -notmatch 'DefaultDocumentModule' -or
    $iisPublishingText -notmatch 'Assert-IisStaticPublishingPrerequisites' -or
    $iisPublishingText -notmatch 'directories=@\(' -or
    $iisPublishingText -notmatch 'migration-created directory') {
    throw '1.1.0 IIS publication can regress to missing static-serving preflight or incomplete created-directory rollback'
}
$cleanRollbackIndex=$installerText.IndexOf('$cleanInstallRollbackFailures=@()')
$cleanIisRestoreIndex=$installerText.IndexOf('$iisRestoreArgs=@(',[Math]::Max(0,$cleanRollbackIndex))
if ($cleanRollbackIndex -lt 0 -or $cleanIisRestoreIndex -lt 0 -or $cleanRollbackIndex -ge $cleanIisRestoreIndex -or
    $installerText -notmatch 'Managed runtime task did not stop during clean-install rollback') {
    throw '1.1.0 clean-install rollback must quiesce managed runtime before attempting external IIS restoration'
}
if ($installerText -notmatch 'IisAppPoolIdentity' -or
    $installerText -notmatch 'IisAppPoolIdentity is required when IisSitePath is supplied' -or
    $iisPublishingText -notmatch 'function Set-HyperWatchProtectedWebConfigAcl' -or
    $iisPublishingText -notmatch '\$poolSid=.*Translate\(\[System\.Security\.Principal\.SecurityIdentifier\]\)\.Value' -or
    $iisPublishingText -notmatch 'Set-HyperWatchProtectedWebConfigAcl -Path \$appWebConfig -PoolSid \$poolSid' -or
    $iisPublishingText -notmatch 'RemoveAccessRuleSpecific' -or
    $iisPublishingText -notmatch 'Protected IIS web\.config contains an unexpected ACE') {
    throw '0.7 IIS installer path can populate the proxy trust secret without enforcing an exact SID-based protected-app ACL boundary'
}

if ($iisPublishingText -notmatch 'ConvertTo-HyperWatchCertificateHashHex' -or
    $iisPublishingText -match '\[byte\[\]\]\$_\.certificateHash' -or
    $iisPublishingText -notmatch 'invalid TLS certificate hash representation') {
    throw '1.1.0 IIS publishing must normalize string/byte-array certificate hashes without unsafe scalar-to-byte-array casts'
}
if ($iisPublishingText -notmatch 'ConvertTo-HyperWatchSslFlagsName' -or
    -not $iisPublishingText.Contains("if (`$numeric -eq 0) { return 'None' }") -or
    $iisPublishingText -notmatch 'unsupported numeric sslFlags value') {
    throw '1.1.0 IIS publishing rollback must normalize numeric sslFlags into valid IIS flag names'
}

$taskLifecycleText = Get-Content 'scripts\Install-HyperWatchTask.ps1' -Raw
foreach($sourcePair in @(
    @('Setup-HyperWatch.ps1',(Get-Content 'scripts\Setup-HyperWatch.ps1' -Raw)),
    @('Install-HyperWatch.ps1',(Get-Content 'scripts\Install-HyperWatch.ps1' -Raw)),
    @('Install-HyperWatchTask.ps1',$taskLifecycleText)
)){
    $name=[string]$sourcePair[0]
    $text=[string]$sourcePair[1]
    if($text -notmatch 'function Assert-HyperWatchDedicatedManagedRoot' -or
       $text -notmatch 'CommonApplicationData' -or
       $text -notmatch 'ProgramFilesX86' -or
       $text -notmatch 'shared Windows known-folder root'){
        throw "$name does not reject shared Windows known-folder roots for managed HyperWatch paths"
    }
}
if ($taskLifecycleText -notmatch 'function Assert-HyperWatchSafeManagedPath' -or
    $taskLifecycleText -notmatch 'function Assert-HyperWatchSingleLinkRegularFile' -or
    $taskLifecycleText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$ConfigPath ''HyperWatch config''' -or
    $taskLifecycleText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$StartScript ''HyperWatch start script''' -or
    $taskLifecycleText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$IdentityHelperScript ''HyperWatch identity helper script''' -or
    $taskLifecycleText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$NodeExe ''Private Node\.js executable''' -or
    $taskLifecycleText -notmatch 'Resolved InstallPath and DataPath must remain separate' -or
    $taskLifecycleText -notmatch 'Resolved InstallPath and LogPath must remain separate' -or
    $taskLifecycleText -notmatch 'LogPath must not contain DataPath; refusing to harden a broader parent directory' -or
    $taskLifecycleText -notmatch 'Resolved LogPath must not contain DataPath; refusing to harden a broader parent directory') {
    throw 'HyperWatch direct task installer does not prove executable inputs and resolved path geometry before ACL/task mutation'
}
$taskInstallTrustIndex=$taskLifecycleText.IndexOf('Assert-HyperWatchConfigExecutionTrust -Path $InstallPath -ServiceSid $ServiceSid -Kind Application')
$taskConfigModuleImportIndex=$taskLifecycleText.IndexOf('Import-Module $HyperWatchConfigModule -Force -ErrorAction Stop')
$taskExecutableTrustLoop=[regex]::Match($taskLifecycleText,'foreach\(\$executable in @\(([\s\S]*?)\)\)\{\s*Assert-HyperWatchConfigExecutionTrust -Path \(\[string\]\$executable\[0\]\) -ServiceSid \$ServiceSid -Kind Application -Label \(\[string\]\$executable\[1\]\)\s*\}')
foreach($entry in @('@($ExpectedSelf,''HyperWatch task installer'')','@($StartScript,''HyperWatch start script'')','@($IdentityHelperScript,''HyperWatch identity helper script'')','@($HyperWatchConfigModule,''HyperWatch literal config loader'')')){
    if(-not $taskExecutableTrustLoop.Success -or -not $taskExecutableTrustLoop.Groups[1].Value.Contains($entry)){
        throw "Task installer executable trust set is missing $entry"
    }
}
$taskConfigTrustIndex=$taskLifecycleText.IndexOf('Assert-HyperWatchConfigExecutionTrust -Path $ConfigPath -ServiceSid $ServiceSid -Kind Config')
$taskLiteralLoadIndex=$taskLifecycleText.IndexOf('Import-HyperWatchLiteralEnvConfig -Path $ConfigPath')
$taskNodeTrustIndex=$taskLifecycleText.IndexOf('Assert-HyperWatchConfigExecutionTrust -Path $NodeExe')
$taskOfflineTrustIndex=$taskLifecycleText.IndexOf('Assert-HyperWatchConfigExecutionTrust -Path $OfflineModule')
$taskOfflineImportIndex=$taskLifecycleText.IndexOf('Import-Module $OfflineModule -Force -ErrorAction Stop')
$taskRegistrationIndex=$taskLifecycleText.IndexOf('Register-ScheduledTask -TaskName $TaskName')
if ($taskLifecycleText -notmatch 'Install-HyperWatchTask\.ps1 must run from the declared HyperWatch installation tree' -or
    $taskLifecycleText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$ExpectedSelf ''HyperWatch task installer''' -or
    $taskLifecycleText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$HyperWatchConfigModule ''HyperWatch literal config loader''' -or
    $taskExecutableTrustLoop.Index -le $taskInstallTrustIndex -or
    $taskConfigTrustIndex -le ($taskExecutableTrustLoop.Index+$taskExecutableTrustLoop.Length) -or
    $taskConfigModuleImportIndex -le $taskConfigTrustIndex -or
    $taskLiteralLoadIndex -le $taskConfigModuleImportIndex -or
    $taskNodeTrustIndex -le $taskLiteralLoadIndex -or $taskOfflineTrustIndex -le $taskNodeTrustIndex -or
    $taskOfflineImportIndex -le $taskOfflineTrustIndex -or $taskRegistrationIndex -le $taskOfflineImportIndex -or
    $taskLifecycleText -match '(?m)^\s*\.\s+\$ConfigPath\b' -or
    $taskLifecycleText -notmatch 'Assert-HyperWatchConfigExecutionTrust -Path \$NodeExe -ServiceSid \$ServiceSid -Kind Application' -or
    $taskLifecycleText -notmatch 'Assert-HyperWatchConfigExecutionTrust -Path \$OfflineModule -ServiceSid \$ServiceSid -Kind Application' -or
    $taskInstallTrustIndex -lt 0 -or $taskConfigModuleImportIndex -le $taskInstallTrustIndex) {
    throw 'HyperWatch direct task installer imports or schedules installed executable content before proving its ACL/path trust boundary'
}

if ($taskLifecycleText -notmatch 'TestLocalSystem' -or
    $taskLifecycleText -notmatch "HYPERWATCH_INSTALL_TEST_MODE\s+-ne\s+'true'" -or
    $taskLifecycleText -notmatch "New-ScheduledTaskPrincipal\s+-UserId\s+'SYSTEM'\s+-LogonType\s+ServiceAccount") {
    throw 'Windows task installer test surrogate is not fail-closed and LocalSystem-specific'
}

if (([regex]::Matches($taskLifecycleText, "elseif \(\`$IdentityType -eq 'gmsa'\)")).Count -ne 1 -or
    ([regex]::Matches($taskLifecycleText, 'Register-ScheduledTask -TaskName \$IdentityHelperTaskName')).Count -ne 1 -or
    ([regex]::Matches($taskLifecycleText, "Config, data, and log ACLs were restricted")).Count -ne 1) {
    throw 'HyperWatch task installer contains duplicated or structurally corrupted identity/runtime blocks'
}
if ($taskLifecycleText -notmatch '\[string\]\$ServicePasswordFile\s*=\s*''''') {
    throw 'HyperWatch task installer does not expose the protected service-account credential handoff'
}
if ($taskLifecycleText -notmatch 'System\.Security\.Cryptography\.ProtectedData\]::Unprotect' -or
    $taskLifecycleText -notmatch 'DataProtectionScope\]::CurrentUser' -or
    $taskLifecycleText -notmatch 'Get-HyperWatchProtectedCredential -Path \$ServicePasswordFile -UserName \$ServiceUser') {
    throw 'HyperWatch task installer does not decrypt the service-account credential through CurrentUser DPAPI'
}
if ($taskLifecycleText -notmatch '\[IO\.Path\]::GetFullPath\(\[IO\.Path\]::GetTempPath\(\)\)' -or
    $taskLifecycleText -notmatch 'HyperWatch\\\.Setup\\\.' -or
    $taskLifecycleText -notmatch 'FileAttributes\]::ReparsePoint' -or
    $taskLifecycleText -notmatch 'outside the installer-owned temporary handoff boundary') {
    throw 'HyperWatch task installer does not confine the protected credential handoff to its owned temp-file boundary'
}

if ($taskLifecycleText -notmatch 'Remove-Item -LiteralPath \$full -Force -ErrorAction Stop' -or
    $taskLifecycleText -notmatch 'Protected service-account credential file could not be consumed securely') {
    throw 'HyperWatch task installer does not consume the one-time protected credential file before using it'
}

if ($taskLifecycleText -match 'Write-(Host|Output)[^\r\n]*password') {
    throw 'HyperWatch task installer writes service-account password material'
}

if ($taskLifecycleText -notmatch '\$ConfigAclBefore=Get-Acl -LiteralPath \$ConfigPath' -or
    $taskLifecycleText -notmatch '\$DataAclBefore=if\(\$DataPathExisted\)\{Get-Acl' -or
    $taskLifecycleText -notmatch '\$LogAclBefore=if\(\$LogPathExisted' -or
    $taskLifecycleText -notmatch 'Stop-HyperWatchManagedProcess -InstallPath \$InstallPath -Known \$knownProcesses' -or
    $taskLifecycleText -notmatch 'Unregister-ScheduledTask -TaskName \$entry\.Name -TaskPath \$TaskPath' -or
    $taskLifecycleText -notmatch '\$DataPathCreated=\$false' -or
    $taskLifecycleText -notmatch '\$LogPathCreated=\$false' -or
    $taskLifecycleText -notmatch 'DataPath exists but is not a directory' -or
    $taskLifecycleText -notmatch 'LogPath exists but is not a directory' -or
    $taskLifecycleText -notmatch '\$DataPathCreated=\$true' -or
    $taskLifecycleText -notmatch '\$LogPathCreated=\$true' -or
    $taskLifecycleText -notmatch 'Set-Acl -LiteralPath \$ConfigPath -AclObject \$ConfigAclBefore' -or
    $taskLifecycleText -notmatch 'HyperWatch task installation failed and direct-call rollback was incomplete') {
    throw 'HyperWatch direct task installer does not transactionally rollback partial ACL/task/runtime mutations'
}
$taskTransactionStateIndex=$taskLifecycleText.IndexOf('$DataPathExisted=$false')
$taskTransactionTryIndex=$taskLifecycleText.IndexOf('try {',$taskTransactionStateIndex)
$taskDataCreateIndex=$taskLifecycleText.IndexOf('New-Item -ItemType Directory -Path $DataPath')
$taskAclIndex=$taskLifecycleText.IndexOf('Set-HyperWatchExactRuntimeAcl -Path $ConfigPath')
if($taskTransactionStateIndex -lt 0 -or $taskTransactionTryIndex -le $taskTransactionStateIndex -or $taskDataCreateIndex -le $taskTransactionTryIndex -or $taskAclIndex -le $taskDataCreateIndex){
    throw 'HyperWatch direct task installer transaction starts after filesystem mutation'
}
if ($taskLifecycleText -notmatch 'function Remove-HyperWatchCreatedDirectory' -or
    $taskLifecycleText -notmatch 'contains a reparse point or junction; refusing recursive rollback deletion' -or
    $taskLifecycleText -notmatch 'Remove-HyperWatchCreatedDirectory -Path \$LogPath' -or
    $taskLifecycleText -notmatch '\$LogPathCreated -and \(\-not \$logInsideData -or \-not \$DataPathCreated\)' -or
    $taskLifecycleText -notmatch 'Remove-HyperWatchCreatedDirectory -Path \$DataPath' -or
    $taskLifecycleText -match 'Remove-Item -LiteralPath \$DataPath -Recurse -Force -ErrorAction Stop') {
    throw 'HyperWatch direct task rollback can recurse through an unproven redirected directory'
}


$backupText = Get-Content 'scripts\Backup-HyperWatch.ps1' -Raw
if ($backupText -notmatch 'function Assert-HyperWatchConfigExecutionTrust' -or
    $backupText -notmatch 'Assert-HyperWatchTaskOwner -Task \$runtimeTask -InstallPath \$InstallPath' -or
    $backupText -notmatch 'Get-HyperWatchTaskPrincipalSid -Task \$runtimeTask' -or
    $backupText -notmatch 'Assert-HyperWatchConfigExecutionTrust -Path \$ConfigPath -ServiceSid \$serviceSid') {
    throw 'Backup does not verify runtime task/config ACL trust before privileged host-config sourcing'
}
if ($backupText -notmatch 'function Assert-HyperWatchSingleLinkRegularFile' -or
    $backupText -notmatch 'Assert-HyperWatchPathNoReparse \$InstallPath ''InstallPath''' -or
    $backupText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$ConfigPath ''HyperWatch config''' -or
    $backupText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$node ''Installed private Node runtime''' -or
    $backupText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$lifecycle ''HyperWatch lifecycle script''') {
    throw 'Operator backup wrapper does not prove install/config/runtime executable inputs before use'
}
if ($backupText -notmatch 'function Test-HyperWatchTrustedBackupAcl' -or
    $backupText -notmatch 'AccessControlType -ne \[System\.Security\.AccessControl\.AccessControlType\]::Allow\)\{ return \$false \}' -or
    $backupText -notmatch '\$rule\.InheritanceFlags -band \$requiredInheritance' -or
    $backupText -notmatch 'PropagationFlags -ne \[System\.Security\.AccessControl\.PropagationFlags\]::None' -or
    $backupText -notmatch 'unexpected inheritance or propagation flags' -or
    $backupText -notmatch 'unexpected deny ACE for SID' -or
    $backupText -notmatch 'Initialize-HyperWatchStateDirectory \$ExpectedBackupRoot' -or
    $backupText -notmatch 'Assert-HyperWatchStateTree \$ExpectedBackupRoot') {
    throw 'Operator backup wrapper does not prove root and tree provenance before capture and ACL mutation'
}
if ($backupText -notmatch 'function Get-HyperWatchComparableExistingPath' -or
    $backupText -notmatch 'Assert-HyperWatchPathNoReparse \$full \$Label' -or
    $backupText -notmatch 'Assert-HyperWatchPathNoReparse \$resolved \$Label' -or
    $backupText -notmatch 'Get-Item -LiteralPath \$full -Force -ErrorAction Stop' -or
    $backupText -notmatch '\$ComparableDataPath=Get-HyperWatchComparableExistingPath \$DataPath ''DataPath''' -or
    $backupText -notmatch '\$ExpectedBackupRoot=\[IO\.Path\]::GetFullPath\(\(Join-Path \$ComparableProgramData ''HyperWatch-Backups''\)\)') {
    throw 'Operator backup wrapper does not compare filesystem-resolved paths before backup-root ACL mutation'
}
if ($backupText -notmatch 'GetFolderPath\(''CommonApplicationData''\)' -or
    $backupText -notmatch '\$ComparableProgramData=Get-HyperWatchComparableExistingPath \$ProgramData ''Windows ProgramData''' -or
    $backupText -notmatch 'Join-Path \$ComparableProgramData ''HyperWatch-Backups''' -or
    $backupText -notmatch 'Protected HyperWatch backup root must not overlap \$\(\$protectedPath\.Label\)' -or
    $backupText -notmatch '\$FsutilExe=Join-Path \(\[Environment\]::GetFolderPath\(''System''\)\) ''fsutil\.exe''' -or
    $backupText -notmatch 'function Set-HyperWatchProtectedBackupAcl' -or
    $backupText -notmatch 'hardlink list \$Path' -or
    $backupText -notmatch 'Protected backup file must be a single-link regular file before ACL mutation' -or
    $backupText -notmatch '\$acl\.SetAccessRuleProtection\(\$true,\$false\)' -or
    $backupText -notmatch '\$acl\.SetOwner\(\$adminsSid\)' -or
    $backupText -notmatch 'Protected backup ACL contains an unexpected allow SID' -or
    $backupText -notmatch 'function Protect-HyperWatchBackupTree' -or
    $backupText -notmatch 'Protect-HyperWatchBackupTree \$ExpectedBackupRoot ''HyperWatch operator backup root''' -or
    $backupText -notmatch '\$output=& \$node \$lifecycle backup \$Reason \$InstalledVersion \$ExpectedBackupRoot' -or
    $backupText -match 'Join-Path \$DataPath ''backups''' -or
    $backupText -notmatch 'HyperWatch backup returned a path outside the managed backup root' -or
    $backupText -notmatch 'Protect-HyperWatchBackupTree \$BackupPath ''HyperWatch backup''' -or
    $backupText -notmatch '\$protectedRaw=& \$node \$lifecycle validate-backup \$BackupPath' -or
    $backupText -notmatch '\$protectedManifestJson -ne \$originalManifestJson') {
    throw 'Operator backup wrapper does not create recovery sets outside runtime write trust with exact trusted owner/DACL protection'
}

$lifecycleSourceText = Get-Content 'src\lifecycle.mjs' -Raw
if (($lifecycleSourceText | Select-String -Pattern "HYPERWATCH_INSTALL_TEST_MODE !== 'true' \|\| process\.env\.NODE_ENV !== 'test'" -AllMatches).Matches.Count -lt 3) {
    throw 'Lifecycle fault injection can activate without explicit install test mode'
}

$restoreText = Get-Content 'scripts\Restore-HyperWatchBackup.ps1' -Raw
if ($restoreText -notmatch 'function Assert-HyperWatchConfigExecutionTrust' -or
    $restoreText -notmatch 'Assert-HyperWatchTaskOwner -Task \$runtimeTask -InstallPath \$InstallPath' -or
    $restoreText -notmatch 'Get-HyperWatchTaskPrincipalSid -Task \$runtimeTask' -or
    $restoreText -notmatch 'Assert-HyperWatchConfigExecutionTrust -Path \$ConfigPath -ServiceSid \$installedServiceSid') {
    throw 'Restore does not verify runtime task/config ACL trust before privileged host-config sourcing'
}
$restoreTrustIndex=$restoreText.IndexOf('Assert-HyperWatchSingleLinkRegularFile $ConfigPath ''HyperWatch config''')
$restoreConfigReadIndex=$restoreText.IndexOf('Get-Content -LiteralPath $ConfigPath -Raw')
if ($restoreText -notmatch 'function Assert-HyperWatchSingleLinkRegularFile' -or
    $restoreText -notmatch 'Assert-HyperWatchSafeManagedPath \$InstallPath ''InstallPath''' -or
    $restoreText -notmatch 'Assert-HyperWatchSafeManagedPath \$BackupPath ''BackupPath''' -or
    $restoreText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$node ''Installed private Node runtime''' -or
    $restoreText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$lifecycle ''HyperWatch lifecycle script''' -or
    $restoreText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$selfTest ''HyperWatch installation self-test''' -or
    $restoreText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$offlineModule ''HyperWatch offline lifecycle module''' -or
    $restoreText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$restoreProofModule ''HyperWatch restore proof module''' -or
    $restoreTrustIndex -lt 0 -or $restoreConfigReadIndex -le $restoreTrustIndex) {
    throw 'Restore wrapper does not prove install/config/runtime executable inputs before use'
}

if ($restoreText -notmatch 'validate-backup' -or
    $restoreText -notmatch 'sameHostRollbackReady' -or
    $restoreText -notmatch 'completeForRestore' -or
    $restoreText -notmatch 'ExternalBootstrapReady' -or
    $restoreText -notmatch 'HYPERWATCH_EXTERNAL_BOOTSTRAP_READY' -or
    $restoreText -notmatch 'HYPERWATCH_ALLOW_OFFLINE_RESTORE') {
    throw '0.7 restore workflow can bypass validation, application-state readiness, external bootstrap acknowledgement, or offline-only guard'
}
$restoreSnapshotIndex=$restoreText.IndexOf('New-HyperWatchProtectedRestoreSnapshot -Source $BackupPath -Destination $RestoreStagingPath')
$restoreProtectedValidationIndex=$restoreText.IndexOf('$validationRaw=& $node $lifecycle validate-backup $RestoreStagingPath')
$restoreOfflineIndex=$restoreText.IndexOf('$offlineLease=Enter-HyperWatchOffline')
$restoreApplyIndex=$restoreText.IndexOf('$output=& $node $lifecycle restore $BackupPath')
if($restoreText -notmatch 'function Copy-HyperWatchBoundedRestoreFile' -or
   $restoreText -notmatch '\[IO\.File\]::Open\(\$Source,\[IO\.FileMode\]::Open,\[IO\.FileAccess\]::Read,\[IO\.FileShare\]::Read\)' -or
   $restoreText -notmatch 'Initialize-HyperWatchStateDirectory \$RestoreStagingRoot' -or
   $restoreText -notmatch '\$acl\.SetAccessRuleProtection\(\$true,\$false\)' -or
   $restoreText -notmatch '\$acl\.SetOwner\(\$adminsSid\)' -or
   $restoreText -notmatch 'Set-Acl -LiteralPath \$Destination -AclObject \$acl' -or
   $restoreText -notmatch 'Assert-HyperWatchStateTree \$Destination' -or
   $restoreText -notmatch '\$MaximumBytes' -or $restoreText -notmatch '1099511627776' -or
   $restoreText -notmatch '10000-file restore limit' -or $restoreText -notmatch '1116691496960-byte aggregate restore limit' -or
   $restoreText -notmatch '\$stagingDrive\.AvailableFreeSpace -lt \(\$sourceStream\.Length \+ 536870912\)' -or
   $restoreText -notmatch '\$BackupPath=\$RestoreStagingPath' -or
   $restoreText -notmatch 'restore \$BackupPath \$RequestedBackupPath' -or
   $restoreText -notmatch '\$sameSnapshot=Test-HyperWatchBackupSource' -or
   $restoreSnapshotIndex -lt 0 -or $restoreProtectedValidationIndex -le $restoreSnapshotIndex -or
   $restoreOfflineIndex -le $restoreProtectedValidationIndex -or $restoreApplyIndex -le $restoreOfflineIndex){
    throw 'Restore must bound and validate an Administrator-only snapshot before taking the managed runtime offline'
}
if($restoreText -notmatch "failed-pre-apply" -or $restoreText -notmatch '\$preApplyRejected' -or
   $restoreText -notmatch 'original state and config ACLs were verified'){
    throw 'Restore cannot safely resume captured runtime state after a proven pre-apply rejection'
}
if ($restoreText -notmatch 'Test-HyperWatchHostConfigName' -or
    $restoreText -notmatch 'Get-HyperWatchHostConfigNames' -or
    -not $restoreText.Contains("if (`$Name -eq 'HYPERWATCH_SECRET_KEY') { return `$false }") -or
    $restoreText -notmatch 'restoredHostNames=Get-HyperWatchHostConfigNames' -or
    $restoreText -notmatch 'Set-HyperWatchEnvAssignment' -or
    $restoreText -notmatch '\$serviceSid=\[string\]\$runtimeState\[0\]\.PrincipalSid' -or
    $restoreText -notmatch 'Restore offline lease did not capture the installed HyperWatch Core identity SID' -or
    $restoreText -notmatch '\$preRestoreSchema=\[int\]\$preRestoreStatus\.schema\.current' -or
    $restoreText -notmatch '\[int\]\$status\.schema\.current -eq \$preRestoreSchema' -or
    $restoreText -match '\$status\.schema\.current -eq 7' -or
    $restoreText -match '\$serviceSid=if[\s\S]{0,220}Translate\(\[System\.Security\.Principal\.SecurityIdentifier\]\)\.Value' -or
    -not $restoreText.Contains("$" + "serviceAclPrincipal='*'+$" + "serviceSid") -or
    $restoreText -match '\$serviceUser\):\(R\)' -or
    $restoreText -notmatch 'function Set-HyperWatchExactRestoredConfigAcl' -or
    $restoreText -notmatch '\$acl\.SetAccessRuleProtection\(\$true,\$false\)' -or
    $restoreText -notmatch '\$acl\.SetOwner\(\$adminsSid\)' -or
    $restoreText -notmatch 'Set-Acl -LiteralPath \$Path -AclObject \$acl' -or
    $restoreText -notmatch 'Assert-HyperWatchConfigExecutionTrust -Path \$Path -ServiceSid \$CoreServiceSid' -or
    ([regex]::Matches($restoreText,'Set-HyperWatchExactRestoredConfigAcl -Path \$ConfigPath -CoreServiceSid \$serviceSid').Count -lt 2) -or
    $restoreText -notmatch '\$preRestoreConfigHash' -or
    $restoreText -notmatch 'Restore rollback could not re-establish trusted config ACLs; managed runtime remains stopped') {
    throw 'Restore workflow does not preserve rebuilt-host configuration, pin the live runtime ACL to its SID, isolate restored encryption state, and re-harden the live config'
}

$offlineText=Get-Content 'scripts\HyperWatch.Offline.psm1' -Raw
if ($restoreText -notmatch 'Exit-HyperWatchOffline' -or
    $restoreText -notmatch 'failed-rolled-back' -or
    $restoreText -notmatch 'KeepStopped' -or
    $offlineText -notmatch 'Restore-HyperWatchOfflineTasks' -or
    $offlineText -notmatch 'Prior runtime state was not restored within the deadline') {
    throw 'Restore rollback must prove recovery before restoring prior runtime state.'
}
foreach ($workflow in @($restoreText,$installerText)) {
    if ($workflow -notmatch 'Enter-HyperWatchOffline' -or $workflow -notmatch 'Assert-HyperWatchOffline') {
        throw 'Every offline mutation workflow must use the shared quiescence barrier.'
    }
}
if ($offlineText -notmatch 'FileShare\]::None' -or $offlineText -notmatch 'Win32_Process' -or
    $offlineText -notmatch 'Disable-ScheduledTask' -or $offlineText -notmatch 'Test-HyperWatchDatabaseExclusive') {
    throw 'Offline barrier must prove task admission, process exit and file exclusivity.'
}
if ($offlineText -notmatch 'Stop-HyperWatchManagedProcess' -or
    $offlineText -notmatch 'Stop-Process\s+-Id' -or
    $offlineText -notmatch 'CreationDate\s+-ne\s+\$expected') {
    throw 'Offline barrier must terminate only installation-owned orphan processes and guard against PID reuse.'
}
if ($offlineText -notmatch 'Test-HyperWatchManagedProcessEntryPoint' -or
    $offlineText -notmatch 'ExecutablePath' -or
    $offlineText -notmatch 'Get-Command \$exeName -ErrorAction Stop' -or
    $offlineText -notmatch 'resolvedExecutable\.Equals\(\$trustedExecutable' -or
    $offlineText -notmatch 'untrusted PowerShell executable path' -or
    $offlineText -notmatch 'Assert-HyperWatchTaskOwner -Task \$task -InstallPath') {
    throw 'Offline ownership proof is not bound to trusted managed launchers and mutation-time task action.'
}

$packageText = Get-Content 'scripts\Build-HyperWatchPackage.ps1' -Raw
$packageValidationText = Get-Content 'scripts\Test-HyperWatchPackage.ps1' -Raw
if ($packageText -notmatch 'PACKAGE-MANIFEST\.json' -or
    $packageText -notmatch 'Get-FileHash.*SHA256' -or
    $packageValidationText -notmatch 'Package hash mismatch' -or
    $packageValidationText -notmatch 'forbidden host state') {
    throw '0.7 Windows package does not have manifest/hash and host-state exclusion validation'
}
if ($installerText -notmatch 'function Assert-HyperWatchSingleLinkRegularFile' -or
    $installerText -notmatch '\$FsutilExe=.*fsutil\.exe' -or
    $installerText -notmatch 'hardlink list \$Path' -or
    $installerText -notmatch 'hard-link identity could not be proven') {
    throw 'Direct installer package hard-link verifier is missing or incomplete'
}
if ($installerText -notmatch 'function Assert-HyperWatchSourceExecutionTrust' -or
    $installerText -notmatch 'trustedInstallerSid=''S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464''' -or
    $installerText -notmatch 'Assert-NoManagedReparseDescendants \$SourcePath ''HyperWatch package source''' -or
    $installerText -notmatch 'Assert-HyperWatchSourceExecutionTrust -Path \$SourcePath -Label ''HyperWatch package source''' -or
    $installerText -notmatch 'Assert-HyperWatchSingleLinkRegularFile \$PackageValidator ''HyperWatch package validator''' -or
    $installerText -notmatch 'Assert-HyperWatchSourceExecutionTrust -Path \$PackageValidator -Label ''HyperWatch package validator''') {
    throw 'Direct installer can execute package validation before proving the package source ACL/reparse trust boundary'
}
$sourceTrustIndex=$installerText.IndexOf('Assert-HyperWatchSourceExecutionTrust -Path $SourcePath')
$packageValidatorExecIndex=$installerText.IndexOf('& $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PackageValidator')
if($sourceTrustIndex -lt 0 -or $packageValidatorExecIndex -le $sourceTrustIndex){
    throw 'Direct installer package-source trust proof is not ordered before package validator execution'
}
$configModuleImportIndex=$installerText.IndexOf('Import-Module $HyperWatchConfigModule -Force -ErrorAction Stop')
$packageValidationFailureIndex=$installerText.IndexOf('if ($LASTEXITCODE -ne 0) { throw ''HyperWatch package integrity validation failed before installation.'' }')
if($packageValidationFailureIndex -le $packageValidatorExecIndex -or $configModuleImportIndex -lt 0 -or $configModuleImportIndex -le $packageValidationFailureIndex -or
    $installerText -notmatch '\$HyperWatchConfigModule=Join-Path \$SourcePath ''scripts\\HyperWatch\.Config\.psm1''' -or
    $installerText -notmatch 'Assert-HyperWatchSourceExecutionTrust -Path \$HyperWatchConfigModule -Label ''HyperWatch literal config loader''') {
    throw 'Direct installer loads the literal config module before package validation or without validated source trust'
}

if ($installerText -notmatch 'Test-HyperWatchPackage\.ps1' -or
    $installerText -notmatch 'package integrity validation failed before installation') {
    throw 'The installation does not validate package integrity before host mutation'
}

$setupText = Get-Content 'scripts\Setup-HyperWatch.ps1' -Raw
if ($setupText -notmatch "\$serviceNames=@\('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper'\)" -or
    $setupText -notmatch 'requires the complete HyperWatch 1\.3 Core, Collector, and Host Helper service runtime' -or
    $setupText -match "Get-ScheduledTask -TaskName 'HyperWatch' -TaskPath '\\' -ErrorAction Stop") {
    throw 'Production Setup Modify/Repair must require the three-service runtime and must not fall back to the legacy scheduled-task runtime'
}

$installSelfTestText = Get-Content 'scripts\Test-HyperWatchInstallation.ps1' -Raw
if ($installSelfTestText -notmatch 'schema\.current\s+-ne\s+9' -or
    $installSelfTestText -notmatch "'HyperWatch','HyperWatch Identity Helper'" -or
    $installSelfTestText -notmatch 'Get-ScheduledTask -TaskName \$taskName -TaskPath ''\\'' -ErrorAction Stop' -or
    $installSelfTestText -notmatch 'Get-ScheduledTaskInfo -TaskName \$taskName -TaskPath ''\\'' -ErrorAction Stop' -or
    $installSelfTestText -notmatch 'Production loopback listener did not enforce authentication boundary') {
    throw '1.3 migration-stage installation self-test does not prove schema 9, managed runtime tasks, and listener/auth boundary'
}

$configModulePath='scripts\HyperWatch.Config.psm1'
if(-not(Test-Path -LiteralPath $configModulePath -PathType Leaf)){throw 'Literal HyperWatch config loader is missing.'}
Import-Module (Resolve-Path -LiteralPath $configModulePath).Path -Force -ErrorAction Stop

$configConsumers=@(
    'scripts\Backup-HyperWatch.ps1',
    'scripts\Install-HyperWatch.ps1',
    'scripts\Install-HyperWatchTask.ps1',
    'scripts\Restore-HyperWatchBackup.ps1',
    'scripts\Start-HyperWatch.ps1',
    'scripts\Test-HyperWatchInstallation.ps1'
)
foreach($consumerPath in $configConsumers){
    $consumerText=Get-Content -LiteralPath $consumerPath -Raw
    if($consumerText -notmatch 'Import-HyperWatchLiteralEnvConfig -Path'){
        throw "HyperWatch config consumer does not use the literal-only loader: $consumerPath"
    }
    if($consumerText -match '(?m)^\s*\.\s+\$(?:Config|ConfigPath|existingConfig)\s*(?:#.*)?$'){
        throw "HyperWatch config consumer still dot-sources executable config: $consumerPath"
    }
}

$setupConfigText=Get-Content -LiteralPath 'scripts\Setup-HyperWatch.ps1' -Raw
if($setupConfigText -notmatch 'function Read-HyperWatchLiteralEnvConfigValues' -or
   $setupConfigText -notmatch 'Read-HyperWatchLiteralEnvConfigValues -Path \$config' -or
   $setupConfigText -match 'Import-Module\s+\$HyperWatchConfigModule' -or
   $setupConfigText -match 'Import-HyperWatchLiteralEnvConfig -Path \$config' -or
   $setupConfigText -match '(?m)^\s*\.\s+\$config\s*(?:#.*)?$'){
    throw 'HyperWatch Setup does not parse installed config as inert literals before lifecycle decisions'
}

$configTestPath=Join-Path $env:TEMP ('HyperWatch.ConfigTest.'+[guid]::NewGuid().ToString('N')+'.ps1')
$priorAuthMode=[Environment]::GetEnvironmentVariable('HYPERWATCH_AUTH_MODE',[EnvironmentVariableTarget]::Process)
$priorInstallTest=[Environment]::GetEnvironmentVariable('HYPERWATCH_INSTALL_TEST_MODE',[EnvironmentVariableTarget]::Process)
$priorBind=[Environment]::GetEnvironmentVariable('HYPERWATCH_BIND',[EnvironmentVariableTarget]::Process)
$priorIdentityPipe=[Environment]::GetEnvironmentVariable('HYPERWATCH_IDENTITY_PIPE_NAME',[EnvironmentVariableTarget]::Process)
$priorGuacamoleSecret=[Environment]::GetEnvironmentVariable('HYPERWATCH_GUACAMOLE_JSON_SECRET',[EnvironmentVariableTarget]::Process)
$priorPort=[Environment]::GetEnvironmentVariable('PORT',[EnvironmentVariableTarget]::Process)
try{
    @(
        '# literal loader regression',
        '$env:HYPERWATCH_CONFIG_LOADER_TEST = ''alpha''''beta''',
        '$env:PORT = ''9876'''
    ) | Set-Content -LiteralPath $configTestPath -Encoding UTF8
    Import-HyperWatchLiteralEnvConfig -Path $configTestPath | Out-Null
    if($env:HYPERWATCH_CONFIG_LOADER_TEST -ne "alpha'beta" -or $env:PORT -ne '9876'){
        throw 'Literal HyperWatch config loader did not apply the expected safe assignments.'
    }

    [Environment]::SetEnvironmentVariable('HYPERWATCH_AUTH_MODE','disabled',[EnvironmentVariableTarget]::Process)
    [Environment]::SetEnvironmentVariable('HYPERWATCH_IDENTITY_PIPE_NAME','TransientPipeName',[EnvironmentVariableTarget]::Process)
    [Environment]::SetEnvironmentVariable('HYPERWATCH_GUACAMOLE_JSON_SECRET','00112233445566778899aabbccddeeff',[EnvironmentVariableTarget]::Process)
    [Environment]::SetEnvironmentVariable('HYPERWATCH_INSTALL_TEST_MODE','true',[EnvironmentVariableTarget]::Process)
    @(
        '$env:HYPERWATCH_BIND = ''127.0.0.1''',
        '$env:PORT = ''8787'''
    ) | Set-Content -LiteralPath $configTestPath -Encoding UTF8
    Import-HyperWatchLiteralEnvConfig -Path $configTestPath | Out-Null
    if($env:HYPERWATCH_AUTH_MODE){
        throw 'Literal HyperWatch config loader inherited an omitted production runtime setting from process state.'
    }
    if($env:HYPERWATCH_IDENTITY_PIPE_NAME){
        throw 'Literal HyperWatch config loader allowed a transient identity-pipe override to escape host configuration.'
    }
    if($env:HYPERWATCH_INSTALL_TEST_MODE -ne 'true'){
        throw 'Literal HyperWatch config loader erased an explicit process-control test channel.'
    }
    if($env:HYPERWATCH_GUACAMOLE_JSON_SECRET -ne '00112233445566778899aabbccddeeff'){
        throw 'Literal HyperWatch config loader erased documented external bootstrap secret state.'
    }

    [Environment]::SetEnvironmentVariable('HYPERWATCH_BIND','sentinel-before-parse',[EnvironmentVariableTarget]::Process)
    @(
        '$env:HYPERWATCH_BIND = ''127.0.0.1''',
        'Write-Output ''unsafe'''
    ) | Set-Content -LiteralPath $configTestPath -Encoding UTF8
    $transactionalReject=$false
    try{Import-HyperWatchLiteralEnvConfig -Path $configTestPath | Out-Null}catch{$transactionalReject=$true}
    if(-not $transactionalReject){throw 'Literal HyperWatch config loader accepted executable PowerShell during transactional test.'}
    if($env:HYPERWATCH_BIND -ne 'sentinel-before-parse'){
        throw 'Literal HyperWatch config loader partially mutated process state before full-file validation completed.'
    }

    @(
        '$env:HYPERWATCH_CONFIG_LOADER_TEST = ''safe''',
        'Write-Output ''unsafe'''
    ) | Set-Content -LiteralPath $configTestPath -Encoding UTF8
    $unsafeRejected=$false
    try{Import-HyperWatchLiteralEnvConfig -Path $configTestPath | Out-Null}catch{$unsafeRejected=$true}
    if(-not $unsafeRejected){throw 'Literal HyperWatch config loader accepted executable PowerShell.'}

    @(
        '$env:HYPERWATCH_CONFIG_LOADER_TEST = ''one''',
        '$env:HYPERWATCH_CONFIG_LOADER_TEST = ''two'''
    ) | Set-Content -LiteralPath $configTestPath -Encoding UTF8
    $duplicateRejected=$false
    try{Import-HyperWatchLiteralEnvConfig -Path $configTestPath | Out-Null}catch{$duplicateRejected=$true}
    if(-not $duplicateRejected){throw 'Literal HyperWatch config loader accepted duplicate active assignments.'}
}
finally{
    Remove-Item Env:\HYPERWATCH_CONFIG_LOADER_TEST -ErrorAction SilentlyContinue
    foreach($restore in @(
        @('HYPERWATCH_AUTH_MODE',$priorAuthMode),
        @('HYPERWATCH_INSTALL_TEST_MODE',$priorInstallTest),
        @('HYPERWATCH_BIND',$priorBind),
        @('HYPERWATCH_IDENTITY_PIPE_NAME',$priorIdentityPipe),
        @('HYPERWATCH_GUACAMOLE_JSON_SECRET',$priorGuacamoleSecret),
        @('PORT',$priorPort)
    )){
        if($null -eq $restore[1]){
            [Environment]::SetEnvironmentVariable([string]$restore[0],$null,[EnvironmentVariableTarget]::Process)
        }else{
            [Environment]::SetEnvironmentVariable([string]$restore[0],[string]$restore[1],[EnvironmentVariableTarget]::Process)
        }
    }
    Remove-Item -LiteralPath $configTestPath -Force -ErrorAction SilentlyContinue
}

& (Join-Path $PSScriptRoot 'acl-rights-validate.ps1')
& (Join-Path $PSScriptRoot 'uninstall-package-identity-validate.ps1')
Write-Host 'PowerShell validation passed.'
