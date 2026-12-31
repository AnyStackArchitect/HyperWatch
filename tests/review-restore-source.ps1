# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Import-Module (Join-Path $root 'scripts\HyperWatch.RestoreProof.psm1') -Force
$work=Join-Path $env:TEMP ('HyperWatchRollbackPath.'+[char]0xDC+'.'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$cases=0
$aliasCoverage=$false
function Assert-Source($Recorded,$Requested,[bool]$Expected) {
    $actual=Test-HyperWatchBackupSource -RecordedPath $Recorded -RequestedPath $Requested
    if ($actual -ne $Expected) { throw 'Backup source identity comparison violated its contract.' }
    $script:cases++
}
try {
    $long=Join-Path $work 'Backup Long Name'
    New-Item -ItemType Directory -Path $long | Out-Null
    Assert-Source $long $long $true
    Assert-Source $long.ToUpperInvariant() $long.ToLowerInvariant() $true
    Assert-Source $long ($long+'-different') $false
    Assert-Source $null $long $false
    Assert-Source $long $null $false
    Assert-Source '' $long $false
    Assert-Source $long ' ' $false
    Assert-Source ($long+[char]0) $long $false
    $fso=New-Object -ComObject Scripting.FileSystemObject
    $folder=$fso.GetFolder($long)
    $short=[string]$folder.ShortPath
    try {
        $aliasCoverage=$short -ne [IO.Path]::GetFullPath($short)
        Assert-Source $short $short $true
        Assert-Source $short $long $true
        Assert-Source $long $short $true
    } finally {
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($folder)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($fso)
    }
    # Exercise the actual CLI and persisted rollback record, not just hand-made JSON.
    $env:NODE_ENV='test'
    $env:HYPERWATCH_COLLECTOR_VAULT_DIR=Join-Path $work 'collector-vault'
    $env:HYPERWATCH_DATA_DIR=Join-Path $work 'data'
    $env:HYPERWATCH_CONFIG_PATH=Join-Path $work 'host.ps1'
    '$env:HYPERWATCH_AUTH_MODE=''windows-proxy''' | Set-Content $env:HYPERWATCH_CONFIG_PATH -Encoding UTF8
    $cli=Join-Path $root 'scripts\hyperwatch-lifecycle.mjs'
    & node $cli prepare | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Lifecycle fixture preparation failed.'}
    $backupRaw=& node $cli backup path-regression
    if($LASTEXITCODE -ne 0){throw 'Lifecycle fixture backup failed.'}
    $backupPath=(Resolve-Path (($backupRaw|ConvertFrom-Json).backupDir)).Path
    $env:HYPERWATCH_ALLOW_OFFLINE_RESTORE='true'
    $env:HYPERWATCH_EXTERNAL_BOOTSTRAP_READY='true'
    $env:NODE_ENV='test'
    $env:HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY='true'
    $started=[DateTimeOffset]::UtcNow
    try {
        $ErrorActionPreference='Continue'
        & node $cli restore $backupPath 2> (Join-Path $work 'expected-restore-error.txt') | Out-Null
        $failedExit=$LASTEXITCODE
    } finally {$ErrorActionPreference='Stop'}
    if($failedExit -eq 0){throw 'Injected restore unexpectedly succeeded.'}
    $statusRaw=& node $cli status
    if($LASTEXITCODE -ne 0){throw 'Lifecycle fixture status failed.'}
    $status=$statusRaw|ConvertFrom-Json
    if(-not $status.database.ok -or $status.schema.current -ne 9 -or $status.schema.migrationRequired -or $status.lifecycle.lastRestore.status -ne 'failed-rolled-back') {
        throw 'Actual rollback did not restore a usable schema-9 database.'
    }
    $recordedAt=[DateTimeOffset]::Parse($status.lifecycle.lastRestore.at)
    if($recordedAt -lt $started){throw 'Actual rollback receipt was stale.'}
    Assert-Source $status.lifecycle.lastRestore.source $backupPath $true
    Assert-Source $status.lifecycle.lastRestore.source ($backupPath+'-other') $false
    @{verdict='PASS';cases=$cases;aliasCoverage=$aliasCoverage;realCliRollback=$true} | ConvertTo-Json -Compress
} finally {Remove-Item $work -Recurse -Force -ErrorAction Stop}
exit 0
