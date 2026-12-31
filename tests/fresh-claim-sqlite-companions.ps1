# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Regression for HW-08: failed clean-install rollback must recognize SQLite
# companions of transaction-created databases and nothing else.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '..\scripts\HyperWatch.ProtectedState.psm1') -Force
Initialize-HyperWatchStateFileLinks
$work=Join-Path ([IO.Path]::GetTempPath()) ('hw-sqlite-companion-'+[guid]::NewGuid().ToString('N'))
$null=New-Item -ItemType Directory -Path $work
$cases=0
function Assert-Case([bool]$Condition,[string]$Name){if(-not $Condition){throw "FAILED: $Name"};$script:cases++}
try{
    $claim=[pscustomobject]@{path=$work;identity=[HyperWatch.StateFileLinks]::DirectoryId($work);entries=@{};original=$null}
    foreach($name in 'hyperwatch.db','.runtime-process-lock.db','lifecycle-state.json'){
        [IO.File]::WriteAllText((Join-Path $work $name),'x')
        $claim.entries[$name]=[HyperWatch.StateFileLinks]::ObjectId((Join-Path $work $name),$false)
    }
    $null=New-Item -ItemType Directory -Path (Join-Path $work 'nested')
    [IO.File]::WriteAllText((Join-Path $work 'nested\inner.db'),'x')
    $claim.entries['nested\inner.db']=[HyperWatch.StateFileLinks]::ObjectId((Join-Path $work 'nested\inner.db'),$false)
    foreach($name in 'hyperwatch.db-wal','hyperwatch.db-shm','.runtime-process-lock.db-journal','nested\inner.db-wal','foreign.db-wal','lifecycle-state.json-wal','hyperwatch.db-wal.bak'){
        [IO.File]::WriteAllText((Join-Path $work $name),'y')
    }
    $null=New-Item -ItemType Directory -Path (Join-Path $work 'hyperwatch.db-journal')

    Assert-Case (Test-HyperWatchFreshSqliteCompanion $claim 'hyperwatch.db-wal' $false) 'wal of claimed database'
    Assert-Case (Test-HyperWatchFreshSqliteCompanion $claim 'hyperwatch.db-shm' $false) 'shm of claimed database'
    Assert-Case (Test-HyperWatchFreshSqliteCompanion $claim '.runtime-process-lock.db-journal' $false) 'journal of claimed lock database'
    Assert-Case (Test-HyperWatchFreshSqliteCompanion $claim 'nested\inner.db-wal' $false) 'companion in nested claimed directory'
    Assert-Case (-not (Test-HyperWatchFreshSqliteCompanion $claim 'foreign.db-wal' $false)) 'companion of unclaimed database refused'
    Assert-Case (-not (Test-HyperWatchFreshSqliteCompanion $claim 'lifecycle-state.json-wal' $false)) 'non-database base refused'
    Assert-Case (-not (Test-HyperWatchFreshSqliteCompanion $claim 'hyperwatch.db-wal.bak' $false)) 'suffix variants refused'
    Assert-Case (-not (Test-HyperWatchFreshSqliteCompanion $claim 'hyperwatch.db-journal' $true)) 'directory companion refused'
    Assert-Case (-not (Test-HyperWatchFreshSqliteCompanion $claim 'hyperwatch.db-other' $false)) 'unknown companion suffix refused'

    # A replaced database must not lend ownership to its companions.
    [IO.File]::Delete((Join-Path $work 'hyperwatch.db'))
    [IO.File]::WriteAllText((Join-Path $work 'hyperwatch.db'),'replacement')
    Assert-Case (-not (Test-HyperWatchFreshSqliteCompanion $claim 'hyperwatch.db-wal' $false)) 'companion of replaced database refused'
    [IO.File]::Delete((Join-Path $work 'hyperwatch.db'))
    Assert-Case (-not (Test-HyperWatchFreshSqliteCompanion $claim 'hyperwatch.db-wal' $false)) 'companion of missing database refused'
    Assert-Case (-not $claim.entries.ContainsKey('hyperwatch.db-wal')) 'predicate does not adopt entries'
    [pscustomobject]@{verdict='PASS';cases=$cases}|ConvertTo-Json -Compress
}finally{
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
