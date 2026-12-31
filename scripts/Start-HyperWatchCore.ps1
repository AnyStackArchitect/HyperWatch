# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([ValidatePattern('^HyperWatchCoreStop-[0-9a-f]{32}$')][string]$ServiceStopPipe)

$ErrorActionPreference='Stop'
$Root=Split-Path -Parent $PSScriptRoot
$ConfigModule=Join-Path $PSScriptRoot 'HyperWatch.Config.psm1'
$Config=Join-Path $Root 'config\hyperwatch.env.ps1'
if(-not(Test-Path -LiteralPath $ConfigModule -PathType Leaf)){throw 'HyperWatch literal config loader is missing.'}
if(-not(Test-Path -LiteralPath $Config -PathType Leaf)){throw 'HyperWatch configuration file is missing.'}
Import-Module $ConfigModule -Force -ErrorAction Stop
Import-HyperWatchLiteralEnvConfig -Path $Config | Out-Null

$Node=[IO.Path]::GetFullPath([string]$env:HYPERWATCH_NODE_EXE)
$Expected=[IO.Path]::GetFullPath((Join-Path $Root 'runtime\node\node.exe'))
if(-not $Node.Equals($Expected,[StringComparison]::OrdinalIgnoreCase) -or -not(Test-Path -LiteralPath $Node -PathType Leaf)){
    throw 'HyperWatch Core refuses an external or missing Node runtime.'
}
$Data=if($env:HYPERWATCH_DATA_DIR){[string]$env:HYPERWATCH_DATA_DIR}else{Join-Path $Root 'data'}
if(Test-Path -LiteralPath (Join-Path $Data '.hyperwatch-lifecycle.lock')){throw 'Lifecycle maintenance marker is present; HyperWatch Core startup is blocked.'}

[Environment]::SetEnvironmentVariable('HYPERWATCH_CORE_SERVICE','true','Process')
[Environment]::SetEnvironmentVariable('HYPERWATCH_CORE_STOP_PIPE',$ServiceStopPipe,'Process')
[Environment]::SetEnvironmentVariable('HYPERWATCH_MANAGED_RUNTIME',$null,'Process')
[Environment]::SetEnvironmentVariable('NODE_ENV','production','Process')
foreach($item in @(Get-ChildItem Env:)){
    if([string]$item.Name -match '^HYPERWATCH_(?:TEST_|.*_TEST(?:_|$)|.*_INJECT(?:_|$))'){
        [Environment]::SetEnvironmentVariable([string]$item.Name,$null,'Process')
    }
}
foreach($name in @('NODE_OPTIONS','NODE_PATH')){[Environment]::SetEnvironmentVariable($name,$null,'Process')}
Set-Location $Root
& $Node (Join-Path $Root 'src\bootstrap.mjs')
exit $LASTEXITCODE
