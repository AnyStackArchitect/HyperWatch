# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Root=Split-Path -Parent $PSScriptRoot
$Node=[IO.Path]::GetFullPath((Join-Path $Root 'runtime\node\node.exe'))
$Worker=[IO.Path]::GetFullPath((Join-Path $Root 'src\collector-service-worker.mjs'))
if(-not(Test-Path -LiteralPath $Node -PathType Leaf)){throw 'HyperWatch Collector private Node runtime is missing.'}
if(-not(Test-Path -LiteralPath $Worker -PathType Leaf)){throw 'HyperWatch Collector worker is missing.'}
$workerTimeoutMs=([Math]::Max(30000,[Math]::Min(600000,[int]($(if($env:HYPERWATCH_COLLECTOR_TIMEOUT_MS){$env:HYPERWATCH_COLLECTOR_TIMEOUT_MS}else{'90000'})))))+15000

function Invoke-HyperWatchCollectorWorker {
    param(
        [Parameter(Mandatory=$true)][ValidateSet('CollectTarget','TestTarget','TestStoredTarget','TestConfiguredTarget','StoreCredential','DeleteCredential','VaultStatus')][string]$Operation,
        [Parameter(Mandatory=$true)]$Payload,
        [Threading.CancellationToken]$Cancellation=[Threading.CancellationToken]::None
    )
    $json=$Payload | ConvertTo-Json -Depth 20 -Compress
    if([Text.Encoding]::UTF8.GetByteCount($json) -gt 1048576){throw 'Collector worker request is too large.'}

    $assembly=Join-Path $Root 'runtime\service\HyperWatch.CollectorProcess.dll'
    $type='HyperWatch.CollectorProcess' -as [type]
    if($null -eq $type){Add-Type -Path $assembly -ErrorAction Stop;$type='HyperWatch.CollectorProcess' -as [type]}
    if(-not [string]::Equals($type.Assembly.Location,$assembly,[StringComparison]::OrdinalIgnoreCase) -or $type.Assembly.GetName().Version.ToString() -cne '1.3.9.0'){throw 'Collector worker process helper identity differs.'}
    $deadlineMs=if($Operation -eq 'VaultStatus'){3000}else{$workerTimeoutMs}
    $result=[HyperWatch.CollectorProcess]::Run($Node,('"'+$Worker.Replace('"','\"')+'" '+$Operation),$Root,$json,$deadlineMs,$Cancellation)
    if($result.ExitCode -ne 0){
        $detail=($result.Error -replace '[\r\n\0]+',' ').Trim()
        if(-not $detail){$detail="exit $($result.ExitCode)"}
        if($detail.Length -gt 2000){$detail=$detail.Substring(0,2000)}
        throw "Collector worker failed: $detail"
    }
    if([string]::IsNullOrWhiteSpace($result.Output)){throw 'Collector worker returned no result.'}
    try{return $result.Output | ConvertFrom-Json -ErrorAction Stop}
    catch{throw 'Collector worker returned invalid JSON.'}
}

function Start-HyperWatchCollectorControl {
    param([Parameter(Mandatory=$true)][Collections.Concurrent.ConcurrentDictionary[string,string]]$Activity)
    $shell=[Management.Automation.PowerShell]::Create()
    try{
        $null=$shell.AddCommand((Join-Path $PSScriptRoot 'Start-HyperWatchCollectorControl.ps1')).AddParameter('Activity',$Activity)
        return @{shell=$shell;task=$shell.BeginInvoke()}
    }catch{$shell.Dispose();throw}
}
Export-ModuleMember -Function Invoke-HyperWatchCollectorWorker,Start-HyperWatchCollectorControl
