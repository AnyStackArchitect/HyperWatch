#requires -RunAsAdministrator
# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

[CmdletBinding()]
param(
    [string]$InstallPath=(Join-Path $env:ProgramFiles 'HyperWatch'),
    [string]$DataPath=(Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch'),
    [string]$SetupStateRoot=(Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup'),
    [switch]$Resume
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if($PSVersionTable.PSEdition-cne'Desktop'-or$PSVersionTable.PSVersion.Major-ne5){throw 'Gateway publication reconciliation requires Windows PowerShell 5.1.'}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Lifecycle.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewayPublicationRecovery.psm1') -ErrorAction Stop
$lease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath -Action 'ReconcileGatewayPublication' -IntentOnly
$result=$null;$primaryFailure=$null;$disposalFailure=$null
try{
    $result=Invoke-HyperWatchGatewayPublicationReconciliation -Lease $lease -InstallPath $InstallPath -DataPath $DataPath -SetupStateRoot $SetupStateRoot -Resume:$Resume
    # The transaction verifies original non-selected configuration and restores
    # service disposition before it retires the durable fence. No install retry.
}catch{$primaryFailure=$_}
finally{try{$lease.Dispose()}catch{$disposalFailure=$_}}
if($primaryFailure){
    if($disposalFailure){[Console]::Error.WriteLine('Gateway publication recovery also failed lifecycle disposal: '+$disposalFailure.Exception.GetType().FullName)}
    throw $primaryFailure
}
if($disposalFailure){throw $disposalFailure}
[ordered]@{status=$result.status;archive=$result.archive;sourceCommit=$result.sourceCommit;sourceTree=$result.sourceTree;
    serviceRestored=$result.serviceRestored;nativeQualified=$false;gatewayReady=$false;installationRetried=$false}|ConvertTo-Json -Compress
