# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$ComputerName,
    [switch]$CredentialFromStdin
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.StandaloneSession.psm1') -Force -ErrorAction Stop
$credential=$null;$opened=$null
try{
    $credential=Read-HyperWatchTransientCredential -Required:$CredentialFromStdin
    $opened=Open-HyperWatchStandaloneSession -ComputerName $ComputerName -Credential $credential
    $result=Invoke-Command -Session $opened.Session -FilePath (Join-Path $PSScriptRoot 'Get-HyperWatchStandaloneSnapshot.Remote.ps1') -ErrorAction Stop
    if($null-eq$result){throw 'Standalone remote-session collector returned no result.'}
    $result | ConvertTo-Json -Depth 14 -Compress
}finally{
    if($opened -and $opened.Session){Remove-PSSession $opened.Session -ErrorAction SilentlyContinue}
    $credential=$null
}
