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
    try{$opened=Open-HyperWatchStandaloneSession -ComputerName $ComputerName -Credential $credential}
    catch{
        [pscustomobject]@{
            ok=$false;targetType='standalone';host=$ComputerName;stableIdentity=$null;identity=$null;checkedAt=[DateTime]::UtcNow.ToString('o')
            transport=$null;checks=@([pscustomobject]@{id='transport';label='WinRM remote session';status='failed';detail=$_.Exception.Message})
        }|ConvertTo-Json -Depth 8 -Compress
        exit 0
    }
    $result=Invoke-Command -Session $opened.Session -FilePath (Join-Path $PSScriptRoot 'Test-HyperWatchStandaloneAccess.Remote.ps1') -ErrorAction Stop
    if($null-eq$result){throw 'Standalone remote-session diagnostics returned no result.'}
    $result | Add-Member -NotePropertyName transport -NotePropertyValue ([string]$opened.Transport) -Force
    $result | Add-Member -NotePropertyName exactTrustedHostUsed -NotePropertyValue ([bool]$opened.TrustedHostsUsed) -Force
    $result | ConvertTo-Json -Depth 10 -Compress
}finally{
    if($opened -and $opened.Session){Remove-PSSession $opened.Session -ErrorAction SilentlyContinue}
    $credential=$null
}
