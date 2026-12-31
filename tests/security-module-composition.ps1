# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$scripts=Join-Path $PSScriptRoot '..\scripts'
Import-Module (Join-Path $scripts 'HyperWatch.ServiceIpc.psm1') -Force -ErrorAction Stop
$identity=Import-Module (Join-Path $scripts 'HyperWatch.CollectorIdentity.psm1') -Force -PassThru -ErrorAction Stop
Import-Module (Join-Path $scripts 'HyperWatch.TrustedHosts.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $scripts 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
& $identity {
    # Stop the real logon function before any file/service mutation. Its shared
    # module dependency must not evict the caller's global protected writer.
    function script:Initialize-HyperWatchStateDirectory {param($Path) throw 'Fixture stops before native mutation'}
}
try{
    Test-HyperWatchCollectorLogon -InstallPath 'C:\Fixture' -Account 'FIXTURE\monitor' -Sid 'S-1-5-21-1-2-3-1001' -Kind service-account -Password 'fixture-password'
    throw 'Fixture did not stop the native probe.'
}catch{if($_.Exception.Message -notmatch 'Fixture stops before native mutation'){throw}}
foreach($command in @('Write-HyperWatchStateJson','Initialize-HyperWatchStateDirectory','Assert-HyperWatchStateObject','Confirm-HyperWatchIpcHandshake','Read-HyperWatchTrustedHostsLedger')){
    if($command -eq 'Read-HyperWatchTrustedHostsLedger'){continue} # private module function
    if(-not (Get-Command $command -ErrorAction SilentlyContinue)){throw "Shared module composition lost $command"}
}
Write-Host 'Native helper shared module composition passed.'
