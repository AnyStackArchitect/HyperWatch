# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'helpers\Assert-TestTaskOwnership.ps1')
$cases=0
function Assert-Blocked([scriptblock]$Action) {
    $blocked=$false
    try { & $Action }
    catch { $blocked=$true }
    if (-not $blocked) { throw 'Unsafe local-account test host was admitted.' }
    $script:cases++
}
# Command doubles verify the production guard without writing users or AD objects.
function Get-CimInstance {
    param($ClassName,$ErrorAction)
    if ($script:failQuery) { throw 'Injected WMI failure.' }
    return $script:systems
}
$script:failQuery=$false
foreach ($role in @(0,1,2,3)) {
    $script:systems=@([pscustomobject]@{DomainRole=$role})
    Assert-HyperWatchLocalAccountTestHost
    $cases++
}
foreach ($role in @(4,5,-1,6,'', 'unknown', '1.5', $null)) {
    $script:systems=@([pscustomobject]@{DomainRole=$role})
    Assert-Blocked {Assert-HyperWatchLocalAccountTestHost}
}
$script:systems=@()
Assert-Blocked {Assert-HyperWatchLocalAccountTestHost}
$script:systems=@([pscustomobject]@{DomainRole=1},[pscustomobject]@{DomainRole=3})
Assert-Blocked {Assert-HyperWatchLocalAccountTestHost}
$script:failQuery=$true
Assert-Blocked {Assert-HyperWatchLocalAccountTestHost}
$script:failQuery=$false

# Execute the actual entrypoint with a DC response. Its guard must run before
# directory, installer, account, group, or cleanup mutations can be reached.
$script:mutations=0
function New-Item {$script:mutations++;throw 'Unexpected filesystem mutation.'}
function New-LocalUser {$script:mutations++;throw 'Unexpected account mutation.'}
function Remove-LocalUser {$script:mutations++;throw 'Unexpected account cleanup.'}
function Add-LocalGroupMember {$script:mutations++;throw 'Unexpected group mutation.'}
function Remove-Item {$script:mutations++;throw 'Unexpected filesystem cleanup.'}
foreach ($role in @(4,5)) {
    $script:systems=@([pscustomobject]@{DomainRole=$role})
    Assert-Blocked {. (Join-Path $PSScriptRoot 'collection-identity-surrogate-validate.ps1')}
}
if ($script:mutations -ne 0) {throw 'DC rejection occurred after a mutating operation.'}
@{verdict='PASS';cases=$cases;mutations=$script:mutations;scope='fixture host-role admission; no real accounts or tasks'} | ConvertTo-Json -Compress
exit 0
