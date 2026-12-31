# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
function global:Get-ClusterParameter { [CmdletBinding()] param($InputObject,$Name) [pscustomobject]@{Value=$InputObject.VmId} }
Import-Module (Join-Path $PSScriptRoot '..\collector\HyperWatch.VmIdentity.psm1') -Force
$id1='a1b2c3d4-1234-1234-1234-123456789abc';$id2='a1b2c3d4-1234-1234-1234-123456789abd'
$resource=[pscustomobject]@{Name='renamed cluster role';ResourceType='Virtual Machine';VmId=$id1;OwnerNode=[pscustomobject]@{Name='N1'}}
$expected=Get-HyperWatchClusterVmIdentity -Resources @($resource) -ExpectedGroupCount 1
if (-not (Test-HyperWatchVmIdSet $expected @($id1) $true)) { throw 'Renamed resource lost stable identity.' }
if (Test-HyperWatchVmIdSet $expected @($id2) $true) { throw 'Equal count with the wrong ID was accepted.' }
if (Test-HyperWatchVmIdSet $expected @($id1,$id1) $true) { throw 'Duplicate sightings were accepted.' }
if (Test-HyperWatchVmIdSet $expected @($id1) $false) { throw 'Unavailable owner was accepted.' }
if (Test-HyperWatchVmIdSet $expected @($id1) $true $true) { throw 'Migration duplicate flag was ignored.' }
$invalid=Get-HyperWatchClusterVmIdentity -Resources @($resource,$resource) -ExpectedGroupCount 2
if ($invalid.Complete) { throw 'Duplicate expected VM IDs were accepted.' }
Write-Output 'PASS: stable ID-set fixtures. This is not live Hyper-V collection proof.'
