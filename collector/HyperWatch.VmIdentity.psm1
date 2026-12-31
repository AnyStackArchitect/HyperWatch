# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Read stable membership from clustered Virtual Machine resources, never role/VM names.
function Get-HyperWatchClusterVmIdentity {
    [CmdletBinding()]
    param([object[]]$Resources,[int]$ExpectedGroupCount)
    $ids=@{}; $owners=@{}; $complete=$true
    $vmResources=@($Resources | Where-Object { [string]$_.ResourceType -eq 'Virtual Machine' })
    foreach ($resource in $vmResources) {
        try {
            $parameter=Get-ClusterParameter -InputObject $resource -Name 'VmId' -ErrorAction Stop
            $id=([guid]$parameter.Value).ToString().ToLowerInvariant()
            if ($id -eq ([guid]::Empty).ToString() -or $ids.ContainsKey($id)) { throw 'Invalid or duplicate clustered VM identity.' }
            $ids[$id]=$true
            $owners[$id]=[string]$resource.OwnerNode.Name
        } catch { $complete=$false }
    }
    if ($ids.Count -ne $ExpectedGroupCount -or $vmResources.Count -ne $ExpectedGroupCount) { $complete=$false }
    [pscustomobject]@{Ids=$ids;Owners=$owners;Complete=$complete;ExpectedCount=$ExpectedGroupCount}
}
function Test-HyperWatchVmIdSet {
    [CmdletBinding()]
    param($Expected,[object[]]$ObservedIds,[bool]$QueriesSucceeded,[bool]$DuplicateObserved=$false)
    $seen=@{}
    foreach ($value in $ObservedIds) {
        try { $id=([guid]$value).ToString().ToLowerInvariant() } catch { return $false }
        if ($seen.ContainsKey($id) -or -not $Expected.Ids.ContainsKey($id)) { return $false }
        $seen[$id]=$true
    }
    return $QueriesSucceeded -and $Expected.Complete -and -not $DuplicateObserved -and $seen.Count -eq $Expected.Ids.Count
}
Export-ModuleMember -Function Get-HyperWatchClusterVmIdentity,Test-HyperWatchVmIdSet
