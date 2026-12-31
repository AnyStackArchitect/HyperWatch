# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

function Test-HyperWatchReachableNodeState {
    param($State)
    return [string]$State -in @('Up','Paused')
}

function Get-HyperWatchPropertyValue {
    param($Object, [string[]]$Names)
    if (-not $Object) { return $null }
    foreach ($name in $Names) {
        $property = $Object.PSObject.Properties[$name]
        if ($property -and $null -ne $property.Value) { return $property.Value }
    }
    return $null
}

# Get-VHD takes square brackets in a path as a wildcard: it searches the whole
# drive and then fails. A lookup by VM uses the path as it is.
function Get-HyperWatchVhd {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]$CimSession,
        [Parameter(Mandatory=$true)]$VM,
        [Parameter(Mandatory=$true)][string]$Path
    )
    if ($Path -notmatch '[\[\]]') { return Get-VHD -CimSession $CimSession -Path $Path -ErrorAction Stop }
    $vhd = Get-VHD -CimSession $CimSession -VMId $VM.Id -ErrorAction SilentlyContinue |
        Where-Object { [string]$_.Path -eq $Path } | Select-Object -First 1
    if ($null -eq $vhd) { throw "Get-VHD returned no data for '$Path'." }
    return $vhd
}

function Convert-HyperWatchCauParameterMap {
    param([object[]]$Parameters)
    $map = @{}
    foreach ($parameter in @($Parameters)) {
        $name = [string](Get-HyperWatchPropertyValue $parameter @('Name','ParameterName'))
        if (-not $name) { continue }
        $map[$name] = Get-HyperWatchPropertyValue $parameter @('Value','ParameterValue')
    }
    return $map
}

function Convert-HyperWatchCauReportSummary {
    param($Report)

    $summary = [ordered]@{
        startedAt = $null
        endedAt = $null
        result = 'Unknown'
        successful = $false
        nodesSucceeded = 0
        nodesFailed = 0
        nodesTotal = 0
        updatesSucceeded = 0
        updatesFailed = 0
        updateCountsKnown = $false
    }
    if (-not $Report) { return [pscustomobject]$summary }

    $start = Get-HyperWatchPropertyValue $Report @('StartTimestamp','StartTime','RunStartTime')
    $end = Get-HyperWatchPropertyValue $Report @('EndTimestamp','EndTime','RunEndTime')
    if ($start) { $summary.startedAt = ([datetime]$start).ToUniversalTime().ToString('o') }
    if ($end) { $summary.endedAt = ([datetime]$end).ToUniversalTime().ToString('o') }

    $nodeResults = @(Get-HyperWatchPropertyValue $Report @('NodeResults','Nodes'))
    if ($nodeResults.Count -gt 0) {
        $summary.nodesTotal = $nodeResults.Count
        foreach ($nodeResult in $nodeResults) {
            $nodeState = [string](Get-HyperWatchPropertyValue $nodeResult @('Status','State','Result'))
            if ($nodeState -match '^(Success|Succeeded)$') { $summary.nodesSucceeded++ }
            elseif ($nodeState -match '^(Fail|Failed|Error)$') { $summary.nodesFailed++ }

            $succeededUpdates = Get-HyperWatchPropertyValue $nodeResult @('NumberOfSucceededUpdates','SucceededUpdateCount')
            $failedUpdates = Get-HyperWatchPropertyValue $nodeResult @('NumberOfFailedUpdates','FailedUpdateCount')
            if ($null -ne $succeededUpdates) {
                $summary.updateCountsKnown = $true
                $summary.updatesSucceeded += [int]$succeededUpdates
            }
            if ($null -ne $failedUpdates) {
                $summary.updateCountsKnown = $true
                $summary.updatesFailed += [int]$failedUpdates
            }
        }
    }

    $reportResult = [string](Get-HyperWatchPropertyValue $Report @('Result','Status','OverallResult','RunResult'))
    if (-not $reportResult) {
        if ($summary.nodesTotal -gt 0 -and $summary.nodesFailed -eq 0 -and $summary.nodesSucceeded -eq $summary.nodesTotal) {
            $reportResult = 'Succeeded'
        } elseif ($summary.nodesFailed -gt 0 -and $summary.nodesSucceeded -gt 0) {
            $reportResult = 'Partial'
        } elseif ($summary.nodesFailed -gt 0) {
            $reportResult = 'Failed'
        }
    }

    if ($reportResult) { $summary.result = $reportResult }
    $summary.successful = $summary.result -match '^(Success|Succeeded)$'
    return [pscustomobject]$summary
}

function Get-HyperWatchCsvStateEvidence {
    param([object[]]$StateRows)

    $rows = @($StateRows)
    $known = $rows.Count -gt 0
    $redirected = $false
    $reasons = @()
    foreach ($row in $rows) {
        $state = [string](Get-HyperWatchPropertyValue $row @('StateInfo'))
        switch ($state) {
            'Direct' { }
            'FileSystemRedirected' {
                $redirected = $true
                $reason = [string](Get-HyperWatchPropertyValue $row @('FileSystemRedirectedIOReason'))
                if ($reason -and $reason -ne 'NotFileSystemRedirected') { $reasons += $reason }
            }
            'BlockRedirected' {
                $redirected = $true
                $reason = [string](Get-HyperWatchPropertyValue $row @('BlockRedirectedIOReason'))
                if ($reason -and $reason -ne 'NotBlockRedirected') { $reasons += $reason }
            }
            default { $known = $false }
        }
    }
    return [pscustomobject]@{
        known = [bool]$known
        redirected = if ($redirected) { $true } elseif ($known) { $false } else { $null }
        reason = (@($reasons | Sort-Object -Unique) -join ', ')
    }
}

function Test-HyperWatchCauRoleAbsent {
    param([object[]]$ClusterGroups)

    # CLUSGROUP_TYPE defines 117 as ClusterUpdateAgent and 9999 as Unknown.
    if ($null -eq $ClusterGroups -or $ClusterGroups.Count -eq 0) { return $false }
    foreach ($group in $ClusterGroups) {
        $type = Get-HyperWatchPropertyValue $group @('GroupType')
        if (($type -isnot [int] -and $type -isnot [enum]) -or [int]$type -in @(0, 117, 9999)) {
            return $false
        }
    }
    return $true
}

function ConvertTo-HyperWatchLdapFilterValue {
    param([AllowEmptyString()][string]$Value)

    $builder = New-Object System.Text.StringBuilder
    foreach ($character in $Value.ToCharArray()) {
        switch ([int][char]$character) {
            0 { $null = $builder.Append('\00') }
            40 { $null = $builder.Append('\28') }
            41 { $null = $builder.Append('\29') }
            42 { $null = $builder.Append('\2a') }
            92 { $null = $builder.Append('\5c') }
            default { $null = $builder.Append($character) }
        }
    }
    return $builder.ToString()
}

function Resolve-HyperWatchClusterNodeIdentities {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)][object[]]$ClusterNodes)

    $nodes = @($ClusterNodes)
    if ($nodes.Count -lt 1) { throw 'Cluster returned no node identities to approve.' }

    $rootDse = $null
    $searchRoot = $null
    try {
        # PowerShell turns $null into an empty string for a [string] argument, which
        # makes ADSI bind with an empty user name. [NullString] keeps the caller's own
        # Kerberos identity.
        $directoryAuthentication = [System.DirectoryServices.AuthenticationTypes]::Secure -bor [System.DirectoryServices.AuthenticationTypes]::Signing -bor [System.DirectoryServices.AuthenticationTypes]::Sealing
        $rootDse = [System.DirectoryServices.DirectoryEntry]::new('LDAP://RootDSE', [NullString]::Value, [NullString]::Value, $directoryAuthentication)
        $forestRootNamingContext = [string]$rootDse.Properties['rootDomainNamingContext'][0]
        if ([string]::IsNullOrWhiteSpace($forestRootNamingContext)) {
            throw 'Active Directory returned no forest naming context for cluster-node approval.'
        }
        $searchRoot = [System.DirectoryServices.DirectoryEntry]::new("GC://$forestRootNamingContext", [NullString]::Value, [NullString]::Value, $directoryAuthentication)

        $approved = @()
        $approvedDnsNames = @{}
        foreach ($node in $nodes) {
            $discoveredName = ([string]$node.Name).Trim().TrimEnd('.')
            if ([string]::IsNullOrWhiteSpace($discoveredName)) {
                throw 'Failover Cluster returned an empty node name.'
            }

            $parsedAddress = $null
            if ([System.Net.IPAddress]::TryParse($discoveredName, [ref]$parsedAddress)) {
                throw "Cluster node '$discoveredName' is an IP literal; an approved AD computer name is required."
            }
            if ($discoveredName -notmatch '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$') {
                throw "Cluster node '$discoveredName' is not an unambiguous DNS computer name."
            }

            $escapedName = ConvertTo-HyperWatchLdapFilterValue $discoveredName
            $filter = if ($discoveredName.Contains('.')) {
                "(&(objectCategory=computer)(dNSHostName=$escapedName))"
            } else {
                "(&(objectCategory=computer)(sAMAccountName=$escapedName`$))"
            }

            $searcher = $null
            $results = $null
            try {
                $searcher = New-Object System.DirectoryServices.DirectorySearcher($searchRoot)
                $searcher.Filter = $filter
                $searcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
                $searcher.SizeLimit = 2
                foreach ($propertyName in @('dNSHostName','distinguishedName','sAMAccountName','servicePrincipalName','userAccountControl')) {
                    $null = $searcher.PropertiesToLoad.Add($propertyName)
                }
                $results = $searcher.FindAll()
                if ($results.Count -ne 1) {
                    throw "Cluster node '$discoveredName' did not resolve to exactly one approved AD computer."
                }

                $result = $results[0]
                $canonicalName = ([string]$result.Properties['dnshostname'][0]).Trim().TrimEnd('.').ToLowerInvariant()
                $distinguishedName = [string]$result.Properties['distinguishedname'][0]
                $samAccountName = [string]$result.Properties['samaccountname'][0]
                $canonicalAddress = $null
                if ([string]::IsNullOrWhiteSpace($canonicalName) -or -not $canonicalName.Contains('.') -or
                    [System.Net.IPAddress]::TryParse($canonicalName, [ref]$canonicalAddress) -or
                    $canonicalName -notmatch '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$' -or
                    [string]::IsNullOrWhiteSpace($distinguishedName)) {
                    throw "AD computer '$discoveredName' has no canonical FQDN identity."
                }
                if ($discoveredName.Contains('.') -and
                    -not $canonicalName.Equals($discoveredName, [System.StringComparison]::OrdinalIgnoreCase)) {
                    throw "Cluster node '$discoveredName' does not match its AD computer FQDN '$canonicalName'."
                }
                if (-not $discoveredName.Contains('.') -and
                    -not $samAccountName.Equals("$discoveredName`$", [System.StringComparison]::OrdinalIgnoreCase)) {
                    throw "Cluster node '$discoveredName' did not resolve to the matching AD computer account."
                }

                $userAccountControlValues = @($result.Properties['useraccountcontrol'])
                if ($userAccountControlValues.Count -ne 1) {
                    throw "AD computer '$canonicalName' has no unambiguous account status."
                }
                $userAccountControl = [int64]$userAccountControlValues[0]
                if (($userAccountControl -band 2) -ne 0) {
                    throw "AD computer '$canonicalName' is disabled."
                }

                $expectedSpn = "HOST/$canonicalName"
                $servicePrincipalNames = @($result.Properties['serviceprincipalname'] | ForEach-Object { [string]$_ })
                $matchingSpns = @($servicePrincipalNames | Where-Object {
                    $_.Equals($expectedSpn, [System.StringComparison]::OrdinalIgnoreCase)
                })
                if ($matchingSpns.Count -ne 1) {
                    throw "AD computer '$canonicalName' does not own the expected SPN '$expectedSpn'."
                }

                $spnBindings = @(
                    [pscustomobject]@{ Value = $expectedSpn; Required = $true },
                    [pscustomobject]@{ Value = "HTTP/$canonicalName"; Required = $false },
                    [pscustomobject]@{ Value = "WSMAN/$canonicalName"; Required = $false }
                )
                foreach ($spnBinding in $spnBindings) {
                    $spnSearcher = $null
                    $spnResults = $null
                    try {
                        $escapedSpn = ConvertTo-HyperWatchLdapFilterValue ([string]$spnBinding.Value)
                        $spnSearcher = New-Object System.DirectoryServices.DirectorySearcher($searchRoot)
                        $spnSearcher.Filter = "(servicePrincipalName=$escapedSpn)"
                        $spnSearcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
                        $spnSearcher.SizeLimit = 2
                        $null = $spnSearcher.PropertiesToLoad.Add('distinguishedName')
                        $spnResults = $spnSearcher.FindAll()
                        $spnOwner = if ($spnResults.Count -eq 1) { [string]$spnResults[0].Properties['distinguishedname'][0] } else { '' }
                        if (($spnBinding.Required -and $spnResults.Count -ne 1) -or $spnResults.Count -gt 1 -or
                            ($spnResults.Count -eq 1 -and -not $spnOwner.Equals($distinguishedName, [System.StringComparison]::OrdinalIgnoreCase))) {
                            throw "SPN '$($spnBinding.Value)' is not safely bound to AD computer '$canonicalName'."
                        }
                    } finally {
                        if ($null -ne $spnResults) { $spnResults.Dispose() }
                        if ($null -ne $spnSearcher) { $spnSearcher.Dispose() }
                    }
                }
                if ($approvedDnsNames.ContainsKey($canonicalName)) {
                    throw "Multiple cluster-node records resolve to AD computer '$canonicalName'."
                }
                $approvedDnsNames[$canonicalName] = $true

                $approved += [pscustomobject]@{
                    Approved = $true
                    DiscoveredName = $discoveredName
                    ComputerName = $canonicalName
                    DistinguishedName = $distinguishedName
                    ExpectedSpn = $expectedSpn
                }
            } finally {
                if ($null -ne $results) { $results.Dispose() }
                if ($null -ne $searcher) { $searcher.Dispose() }
            }
        }
        return @($approved)
    } finally {
        if ($null -ne $searchRoot) { ([System.IDisposable]$searchRoot).Dispose() }
        if ($null -ne $rootDse) { ([System.IDisposable]$rootDse).Dispose() }
    }
}

function Assert-HyperWatchApprovedClusterNodeIdentity {
    param($Identity)

    if (-not $Identity) {
        throw 'A directory-approved cluster-node identity is required before opening a remote session.'
    }
    $computerName = [string]$Identity.ComputerName
    $expectedSpn = [string]$Identity.ExpectedSpn
    if ($Identity.Approved -ne $true -or
        [string]::IsNullOrWhiteSpace($computerName) -or
        [string]::IsNullOrWhiteSpace([string]$Identity.DistinguishedName) -or
        -not $expectedSpn.Equals("HOST/$computerName", [System.StringComparison]::OrdinalIgnoreCase)) {
        throw 'A directory-approved cluster-node identity is required before opening a remote session.'
    }
}

function New-HyperWatchKerberosCimSession {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Identity)

    Assert-HyperWatchApprovedClusterNodeIdentity $Identity
    $sessionOption = New-CimSessionOption -Protocol Wsman
    return New-CimSession -ComputerName ([string]$Identity.ComputerName) -Authentication Kerberos -SessionOption $sessionOption -ErrorAction Stop
}

function New-HyperWatchKerberosPSSession {
    [CmdletBinding()]
    param([Parameter(Mandatory=$true)]$Identity)

    Assert-HyperWatchApprovedClusterNodeIdentity $Identity
    $sessionOption = New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 180000
    return New-PSSession -ComputerName ([string]$Identity.ComputerName) -Authentication Kerberos -SessionOption $sessionOption -ErrorAction Stop
}

Export-ModuleMember -Function Test-HyperWatchCauRoleAbsent,Test-HyperWatchReachableNodeState,Get-HyperWatchPropertyValue,Get-HyperWatchVhd,Convert-HyperWatchCauParameterMap,Convert-HyperWatchCauReportSummary,Get-HyperWatchCsvStateEvidence,Resolve-HyperWatchClusterNodeIdentities,New-HyperWatchKerberosCimSession,New-HyperWatchKerberosPSSession
