# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)]
    [ValidateLength(1,256)]
    [string]$Identity
)

$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)

Add-Type -AssemblyName System.DirectoryServices.AccountManagement

$context = $null
$user = $null
$authorizationGroups = $null

try {
    $context = [System.DirectoryServices.AccountManagement.PrincipalContext]::new(
        [System.DirectoryServices.AccountManagement.ContextType]::Domain
    )
    $user = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($context, $Identity)
    if ($null -eq $user) {
        throw "Authenticated Active Directory user could not be resolved."
    }

    $groups = New-Object System.Collections.Generic.List[object]
    $authorizationGroups = $user.GetAuthorizationGroups()

    foreach ($group in $authorizationGroups) {
        try {
            $name = if ($null -ne $group.Name) { [string]$group.Name } else { '' }
            $sam = if ($null -ne $group.SamAccountName) { [string]$group.SamAccountName } else { '' }
            $sid = if ($null -ne $group.Sid) { [string]$group.Sid.Value } else { '' }
            $qualifiedName = ''
            if ($null -ne $group.Sid) {
                try {
                    $qualifiedName = [string]$group.Sid.Translate([System.Security.Principal.NTAccount]).Value
                }
                catch {
                    # SID remains authoritative even if name translation is unavailable.
                    $qualifiedName = ''
                }
            }

            if ($name -or $sam -or $qualifiedName -or $sid) {
                $groups.Add([pscustomobject]@{
                    name = $name
                    samAccountName = $sam
                    qualifiedName = $qualifiedName
                    sid = $sid
                })
            }
        }
        catch {
            # Some trusted-domain/foreign principals may not expose every property.
            # Skip an unreadable principal rather than fabricating group membership.
            continue
        }
        finally {
            if ($group -is [System.IDisposable]) {
                $group.Dispose()
            }
        }
    }

    [pscustomobject]@{
        identity = [string]$user.SamAccountName
        # Avoid the PowerShell List[object] array-subexpression binder failure.
        groups = $groups.ToArray()
    } | ConvertTo-Json -Depth 4 -Compress
}
finally {
    if ($authorizationGroups -is [System.IDisposable]) {
        $authorizationGroups.Dispose()
    }
    if ($user -is [System.IDisposable]) {
        $user.Dispose()
    }
    if ($context -is [System.IDisposable]) {
        $context.Dispose()
    }
}
