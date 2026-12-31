# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [ValidateRange(1,65535)]
    [int]$Port = 8787,
    [string]$RemoteAddress = 'LocalSubnet',
    [ValidateSet('Domain','Private','Public','Any')]
    [string]$Profile = 'Domain',
    [switch]$AllowDirectListener
)
$ErrorActionPreference = 'Stop'

if (-not $AllowDirectListener) {
    throw 'This helper exposes the built-in HTTP listener. Production should normally keep HyperWatch on loopback behind HTTPS. Re-run with -AllowDirectListener only when direct listener exposure is intentional and approved.'
}

$rule = @{
    DisplayName = "HyperWatch TCP $Port"; Enabled = 'True'; Direction = 'Inbound'; Action = 'Allow'; Profile = $Profile
    Protocol = 'TCP'; LocalPort = $Port; RemoteAddress = $RemoteAddress
}
# One call changes the whole rule, so that no failure can leave it enabled for the earlier addresses.
if (Get-NetFirewallRule -DisplayName $rule.DisplayName -ErrorAction SilentlyContinue) {
    Set-NetFirewallRule @rule | Out-Null
} else {
    New-NetFirewallRule @rule | Out-Null
}
Write-Host "HyperWatch direct-listener firewall rule enabled on TCP $Port for $RemoteAddress ($Profile profile)."
