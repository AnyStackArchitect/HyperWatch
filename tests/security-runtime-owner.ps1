# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Install-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
$definition=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq 'Set-HyperWatchExactManagedAcl'},$true)
Invoke-Expression $definition.Extent.Text
$script:acl=[Security.AccessControl.DirectorySecurity]::new()
$script:acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
function Get-Item {param($LiteralPath,[switch]$Force,$ErrorAction) return [pscustomobject]@{PSIsContainer=$true}}
function Get-Acl {param($LiteralPath,$ErrorAction) return $script:acl}
function Set-Acl {param($LiteralPath,$AclObject,$ErrorAction) $script:acl=$AclObject}
Set-HyperWatchExactManagedAcl 'C:\Fixture' 'S-1-5-80-1-2-3-4-5' MutableDirectory
$ownerRules=@($script:acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])|Where-Object {$_.IdentityReference.Value -eq 'S-1-3-4'})
if($ownerRules.Count-ne1){throw 'Mutable runtime storage does not suppress implicit shared-owner permissions.'}
$rule=$ownerRules[0]
if($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ChangePermissions){throw 'Owner rights grant WRITE_DAC.'}
if(-not ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::ReadPermissions)){throw 'Expected owner READ_CONTROL is missing.'}
if($rule.InheritanceFlags -ne [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'){throw 'Owner rights do not cover runtime-created files.'}
# Execute the production legacy-record migration against a real temporary file
# with virtual ACLs. No service, vault, or machine ACL is changed by this fixture.
$vaultAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Manage-HyperWatchCollectorVault.ps1'),[ref]$tokens,[ref]$errors)
$migration=$vaultAst.Find({param($node) $node -is [Management.Automation.Language.ForEachStatementAst] -and $node.Variable.VariablePath.UserPath -eq 'record'},$true)
if(-not $migration){throw 'Vault record ownership migration is missing.'}
Add-Type 'namespace HyperWatch { public static class StateFileLinks { public static uint Count(Microsoft.Win32.SafeHandles.SafeFileHandle handle) { return 1; } } }'
$fixture=[IO.Path]::GetTempFileName()
try {
    $SecretsPath=Split-Path $fixture -Parent
    $collectorSid=[Security.Principal.SecurityIdentifier]'S-1-5-80-1-2-3-4-5'
    $script:legacy=[Security.AccessControl.FileSecurity]::new()
    $script:legacy.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-19')
    $script:legacy.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($collectorSid,[Security.AccessControl.FileSystemRights]::Modify,[Security.AccessControl.AccessControlType]::Allow))
    function Get-ChildItem {param($LiteralPath,[switch]$Force,$ErrorAction) [pscustomobject]@{FullName=$fixture;PSIsContainer=$false}}
    function Assert-HyperWatchSafePath {param($Path)}
    function Get-Acl {param($LiteralPath,$ErrorAction) $script:legacy}
    function Set-Acl {param($LiteralPath,$AclObject,$ErrorAction) $script:repaired=$AclObject}
    Invoke-Expression $migration.Extent.Text
    if($script:repaired.GetOwner([Security.Principal.SecurityIdentifier]).Value-ne'S-1-5-32-544'){throw 'Legacy vault owner was not reset.'}
    $recordRules=@($script:repaired.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]))
    $ownerRule=@($recordRules|Where-Object {$_.IdentityReference.Value-eq'S-1-3-4'})
    if($ownerRule.Count-ne1 -or ($ownerRule[0].FileSystemRights-band[Security.AccessControl.FileSystemRights]::ChangePermissions)){throw 'Vault record retains implicit owner ACL control.'}
    $collectorRule=@($recordRules|Where-Object {$_.IdentityReference.Value-eq$collectorSid.Value})
    if($collectorRule.Count-ne1 -or -not($collectorRule[0].FileSystemRights-band[Security.AccessControl.FileSystemRights]::WriteData)){throw 'Vault record lost Collector write access.'}
    $script:legacy.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-19',[Security.AccessControl.FileSystemRights]::Modify,[Security.AccessControl.AccessControlType]::Allow))
    $rejected=$false
    try {Invoke-Expression $migration.Extent.Text}catch {if($_.Exception.Message-notmatch'untrusted writer'){throw};$rejected=$true}
    if(-not $rejected){throw 'Vault migration adopted a foreign writer.'}
} finally {[IO.File]::Delete($fixture)}
Write-Host 'Runtime owner rights policy fixtures passed.'
