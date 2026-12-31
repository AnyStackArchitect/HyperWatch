# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'scripts/HyperWatch.ProtectedState.psm1') -ErrorAction Stop
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'scripts/Install-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Production module does not parse'}
$function=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Grant-HyperWatchGatewayConfigurationImageRead'},$true)
if(-not $function){throw 'Production grant function missing'}
Invoke-Expression $function.Extent.Text
# Real test-owned files and native hard-link checks; explicit ACL fixtures.
# No installed image, production permission or ordinary account is changed.
function Copy-Acl($Value){$copy=[Security.AccessControl.FileSecurity]::new();$copy.SetSecurityDescriptorBinaryForm($Value.GetSecurityDescriptorBinaryForm());return $copy}
function New-FixtureAcl {
    $acl=[Security.AccessControl.FileSecurity]::new();$acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544');$acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){$acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]$sid,'FullControl','Allow'))}
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-80-1-2-3-4-5','ReadAndExecute','Allow'));return $acl
}
function Assert-HyperWatchInstalledExecutionTrust([string]$Path){
    $script:trustCalls++
    if($Path -cne $script:root -or $script:mode -ceq 'source'){throw 'Untrusted executing source'}
    foreach($rule in $script:acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.IdentityReference.Value -eq 'S-1-5-32-545' -and ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Write)){throw 'Untrusted image writer'}
    }
}
function Get-Acl {param($LiteralPath,$ErrorAction) if($LiteralPath -cne $script:image){throw 'Unexpected permission target'};return (Copy-Acl $script:acl)}
function Set-Acl {
    param($LiteralPath,$AclObject,$ErrorAction)
    if($LiteralPath -cne $script:image){throw 'Permission grant escaped fixed image'}
    $script:effects++;$script:acl=Copy-Acl $AclObject
    if($script:mode -ceq 'tamper'){$script:acl.SetAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-545','FullControl','Allow'))}
    if($script:mode -ceq 'held'){
        $blocked=$false;try{[IO.File]::WriteAllText($LiteralPath,'foreign code')}catch [IO.IOException]{$blocked=$true}
        if(-not $blocked){throw 'Original image was not held against writing'}
        $script:writeBlocked=$true
    }
}
$checks=0
foreach($case in @('normal','idempotent','held','source','user-write','deny','tamper','hardlink','directory')){
    $script:root=Join-Path ([IO.Path]::GetTempPath()) ('HyperWatchGatewayImageAcl-'+[guid]::NewGuid().ToString('N'))
    $full=[IO.Path]::GetFullPath($script:root);$temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if(-not $full.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -or -not (Split-Path $full -Leaf).StartsWith('HyperWatchGatewayImageAcl-')){throw 'Unsafe fixture root'}
    $directory=Join-Path $script:root 'runtime/service';[IO.Directory]::CreateDirectory($directory)|Out-Null
    $script:image=Join-Path $directory 'HyperWatch.GatewayConfigurationHelper.exe';[IO.File]::WriteAllText($script:image,'fixed immutable fixture')
    $sibling=Join-Path $directory 'private.env';[IO.File]::WriteAllText($sibling,'private fixture')
    $script:acl=New-FixtureAcl;$script:mode=$case;$script:effects=0;$script:trustCalls=0;$script:writeBlocked=$false
    if($case -ceq 'user-write'){$script:acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-545','Write','Allow'))}
    if($case -ceq 'deny'){$script:acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-1-0','Read','Deny'))}
    if($case -ceq 'hardlink'){New-Item -ItemType HardLink -Path (Join-Path $directory 'alias.exe') -Target $script:image|Out-Null}
    if($case -ceq 'directory'){Remove-Item -LiteralPath $script:image;[IO.Directory]::CreateDirectory($script:image)|Out-Null}
    try{
        $failed=$false;try{Grant-HyperWatchGatewayConfigurationImageRead -InstallPath $script:root;if($case -ceq 'idempotent'){Grant-HyperWatchGatewayConfigurationImageRead -InstallPath $script:root}}catch{$failed=$true}
        $positive=$case -in @('normal','idempotent','held')
        if($failed -eq $positive){throw ('Unexpected access result: '+$case)}
        if(-not $positive -and $case -cne 'tamper' -and $script:effects -ne 0){throw 'Rejected source changed permissions'}
        if($positive -and ($script:trustCalls -lt 2 -or $script:effects -lt 1)){throw 'Missing before/after native source checks'}
        if($case -ceq 'held' -and -not $script:writeBlocked){throw 'No held-image write rejection'}
        if($case -cne 'directory' -and [IO.File]::ReadAllText($script:image) -cne 'fixed immutable fixture'){throw 'Image bytes changed'}
        if([IO.File]::ReadAllText($sibling) -cne 'private fixture'){throw 'Sibling data changed'}
        $checks++
    }finally{if([IO.Path]::GetFullPath($script:root) -cne $full -or -not $full.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe fixture cleanup'};Remove-Item -LiteralPath $full -Recurse -Force}
}
'GATEWAY_CONFIGURATION_IMAGE_ACCESS_PASS '+$checks
