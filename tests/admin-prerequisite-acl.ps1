# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\Prepare-HyperWatchPrerequisites.ps1'),[ref]$tokens,[ref]$errors)
if($errors){throw 'Production prerequisite helper parse failed'}
$node=$ast.Find({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq'Assert-AdministratorDirectoryAcl'},$true)
if(-not$node){throw 'Production ACL guard missing'}
. ([scriptblock]::Create($node.Extent.Text))
# Use real Windows ACL objects in memory. No elevation, filesystem ACL mutation,
# download, or vendor installer is needed to exercise the production decision.
$count=0
foreach($rights in @('0x00000040','0x40000000','0x10000000','0x00000002','0x00010000','0x00040000','0x00080000')){
 $acl=New-Object Security.AccessControl.DirectorySecurity
 $acl.SetSecurityDescriptorSddlForm(('O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;'+$rights+';;;BU)'))
 $failure=$null;try{Assert-AdministratorDirectoryAcl $acl}catch{$failure=$_.Exception.Message}
 if($failure-cne'ADMINISTRATOR_DIRECTORY_WRITE_ACCESS_REQUIRED'){throw ('Unsafe untrusted right accepted: '+$rights+'; result='+$failure)}
 $count++
}
foreach($owner in @('BA','SY')){
 $acl=New-Object Security.AccessControl.DirectorySecurity
 $acl.SetSecurityDescriptorSddlForm(('O:'+ $owner +'G:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)'))
 Assert-AdministratorDirectoryAcl $acl;$count++
}
$acl=New-Object Security.AccessControl.DirectorySecurity
$acl.SetSecurityDescriptorSddlForm('O:BUG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)')
$failure=$null;try{Assert-AdministratorDirectoryAcl $acl}catch{$failure=$_.Exception.Message}
if($failure-cne'ADMINISTRATOR_DIRECTORY_OWNER_REQUIRED'){throw 'Untrusted owner accepted'}
$count++
Write-Output ('Administrator staging ACL controls passed: '+$count)
