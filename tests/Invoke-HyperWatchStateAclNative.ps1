# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$OutputPath)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
if([Security.Principal.WindowsIdentity]::GetCurrent().User.Value-cne'S-1-5-18'-or[Diagnostics.Process]::GetCurrentProcess().SessionId-ne0){throw 'Native state ACL regression requires System session zero'}
$output=[IO.Path]::GetFullPath($OutputPath)
$base=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatchQualification'
if(-not$output.StartsWith($base+'\',[StringComparison]::OrdinalIgnoreCase)-or(Test-Path -LiteralPath $output)){throw 'Fresh private native evidence output required'}
Initialize-HyperWatchStateDirectory $output
function Read-AclFingerprint([string]$Path,[bool]$Directory){
 $a=if($Directory){[IO.Directory]::GetAccessControl($Path,[Security.AccessControl.AccessControlSections]'Owner,Access')}else{[IO.File]::GetAccessControl($Path,[Security.AccessControl.AccessControlSections]'Owner,Access')}
 $sha=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($sha.ComputeHash($a.GetSecurityDescriptorBinaryForm()))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
$rows=@();$stable=$true
foreach($owner in @('S-1-5-18','S-1-5-32-544')){
 $parent=Join-Path $output ('private-parent-'+$rows.Count)
 $security=[Security.AccessControl.DirectorySecurity]::new();$security.SetSecurityDescriptorSddlForm('O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');$security.SetOwner([Security.Principal.SecurityIdentifier]::new($owner));[IO.Directory]::CreateDirectory($parent,$security)|Out-Null
 $child=Join-Path $parent 'native-child';$security=[Security.AccessControl.DirectorySecurity]::new();$security.SetSecurityDescriptorSddlForm('O:SYG:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)');[IO.Directory]::CreateDirectory($child,$security)|Out-Null
 $anchor=Join-Path $child '.anchor.lock';$acl=[Security.AccessControl.FileSecurity]::new();$acl.SetSecurityDescriptorSddlForm('O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)')
 $stream=[IO.FileStream]::new($anchor,[IO.FileMode]::CreateNew,[Security.AccessControl.FileSystemRights]::Write,[IO.FileShare]::None,1,[IO.FileOptions]::None,$acl);$stream.Dispose()
 $before=@((Read-AclFingerprint $child $true),(Read-AclFingerprint $anchor $false))
 Initialize-HyperWatchStateDirectory $parent;Initialize-HyperWatchStateDirectory $parent;Protect-HyperWatchStateObject $parent
 $after=@((Read-AclFingerprint $child $true),(Read-AclFingerprint $anchor $false))
 $ownerAfter=(Get-Acl $parent).GetOwner([Security.Principal.SecurityIdentifier]).Value
 $equal=($before[0]-ceq$after[0]-and$before[1]-ceq$after[1]-and$ownerAfter-ceq$owner)
 $rows+=@(@{owner=$owner;ownerAfter=$ownerAfter;before=$before;after=$after;stable=$equal});$stable=$stable-and$equal
}
@{verdict=$(if($stable){'PASS_NATIVE_STATE_ACL_IDEMPOTENCE_ONLY'}else{'FAIL_DESCENDANT_ACL_FINGERPRINT_DRIFT'});cases=$rows;scope='Disposable NTFS sandbox; no gateway admission, runtime or guest qualification';existingNativeStateModified=$false}|ConvertTo-Json -Depth 6|Set-Content (Join-Path $output 'RESULT.json') -Encoding utf8
if(-not$stable){throw 'Redundant state hardening changed protected descendant fingerprints'}