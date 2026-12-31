# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$source=Get-Content -LiteralPath (Join-Path $PSScriptRoot '..\services\HyperWatch.ServiceHost.cs') -Raw
Add-Type -TypeDefinition $source -ReferencedAssemblies @('System.dll','System.Core.dll','System.ServiceProcess.dll') -ErrorAction Stop
function Expect-Rejection([string]$Sid,[bool]$Administrator,[string[]]$Privileges){
    try{[HyperWatch.ServiceHost.CollectorTokenPolicy]::ValidateFacts($Sid,$Administrator,$Privileges);throw 'Unsafe token accepted'}
    catch{if($_.Exception.Message -notmatch 'Collector identity'){throw}}
}
Expect-Rejection 'S-1-5-21-1-2-3-1001' $true @()
Expect-Rejection 'S-1-5-18' $false @()
foreach($privilege in @('SeBackupPrivilege','SeRestorePrivilege','SeTakeOwnershipPrivilege','SeDebugPrivilege','SeTcbPrivilege','SeLoadDriverPrivilege','SeAssignPrimaryTokenPrivilege','SeCreateTokenPrivilege','SeTrustedCredManAccessPrivilege')){
    Expect-Rejection 'S-1-5-21-1-2-3-1001' $false @($privilege)
}
[HyperWatch.ServiceHost.CollectorTokenPolicy]::ValidateFacts('S-1-5-19',$false,@('SeAssignPrimaryTokenPrivilege','SeImpersonatePrivilege','SeChangeNotifyPrivilege'))
Expect-Rejection 'S-1-5-19' $false @('SeBackupPrivilege')
[HyperWatch.ServiceHost.CollectorTokenPolicy]::ValidateFacts('S-1-5-21-1-2-3-1001',$false,@('SeImpersonatePrivilege','SeChangeNotifyPrivilege'))
# Inspect the actual current token: an elevated test runner must be refused;
# an ordinary limited runner must pass unless it carries another banned right.
$admin=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if($admin){try{[HyperWatch.ServiceHost.CollectorTokenPolicy]::AssertCurrent();throw 'Elevated native token accepted'}catch{if($_.Exception.Message -notmatch 'Collector identity'){throw}}}
else{[HyperWatch.ServiceHost.CollectorTokenPolicy]::AssertCurrent()}
Write-Host 'Collector token policy native and adversarial fixtures passed.'
