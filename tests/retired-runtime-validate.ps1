# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([switch]$SidOnly)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $repo 'scripts/HyperWatch.ProtectedState.psm1') -Force
Import-Module (Join-Path $repo 'scripts/HyperWatch.RetiredRuntime.psm1') -Force
if($SidOnly){
    if((Get-HyperWatchFixedServiceSid HyperWatchCollector) -ne 'S-1-5-80-2307609256-786966659-1938656000-3986982512-2966084354'){throw 'Collector service SID derivation mismatch'}
    if((Get-HyperWatchFixedServiceSid HyperWatchCore) -ne 'S-1-5-80-2023872152-2120242268-3652982228-2953990505-3858793283'){throw 'Core service SID derivation mismatch'}
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'scripts/HyperWatch.RetiredRuntime.psm1'),[ref]$tokens,[ref]$errors)
    $definition=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-HyperWatchRetiredRuntime'},$true)
    & {
        param($Definition)
        . ([scriptblock]::Create($Definition.Extent.Text))
        function Assert-HyperWatchStateObject {param($Path)}
        function Get-FileHash {param($LiteralPath)return @{Hash='fixture'}}
        function Test-Path {param($LiteralPath,$ErrorAction)return $false}
        function Get-CimInstance {param($ClassName,$Filter,$ErrorAction)throw 'fixture service inventory unavailable'}
        $blocked=$false
        try{Assert-HyperWatchRetiredRuntime @{StatePath='C:\fixture.json';StateSha256='fixture';InstallPath='C:\absent'}}catch{if($_.Exception.Message -eq 'fixture service inventory unavailable'){$blocked=$true}else{throw}}
        if(-not $blocked){throw 'Unknown service enumeration was treated as absent runtime'}
    } $definition
    @{state='PASS_FIXED_NATIVE_SERVICE_SIDS';cases=2}|ConvertTo-Json -Compress
    exit 0
}
foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw 'Retired-runtime fixture host is occupied.'}}
$vault=Join-Path $env:ProgramData 'HyperWatch-CollectorVault'
if(Test-Path -LiteralPath $vault){throw 'Retired-runtime fixture refuses an existing vault.'}
$work=Join-Path $env:ProgramData ('HyperWatchRetiredRuntime.'+[guid]::NewGuid().ToString('N'))
$data=Join-Path $work 'data';$install=Join-Path $work 'absent-app';$setup=Join-Path $work 'setup';$statePath=Join-Path $setup 'setup-state.json'
$removed=$false;$created=$false;$cases=0
function Reject([scriptblock]$Action,[string]$Label){
    $rejected=$false
    try{& $Action}catch{$rejected=$true}
    if(-not $rejected){throw ('Retired cleanup accepted unsafe case: '+$Label)}
    $script:cases++
}
try{
    Initialize-HyperWatchStateDirectory $work
    Initialize-HyperWatchStateDirectory $data
    Initialize-HyperWatchStateDirectory $setup
    $core=Get-HyperWatchFixedServiceSid HyperWatchCore
    $collector=Get-HyperWatchFixedServiceSid HyperWatchCollector
    if($collector -ne 'S-1-5-80-2307609256-786966659-1938656000-3986982512-2966084354'){throw 'Fixed native Collector SID derivation changed'}
    # The SCM entry is deliberately absent. Apply its fixed SID directly rather
    # than asking icacls to resolve the retired service's account name.
    $dataAcl=Get-Acl -LiteralPath $data
    $dataAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]$core,[Security.AccessControl.FileSystemRights]::Modify,[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
    Set-Acl -LiteralPath $data -AclObject $dataAcl
    [IO.File]::WriteAllText((Join-Path $data '.runtime-lease'),'')
    [IO.File]::WriteAllText((Join-Path $data 'hyperwatch.db'),'disposable retained data')
    $state=@{packageVersion='1.3.9';installPath=$install;dataPath=$data;iis=$null;collectorVault=@{vaultPath=$vault;collectorServiceSid=$collector}}
    Write-HyperWatchStateJson $statePath $state
    $created=$true
    Initialize-HyperWatchStateDirectory $vault @($collector)
    Initialize-HyperWatchStateDirectory (Join-Path $vault 'secrets') @($collector)
    [IO.File]::WriteAllBytes((Join-Path $vault 'vault.key'),(New-Object byte[] 32))
    Protect-HyperWatchStateObject (Join-Path $vault 'vault.key') @($collector)
    $state.collectorVault.collectorServiceSid=$core;Write-HyperWatchStateJson $statePath $state
    Reject {Enter-HyperWatchRetiredRuntime $statePath} 'wrong Collector SID'
    $state.collectorVault.collectorServiceSid=$collector;Write-HyperWatchStateJson $statePath $state
    New-Item -ItemType Directory -Path $install|Out-Null
    Reject {Enter-HyperWatchRetiredRuntime $statePath} 'existing application root'
    Remove-Item -LiteralPath $install -Force
    $gate=[IO.File]::Open((Join-Path $data '.runtime-lease'),[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    try{Reject {Enter-HyperWatchRetiredRuntime $statePath} 'busy data gate'}finally{$gate.Dispose()}
    $oldAcl=Get-Acl -LiteralPath $data
    $ownerRead=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-3-4',[Security.AccessControl.FileSystemRights]::ReadPermissions,[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
    $acl=Get-Acl -LiteralPath $data;$acl.AddAccessRule($ownerRead);Set-Acl -LiteralPath $data -AclObject $acl
    $lease=Enter-HyperWatchRetiredRuntime $statePath
    try{$cases++}finally{$lease.Gate.Dispose()}
    $acl=Get-Acl -LiteralPath $data
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-3-4',[Security.AccessControl.FileSystemRights]::WriteData,[Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow))
    Set-Acl -LiteralPath $data -AclObject $acl
    try{Reject {Enter-HyperWatchRetiredRuntime $statePath} 'owner-rights writer'}finally{Set-Acl -LiteralPath $data -AclObject $oldAcl}
    & icacls.exe $data /grant '*S-1-5-32-545:(OI)(CI)(M)'|Out-Null
    try{Reject {Enter-HyperWatchRetiredRuntime $statePath} 'untrusted Users writer'}finally{Set-Acl -LiteralPath $data -AclObject $oldAcl}
    $link=Join-Path $data 'linked.db'
    New-Item -ItemType HardLink -Path $link -Target (Join-Path $data 'hyperwatch.db')|Out-Null
    try{Reject {Enter-HyperWatchRetiredRuntime $statePath} 'hard-linked data'}finally{Remove-Item -LiteralPath $link -Force}
    $lease=Enter-HyperWatchRetiredRuntime $statePath
    try{Assert-HyperWatchRetiredRuntime $lease;$cases++}finally{$lease.Gate.Dispose()}
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $repo 'scripts/Manage-HyperWatchCollectorVault.ps1') -Mode Remove -RetiredSetupStatePath $statePath
    if($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $vault)){throw 'Supported retired vault removal failed'}
    $removed=$true;$cases++
    if([IO.File]::ReadAllText((Join-Path $data 'hyperwatch.db')) -ne 'disposable retained data'){throw 'Vault removal changed retained data'}
    $cases++
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $repo 'scripts/Uninstall-HyperWatch.ps1') -InstallPath $install -DataPath $data -SetupStateRoot $setup -RemoveData -RecoverRetainedData
    if($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $data) -or (Test-Path -LiteralPath $statePath)){throw 'Supported explicit retained-data uninstall failed'}
    $cases++
    @{state='PASS_NATIVE_RETIRED_RUNTIME';cases=$cases;unrelatedServicesUntouched=$true}|ConvertTo-Json -Compress
}finally{
    if($created -and -not $removed -and (Test-Path -LiteralPath $vault)){throw ('Retained fixture vault was preserved for safe diagnosis; ownership='+$statePath)}
    if(Test-Path -LiteralPath $work){
        $full=[IO.Path]::GetFullPath($work)
        if(-not $full.StartsWith($env:ProgramData+'\HyperWatchRetiredRuntime.',[StringComparison]::OrdinalIgnoreCase)){throw 'Unexpected fixture cleanup path'}
        if(@(Get-ChildItem -LiteralPath $full -Recurse -Force|Where-Object {$_.Attributes -band [IO.FileAttributes]::ReparsePoint}).Count){throw 'Fixture cleanup found redirected content'}
        Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction Stop
    }
}
