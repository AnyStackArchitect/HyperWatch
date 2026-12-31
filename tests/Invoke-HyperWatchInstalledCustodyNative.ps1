# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$PackageRoot,[Parameter(Mandatory)][string]$EvidenceRoot,
    [Parameter(Mandatory)][string]$ExpectedCommit,[Parameter(Mandatory)][string]$ExpectedTree)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if($identity.User.Value -cne 'S-1-5-18' -or [Diagnostics.Process]::GetCurrentProcess().SessionId -ne 0){throw 'Actual System/session-zero fixture required'}
$package=[IO.Path]::GetFullPath($PackageRoot)
$evidence=[IO.Path]::GetFullPath($EvidenceRoot)
$allowed=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatchQualification'
if(-not $package.StartsWith($allowed+'\',[StringComparison]::OrdinalIgnoreCase) -or -not $evidence.StartsWith($allowed+'\',[StringComparison]::OrdinalIgnoreCase) -or (Test-Path -LiteralPath $evidence)){throw 'Use owned protected qualification paths and a fresh evidence directory'}
Import-Module (Join-Path $package 'scripts/HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Initialize-HyperWatchStateDirectory $evidence
$manifestPath=Join-Path $package 'PACKAGE-MANIFEST.json'
$manifestBytes=[IO.File]::ReadAllBytes($manifestPath)
$manifest=[Text.Encoding]::UTF8.GetString($manifestBytes).TrimStart([char]0xfeff)|ConvertFrom-Json
if($manifest.sourceCommit -cne $ExpectedCommit -or $manifest.gatewayOwner.sourceTree -cne $ExpectedTree -or $manifest.gatewayOwner.nativeQualified -ne $false){throw 'Candidate source or qualification state mismatch'}
$configRoot=Join-Path $package 'config';if(-not(Test-Path -LiteralPath $configRoot)){Initialize-HyperWatchStateDirectory $configRoot}
$config=Join-Path $configRoot 'hyperwatch.env.ps1'
if(Test-Path -LiteralPath $config){throw 'Fresh package configuration fixture required; never overwrite installed state'}
$services=@(Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore' OR Name='HyperWatchCollector' OR Name='HyperWatchHostHelper'" -ErrorAction Stop)
if(@($services | Where-Object {[string]$_.PathName -like ('*'+$package+'*')}).Count){throw 'Never change an installed service package for this fixture'}
# Establish an actual protected baseline on this fresh copied fixture. These
# are real owned ACL operations, not a simulated native acceptance result.
$pending=[Collections.Generic.Stack[string]]::new();$pending.Push($package)
while($pending.Count){
    $item=Get-Item -LiteralPath $pending.Pop() -Force -ErrorAction Stop
    if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Fresh fixture unexpectedly contains a reparse point'}
    Protect-HyperWatchStateObject -Path $item.FullName
    if($item.PSIsContainer){foreach($entry in @(Get-ChildItem -LiteralPath $item.FullName -Force -ErrorAction Stop)){$pending.Push($entry.FullName)}}
}
[IO.File]::WriteAllText($config,"`$env:PORT='8787'`n`$env:HYPERWATCH_PUBLIC_ORIGIN='https://custody.fixture.invalid'`n",[Text.UTF8Encoding]::new($false))
$originalConfig=[IO.File]::ReadAllBytes($config)
Import-Module (Join-Path $package 'scripts/HyperWatch.GatewayHost.psm1') -ErrorAction Stop
$script:checks=0
function Check([bool]$value){if(-not $value){throw "Installed custody native check failed: $script:checks"};$script:checks++}
function Denied([scriptblock]$work){$failed=$false;try{$null=& $work}catch{$failed=$true};Check $failed}
$payload=[pscustomobject]@{sourceCommit=$ExpectedCommit;sourceTree=$ExpectedTree;manifestSha256=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()}
function Read-ActualView {Get-HyperWatchGatewayInstalledPackageView -Payload $payload -Deadline ([DateTimeOffset]::UtcNow.AddSeconds(5).ToString('yyyy-MM-ddTHH:mm:ss.fffZ'))}
$baseline=Read-ActualView
Check ($baseline.windowsPathCustodyVerified -eq $true -and $baseline.nativeQualified -eq $false -and $baseline.publisherAuthenticated -eq $false)
Check ($baseline.approvedOrigin -ceq 'https://custody.fixture.invalid' -and $baseline.sourceCommit -ceq $ExpectedCommit -and $baseline.sourceTree -ceq $ExpectedTree)
Check ($baseline.filesChecked -ge 200)
Check ($baseline.gatewayMode -ceq 'CoreOnly' -and $null -eq $baseline.bundleManifestSha256 -and $null -eq $baseline.startupOperation)
# Exercise the real read-only holder directly in this owned package fixture.
# Reflection does not create a Core lifetime claim or runtime authority.
$custodyType=('HyperWatch.GatewayOwner.GatewayInstalledPackageInspection' -as [type]).Assembly.GetType('HyperWatch.GatewayOwner.GatewayInstalledPackageCustody',$true)
$custody=[Activator]::CreateInstance($custodyType,$true)
$flags=[Reflection.BindingFlags]'Instance,NonPublic'
$open=$custodyType.GetMethod('Open',$flags)
try{
    $null=$open.Invoke($custody,@([Action]{}))
    Denied {$stream=[IO.File]::Open($config,[IO.FileMode]::Open,[IO.FileAccess]::Write,[IO.FileShare]::Read);$stream.Dispose()}
    Denied {$null=$open.Invoke($custody,@([Action]{}))}
    Denied {$null=$custodyType.GetMethod('AssertSelection',$flags).Invoke($custody,@('install',('a'*64)))}
}finally{$custody.Dispose()}
[IO.File]::WriteAllBytes($config,$originalConfig);Check $true
Denied {$null=$open.Invoke($custody,@([Action]{}))}
[IO.File]::WriteAllBytes($manifestPath,([Text.Encoding]::UTF8.GetBytes('{}')))
try{Denied {Read-ActualView}}finally{[IO.File]::WriteAllBytes($manifestPath,$manifestBytes)}
[IO.File]::WriteAllText($config,"`$env:HYPERWATCH_PUBLIC_ORIGIN='https://a.invalid'`n`$env:hyperwatch_public_origin='https://b.invalid'`n",[Text.UTF8Encoding]::new($false))
try{Denied {Read-ActualView}}finally{[IO.File]::WriteAllBytes($config,$originalConfig)}
$originalAcl=Get-Acl -LiteralPath $config
$weak=Get-Acl -LiteralPath $config
$weak.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),[Security.AccessControl.FileSystemRights]::Write,[Security.AccessControl.AccessControlType]::Allow))
try{Set-Acl -LiteralPath $config -AclObject $weak;Denied {Read-ActualView}}finally{Set-Acl -LiteralPath $config -AclObject $originalAcl}
$alias=Join-Path $configRoot 'owned-hardlink-alias.txt'
try{
    $null=New-Item -ItemType HardLink -Path $alias -Target $config -ErrorAction Stop
    Denied {Read-ActualView}
}finally{if(Test-Path -LiteralPath $alias){Remove-Item -LiteralPath $alias -Force -ErrorAction Stop}}
$outside=Join-Path $evidence 'owned-outside';Initialize-HyperWatchStateDirectory $outside
$link=Join-Path $package 'owned-junction-fixture'
try{
    $null=New-Item -ItemType Junction -Path $link -Target $outside -ErrorAction Stop
    Denied {Read-ActualView}
}finally{
    if(Test-Path -LiteralPath $link){
        if((Get-Item -LiteralPath $link -Force).Attributes -band [IO.FileAttributes]::ReparsePoint){[IO.Directory]::Delete($link)}else{throw 'Fixture junction changed; preserve it for recovery'}
    }
}
$again=Read-ActualView
Check ($again.manifestSha256 -ceq $baseline.manifestSha256 -and $again.approvedOrigin -ceq $baseline.approvedOrigin -and $again.filesChecked -eq $baseline.filesChecked)
[ordered]@{verdict='PASS_NATIVE_PACKAGE_CUSTODY_FIXTURES';sourceCommit=$ExpectedCommit;sourceTree=$ExpectedTree;
    checks=$script:checks;filesChecked=$baseline.filesChecked;actualWindowsFilesystem=$true;authenticatedCoreIpcExecuted=$false;
    nativeGatewayInstalled=$false;nativeQualified=$false;publisherAuthenticated=$false;servicesChanged=$false;accountsChanged=$false;
    identitySid=$identity.User.Value;processId=$PID;sessionId=[Diagnostics.Process]::GetCurrentProcess().SessionId;packageRoot=$package;evidenceRoot=$evidence} |
    ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $evidence 'RESULT.json') -Encoding UTF8
Get-Content -LiteralPath (Join-Path $evidence 'RESULT.json') -Raw
