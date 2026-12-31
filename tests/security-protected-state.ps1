# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$modulePath=Join-Path $PSScriptRoot '..\scripts\HyperWatch.ProtectedState.psm1'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($modulePath,[ref]$tokens,[ref]$errors)
foreach($name in @('Initialize-HyperWatchStateFileLinks','Assert-HyperWatchStateAncestor','Assert-HyperWatchStatePath','Assert-HyperWatchStateObject','New-HyperWatchStateSecurity','Initialize-HyperWatchStateDirectory','Write-HyperWatchStateJson')){
    $function=$ast.Find({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name},$true)
    if(-not $function){throw "Missing production function: $name"}
    Invoke-Expression $function.Extent.Text
}
# Exercise production guards against real files, with ACL fixtures so the test
# does not change machine permissions or require elevation.
$script:FixtureAcl=[Security.AccessControl.DirectorySecurity]::new()
$script:FixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
$script:FixtureAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-544','FullControl','Allow'))
$script:BadAncestor=''
$script:BadRootOwner=''
function Get-Acl {
    param([string]$LiteralPath,$ErrorAction)
    if($script:BadRootOwner -and $LiteralPath -eq $script:BadRootOwner){
        $bad=[Security.AccessControl.DirectorySecurity]::new()
        $bad.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-545')
        return $bad
    }
    if($script:BadAncestor -and $LiteralPath -eq $script:BadAncestor){
        $bad=[Security.AccessControl.DirectorySecurity]::new()
        $bad.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
        $bad.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-545','DeleteSubdirectoriesAndFiles','Allow'))
        return $bad
    }
    return $script:FixtureAcl
}
$script:ProtectedCalls=0
function Protect-HyperWatchStateObject { param($Path,$Readers) $script:ProtectedCalls++ }
function Expect-Rejection([scriptblock]$Action,[string]$Pattern){
    $caught=$null;try{& $Action}catch{$caught=$_.Exception.Message}
    if(-not $caught -or $caught -notmatch $Pattern){throw "Expected $Pattern rejection, got: $caught"}
}
$root=Join-Path ([IO.Path]::GetTempPath()) ('hw-protected-state-'+[guid]::NewGuid().ToString('N'))
try{
    [void](New-Item -ItemType Directory -Path $root)
    $script:BadRootOwner=$root
    Expect-Rejection {Initialize-HyperWatchStateDirectory $root} 'untrusted owner'
    if($script:ProtectedCalls -ne 0 -or @(Get-ChildItem -LiteralPath $root).Count){throw 'An empty foreign-owned backup root was adopted.'}
    $script:BadRootOwner=''
    $file=Join-Path $root 'ledger.json';[IO.File]::WriteAllText($file,'{"owned":["external.invalid"]}')
    Assert-HyperWatchStateObject $file
    $script:BadAncestor=$root
    Expect-Rejection {Assert-HyperWatchStateObject $file} 'ancestor.*replacement'
    $script:BadAncestor=''
    $script:FixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-545')
    Expect-Rejection {Initialize-HyperWatchStateDirectory $root} 'untrusted owner'
    if($script:ProtectedCalls -ne 0){throw 'Untrusted state was adopted before provenance rejection.'}
    $script:FixtureAcl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-545','Modify','Allow')
    $script:FixtureAcl.AddAccessRule($rule)
    Expect-Rejection {Assert-HyperWatchStateObject $file @('S-1-5-32-545')} 'untrusted principal'
    $script:FixtureAcl.RemoveAccessRuleSpecific($rule)
    $link=Join-Path $root 'alias.json';[void](New-Item -ItemType HardLink -Path $link -Target $file)
    Expect-Rejection {Assert-HyperWatchStateObject $file} 'single-link'
    Remove-Item -LiteralPath $link
    $junction=Join-Path $root 'redirect';[void](New-Item -ItemType Junction -Path $junction -Target $root)
    Expect-Rejection {Assert-HyperWatchStatePath (Join-Path $junction 'ledger.json')} 'reparse point'
    [IO.Directory]::Delete($junction,$false)
    if([IO.File]::ReadAllText($file) -ne '{"owned":["external.invalid"]}'){throw 'Rejected ledger contents were mutated.'}
    Write-HyperWatchStateJson $file @{version=2;owned=@('external.invalid')}
    $saved=[IO.File]::ReadAllText($file)
    $locked=[IO.File]::Open($file,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    try{Expect-Rejection {Write-HyperWatchStateJson $file @{version=3;owned=@()}} 'being used|access|Replace'}finally{$locked.Dispose()}
    if([IO.File]::ReadAllText($file) -ne $saved){throw 'Failed atomic replacement destroyed the prior ledger.'}
    if(@(Get-ChildItem -LiteralPath $root -Filter '*.tmp').Count){throw 'Failed replacement leaked temporary state.'}
    Write-Host 'Protected state provenance fixtures passed.'
}finally{
    $expected=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\hw-protected-state-'
    if(-not [IO.Path]::GetFullPath($root).StartsWith($expected,[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe fixture cleanup path.'}
    $redirect=Join-Path $root 'redirect';if(Test-Path -LiteralPath $redirect){[IO.Directory]::Delete($redirect,$false)}
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
