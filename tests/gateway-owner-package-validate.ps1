# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory=$true)][string]$PackagePath)
$ErrorActionPreference='Stop'
$verifier=Join-Path $PSScriptRoot '..\scripts\Test-HyperWatchPackage.ps1'
$source=(Resolve-Path -LiteralPath $PackagePath).Path
if(-not(Test-Path -LiteralPath $source -PathType Container)){throw 'Provide the built package directory.'}
$baseline=& $verifier -PackagePath $source -ExpectedVersion '1.3.9' | ConvertFrom-Json
$work=Join-Path ([IO.Path]::GetTempPath()) ('HyperWatchOwnerPackage.'+[guid]::NewGuid().ToString('N'))
$fixture=Join-Path $work 'package'
$checks=0
try{
    New-Item -ItemType Directory -Path $fixture -Force | Out-Null
    Get-ChildItem -LiteralPath $source -Force | Copy-Item -Destination $fixture -Recurse -Force
    $manifestPath=Join-Path $fixture 'PACKAGE-MANIFEST.json'
    $ownerPath=Join-Path $fixture 'runtime\service\HyperWatch.GatewayOwner.dll'
    $manifestBytes=[IO.File]::ReadAllBytes($manifestPath)
    $ownerBytes=[IO.File]::ReadAllBytes($ownerPath)
    function Assert-Rejected([string]$Message,[string]$Tree=''){
        try{
            $validation=@{PackagePath=$fixture;ExpectedVersion='1.3.9';ExpectedSourceCommit=$baseline.sourceCommit}
            if($Tree){$validation.ExpectedSourceTree=$Tree}
            & $verifier @validation | Out-Null
            throw 'NEGATIVE_FIXTURE_UNEXPECTEDLY_ACCEPTED'
        }catch{
            if($_.Exception.Message -notlike $Message){throw}
            $script:checks++
        }
    }
    function Save-Manifest($Value){
        [IO.File]::WriteAllText($manifestPath,($Value | ConvertTo-Json -Depth 12),(New-Object Text.UTF8Encoding $false))
    }
    foreach($change in @(
        {param($m) $m.gatewayOwner.nativeQualified=$true},
        {param($m) $m.gatewayOwner.nativeQualified='False'},
        {param($m) $m.gatewayOwner.PSObject.Properties.Remove('nativeQualified')},
        {param($m) $m.gatewayOwner.hostHelperIntegrated=$true},
        {param($m) $m.gatewayOwner.hostHelperIntegrated=0},
        {param($m) $m.gatewayOwner.PSObject.Properties.Remove('hostHelperIntegrated')},
        {param($m) $m.gatewayOwner.sha256='malformed'},
        {param($m) $m.gatewayOwner.prebuilt='false'},
        {param($m) $m.gatewayOwner.prebuilt=$false},
        {param($m) $m.gatewayOwner.architecture='arm64'},
        {param($m) $m.gatewayOwner.version='1.3.5.0'},
        {param($m) $m.gatewayOwner.path='runtime/service/foreign.dll'}
    )){
        try{
            $manifest=[IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json
            & $change $manifest
            Save-Manifest $manifest
            Assert-Rejected 'Gateway owner admission library provenance or qualification status is inconsistent.'
        }finally{[IO.File]::WriteAllBytes($manifestPath,$manifestBytes)}
    }
    try{
        Remove-Item -LiteralPath $ownerPath
        Assert-Rejected 'Manifest payload is missing: runtime/service/HyperWatch.GatewayOwner.dll'
    }finally{[IO.File]::WriteAllBytes($ownerPath,$ownerBytes)}
    try{
        # A valid file digest must not excuse a non-x64 COFF identity.
        $changed=[byte[]]$ownerBytes.Clone()
        $pe=[BitConverter]::ToInt32($changed,60)
        [Array]::Copy([BitConverter]::GetBytes([uint16]0xaa64),0,$changed,$pe+4,2)
        [IO.File]::WriteAllBytes($ownerPath,$changed)
        $manifest=[IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json
        $entry=@($manifest.files | Where-Object {$_.path -eq 'runtime/service/HyperWatch.GatewayOwner.dll'})[0]
        $entry.sha256=(Get-FileHash -LiteralPath $ownerPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $manifest.gatewayOwner.sha256=$entry.sha256
        Save-Manifest $manifest
        Assert-Rejected 'Gateway owner admission library is not an x64 PE DLL.'
    }finally{
        [IO.File]::WriteAllBytes($manifestPath,$manifestBytes)
        [IO.File]::WriteAllBytes($ownerPath,$ownerBytes)
    }
    try{
        # Valid, individually hashed PE bytes with the wrong assembly identity.
        $foreign=[IO.File]::ReadAllBytes((Join-Path $fixture 'runtime\service\HyperWatch.ServiceHost.exe'))
        $pe=[BitConverter]::ToInt32($foreign,60)
        $flags=[uint16]([BitConverter]::ToUInt16($foreign,$pe+22) -bor 0x2000)
        [Array]::Copy([BitConverter]::GetBytes($flags),0,$foreign,$pe+22,2)
        [IO.File]::WriteAllBytes($ownerPath,$foreign)
        $manifest=[IO.File]::ReadAllText($manifestPath) | ConvertFrom-Json
        $entry=@($manifest.files | Where-Object {$_.path -eq 'runtime/service/HyperWatch.GatewayOwner.dll'})[0]
        $entry.sha256=(Get-FileHash -LiteralPath $ownerPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $entry.bytes=(Get-Item -LiteralPath $ownerPath).Length
        $manifest.gatewayOwner.sha256=$entry.sha256
        Save-Manifest $manifest
        Assert-Rejected 'Gateway owner admission library provenance or qualification status is inconsistent.'
    }finally{
        [IO.File]::WriteAllBytes($manifestPath,$manifestBytes)
        [IO.File]::WriteAllBytes($ownerPath,$ownerBytes)
    }
    foreach($property in @('sourceCommit','sourceTree','supervisorSha256')){
        try{
            $manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json
            $manifest.gatewayOwner.$property='invalid'
            Save-Manifest $manifest
            Assert-Rejected 'Gateway owner admission library provenance or qualification status is inconsistent.'
        }finally{[IO.File]::WriteAllBytes($manifestPath,$manifestBytes)}
    }
    Assert-Rejected 'Gateway owner admission library provenance or qualification status is inconsistent.' ('f'*40)
    $supervisorPath=Join-Path $fixture 'src\gateway-linux-supervisor.py'
    $supervisorBytes=[IO.File]::ReadAllBytes($supervisorPath)
    foreach($mode in @('missing-pin','empty-pin','missing-payload','missing-both-pin','empty-both-pin')){
        try{
            $manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json
            if($mode -like 'missing-*pin'){$manifest.gatewayOwner.PSObject.Properties.Remove('supervisorSha256')}
            if($mode -like 'empty-*pin'){$manifest.gatewayOwner.supervisorSha256=''}
            $expected='Gateway owner admission library provenance or qualification status is inconsistent.'
            if($mode -eq 'missing-payload' -or $mode -like '*-both-pin'){
                Remove-Item -LiteralPath $supervisorPath
                $expected='Manifest payload is missing: src/gateway-linux-supervisor.py'
            }
            if($mode -like '*-both-pin'){
                $manifest.files=@($manifest.files|Where-Object {$_.path -ne 'src/gateway-linux-supervisor.py'})
                $expected='Required deployment payload is missing: src/gateway-linux-supervisor.py'
            }
            Save-Manifest $manifest
            Assert-Rejected $expected
        }finally{
            [IO.File]::WriteAllBytes($manifestPath,$manifestBytes)
            [IO.File]::WriteAllBytes($supervisorPath,$supervisorBytes)
        }
    }
    $configurationPath=Join-Path $fixture 'runtime\service\HyperWatch.GatewayConfigurationHelper.exe'
    $configurationBytes=[IO.File]::ReadAllBytes($configurationPath)
    foreach($change in @(
        {param($m) $m.PSObject.Properties.Remove('gatewayConfigurationHelper')},
        {param($m) $m.gatewayConfigurationHelper.nativeQualified=$true},
        {param($m) $m.gatewayConfigurationHelper.requiresAdministrator=$true},
        {param($m) $m.gatewayConfigurationHelper.requiresAdministrator='false'},
        {param($m) $m.gatewayConfigurationHelper.PSObject.Properties.Remove('requiresAdministrator')},
        {param($m) $m.gatewayConfigurationHelper.nativeQualified='False'},
        {param($m) $m.gatewayConfigurationHelper.PSObject.Properties.Remove('nativeQualified')},
        {param($m) $m.gatewayConfigurationHelper.parentIntegrated=$true},
        {param($m) $m.gatewayConfigurationHelper.parentIntegrated=0},
        {param($m) $m.gatewayConfigurationHelper.PSObject.Properties.Remove('parentIntegrated')},
        {param($m) $m.gatewayConfigurationHelper.prebuilt=$false},
        {param($m) $m.gatewayConfigurationHelper.prebuilt='true'},
        {param($m) $m.gatewayConfigurationHelper.path='runtime/service/other.exe'},
        {param($m) $m.gatewayConfigurationHelper.architecture='arm64'},
        {param($m) $m.gatewayConfigurationHelper.version='1.3.5.0'},
        {param($m) $m.gatewayConfigurationHelper.sha256='malformed'},
        {param($m) $m.gatewayConfigurationHelper.sourceCommit='f'*40},
        {param($m) $m.gatewayConfigurationHelper.sourceTree='f'*40},
        {param($m) $m.gatewayConfigurationHelper.supervisorSha256='f'*64}
    )){
        try{$manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json;& $change $manifest;Save-Manifest $manifest;Assert-Rejected 'Gateway configuration helper provenance or qualification status is inconsistent.'}
        finally{[IO.File]::WriteAllBytes($manifestPath,$manifestBytes)}
    }
    try{Remove-Item -LiteralPath $configurationPath;Assert-Rejected 'Manifest payload is missing: runtime/service/HyperWatch.GatewayConfigurationHelper.exe'}
    finally{[IO.File]::WriteAllBytes($configurationPath,$configurationBytes)}
    foreach($pair in @(@('asInvoker','something'),@('version="1.3.9.0" name="HyperWatch.GatewayConfigurationHelper"','version="1.3.5.0" name="HyperWatch.GatewayConfigurationHelper"'))){
        try{
            $changed=[byte[]]$configurationBytes.Clone();$find=[Text.Encoding]::UTF8.GetBytes($pair[0]);$replace=[Text.Encoding]::UTF8.GetBytes($pair[1]);$position=-1
            for($i=0;$i -le $changed.Length-$find.Length;$i++){$match=$true;for($j=0;$j -lt $find.Length;$j++){if($changed[$i+$j] -ne $find[$j]){$match=$false;break}};if($match){if($position -ne -1){throw 'Ambiguous manifest mutation fixture'};$position=$i}}
            if($position -lt 0 -or $find.Length -ne $replace.Length){throw 'Manifest mutation fixture was not found'}
            [Array]::Copy($replace,0,$changed,$position,$replace.Length);[IO.File]::WriteAllBytes($configurationPath,$changed)
            $manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json;$entry=@($manifest.files|Where-Object {$_.path -eq 'runtime/service/HyperWatch.GatewayConfigurationHelper.exe'})[0]
            $entry.sha256=(Get-FileHash -LiteralPath $configurationPath -Algorithm SHA256).Hash.ToLowerInvariant();$manifest.gatewayConfigurationHelper.sha256=$entry.sha256;Save-Manifest $manifest
            Assert-Rejected 'Gateway configuration helper embedded execution manifest is inconsistent.'
        }finally{[IO.File]::WriteAllBytes($configurationPath,$configurationBytes);[IO.File]::WriteAllBytes($manifestPath,$manifestBytes)}
    }
    $actualManifest=[HyperWatchReadOnlyManifest]::Read($configurationPath)
    $peText=[Text.Encoding]::ASCII.GetString($configurationBytes);$manifestText=[Text.Encoding]::ASCII.GetString($actualManifest)
    $resourceStart=$peText.IndexOf($manifestText,[StringComparison]::Ordinal)
    if($resourceStart -lt 0 -or $peText.IndexOf($manifestText,$resourceStart+1,[StringComparison]::Ordinal) -ge 0){throw 'Actual manifest resource fixture is ambiguous'}
    $identity='<assemblyIdentity version="1.3.9.0" name="HyperWatch.GatewayConfigurationHelper" processorArchitecture="amd64" type="win32"/>'
    $level='<trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo>'
    $wrong='<trustInfo xmlns="urn:wrong"><security><requestedPrivileges><requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges></security></trustInfo>'
    $root='<assembly manifestVersion="1.0" xmlns="urn:schemas-microsoft-com:asm.v1">'
    foreach($badXml in @(
        ($root+$identity+$wrong+$level.Replace('asInvoker','requireAdministrator')+'</assembly>'),
        ($root+$identity+$wrong+$level+'</assembly>'),
        ($root+$identity+$level.Replace('</requestedPrivileges>','<requestedExecutionLevel level="asInvoker" uiAccess="false"/></requestedPrivileges>')+'</assembly>'),
        ($root+$identity+$identity+$level+'</assembly>'),
        ($root+$identity+'<assemblyIdentity xmlns="urn:wrong" version="1.3.9.0" name="decoy"/>'+$level+'</assembly>'),
        ($root.Replace('urn:schemas-microsoft-com:asm.v1','urn:wrong')+$identity+$level+'</assembly>'),
        ('<!DOCTYPE assembly [<!ENTITY x "unused">]>'+$root+$identity+$level+'</assembly>')
    )){
        try{
            $replacement=[Text.Encoding]::UTF8.GetBytes($badXml)
            if($replacement.Length -gt $actualManifest.Length){throw 'Manifest rejection fixture exceeds actual resource size'}
            $changed=[byte[]]$configurationBytes.Clone()
            for($i=0;$i -lt $actualManifest.Length;$i++){$changed[$resourceStart+$i]=32}
            [Array]::Copy($replacement,0,$changed,$resourceStart,$replacement.Length);[IO.File]::WriteAllBytes($configurationPath,$changed)
            $manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json;$entry=@($manifest.files|Where-Object {$_.path -eq 'runtime/service/HyperWatch.GatewayConfigurationHelper.exe'})[0]
            $entry.sha256=(Get-FileHash -LiteralPath $configurationPath -Algorithm SHA256).Hash.ToLowerInvariant();$manifest.gatewayConfigurationHelper.sha256=$entry.sha256;Save-Manifest $manifest
            Assert-Rejected 'Gateway configuration helper embedded execution manifest is inconsistent.'
        }finally{[IO.File]::WriteAllBytes($configurationPath,$configurationBytes);[IO.File]::WriteAllBytes($manifestPath,$manifestBytes)}
    }
    foreach($corruption in @('arm64','dll')){
        try{
            $changed=[byte[]]$configurationBytes.Clone();$pe=[BitConverter]::ToInt32($changed,60)
            if($corruption -eq 'arm64'){[Array]::Copy([BitConverter]::GetBytes([uint16]0xaa64),0,$changed,$pe+4,2)}
            else{$characteristics=[BitConverter]::ToUInt16($changed,$pe+22);[Array]::Copy([BitConverter]::GetBytes([uint16]($characteristics -bor 0x2000)),0,$changed,$pe+22,2)}
            [IO.File]::WriteAllBytes($configurationPath,$changed);$manifest=[IO.File]::ReadAllText($manifestPath)|ConvertFrom-Json
            $entry=@($manifest.files|Where-Object {$_.path -eq 'runtime/service/HyperWatch.GatewayConfigurationHelper.exe'})[0]
            $entry.sha256=(Get-FileHash -LiteralPath $configurationPath -Algorithm SHA256).Hash.ToLowerInvariant();$manifest.gatewayConfigurationHelper.sha256=$entry.sha256;Save-Manifest $manifest
            Assert-Rejected 'Gateway configuration helper is not an x64 PE executable.'
        }finally{[IO.File]::WriteAllBytes($configurationPath,$configurationBytes);[IO.File]::WriteAllBytes($manifestPath,$manifestBytes)}
    }
    & $verifier -PackagePath $fixture -ExpectedVersion '1.3.9' -ExpectedSourceCommit $baseline.sourceCommit | Out-Null
    [pscustomobject]@{verdict='PASS_OFFLINE_OWNER_PACKAGE';sourceCommit=$baseline.sourceCommit;negativeCases=$checks;nativeQualified=$false} | ConvertTo-Json -Compress
}finally{
    # Delete only the unique, test-owned temporary directory above.
    $expected=[IO.Path]::GetFullPath($work)
    $parent=[IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')+'\'
    if(-not $expected.StartsWith($parent,[StringComparison]::OrdinalIgnoreCase) -or (Split-Path $expected -Leaf) -notmatch '^HyperWatchOwnerPackage\.[0-9a-f]{32}$'){throw 'Unsafe test cleanup path.'}
    if(Test-Path -LiteralPath $expected){
        if(((Get-Item -LiteralPath $expected -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Redirected test cleanup path.'}
        Remove-Item -LiteralPath $expected -Recurse -Force
    }
}
