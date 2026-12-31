# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$scriptPath=Join-Path (Split-Path $PSScriptRoot -Parent) 'scripts\Manage-HyperWatchCollectionIdentity.ps1'
$tokens=$null
$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Collection identity helper could not be parsed.'}

foreach($name in @('Read-HyperWatchAclOwnership','Read-HyperWatchGraceAccounts')){
    $fn=$ast.Find({
        param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name
    },$true)
    if(-not $fn){throw "Missing function $name"}
    . ([scriptblock]::Create($fn.Extent.Text))
}

$root=Join-Path $env:TEMP ('HyperWatchJsonRows.'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root -Force | Out-Null
try{
    $install=Join-Path $root 'install'
    $config=Join-Path $install 'config\hyperwatch.env.ps1'
    $data=Join-Path $root 'data'
    $logs=Join-Path $root 'logs'
    New-Item -ItemType Directory -Path (Split-Path $config -Parent),$data,$logs -Force | Out-Null
    New-Item -ItemType File -Path $config -Force | Out-Null

    $sidA='S-1-5-18'
    $sidB='S-1-5-32-544'

    $aclRows=@(
        [pscustomobject]@{sid=$sidA;paths=@($install,$config)},
        [pscustomobject]@{sid=$sidB;paths=@($data,$logs)}
    )
    $aclState=Join-Path $root 'acl.json'
    ConvertTo-Json -InputObject $aclRows -Depth 5 | Set-Content -LiteralPath $aclState -Encoding UTF8
    $acl=Read-HyperWatchAclOwnership -StatePath $aclState -AllowedPaths @($install,$config,$data,$logs)
    if($acl.Count -ne 2 -or -not $acl.ContainsKey($sidA) -or -not $acl.ContainsKey($sidB)){
        throw 'ACL ownership reader did not enumerate a two-row JSON array correctly.'
    }
    if(@($acl[$sidA]).Count -ne 2 -or @($acl[$sidB]).Count -ne 2){
        throw 'ACL ownership reader changed persisted path membership.'
    }

    $graceRows=@(
        [pscustomobject]@{sid=$sidA;account='NT AUTHORITY\SYSTEM';authorized=$true},
        [pscustomobject]@{sid=$sidB;account='BUILTIN\Administrators';authorized=$false}
    )
    $graceState=Join-Path $root 'grace.json'
    ConvertTo-Json -InputObject $graceRows -Depth 4 | Set-Content -LiteralPath $graceState -Encoding UTF8
    $grace=Read-HyperWatchGraceAccounts -StatePath $graceState
    if($grace.Count -ne 2 -or -not $grace.ContainsKey($sidA) -or -not $grace.ContainsKey($sidB)){
        throw 'Grace-state reader did not enumerate a two-row JSON array correctly.'
    }
    if(-not [bool]$grace[$sidA].authorized -or [bool]$grace[$sidB].authorized){
        throw 'Grace-state reader changed persisted authorization booleans.'
    }

    Write-Host 'Multi-row identity state parsing passed.'
}
finally{
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
