# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
function Parse-Source([string]$Relative){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $repo $Relative),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw "Parse errors: $Relative"}
    return $ast
}
$moduleAst=Parse-Source 'scripts\HyperWatch.ProtectedState.psm1'
foreach($name in @('Initialize-HyperWatchStateFileLinks','Assert-HyperWatchExecutionTreeTrust')){
    $function=$moduleAst.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    if(-not $function){throw "Missing production function: $name"}
    Invoke-Expression $function.Extent.Text
}

# Real test-owned files and native link information; ACL fixtures avoid changing
# machine permissions. No installed helper, SCM, IIS or production path is run.
$script:UnsafePath='';$script:UnsafeKind=''
function Get-Acl {
    param($LiteralPath,$ErrorAction)
    $acl=[Security.AccessControl.DirectorySecurity]::new()
    $owner=if($LiteralPath -eq $script:UnsafePath -and $script:UnsafeKind -eq 'owner'){'S-1-5-32-545'}else{'S-1-5-32-544'}
    $acl.SetOwner([Security.Principal.SecurityIdentifier]$owner)
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-544','FullControl','Allow'))
    $rights=if($LiteralPath -eq $script:UnsafePath -and $script:UnsafeKind -eq 'write'){'Write'}elseif($LiteralPath -eq $script:UnsafePath -and $script:UnsafeKind -eq 'replace'){'DeleteSubdirectoriesAndFiles'}else{'ReadAndExecute'}
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]'S-1-5-32-545',$rights,'Allow'))
    return $acl
}
$script:Events=New-Object 'System.Collections.Generic.List[string]'
function Assert-HyperWatchInstalledExecutionTrust([string]$Path){
    $script:Events.Add('trust')
    Assert-HyperWatchExecutionTreeTrust $Path @('S-1-5-18','S-1-5-32-544')
}
function Invoke-FixturePowerShell {
    $script:Events.Add('launch')
    $global:LASTEXITCODE=0
    return '{"ok":true,"services":[{"Name":"HyperWatchCore","ServiceSid":"S-1-5-18","Account":"NT AUTHORITY\\SYSTEM"},{"Name":"HyperWatchCollector","ServiceSid":"S-1-5-18"},{"Name":"HyperWatchHostHelper","ServiceSid":"S-1-5-18"}]}'
}
function Assert-HyperWatchExecutionAcl {param($Path,$ServiceSid,$Kind,$Label) throw 'END OF PREFLIGHT FIXTURE'}
$root=Join-Path ([IO.Path]::GetTempPath()) ('hw-repair-trust-'+[guid]::NewGuid().ToString('N'))
$InstallPath=Join-Path $root 'installation'
$StatePath=Join-Path $root 'setup-state.json'
$SourcePath=Join-Path $root 'package'
try {
    New-Item -ItemType Directory -Path (Join-Path $InstallPath 'scripts'),(Join-Path $InstallPath 'config') -Force | Out-Null
    $existingPackage=Join-Path $InstallPath 'package.json';$existingConfig=Join-Path $InstallPath 'config\hyperwatch.env.ps1'
    Set-Content -LiteralPath $existingPackage -Value '{"name":"hyperwatch","version":"1.3.5"}'
    Set-Content -LiteralPath $existingConfig -Value '# inert fixture'
    $serviceScript=Join-Path $InstallPath 'scripts\Manage-HyperWatchServices.ps1'
    Set-Content -LiteralPath $serviceScript -Value '# inert fixture'
    $sourcePackage=[pscustomobject]@{version='1.3.5'};$SourcePackageVersion=$sourcePackage.version
    $Repair=$true;$UseServiceRuntime=$true;$PowerShellExe='Invoke-FixturePowerShell'
    $installAst=Parse-Source 'scripts\Install-HyperWatch.ps1'
    $repairIf=$installAst.Find({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text.StartsWith('if ($Repair) {')},$true)
    $configCheck=$repairIf.Find({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Assert-HyperWatchExecutionAcl'},$true)
    $installText=$installAst.Extent.Text
    $direct=[scriptblock]::Create($installText.Substring($repairIf.Extent.StartOffset,$configCheck.Extent.EndOffset-$repairIf.Extent.StartOffset)+"`n}")
    $setupAst=Parse-Source 'scripts\Setup-HyperWatch.ps1'
    $setupGuard=$setupAst.Find({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Extent.Text.StartsWith('if($Action -in') -and $n.Extent.Text.Contains('Assert-HyperWatchInstalledExecutionTrust')},$true)
    $accessLaunch=$setupAst.Find({param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.Extent.Text.Contains("Join-Path `$InstallPath 'scripts\Manage-HyperWatchAccessGroups.ps1'")},$true)
    if(-not $setupGuard -or -not $accessLaunch -or $setupGuard.Extent.EndOffset -ge $accessLaunch.Extent.StartOffset){throw 'Setup execution guard must precede installed helper launch.'}
    $setup=[scriptblock]::Create($setupGuard.Extent.Text+"`n"+$accessLaunch.Extent.Text)
    foreach($name in @('Test-PathWithin','Restore-HyperWatchMissingFiles')){
        $function=$setupAst.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
        if(-not $function){throw "Missing production function: $name"}
        Invoke-Expression $function.Extent.Text
    }
    foreach($entry in @('DirectRepair','Modify','Repair')) {
        $Action=$entry;$AccessGroupStatePath=Join-Path $root 'unused.json'
        $block=if($entry -eq 'DirectRepair'){$direct}else{$setup}
        foreach($fault in @('write','owner','replace','safe')) {
            $script:UnsafeKind=$fault;$script:UnsafePath=if($fault -eq 'replace'){Split-Path -Parent $InstallPath}else{$serviceScript}
            $script:Events.Clear();$failure=''
            try {& $block}catch{$failure=$_.Exception.Message}
            if($fault -eq 'safe') {
                if(($script:Events -join ',') -ne 'trust,launch'){throw "$entry safe same-version preflight did not launch after trust validation: $failure"}
            }elseif(($script:Events -join ',') -ne 'trust' -or -not $failure){throw "$entry executed an unsafe installed target: $fault"}
        }
    }
    # Repair puts a missing file back before it starts the installed helper. An
    # unsafe installation gets nothing, and Modify leaves the file to Repair.
    $missing=Join-Path $InstallPath 'scripts\missing.ps1';$packaged=Join-Path $SourcePath 'scripts\missing.ps1'
    New-Item -ItemType Directory -Path (Split-Path -Parent $packaged) -Force | Out-Null
    Set-Content -LiteralPath $packaged -Value '# inert fixture'
    Set-Content -LiteralPath (Join-Path $InstallPath 'PACKAGE-MANIFEST.json') -Value (@{files=@(@{path='scripts/missing.ps1';sha256=(Get-FileHash -LiteralPath $packaged -Algorithm SHA256).Hash})}|ConvertTo-Json -Depth 3)
    $script:UnsafePath=$serviceScript
    foreach($case in @(@('Modify','safe',$false,'trust,launch'),@('Repair','write',$false,'trust'),@('Repair','safe',$true,'trust,trust,launch'))){
        $Action=$case[0];$script:UnsafeKind=$case[1];$script:Events.Clear()
        try{& $setup}catch{}
        if((Test-Path -LiteralPath $missing) -ne $case[2] -or ($script:Events -join ',') -cne $case[3]){
            throw "A missing file was handled wrongly by $($case[0]) ($($case[1])): $($script:Events -join ',')"
        }
    }
    Set-Content -LiteralPath $existingPackage -Value '{"name":"hyperwatch","version":"1.3.4"}'
    $script:UnsafePath='';$script:Events.Clear();$failure=''
    try{& $direct}catch{$failure=$_.Exception.Message}
    if(($script:Events -join ',') -ne 'trust' -or $failure -notlike 'Repair requires the same application version.*'){
        throw 'Lower Repair did not refuse the older version before installed helper execution.'
    }
    $script:UnsafePath='';$script:UnsafeKind=''
    $hardLink=Join-Path $InstallPath 'scripts\linked.ps1'
    & (Join-Path $env:SystemRoot 'System32\fsutil.exe') hardlink create $hardLink $serviceScript | Out-Null
    if($LASTEXITCODE){throw 'Cannot create test-owned native hard link.'}
    $failure='';try{Assert-HyperWatchExecutionTreeTrust $InstallPath @('S-1-5-18','S-1-5-32-544')}catch{$failure=$_.Exception.Message}
    if($failure -notlike '*single link*'){throw 'Multiply linked execution file was accepted.'}
    Remove-Item -LiteralPath $hardLink -Force
    $target=Join-Path $root 'junction-target';New-Item -ItemType Directory -Path $target | Out-Null
    $junction=Join-Path $InstallPath 'scripts\redirected';New-Item -ItemType Junction -Path $junction -Target $target | Out-Null
    $failure='';try{Assert-HyperWatchExecutionTreeTrust $InstallPath @('S-1-5-18','S-1-5-32-544')}catch{$failure=$_.Exception.Message}
    if($failure -notlike '*reparse point*'){throw 'Redirected installed execution tree was accepted.'}
    Remove-Item -LiteralPath $junction -Force
    # Core can write to its data until Repair stops it. A link planted there must not lead Repair elsewhere.
    $owners=$installAst.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Protect-HyperWatchExistingRuntimeOwners'},$true)
    Invoke-Expression $owners.Extent.Text
    function Set-Acl {param($LiteralPath,$AclObject,$ErrorAction) $script:Events.Add((Split-Path -Leaf $LiteralPath))}
    $data=Join-Path $root 'data';New-Item -ItemType Directory -Path (Join-Path $data 'logs') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $data 'logs\core.log') -Value 'fixture'
    $script:Events.Clear();Protect-HyperWatchExistingRuntimeOwners $data 'S-1-5-19'
    if(($script:Events -join ',') -ne 'logs,core.log'){throw "Repair did not protect the existing data: $($script:Events -join ',')"}
    $planted=Join-Path $data 'planted';New-Item -ItemType Junction -Path $planted -Target $target | Out-Null
    $script:Events.Clear();$failure='';try{Protect-HyperWatchExistingRuntimeOwners $data 'S-1-5-19'}catch{$failure=$_.Exception.Message}
    if($failure -notlike '*junction*' -or $script:Events -contains 'planted'){throw 'Repair changed the access of a folder outside its data.'}
    Remove-Item -LiteralPath $planted -Force
    'Repair execution trust and native path fixtures passed'
}finally {
    $full=[IO.Path]::GetFullPath($root)
    $temp=[IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    if(-not $full.StartsWith($temp,[StringComparison]::OrdinalIgnoreCase) -or (Split-Path -Leaf $full) -notmatch '^hw-repair-trust-[0-9a-f]{32}$'){throw 'Unsafe fixture cleanup root.'}
    if(Test-Path -LiteralPath $full){Remove-Item -LiteralPath $full -Recurse -Force}
}
