# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..\scripts\HyperWatch.SetupPrerequisites.psm1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Prerequisite module parse failed'}
foreach($name in @('New-HyperWatchSetupCheck','Get-HyperWatchSetupFreshPathCheck','Assert-HyperWatchCleanSetupState')){
    $definition=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
    . ([scriptblock]::Create($definition.Extent.Text))
}
# Isolate the layout cases from the ACL of the account running portable tests.
# The native lifecycle fixture exercises the real NTFS admission and restoration.
$script:custodyCalls=0
function Get-HyperWatchFreshRootCustody([string]$Path,[switch]$Application){
    if($Application){throw 'Data path assessment requested application-only admission'}
    $script:custodyCalls++
    if($script:refuseCustody){throw 'Fixture denied destination ownership'}
}
$script:refuseCustody=$false
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('hw-fresh-path-'+[Guid]::NewGuid().ToString('N'))
$cases=0
function Assert-Check($Path,$Expected){
    $check=Get-HyperWatchSetupFreshPathCheck 'fresh-data-path' 'Fresh data directory' $Path
    if($check.state -ne $Expected){throw "Unexpected path assessment: $($check|ConvertTo-Json -Compress)"}
    $script:cases++
}
try{
    Assert-Check $fixture 'ready'
    New-Item -ItemType Directory -Path $fixture|Out-Null
    Assert-Check $fixture 'ready'
    $script:refuseCustody=$true
    Assert-Check $fixture 'blocking'
    $script:refuseCustody=$false
    if($script:custodyCalls -ne 3){throw 'Fresh destination ownership was not checked for each admissible layout'}
    $data=Join-Path $fixture 'hyperwatch.db'
    [IO.File]::WriteAllText($data,'preserved retained data')
    $before=[Convert]::ToBase64String([IO.File]::ReadAllBytes($data))
    Assert-Check $fixture 'blocking'
    (Get-Item -LiteralPath $data).Attributes=[IO.FileAttributes]::Hidden
    Assert-Check $fixture 'blocking'
    Assert-Check $data 'blocking'
    if([Convert]::ToBase64String([IO.File]::ReadAllBytes($data)) -ne $before){throw 'Assessment changed retained data'}
    function Get-ChildItem {[CmdletBinding()]param($LiteralPath,[switch]$Force) throw 'Injected inaccessible directory'}
    Assert-Check $fixture 'blocking'
    Remove-Item Function:\Get-ChildItem
    function Get-Item {[CmdletBinding()]param($LiteralPath,[switch]$Force) return [pscustomobject]@{PSIsContainer=$true;Attributes=[IO.FileAttributes]::ReparsePoint}}
    function Get-ChildItem {[CmdletBinding()]param($LiteralPath,[switch]$Force) throw 'A reparse point must never be enumerated'}
    Assert-Check $fixture 'blocking'
    Remove-Item Function:\Get-Item,Function:\Get-ChildItem
    # Records that an Uninstall kept, without the ownership ledger, stop a new
    # Install. Logs alone, or a ledger, do not.
    function Test-Refused{try{Assert-HyperWatchCleanSetupState $state;$false}catch{if($_.Exception.Data['HyperWatchCleanInstallRefused'] -ne $true -or -not $_.Exception.Message.Contains($state)){throw 'The refusal does not say where the records are'};$true}}
    $state=Join-Path $fixture 'HyperWatch-Setup'
    if(Test-Refused){throw 'A missing Setup folder was refused'};$cases++
    foreach($name in 'logs','progress','certificates'){New-Item -ItemType Directory -Path (Join-Path $state $name) -Force|Out-Null}
    if(Test-Refused){throw 'Setup logs alone were refused'};$cases++
    New-Item -ItemType Directory -Path (Join-Path $state 'gateway-maintenance')|Out-Null
    if(-not(Test-Refused)){throw 'Records of an earlier installation were accepted'};$cases++
    [IO.File]::WriteAllText((Join-Path $state 'setup-state.json'),'{}')
    if(Test-Refused){throw 'An existing ledger was refused here'};$cases++
    @{verdict='PASS';cases=$cases;retainedDataUnchanged=$true;productionFunctionsExecuted=$true}|ConvertTo-Json -Compress
}finally{
    if((Split-Path $fixture -Parent) -ne ([IO.Path]::GetTempPath()).TrimEnd('\')){throw 'Fixture cleanup escaped temporary directory'}
    if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture -Recurse -Force}
}
