# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$root=Split-Path -Parent $PSScriptRoot
Import-Module (Join-Path $root 'scripts/HyperWatch.Publication.psm1') -ErrorAction Stop
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Setup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Setup parse failed'}
$SourcePath='C:\owned-package';$InstallPath='C:\owned-app';$DataPath='C:\owned-data'
$effectiveMonitoringProfile='Standalone';$IisSitePath='C:\owned-web';$IisAppPoolName='Fixture';$authorizationMode='bridge-role'
$checks=0
foreach($variable in @('$args','$repairArgs')){
    $assignments=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq $variable -and $n.Operator -eq 'Equals' -and $n.Extent.Text.Contains("scripts\Install-HyperWatch.ps1")},$true))
    $guards=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and $n.Clauses.Count -eq 1 -and $n.Clauses[0].Item1.Extent.Text -ceq '$HostName' -and $n.Extent.Text.Contains($variable+'+=') -and $n.Extent.Text.Contains('New-HyperWatchPublicationOrigin')},$true))
    if($assignments.Count -ne 1 -or $guards.Count -ne 1){throw 'Actual Setup argument boundary is missing or ambiguous'}
    $capture=[scriptblock]::Create($assignments[0].Extent.Text+"`n"+$guards[0].Extent.Text+"`n,"+$variable)
    foreach($HostName in @('','HYPERWATCH.Example.INVALID','localhost')){
        $values=& $capture
        $index=[Array]::IndexOf($values,'-PublicOrigin')
        if($HostName){
            if($index -lt 0 -or $values[$index+1] -cne ('https://'+$HostName.ToLowerInvariant())){throw 'Protected publication origin was lost or changed'}
        }elseif($index -ne -1){throw 'Originless monitoring must not synthesize an origin'}
        if(($variable -ceq '$repairArgs') -ne ($values -ccontains '-Repair')){throw 'Lifecycle action changed during argument assembly'}
        if($values -cnotcontains '-InstallPath' -or $values -cnotcontains $InstallPath){throw 'Install ownership argument lost'}
        $checks++
    }
    $HostName=' invalid.example';$rejected=$false
    try{$null=& $capture}catch{$rejected=$true}
    if(-not $rejected){throw 'Malformed configured publication origin was accepted'};$checks++
}
[ordered]@{verdict='PASS_ACTUAL_SETUP_ARGUMENT_ASSEMBLY';checks=$checks;entryPointsInvoked=$false;platformChanged=$false} | ConvertTo-Json -Compress
