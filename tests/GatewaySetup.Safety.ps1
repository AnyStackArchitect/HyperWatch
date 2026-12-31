# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$ModulePath)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$module=Import-Module $ModulePath -PassThru -Force
$script:Checks=0
function Check([bool]$Condition){if(-not $Condition){throw "GATE_ASSERT_$script:Checks"};$script:Checks++}
function Deny([scriptblock]$Action,[string]$Code){$caught=$false;try{& $Action}catch{$caught=$true;Check ($_.Exception.Message -like ($Code+'*'))};Check $caught}
$locations=@(& $module {Get-HyperWatchGatewayResidueLocations})
Check ($locations.Count -eq 18 -and @($locations | Select-Object -Unique).Count -eq 18)
foreach($name in @('gateway-vhd-mount','gateway-removal','gateway-initialized-rollback')){Check (@($locations | Where-Object {[IO.Path]::GetFileName($_) -ceq $name}).Count -eq 1)}
& $module {
    $script:QueryKind='missing'
    function script:Get-Item {
        param($LiteralPath,[switch]$Force,$ErrorAction)
        switch($script:QueryKind){
            missing {throw [Management.Automation.ItemNotFoundException]::new('FAKE_MISSING')}
            denied {throw [UnauthorizedAccessException]::new('FAKE_DENIED')}
            unknown {throw [IO.IOException]::new('FAKE_UNKNOWN')}
            default {return [pscustomobject]@{PSIsContainer=$false}}
        }
    }
}
Check ($null -eq (& $module {Get-HyperWatchGatewayResidueItem 'C:\synthetic-only'}))
foreach($kind in @('denied','unknown')){
    & $module {param($Kind)$script:QueryKind=$Kind} $kind
    $caught=$false;try{& $module {Get-HyperWatchGatewayResidueItem 'C:\synthetic-only'}}catch{$caught=$true};Check $caught
}
& $module {$script:QueryKind='file'}
Check ($null -ne (& $module {Get-HyperWatchGatewayResidueItem 'C:\synthetic-only'}))
# The rollback folder of an unfinished gateway stays behind empty. Only its
# content is state, and a folder that cannot be read is never taken as empty.
& $module {
    $script:Children=@()
    function script:Get-Item{param($LiteralPath,[switch]$Force,$ErrorAction)return [pscustomobject]@{PSIsContainer=$script:QueryKind -cne 'file'}}
    function script:Get-ChildItem{param($LiteralPath,[switch]$Force,$ErrorAction)if($null -eq $script:Children){throw [UnauthorizedAccessException]::new('FAKE_DENIED')};return $script:Children}
}
foreach($case in @(@('folder',@(),$false),@('folder',@('pending'),$true),@('folder',@('pending','journal'),$true),@('file',@(),$true))){
    & $module {param($Kind,$Children)$script:QueryKind=$Kind;$script:Children=$Children} $case[0] $case[1]
    Check (($null -ne (& $module {Get-HyperWatchGatewayResidueItem 'C:\synthetic-only\gateway-initialized-rollback'})) -eq $case[2])
    Check ($null -ne (& $module {Get-HyperWatchGatewayResidueItem 'C:\synthetic-only\gateway-removal'}))
}
& $module {$script:QueryKind='folder';$script:Children=$null}
$caught=$false;try{& $module {Get-HyperWatchGatewayResidueItem 'C:\synthetic-only\gateway-initialized-rollback'}}catch{$caught=$true};Check $caught
& $module {
    $script:Present=$null;$script:Uncertain=$null;$script:TrustFailure=$null;$script:Queries=[Collections.Generic.List[string]]::new()
    function script:Assert-HyperWatchStatePath([string]$Path){if($Path -eq $script:TrustFailure){throw 'FAKE_UNTRUSTED_PATH'}}
    function script:Get-HyperWatchGatewayResidueItem([string]$Path){
        $script:Queries.Add($Path)
        if($Path -eq $script:Uncertain){throw [UnauthorizedAccessException]::new('FAKE_UNKNOWN')}
        if($Path -eq $script:Present){return [pscustomobject]@{PSIsContainer=$true;Children=@();Attributes='Directory'}}
        return $null
    }
}
Assert-HyperWatchNoGatewayResidue
Check ((& $module {$script:Queries.Count}) -eq 18)
foreach($path in $locations){
    & $module {param($Path)$script:Present=$Path;$script:Queries.Clear()} $path
    Deny {Assert-HyperWatchNoGatewayResidue} 'GW_SETUP_GATEWAY_RECONCILIATION_REQUIRED'
    Check ((& $module {param($Path)$script:Queries.Contains($Path)} $path) -eq $true)
    & $module {param($Path)$script:Present=$null;$script:Uncertain=$Path} $path
    Deny {Assert-HyperWatchNoGatewayResidue} 'GW_SETUP_GATEWAY_STATE_UNVERIFIABLE'
    & $module {param($Path)$script:Uncertain=$null;$script:TrustFailure=$Path} $path
    Deny {Assert-HyperWatchNoGatewayResidue} 'GW_SETUP_GATEWAY_STATE_UNVERIFIABLE'
    & $module {$script:TrustFailure=$null}
}
# Parse actual entry points without invoking their bodies or native preflight.
$root=Split-Path -Parent (Split-Path -Parent $ModulePath)
foreach($name in @('Install-HyperWatch.ps1','Uninstall-HyperWatch.ps1','Setup-HyperWatch.ps1','Restore-HyperWatchBackup.ps1')){
    $tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path (Join-Path $root 'scripts') $name),[ref]$tokens,[ref]$errors)
    Check (@($errors).Count -eq 0)
    $commands=@($ast.FindAll({param($Node)
        if($Node -isnot [Management.Automation.Language.CommandAst]){return $false}
        $parent=$Node.Parent;while($parent){if($parent -is [Management.Automation.Language.FunctionDefinitionAst]){return $false};$parent=$parent.Parent}
        return $true
    },$true))
    $guard=@($commands | Where-Object {$_.GetCommandName() -ceq 'Assert-HyperWatchNoGatewayResidue'})
    if($name -ceq 'Setup-HyperWatch.ps1'){
        Check ($guard.Count -eq 2 -and @($guard | Where-Object {$_.CommandElements.Count -ne 1}).Count -eq 0)
        $ordinary=$guard[0];$managed=$guard[1]
        $ordinaryBranch=$ordinary.Parent;while($ordinaryBranch -and $ordinaryBranch -isnot [Management.Automation.Language.IfStatementAst]){$ordinaryBranch=$ordinaryBranch.Parent}
        $managedBranch=$managed.Parent;while($managedBranch -and $managedBranch -isnot [Management.Automation.Language.IfStatementAst]){$managedBranch=$managedBranch.Parent}
        Check ($ordinaryBranch.Clauses.Count -eq 1 -and $ordinaryBranch.Clauses[0].Item1.Extent.Text -ceq '-not$managedMaintenance')
        Check ($managedBranch.Clauses.Count -eq 1 -and $managedBranch.Clauses[0].Item1.Extent.Text -ceq '-not $preservedGateway')
        $selection=@($ast.FindAll({param($Node)$Node -is [Management.Automation.Language.AssignmentStatementAst] -and $Node.Left.Extent.Text -ceq '$managedMaintenance'},$true))
        Check ($selection.Count -eq 2 -and $selection[0].Right.Extent.Text -ceq '$Action-in@(''Modify'',''Repair'')-and(Test-HyperWatchGatewayResidue)')
        # Only a copied package that nothing selects turns into ordinary
        # maintenance, after its removal and before the ordinary guard.
        $copyBranch=$selection[1].Parent;while($copyBranch -and $copyBranch -isnot [Management.Automation.Language.IfStatementAst]){$copyBranch=$copyBranch.Parent}
        Check ($selection[1].Right.Extent.Text -ceq '$false' -and $copyBranch.Clauses[0].Item1.Extent.Text -ceq '(Get-HyperWatchStagedGatewayInbox)-and-not(Test-HyperWatchLocalGatewaySelected -InstallPath $InstallPath)')
        Check ($copyBranch.Clauses[0].Item2.Statements[0].Extent.Text -ceq '$null=Remove-HyperWatchStagedGatewayPackage -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath' -and $copyBranch.Extent.EndOffset -lt $ordinary.Extent.StartOffset)
        $removal=@($commands | Where-Object {$_.GetCommandName() -ceq 'Invoke-HyperWatchGatewayRemoval' -and $_.Extent.Text.Contains('-CapturedCoreBefore $managedCoreBefore')})
        $copy=@($commands | Where-Object {$_.GetCommandName() -ceq 'Copy-Item' -and $_.Extent.Text -ceq 'Copy-Item $config $backup -Force'})
        Check ($removal.Count -eq 1 -and $copy.Count -eq 1 -and $removal[0].Extent.StartOffset -gt $managedBranch.Extent.StartOffset -and $removal[0].Extent.EndOffset -lt $managed.Extent.StartOffset -and $managed.Extent.EndOffset -lt $copy[0].Extent.StartOffset)
        # Retain all ordinary-entry ordering checks below. The owned maintenance
        # path additionally proves its late post-removal guard before app writes.
        $guard=@($ordinary)
    }else{
        Check ($guard.Count -eq 1 -and $guard[0].CommandElements.Count -eq 1)
        if($name -ceq 'Install-HyperWatch.ps1'){
            $branch=$guard[0].Parent
            while($branch -and $branch -isnot [Management.Automation.Language.IfStatementAst]){$branch=$branch.Parent}
            Check ($branch.Clauses.Count -eq 1 -and $branch.Clauses[0].Item1.Extent.Text -ceq '$PreserveVerifiedManagedGateway')
            Check ($null -ne $branch.ElseClause -and $branch.ElseClause.Extent.Text.Contains('Assert-HyperWatchNoGatewayResidue'))
            Check ($branch.Clauses[0].Item2.Extent.Text.Contains('[HyperWatch.Lifecycle.NativeLease]::AssertRepairBorrow($HyperWatchLifecycleLease)'))
        }
    }
    $import=@($commands | Where-Object {$_.GetCommandName() -eq 'Import-Module' -and $_.Extent.Text -like '*HyperWatch.GatewaySetupSafety.psm1*'})
    Check ($import.Count -eq 1 -and $import[0].Extent.StartOffset -lt $guard[0].Extent.StartOffset)
    foreach($command in $commands){
        # Restore validates a private copy of the backup before it may remove a
        # gateway, so creating that staging root is not a product-state write.
        if($name -ceq 'Restore-HyperWatchBackup.ps1' -and $command.Extent.Text -ceq 'Initialize-HyperWatchStateDirectory $RestoreStagingRoot'){continue}
        if($command.GetCommandName() -match '^(Initialize-|New-Item$|Set-Content$|Add-Content$|Copy-Item$|Move-Item$|Remove-Item$|Stop-Service$|Start-Service$|Restart-Service$|Set-Acl$)'){
            Check ($guard[0].Extent.StartOffset -lt $command.Extent.StartOffset)
        }
    }
}
# Inspect the actual package declarations through their AST; do not execute the
# builder/verifier. Guard against a module dependency passing source-only tests
# while being absent from the shipped Windows package. Keep historical versions
# outside the new versioned required-files contract.
$dependency='scripts/HyperWatch.GatewaySetupSafety.psm1'
$buildAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Build-HyperWatchPackage.ps1'),[ref]$tokens,[ref]$errors)
Check (@($errors).Count -eq 0)
$allow=@($buildAst.FindAll({param($Node) $Node -is [Management.Automation.Language.AssignmentStatementAst] -and $Node.Left.Extent.Text -ceq '$allowedFiles'},$true))
Check ($allow.Count -eq 1)
$allowValues=@($allow[0].Right.FindAll({param($Node) $Node -is [Management.Automation.Language.StringConstantExpressionAst]},$true) | ForEach-Object {$_.Value})
Check (@($allowValues | Where-Object {$_ -ceq $dependency}).Count -eq 1)
$verifyAst=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Test-HyperWatchPackage.ps1'),[ref]$tokens,[ref]$errors)
Check (@($errors).Count -eq 0)
$required=@($verifyAst.FindAll({param($Node) $Node -is [Management.Automation.Language.AssignmentStatementAst] -and $Node.Left.Extent.Text -ceq '$requiredFiles' -and $Node.Operator -eq 'PlusEquals' -and $Node.Right.Extent.Text.Contains('HyperWatch.GatewaySetupSafety.psm1')},$true))
Check ($required.Count -eq 1)
$versionGate=$required[0].Parent
while($versionGate -and $versionGate -isnot [Management.Automation.Language.IfStatementAst]){$versionGate=$versionGate.Parent}
Check ($null -ne $versionGate -and $versionGate.Clauses.Count -eq 1 -and $versionGate.Clauses[0].Item1.Extent.Text -ceq "[version]`$manifest.packageVersion -ge [version]'1.3.6'")
$requiredValues=@($required[0].Right.FindAll({param($Node) $Node -is [Management.Automation.Language.StringConstantExpressionAst]},$true) | ForEach-Object {$_.Value})
Check (@($requiredValues | Where-Object {$_ -ceq $dependency}).Count -eq 1)
foreach($selectionDependency in @('scripts/HyperWatch.GatewaySelection.psm1','scripts/HyperWatch.Lifecycle.psm1','scripts/HyperWatch.GatewayHost.psm1')){
    Check (@($allowValues | Where-Object {$_ -ceq $selectionDependency}).Count -eq 1)
    Check (@($requiredValues | Where-Object {$_ -ceq $selectionDependency}).Count -eq 1)
}
Check (@(Get-Command -Module $module.Name).Count -eq 4)
& $module {$script:Present=$null;$script:Uncertain=$null;$script:TrustFailure=$null;$script:Queries.Clear()}
Check (-not (Test-HyperWatchGatewayResidue))
Check ((& $module {$script:Queries.Count}) -eq 18)
foreach($path in $locations){
    & $module {param($Path)$script:Present=$Path;$script:Queries.Clear()} $path
    Check (Test-HyperWatchGatewayResidue)
    Check ((& $module {$script:Queries.Count}) -eq 18)
    # Only a copied package with nothing beside it counts as never installed.
    $staged=Get-HyperWatchStagedGatewayInbox
    if([IO.Path]::GetFileName($path) -ceq 'gateway-inbox'){Check ($staged -ceq $path)}else{Check ($null -eq $staged)}
    # Only the plan or the journal of a removal shows that one has begun.
    Check ((Test-HyperWatchGatewayRemovalBegun) -eq ([IO.Path]::GetFileName($path) -cin @('gateway-removal','gateway-initialized-rollback')))
}
& $module {function script:Get-HyperWatchGatewayResidueItem([string]$Path){if([IO.Path]::GetFileName($Path) -cin @('gateway-inbox','gateway')){return [pscustomobject]@{PSIsContainer=$true}}}}
Check ($null -eq (Get-HyperWatchStagedGatewayInbox))
[ordered]@{verdict='PASS_OFFLINE_GATEWAY_SETUP_GUARD';checks=$script:Checks;locations=$locations.Count;realStateRead=$false;entryPointsExecuted=$false;platformChanged=$false} | ConvertTo-Json -Compress
