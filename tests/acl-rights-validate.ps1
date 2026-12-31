# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Execute the production ACL expressions and trust functions without changing host ACLs.
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$rights=[System.Security.AccessControl.FileSystemRights]
$readRights=@($rights::Read,$rights::ReadAndExecute)
$mutationRights=@($rights::WriteData,$rights::AppendData,$rights::WriteAttributes,$rights::WriteExtendedAttributes,$rights::Delete,$rights::DeleteSubdirectoriesAndFiles,$rights::ChangePermissions,$rights::TakeOwnership)
$maskCount=0
$trustCount=0
foreach($file in @('Backup-HyperWatch.ps1','Restore-HyperWatchBackup.ps1','Install-HyperWatch.ps1','Install-HyperWatchTask.ps1','Install-HyperWatchIisPublishing.ps1')){
    $tokens=$null;$errors=$null
    $ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root ('scripts/'+$file)),[ref]$tokens,[ref]$errors)
    if($errors.Count){throw "Parse failure in $file"}
    $masks=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -in @('$dangerous','$objectDangerous','$mutableRights') -and $n.Right.Extent.Text -match 'FileSystemRights'},$true))
    foreach($assignment in $masks){
        $mask=& ([scriptblock]::Create($assignment.Right.Extent.Text))
        foreach($read in $readRights){if(($read -band $mask) -ne 0){throw "$file rejects legitimate $read access"}}
        foreach($mutation in $mutationRights){if(($mutation -band $mask) -ne $mutation){throw "$file permits $mutation access"}}
        $maskCount++
    }
    $function=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-HyperWatchConfigExecutionTrust'},$true)
    if(-not $function){continue}
    & {
        param($definition,$label)
        . ([scriptblock]::Create($definition.Extent.Text))
        $serviceSid='S-1-5-21-100-200-300-1234'
        function Get-Acl {
            param($LiteralPath,$ErrorAction)
            $acl=[pscustomobject]@{Owner='S-1-5-18';AreAccessRulesProtected=$true;Rules=@(
                [System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]'S-1-5-18','FullControl','Allow'),
                [System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544','FullControl','Allow'),
                [System.Security.AccessControl.FileSystemAccessRule]::new([System.Security.Principal.SecurityIdentifier]$serviceSid,$fixtureRights,'Allow')
            )}
            $acl | Add-Member ScriptMethod GetAccessRules {param($Explicit,$Inherited,$TargetType) return $this.Rules}
            return $acl
        }
        foreach($read in $readRights){
            $fixtureRights=$read
            $parameters=@{Path='C:\fixture\config';ServiceSid=$serviceSid}
            if($definition.Parameters.Name.VariablePath.UserPath -contains 'Kind' -or $definition.Body.ParamBlock.Parameters.Name.VariablePath.UserPath -contains 'Kind'){
                $parameters.Kind=if($read -eq $rights::Read){'Config'}else{'Application'}
            }
            Assert-HyperWatchConfigExecutionTrust @parameters
            foreach($mutation in $mutationRights){
                $fixtureRights=$read -bor $mutation
                $rejected=$false
                try { Assert-HyperWatchConfigExecutionTrust @parameters } catch {
                    if($_.Exception.Message -notmatch 'mutable'){throw}
                    $rejected=$true
                }
                if(-not $rejected){throw "$label accepted mutable collection access: $mutation"}
            }
        }
    } $function $file
    $trustCount++
}
if($maskCount -ne 9 -or $trustCount -ne 3){throw "ACL regression coverage changed: masks=$maskCount trustFunctions=$trustCount"}
$tokens=$null;$errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Install-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
$repair=$ast.Find({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-HyperWatchRepairDataTrust'},$true)
& {
    param($definition)
    . ([scriptblock]::Create($definition.Extent.Text))
    $serviceSid='S-1-5-80-100-200-300-400-500'
    $fileOwner=$serviceSid;$rootOwner='S-1-5-32-544';$unexpectedWriter=$false;$writerSid='S-1-1-0';$reparse=$false
    function Test-Path {param($LiteralPath,$PathType) return $true}
    function Get-Item {
        param($LiteralPath,[switch]$Force,$ErrorAction)
        return [pscustomobject]@{PSIsContainer=($LiteralPath -eq 'C:\fixture');Attributes=if($reparse){[IO.FileAttributes]::ReparsePoint}else{[IO.FileAttributes]::Normal}}
    }
    function Get-ChildItem {param($LiteralPath,[switch]$Force,$ErrorAction) return [pscustomobject]@{FullName='C:\fixture\hyperwatch.db-wal'}}
    function Get-Acl {
        param($LiteralPath,$ErrorAction)
        $acl=[pscustomobject]@{Owner=if($LiteralPath -eq 'C:\fixture'){$rootOwner}else{$fileOwner};Rules=@(
            [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]$serviceSid,'Modify','Allow')
        )}
        if($unexpectedWriter){$acl.Rules+= [Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]$writerSid,'Modify','Allow')}
        $acl|Add-Member ScriptMethod GetAccessRules {param($Explicit,$Inherited,$TargetType) return $this.Rules}
        return $acl
    }
    Assert-HyperWatchRepairDataTrust -Path 'C:\fixture' -Label 'Runtime data' -ServiceSid $serviceSid
    $fileOwner='S-1-5-19'
    Assert-HyperWatchRepairDataTrust -Path 'C:\fixture' -Label 'Runtime data' -ServiceSid $serviceSid -RuntimeOwnerSid 'S-1-5-19'
    foreach($case in @('unknown-owner','unexpected-writer','reparse','shared-account-writer','shared-root-owner','legacy-shared-owner')){
        $runtimeOwnerSid=if($case -eq 'legacy-shared-owner'){''}else{'S-1-5-19'}
        $rootOwner=if($case -eq 'shared-root-owner'){'S-1-5-19'}else{'S-1-5-32-544'}
        $fileOwner=if($case -eq 'unknown-owner'){'S-1-5-21-100-200-300-9999'}else{'S-1-5-19'}
        $writerSid=if($case -eq 'shared-account-writer'){'S-1-5-19'}else{'S-1-1-0'}
        $unexpectedWriter=$case -in @('unexpected-writer','shared-account-writer');$reparse=$case -eq 'reparse'
        $rejected=$false
        try{Assert-HyperWatchRepairDataTrust -Path 'C:\fixture' -Label 'Runtime data' -ServiceSid $serviceSid -RuntimeOwnerSid $runtimeOwnerSid}catch{
            if($_.Exception.Message -notmatch 'untrusted owner|mutable by unexpected|reparse point'){throw}
            $rejected=$true
        }
        if(-not $rejected){throw "Repair data trust accepted $case"}
    }
} $repair
Write-Host "ACL rights validation passed: $maskCount production masks and $trustCount production trust functions."
