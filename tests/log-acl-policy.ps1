# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '../scripts/Install-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Installer did not parse'}
$grants=@($ast.FindAll({param($n)
    $n -is [Management.Automation.Language.IfStatementAst] -and
    $n.Extent.Text -match '^if \(\$LogPath' -and
    $n.Extent.Text -match 'Set-HyperWatchExactManagedAcl -Path \$LogPath'
},$true))
if($grants.Count -ne 2){throw 'Expected both install and repair log ACL decision blocks'}
$count=0
foreach($block in $grants){
    foreach($case in @(
        @{log='C:\fixture\data\logs';expected=1},
        @{log='C:\fixture\separate-logs';expected=1},
        @{log='C:\fixture\data';expected=0}
    )){
        $script:calls=0;$DataPath='C:\fixture\data';$LogPath=$case.log;$ServiceSid='S-1-5-80-1-2-3-4-5'
        function Set-HyperWatchExactManagedAcl {param($Path,$ServiceSid,$Kind)
            if($Path -ne $LogPath -or $Kind -ne 'MutableDirectory'){throw 'Wrong log ACL target'}
            $script:calls++
        }
        & ([scriptblock]::Create($block.Extent.Text))
        if($script:calls -ne $case.expected){throw ('Protected log directory did not receive its own service grant: '+$LogPath)}
        $count++
    }
}
@{state='PASS';cases=$count}|ConvertTo-Json -Compress
