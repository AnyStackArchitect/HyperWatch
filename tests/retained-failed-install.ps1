# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# HW-09: a clean Install that failed after its services started is recovered by
# moving the unclaimed data folder intact into protected evidence. Fixtures stay
# under the temporary directory and never touch live ProgramData, IIS, services
# or local groups.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.Utility')
$fixture=Join-Path ([IO.Path]::GetTempPath()) ('hw-retained-'+[char]0xDC+'-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
$module=Import-Module (Join-Path $PSScriptRoot '..\scripts\HyperWatch.SetupCleanup.psm1') -Force -PassThru -DisableNameChecking
try{
    $result=& $module {
        param($Fixture)
        $script:fixture=$Fixture
        function script:Get-HyperWatchAuxiliaryRoot([string]$Name){
            if($Name -notin @('HyperWatch-Backups','HyperWatch-HostHelper','HyperWatch-Publication','HyperWatch-Repair')){throw 'Unknown auxiliary storage name.'}
            Join-Path $script:fixture $Name
        }
        function script:Initialize-HyperWatchStateDirectory([string]$Path){[void][IO.Directory]::CreateDirectory($Path)}
        function script:Assert-HyperWatchStateObject([string]$Path){
            $item=Microsoft.PowerShell.Management\Get-Item -LiteralPath $Path -Force
            if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Fixture refuses reparse points'}
        }
        function script:Assert-HyperWatchStateTree([string]$Path){
            Assert-HyperWatchStateObject $Path
            Get-ChildItem -LiteralPath $Path -Force -Recurse|ForEach-Object {Assert-HyperWatchStateObject $_.FullName}
        }
        function script:Write-HyperWatchStateJson([string]$Path,$Value){
            [IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
        }
        $script:systemResidue=$null
        function script:Assert-HyperWatchFailedInstallSystemResidue{if($script:systemResidue){throw $script:systemResidue}}
        $script:cases=0
        function Reject([scriptblock]$Operation,[string]$Label){
            $rejected=$false;try{$null=& $Operation}catch{$rejected=$true}
            if(-not $rejected){throw ('Accepted '+$Label)}
            $script:cases++
        }
        $stateRoot=Join-Path $Fixture 'Setup'
        $install=Join-Path $Fixture 'Program Files\HyperWatch'
        $data=Join-Path $Fixture 'Data\HyperWatch'
        $evidence=Join-Path $Fixture 'Evidence\0123456789abcdef0123456789abcdef'
        foreach($path in @($stateRoot,"$stateRoot\logs","$stateRoot\progress","$stateRoot\certificates","$data\logs",(Split-Path $evidence))){[void][IO.Directory]::CreateDirectory($path)}
        foreach($name in @('.runtime-lease','.runtime-process-lock.db','.runtime-process-lock.db-journal','hyperwatch.db','hyperwatch.db-shm','hyperwatch.db-wal','lifecycle-state.json','logs\hyperwatch.log')){
            [IO.File]::WriteAllText((Join-Path $data $name),"fixture $name")
        }
        [IO.File]::WriteAllText("$stateRoot\access-groups.json",'{}')
        $aux=@(New-HyperWatchAuxiliaryOwnership $install $data)
        # Shape copied from the real failed-origin ledger, with fixture paths.
        $ledger=[ordered]@{
            formatVersion=2;installPath=$install;dataPath=$data;monitoringProfile='Both';packageVersion='1.3.9'
            pendingAction='';pendingRunId='';updatedAt='2026-12-16T01:39:32Z'
            prerequisites=[ordered]@{rebootRequired=$false;addedFeatures=@('Web-Windows-Auth','RSAT-Clustering');addedPackages=@()
                wslPlatform=@{featureEnabledBySetup=$true;phase='ready'}}
            freshRootCustody=[ordered]@{initiallyAbsent=@($install,$data);data=$null;application=$null}
            iis=[ordered]@{siteName='HyperWatch';appPoolName='HyperWatch';siteCreated=$true;appPoolCreated=$true;sitePathCreated=$true
                sniReservationCreated=$true;proxyEnabledBySetup=$true;sitePath=(Join-Path $Fixture 'Web');hostName='fixture.invalid'
                allowedServerVariablesAdded=@('HTTP_X_HYPERWATCH_USER','HTTP_X_HYPERWATCH_ROLE')}
            auxiliaryStorage=$aux
            accessGroups=@{statePath="$stateRoot\access-groups.json";groups=@()}
        }
        function Save-Ledger($Value){[IO.File]::WriteAllText("$stateRoot\setup-state.json",($Value|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))}
        Save-Ledger $ledger

        # The strict pre-start classifier must still refuse this state.
        Reject {Get-HyperWatchFailedInstallCleanupState $stateRoot $install '1.3.9'} 'retained state as a pre-start failed Install'
        $state=Get-HyperWatchRetainedFailedInstallState $stateRoot $install '1.3.9'
        if($state.dataPath -ne $data){throw 'Retained state lost its data path'};$script:cases++

        function Expect-Refusal([scriptblock]$Change,[string]$Label){
            $copy=$ledger|ConvertTo-Json -Depth 8|ConvertFrom-Json
            & $Change $copy
            Save-Ledger $copy
            Reject {Get-HyperWatchRetainedFailedInstallState $stateRoot $install '1.3.9'} $Label
            Save-Ledger $ledger
        }
        Expect-Refusal {param($l)$l.packageVersion='1.3.6'} 'another version'
        Expect-Refusal {param($l)$l.pendingAction='Install'} 'a pending lifecycle action'
        Expect-Refusal {param($l)$l.pendingRunId='0123'} 'a pending run'
        Expect-Refusal {param($l)$l.prerequisites.rebootRequired=$true} 'a pending prerequisite restart'
        Expect-Refusal {param($l)$l.freshRootCustody.data=@{objectId='pre-existing'}} 'a pre-existing data destination'
        Expect-Refusal {param($l)$l.freshRootCustody.application=@{objectId='pre-existing'}} 'a pre-existing application destination'
        Expect-Refusal {param($l)$l|Add-Member -NotePropertyName collectorVault -NotePropertyValue @{path='x'}} 'an installed runtime vault'
        Expect-Refusal {param($l)$l.PSObject.Properties.Remove('freshRootCustody')} 'missing fresh custody'
        Expect-Refusal {param($l)$l.installPath='C:\Other'} 'another install path'

        [IO.Directory]::CreateDirectory($install)|Out-Null
        Reject {Get-HyperWatchRetainedFailedInstallState $stateRoot $install '1.3.9'} 'remaining application files'
        [IO.Directory]::Delete($install)
        $script:systemResidue='A registered HyperWatch service prevents failed-Install cleanup.'
        Reject {Get-HyperWatchRetainedFailedInstallState $stateRoot $install '1.3.9'} 'a registered service'
        $script:systemResidue=$null
        [IO.File]::WriteAllText("$stateRoot\operator-notes.txt",'unknown')
        Reject {Get-HyperWatchRetainedFailedInstallState $stateRoot $install '1.3.9'} 'unknown Setup state'
        Remove-Item -LiteralPath "$stateRoot\operator-notes.txt"
        $hostHelper=@($aux|Where-Object name -eq 'HyperWatch-HostHelper')[0].path
        [IO.File]::WriteAllText("$hostHelper\extra.bin",'x')
        $null=Get-HyperWatchRetainedFailedInstallState $stateRoot $install '1.3.9';$script:cases++  # owned auxiliary content is removed by Uninstall
        $marker=Join-Path $hostHelper '.hyperwatch-owner.json';$bytes=[IO.File]::ReadAllBytes($marker);[IO.File]::AppendAllText($marker,' ')
        Reject {Get-HyperWatchRetainedFailedInstallState $stateRoot $install '1.3.9'} 'changed auxiliary ownership marker'
        [IO.File]::WriteAllBytes($marker,$bytes)
        Remove-Item -LiteralPath "$hostHelper\extra.bin"
        $null=Get-HyperWatchRetainedFailedInstallState $stateRoot $install '1.3.9';$script:cases++


        # Preservation moves every retained file intact; nothing is deleted.
        $hashes=@{}
        Get-ChildItem -LiteralPath $data -Recurse -File -Force | ForEach-Object {$hashes[$_.FullName.Substring($data.Length)]=(Get-FileHash -LiteralPath $_.FullName).Hash}
        [IO.Directory]::CreateDirectory((Join-Path $evidence 'retained-data'))|Out-Null
        Reject {Move-HyperWatchRetainedFailedInstallData $data $evidence} 'an occupied evidence destination'
        if(-not(Test-Path -LiteralPath "$data\hyperwatch.db")){throw 'Refused move changed retained data'}
        [IO.Directory]::Delete((Join-Path $evidence 'retained-data'))
        $moved=Move-HyperWatchRetainedFailedInstallData $data $evidence
        if(Test-Path -LiteralPath $data){throw 'Retained data stayed at the install destination'}
        $after=@{}
        Get-ChildItem -LiteralPath $moved -Recurse -File -Force | ForEach-Object {$after[$_.FullName.Substring($moved.Length)]=(Get-FileHash -LiteralPath $_.FullName).Hash}
        if($after.Count -ne 8 -or $after.Count -ne $hashes.Count){throw 'Retained data inventory changed'}
        foreach($key in $hashes.Keys){if($after[$key] -cne $hashes[$key]){throw "Retained file changed: $key"}}
        $script:cases++
        if((Move-HyperWatchRetainedFailedInstallData $data $evidence) -cne ''){throw 'Absent data folder was not a no-op'};$script:cases++
        # After preservation the same ledger still classifies as recoverable.
        $null=Get-HyperWatchRetainedFailedInstallState $stateRoot $install '1.3.9';$script:cases++
        @{state='PASS_RETAINED_FAILED_INSTALL';cases=$script:cases}
    } $fixture
    $result|ConvertTo-Json -Compress
}finally{
    Remove-Module $module -Force -ErrorAction SilentlyContinue
    if(Test-Path -LiteralPath $fixture){Remove-Item -LiteralPath $fixture -Recurse -Force}
}
