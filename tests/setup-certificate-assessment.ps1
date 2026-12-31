# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Read-only actual System Check: an absent fresh-install ledger must not throw
# under native StrictMode while passing consent state to the shared policy.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $root 'scripts\HyperWatch.SetupPrerequisites.psm1') -Force
$fixture=Join-Path $env:TEMP ('HwCertificateAssessment.'+[guid]::NewGuid().ToString('N'))
$result=Get-HyperWatchSetupPrerequisiteAssessment -Action Install -MonitoringProfile Standalone -SourcePath $root -InstallPath (Join-Path $fixture 'Apps [Prod]\app') -DataPath (Join-Path $fixture 'data') -SetupStateRoot (Join-Path $fixture 'setup') -SiteName 'HwCertificateAssessmentFixture' -HostName 'certificate-fixture.invalid' -IisAppPoolName 'HwCertificateAssessmentFixture' -IisSitePath (Join-Path $fixture 'web') -ExpectedVersion '1.3.9'
$certificate=@($result.checks|Where-Object id -eq 'https-certificate')
if($certificate.Count -ne 1 -or $certificate[0].state -ne 'blocking' -or $certificate[0].current -ne 'No valid certificate selected'){
    throw 'Fresh Install System Check lost actionable missing-certificate evidence'
}
# Setup would misread square brackets in a folder name as a search pattern.
$folder=@($result.checks|Where-Object id -eq 'install-path')
if($folder.Count -ne 1 -or $folder[0].state -ne 'blocking' -or $folder[0].remediation -notlike '*square brackets*'){throw 'System Check accepted square brackets in a folder'}
if(@($result.checks|Where-Object {$_.id -eq 'data-path' -and $_.state -eq 'ready'}).Count -ne 1){throw 'System Check refused an ordinary folder'}
if(Test-Path -LiteralPath $fixture){throw 'Read-only assessment created fixture state'}
# Without a local gateway, the space it needs is not asked for.
$disk=@($result.checks|Where-Object id -eq 'disk-space')
if($disk.Count -ne 1 -or $disk[0].required -like '*gateway*'){throw 'System Check asked for the space of a gateway that was not chosen'}
@{verdict='PASS';actualSystemCheckExecuted=$true;missingCertificateBlocked=$true;hostStateMutated=$false}|ConvertTo-Json -Compress
