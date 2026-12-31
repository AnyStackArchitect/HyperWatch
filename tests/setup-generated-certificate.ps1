# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Elevated Windows Server fixture. Creates one uniquely named disposable leaf;
# never selects or removes any certificate already on the machine.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
if(-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Native certificate fixture requires elevation'}
$root=Split-Path $PSScriptRoot -Parent
$module=Import-Module (Join-Path $root 'scripts\HyperWatch.SetupCleanup.psm1') -Force -PassThru -DisableNameChecking
$state=Join-Path ([IO.Path]::GetPathRoot($env:WINDIR)) ('HyperWatch-Certificate-Fixture-'+[guid]::NewGuid().ToString('N'))
$hostName='hw-cert-'+[guid]::NewGuid().ToString('N')+'.invalid'
$thumb=$null
try{
    $raw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $root 'scripts\New-HyperWatchLocalCertificate.ps1') -HostName $hostName -SetupStateRoot $state
    if($LASTEXITCODE -ne 0){throw 'Native certificate creation failed'}
    $created=$raw|Select-Object -Last 1|ConvertFrom-Json
    $thumb=[string]$created.thumbprint
    if($created.ok -ne $true -or $thumb -notmatch '^[0-9A-F]{40}$'){throw 'Invalid native certificate creation proof'}
    $path='Cert:\LocalMachine\My\'+$thumb
    $certificate=Get-Item -LiteralPath $path
    if($certificate.Subject -ne ('CN='+$hostName) -or @($certificate.DnsNameList|Where-Object Unicode -eq $hostName).Count -ne 1){throw 'Generated certificate hostname mismatch'}
    $receipt=Join-Path $state ('certificates\'+$thumb+'.json')
    if(-not(Test-Path -LiteralPath $receipt)){throw 'Generated certificate creation receipt missing'}
    & $module {param($Path) Assert-HyperWatchStateTree $Path} $state
    $rsa=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
    try{if($rsa.Key.ExportPolicy.ToString() -ne 'None'){throw 'Generated private key is exportable'}}finally{$rsa.Dispose()}
    Remove-HyperWatchGeneratedCertificates $state
    if((Test-Path -LiteralPath $path) -or (Test-Path -LiteralPath $receipt)){throw 'Generated certificate or ownership receipt remained'}
    @{verdict='PASS';cases=3;generatedOnlyDisposableLeaf=$true;protectedCreationReceipt=$true;nativeConsumerChecks=$true;certificateRemoved=$true}|ConvertTo-Json -Compress
}finally{
    if($thumb -and (Test-Path -LiteralPath ('Cert:\LocalMachine\My\'+$thumb))){
        # Preserve the receipt and report failure rather than force deletion if
        # the normal product consumer/ownership checks did not permit removal.
        Write-Warning ('Certificate fixture retained its recovery receipt at '+$state)
    }elseif(Test-Path -LiteralPath $state){
        if((Split-Path $state -Parent).TrimEnd('\') -ne ([IO.Path]::GetPathRoot($env:WINDIR)).TrimEnd('\') -or (Split-Path $state -Leaf) -notmatch '^HyperWatch-Certificate-Fixture-[0-9a-f]{32}$'){throw 'Fixture cleanup escaped its root'}
        & $module {param($Path) Assert-HyperWatchStateTree $Path} $state
        Remove-Item -LiteralPath $state -Recurse -Force -ErrorAction Stop
    }
}
