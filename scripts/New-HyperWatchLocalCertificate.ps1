# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)][string]$HostName,
    [string]$SetupStateRoot=''
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
# HW-45: Setup shows the helper's own reason. A wrapped PowerShell error record
# lost the start of the message, so report every refusal as one JSON line.
trap {
    [pscustomobject]@{ok=$false;error=[string]$_.Exception.Message} | ConvertTo-Json -Compress
    exit 1
}

$hostnameValue=$HostName.Trim()
if($hostnameValue.Length -lt 1 -or $hostnameValue.Length -gt 253 -or $hostnameValue.EndsWith('.')){
    throw 'Enter a DNS hostname without a trailing dot before creating a local certificate.'
}
foreach($label in @($hostnameValue -split '\.')){
    if($label.Length -lt 1 -or $label.Length -gt 63 -or $label -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$'){
        throw 'The requested HTTPS hostname is invalid. Enter a valid DNS hostname first.'
    }
}
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
if(-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){
    throw 'Run HyperWatch Setup elevated before creating a local certificate.'
}
# HW-01/HW-02: a pending Windows restart blocks Install at System Check. Refuse
# before creating a certificate so a restart cannot strand an unused one.
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupPrerequisites.psm1') -ErrorAction Stop
if(Test-HyperWatchSetupPendingReboot){
    throw 'Windows has a pending restart. Restart Windows, then run HyperWatch Setup again before creating a local certificate. No certificate was created.'
}
# The same for a server that System Check refuses.
Assert-HyperWatchDedicatedServer
$created=$null
if(-not $SetupStateRoot){$SetupStateRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup'}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
$receiptRoot=Join-Path $SetupStateRoot 'certificates'
Initialize-HyperWatchStateDirectory $SetupStateRoot
Initialize-HyperWatchStateDirectory $receiptRoot
try{
    $created=New-SelfSignedCertificate -DnsName $hostnameValue -CertStoreLocation 'Cert:\LocalMachine\My' `
        -Type SSLServerAuthentication -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 `
        -KeyExportPolicy NonExportable -KeyUsage DigitalSignature,KeyEncipherment `
        -NotAfter (Get-Date).AddYears(1) -ErrorAction Stop
    if(-not $created -or -not $created.Thumbprint){throw 'Certificate creation did not return a thumbprint.'}
    $thumb=([string]$created.Thumbprint).Replace(' ','').ToUpperInvariant()
    if($thumb -notmatch '^[0-9A-F]{40}$'){throw 'Certificate creation returned an invalid thumbprint.'}
    $cert=Get-Item -LiteralPath ('Cert:\LocalMachine\My\'+$thumb) -ErrorAction Stop
    $eku=@($cert.EnhancedKeyUsageList | ForEach-Object {[string]$_.ObjectId})
    if(-not $cert.HasPrivateKey -or $cert.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or
       $cert.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow -or
       $eku -notcontains '1.3.6.1.5.5.7.3.1' -or
       -not $cert.Subject.Equals($cert.Issuer,[StringComparison]::OrdinalIgnoreCase)){
        throw 'The generated certificate did not meet HyperWatch local evaluation requirements.'
    }
    # Certificate is deliberately NOT imported into LocalMachine/Root.
    # A client must explicitly establish trust for the evaluation endpoint.
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$rawHash=[BitConverter]::ToString($sha.ComputeHash($cert.RawData)).Replace('-','')}finally{$sha.Dispose()}
    Write-HyperWatchStateJson (Join-Path $receiptRoot ($thumb+'.json')) @{
        formatVersion=1;createdBySetup=$true;thumbprint=$thumb;rawSha256=$rawHash
        subject=$cert.Subject;hostname=$hostnameValue;createdUtc=[DateTime]::UtcNow.ToString('o')
    }
    [pscustomobject]@{
        ok=$true
        hostname=$hostnameValue
        thumbprint=$thumb
        expires=$cert.NotAfter.ToUniversalTime().ToString('o')
        clientTrust='manual'
    } | ConvertTo-Json -Compress
}catch{
    $reason=$_.Exception.Message
    if($null -ne $created -and $created.Thumbprint){
        try{Remove-Item -LiteralPath ('Cert:\LocalMachine\My\'+([string]$created.Thumbprint).Replace(' ','')) -Force -ErrorAction Stop}
        catch{throw "Local certificate creation failed and its temporary certificate may require manual cleanup. Thumbprint=$($created.Thumbprint). Original: $reason; cleanup: $($_.Exception.Message)"}
    }
    throw "Local certificate creation failed: $reason"
}
