# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Read-HyperWatchTransientCredential {
    [CmdletBinding()]
    param([switch]$Required)
    if(-not $Required){return $null}
    $raw=[Console]::In.ReadToEnd()
    if([string]::IsNullOrWhiteSpace($raw) -or $raw.Length -gt 8192){throw 'Stored credential input is missing or too large.'}
    try{$request=$raw | ConvertFrom-Json -ErrorAction Stop}catch{throw 'Stored credential input is not valid JSON.'}
    $username=([string]$request.username).Trim()
    $password=[string]$request.password
    if([string]::IsNullOrWhiteSpace($username) -or $username.Length -gt 256 -or $username -match '[\r\n\0]'){
        throw 'Stored credential username is invalid.'
    }
    if([string]::IsNullOrEmpty($password) -or $password.Length -gt 4096 -or $password -match '[\r\n\0]'){
        throw 'Stored credential password is invalid.'
    }
    try{
        $secure=ConvertTo-SecureString $password -AsPlainText -Force
        return [pscredential]::new($username,$secure)
    }finally{
        $password=$null
        if($request.PSObject.Properties.Name -contains 'password'){$request.password=$null}
        $raw=$null
    }
}

function Open-HyperWatchStandaloneSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)][string]$ComputerName,
        [pscredential]$Credential=$null
    )
    if([string]::IsNullOrWhiteSpace($ComputerName) -or $ComputerName.Length -gt 255 -or $ComputerName -notmatch '^[A-Za-z0-9][A-Za-z0-9._:-]*$'){
        throw 'Standalone WinRM endpoint is invalid.'
    }
    $options=New-PSSessionOption -OpenTimeout 15000 -OperationTimeout 180000
    # Use Kerberos for domain-joined Collector identity. Implicit Negotiate over
    # HTTP can fail when the host is not in TrustedHosts, and must not fall back
    # to weaker NTLM or broaden TrustedHosts for default credentials.
    $authentication=if($Credential){'Negotiate'}else{'Kerberos'}
    $base=@{ComputerName=$ComputerName;Authentication=$authentication;SessionOption=$options;ErrorAction='Stop'}
    if($Credential){$base.Credential=$Credential}
    $sslError=$null
    try{
        $session=New-PSSession @base -UseSSL
        return [pscustomobject]@{Session=$session;Transport='https';TrustedHostsUsed=$false}
    }catch{$sslError=$_.Exception.Message}

    # A TrustedHosts entry suppresses WinRM's HTTP identity check; it does not
    # authenticate the peer selected by DNS or the network. Never let an HTTPS
    # failure cause a stored credential to participate in an HTTP exchange.
    if($Credential){
        throw "Stored-credential WinRM requires HTTPS; HTTP fallback is disabled. HTTPS error: $sslError"
    }
    try{
        $session=New-PSSession @base
        return [pscustomobject]@{Session=$session;Transport='http';TrustedHostsUsed=$false}
    }catch{
        $httpError=$_.Exception.Message
        throw "WinRM session establishment failed. HTTPS: $sslError HTTP: $httpError"
    }
}

Export-ModuleMember -Function Read-HyperWatchTransientCredential,Open-HyperWatchStandaloneSession
