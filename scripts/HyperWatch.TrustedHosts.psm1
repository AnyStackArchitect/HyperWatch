# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop

function Get-HyperWatchTrustedHostsStateRoot {
    if($env:HYPERWATCH_HOST_HELPER_STATE_DIR -and $env:NODE_ENV -eq 'test'){
        return [IO.Path]::GetFullPath([string]$env:HYPERWATCH_HOST_HELPER_STATE_DIR)
    }
    return (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-HostHelper')
}
function Assert-HyperWatchExactHost([string]$HostName){
    $value=([string]$HostName).Trim()
    if([string]::IsNullOrWhiteSpace($value) -or $value.Length -gt 255 -or $value -match '[\r\n\0,*?]' -or
       $value -notmatch '^[A-Za-z0-9][A-Za-z0-9._:-]*$'){
        throw 'TrustedHosts entry must be one exact host name or address; wildcards and lists are not allowed.'
    }
    return $value
}
function Get-HyperWatchTrustedHostsEntries {
    try{$raw=[string](Get-Item -LiteralPath WSMan:\localhost\Client\TrustedHosts -ErrorAction Stop).Value}
    catch{throw "TrustedHosts could not be read: $($_.Exception.Message)"}
    return @($raw -split ',' | ForEach-Object {$_.Trim()} | Where-Object {$_})
}
function Protect-HyperWatchTrustedHostsState([string]$Root){
    Initialize-HyperWatchStateDirectory $Root
}
function Read-HyperWatchTrustedHostsLedger {
    $root=Get-HyperWatchTrustedHostsStateRoot
    Protect-HyperWatchTrustedHostsState $root
    $path=Join-Path $root 'trusted-hosts.json'
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){return [ordered]@{version=1;owned=@()}}
    Assert-HyperWatchStateObject $path
    try{$value=Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop}
    catch{throw 'HyperWatch TrustedHosts ownership ledger is unreadable.'}
    if([int]$value.version -ne 1){throw 'HyperWatch TrustedHosts ownership ledger version is unsupported.'}
    $owned=@()
    foreach($entry in @($value.owned)){$owned+=Assert-HyperWatchExactHost ([string]$entry)}
    $ledger=[ordered]@{version=1;owned=@($owned | Sort-Object -Unique)}
    $pending=$value.PSObject.Properties['pending']
    if($pending -and $pending.Value){
        $hostValue=Assert-HyperWatchExactHost ([string]$pending.Value.host)
        if($pending.Value.beforePresent -isnot [bool]){throw 'TrustedHosts recovery intent is invalid.'}
        # Recover only the intended host; preserve unrelated administrative edits.
        $entries=@(Get-HyperWatchTrustedHostsEntries | Where-Object {-not $_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)})
        if($pending.Value.beforePresent){$entries+= $hostValue}
        Set-Item -LiteralPath WSMan:\localhost\Client\TrustedHosts -Value ($entries -join ',') -Force -ErrorAction Stop
        Write-HyperWatchTrustedHostsLedger $ledger
    }
    return $ledger
}
function Write-HyperWatchTrustedHostsLedger($Ledger){
    $root=Get-HyperWatchTrustedHostsStateRoot
    Protect-HyperWatchTrustedHostsState $root
    $path=Join-Path $root 'trusted-hosts.json'
    $body=[ordered]@{version=1;owned=@($Ledger.owned | Sort-Object -Unique)}
    if($Ledger.Contains('pending')){$body.pending=$Ledger.pending}
    Write-HyperWatchStateJson $path $body
}
function Write-HyperWatchTrustedHostsIntent($Ledger,[string]$HostValue,[bool]$BeforePresent){
    $intent=[ordered]@{version=1;owned=@($Ledger.owned);pending=[ordered]@{host=$HostValue;beforePresent=$BeforePresent}}
    Write-HyperWatchTrustedHostsLedger $intent
}
function Get-HyperWatchTrustedHostStatus([string]$HostName){
    $hostValue=Assert-HyperWatchExactHost $HostName
    $ledger=Read-HyperWatchTrustedHostsLedger
    $entries=@(Get-HyperWatchTrustedHostsEntries)
    [pscustomobject]@{
        host=$hostValue
        present=[bool](@($entries | Where-Object {$_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)}).Count)
        owned=[bool](@($ledger.owned | Where-Object {$_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)}).Count)
    }
}
function Add-HyperWatchTrustedHost([string]$HostName){
    $hostValue=Assert-HyperWatchExactHost $HostName
    $ledger=Read-HyperWatchTrustedHostsLedger
    $entries=@(Get-HyperWatchTrustedHostsEntries)
    $existing=@($entries | Where-Object {$_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)})
    if($existing.Count){return [pscustomobject]@{ok=$true;host=$hostValue;present=$true;owned=[bool](@($ledger.owned | Where-Object {$_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)}).Count);changed=$false}}
    $previousValue=($entries -join ',')
    $newEntries=@($entries + $hostValue)
    $previousOwned=@($ledger.owned)
    Write-HyperWatchTrustedHostsIntent $ledger $hostValue $false
    try{
        Set-Item -LiteralPath WSMan:\localhost\Client\TrustedHosts -Value ($newEntries -join ',') -Force -ErrorAction Stop
        if(-not @(Get-HyperWatchTrustedHostsEntries | Where-Object {$_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)}).Count){throw 'TrustedHosts addition could not be confirmed.'}
        $ledger.owned=@($ledger.owned + $hostValue | Sort-Object -Unique)
        Write-HyperWatchTrustedHostsLedger $ledger
    }catch{
        $ledgerError=$_.Exception
        try{
            Set-Item -LiteralPath WSMan:\localhost\Client\TrustedHosts -Value $previousValue -Force -ErrorAction Stop
            Write-HyperWatchTrustedHostsLedger ([ordered]@{version=1;owned=$previousOwned})
        }
        catch{throw "TrustedHosts mutation became indeterminate after ownership-ledger failure; manual repair is required. Ledger: $($ledgerError.Message) Restore: $($_.Exception.Message)"}
        throw "TrustedHosts mutation was rolled back because its ownership ledger could not be committed: $($ledgerError.Message)"
    }
    [pscustomobject]@{ok=$true;host=$hostValue;present=$true;owned=$true;changed=$true}
}
function Remove-HyperWatchTrustedHost([string]$HostName){
    $hostValue=Assert-HyperWatchExactHost $HostName
    $ledger=Read-HyperWatchTrustedHostsLedger
    $entries=@(Get-HyperWatchTrustedHostsEntries)
    $owned=@($ledger.owned | Where-Object {$_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)})
    if(-not $owned.Count){return [pscustomobject]@{ok=$true;host=$hostValue;present=[bool](@($entries | Where-Object {$_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)}).Count);owned=$false;changed=$false}}
    $previousValue=($entries -join ',')
    $remaining=@($entries | Where-Object {-not $_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)})
    $previousOwned=@($ledger.owned)
    Write-HyperWatchTrustedHostsIntent $ledger $hostValue ([bool](@($entries | Where-Object {$_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)}).Count))
    try{
        Set-Item -LiteralPath WSMan:\localhost\Client\TrustedHosts -Value ($remaining -join ',') -Force -ErrorAction Stop
        if(@(Get-HyperWatchTrustedHostsEntries | Where-Object {$_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)}).Count){throw 'TrustedHosts removal could not be confirmed.'}
        $ledger.owned=@($ledger.owned | Where-Object {-not $_.Equals($hostValue,[StringComparison]::OrdinalIgnoreCase)})
        Write-HyperWatchTrustedHostsLedger $ledger
    }catch{
        $ledgerError=$_.Exception
        try{
            Set-Item -LiteralPath WSMan:\localhost\Client\TrustedHosts -Value $previousValue -Force -ErrorAction Stop
            Write-HyperWatchTrustedHostsLedger ([ordered]@{version=1;owned=$previousOwned})
        }
        catch{throw "TrustedHosts removal became indeterminate after ownership-ledger failure; manual repair is required. Ledger: $($ledgerError.Message) Restore: $($_.Exception.Message)"}
        throw "TrustedHosts removal was rolled back because its ownership ledger could not be committed: $($ledgerError.Message)"
    }
    [pscustomobject]@{ok=$true;host=$hostValue;present=$false;owned=$false;changed=$true}
}
function Remove-HyperWatchOwnedTrustedHosts {
    $path=Join-Path (Get-HyperWatchTrustedHostsStateRoot) 'trusted-hosts.json'
    if(-not(Test-Path -LiteralPath $path)){return}
    $ledger=Read-HyperWatchTrustedHostsLedger
    foreach($hostValue in @($ledger.owned)){$null=Remove-HyperWatchTrustedHost $hostValue}
    $after=Read-HyperWatchTrustedHostsLedger
    if(@($after.owned).Count){throw 'Owned TrustedHosts entries remain; service removal is refused.'}
    Assert-HyperWatchStateObject $path
    Remove-Item -LiteralPath $path -Force -ErrorAction Stop
}
Export-ModuleMember -Function Get-HyperWatchTrustedHostStatus,Add-HyperWatchTrustedHost,Remove-HyperWatchTrustedHost,Remove-HyperWatchOwnedTrustedHosts
