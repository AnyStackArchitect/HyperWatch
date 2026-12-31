# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$source=Get-Content (Join-Path $PSScriptRoot '..\scripts\Uninstall-HyperWatch.ps1') -Raw
$start=$source.IndexOf('    # If Setup created the site')
$end=$source.IndexOf('    if($state.iis.appPoolCreated',$start)
if($start -lt 0 -or $end -le $start){throw 'Production SNI cleanup block missing.'}
$cleanup=[scriptblock]::Create($source.Substring($start,$end-$start))
$thumb='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
$siteName='FixtureOwned';$script:removed=0;$script:reservation=$true
function Get-Website {[CmdletBinding()]param() return @()}
function Get-WebBinding {[CmdletBinding()]param([string]$Name,[string]$Protocol) return @()}
function Get-ChildItem {
    [CmdletBinding()]param([string]$Path)
    if($Path -ne 'IIS:\SslBindings'){throw 'Unexpected provider path'}
    if($script:reservation){[pscustomobject]@{Host='fixture.example';Port=443;Thumbprint=$script:bindingThumb;PSChildName='!443!fixture.example'}}
}
function Remove-Item {
    [CmdletBinding()]param([string]$Path,[switch]$Force)
    if($Path -ne 'IIS:\SslBindings\!443!fixture.example'){throw 'Unexpected mutation'}
    $script:removed++;$script:reservation=$false
}
function Reset-Ledger($Ownership){
    $script:removed=0;$script:reservation=$true;$script:bindingThumb=$thumb
    $script:state=[pscustomobject]@{iis=[pscustomobject]@{siteCreated=$true;hostName='fixture.example';certificateThumbprint=$thumb}}
    if($null -ne $Ownership){$script:state.iis|Add-Member -NotePropertyName sniReservationCreated -NotePropertyValue $Ownership}
}
$cases=0
Reset-Ledger $false
. $cleanup
if($script:removed -or -not $script:reservation){throw 'Concurrent unowned same-certificate reservation was removed.'};$cases++
Reset-Ledger $true
. $cleanup
if($script:removed -ne 1 -or $script:reservation){throw 'Explicit owned reservation was not removed.'};$cases++
Reset-Ledger $true
$script:bindingThumb='BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';$rejected=$false
try{. $cleanup}catch{if($_.Exception.Message -notmatch 'does not match Setup-owned certificate'){throw};$rejected=$true}
if(-not $rejected -or $script:removed){throw 'Changed certificate reservation was mutated.'};$cases++
Reset-Ledger $null
. $cleanup
if($script:removed -ne 1){throw 'Historical protected site ownership handling changed.'};$cases++

# Exercise the shipped Modify and compensation entry points. The mock exposes
# the same distinct IIS creation and live paths observed on Windows Server.
& {
    $tokens=$null;$errors=$null
    $setupPath=Join-Path $PSScriptRoot '..\scripts\Setup-HyperWatch.ps1'
    $ast=[Management.Automation.Language.Parser]::ParseFile($setupPath,[ref]$tokens,[ref]$errors)
    if($errors.Count){throw 'Setup syntax error.'}
    $functions=@('Get-IisBindingThumbprint','Get-HyperWatchIisSniReservations','Get-HyperWatchIisSniThumbprint',
        'Get-HyperWatchIisCertificateSiteBinding','Assert-HyperWatchIisCertificateHostExclusive',
        'Remove-HyperWatchIisSniReservation','New-HyperWatchIisRenewalReservation','Ensure-IisSite','Restore-HyperWatchIisCertificateIfChanged')
    foreach($definition in $ast.FindAll({param($node)
        $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $functions
    },$true)){. ([scriptblock]::Create($definition.Extent.Text))}

    $HostName='fixture.example'
    $SiteName='FixtureOwned';$IisAppPoolName='FixtureOwned';$script:IisSitePath='C:\OwnedSite'
    $TestLocalSystem=$false;$Action='Modify';$CertificateThumbprint='B'*40
    $script:previousThumb='A'*40
    $script:targetThumb=$CertificateThumbprint
    $script:foreignThumb='C'*40

    function Test-StateProperty($Object,$Name){return $null -ne $Object.PSObject.Properties[$Name]}
    function Set-StateProperty($Object,$Name,$Value){$Object.$Name=$Value}
    function Save-State($Ledger){$script:saved=[string]$Ledger.iis.certificateThumbprint}
    function Assert-HyperWatchSetupHttpsCertificate($Ledger){}
    function Assert-SafeIisSitePath($Path){}
    function Import-Module {}
    function Push-Location {}
    function Pop-Location {}
    function Get-Website {
        [CmdletBinding()]param([string]$Name)
        [pscustomobject]@{Name=$SiteName;PhysicalPath=$IisSitePath;ApplicationPool=$IisAppPoolName}
        if(-not $Name -and $script:sharedHost){[pscustomobject]@{Name='FixtureForeign'}}
    }
    function Get-WebBinding {
        [CmdletBinding()]param([string]$Name,[string]$Protocol)
        $entry=[pscustomobject]@{bindingInformation=('*:443:'+$HostName);sslFlags=1;protocol='https'}
        if($Name -eq $SiteName -or ($Name -eq 'FixtureForeign' -and $script:sharedHost)){$entry}
        if($Name -eq $SiteName -and $script:duplicateBinding){$entry}
    }
    function Get-WebApplication {return [pscustomobject]@{PhysicalPath=(Join-Path $IisSitePath 'app')}}
    function Select-String {return $true}
    function Test-Path {
        param([string]$Path,[string]$PathType)
        return $Path -ne ('0.0.0.0!443!'+$HostName)
    }
    function Get-Item {
        [CmdletBinding(DefaultParameterSetName='Path')]
        param([Parameter(Position=0,ParameterSetName='Path')][string]$Path,[Parameter(ParameterSetName='Literal')][string]$LiteralPath)
        if($Path -like 'IIS:\AppPools\*'){return [pscustomobject]@{managedRuntimeVersion='v4.0';managedPipelineMode='Integrated'}}
        $certPath=if($LiteralPath){$LiteralPath}else{$Path}
        return [pscustomobject]@{Thumbprint=$certPath.Substring($certPath.Length-40);HasPrivateKey=$true;
            NotBefore=[datetime]::UtcNow.AddDays(-1);NotAfter=[datetime]::UtcNow.AddDays(1);
            EnhancedKeyUsageList=@([pscustomobject]@{ObjectId='1.3.6.1.5.5.7.3.1'})}
    }
    function Get-ChildItem {
        [CmdletBinding()]param([string]$Path)
        if($Path -ne 'IIS:\SslBindings'){throw 'Unexpected SSL lookup'}
        [pscustomobject]@{Host='unrelated.example';Port=443;Thumbprint=$script:foreignThumb;PSChildName='!443!unrelated.example';Store='My'}
        if($script:liveThumb){
            [pscustomobject]@{Host=$HostName;Port=443;Thumbprint=$script:liveThumb;PSChildName=$script:liveChild;Store=$script:liveStore}
        }
    }
    function Remove-Item {
        [CmdletBinding()]param([string]$Path,[switch]$Force)
        if($Path -cne ('IIS:\SslBindings\!443!'+$HostName) -or -not $script:liveThumb){throw 'Wrong live removal path'}
        $script:removedThumbprints.Add($script:liveThumb)
        $script:liveThumb=''
    }
    function New-Item {
        [CmdletBinding()]param([string]$Path,$Value,[int]$SSLFlags)
        if($Path -cne ('0.0.0.0!443!'+$HostName) -or $SSLFlags -ne 1){throw 'Wrong SNI creation path'}
        if($script:liveThumb){throw 'Cannot create a file when that file already exists'}
        if($Value.Thumbprint -ceq $script:targetThumb -and $script:replacementFailure){
            if($script:replacementFailure -ceq 'foreign-entry'){$script:liveThumb=$script:foreignThumb}
            throw 'Injected replacement failure'
        }
        $script:liveThumb=$Value.Thumbprint
        $script:createdThumbprints.Add($script:liveThumb)
    }
    function Initialize-RenewalCase {
        $script:IisCertificateChangedThisRun=$false
        $script:IisOriginalReservationRemoved=$false
        $script:IisReplacementReservationCreated=$false
        $script:PreviousIisCertificateThumbprint=''
        $script:liveThumb=$script:previousThumb
        $script:liveChild='!443!'+$HostName
        $script:liveStore='My'
        $script:saved=$script:previousThumb
        $script:replacementFailure=''
        $script:sharedHost=$false;$script:duplicateBinding=$false
        $script:createdThumbprints=[Collections.Generic.List[string]]::new()
        $script:removedThumbprints=[Collections.Generic.List[string]]::new()
        return [pscustomobject]@{iis=[pscustomobject]@{siteCreated=$true;sniReservationCreated=$true;
            sitePath=$IisSitePath;certificateThumbprint=$script:previousThumb}}
    }

    $ledger=Initialize-RenewalCase
    Ensure-IisSite $ledger
    if($script:removedThumbprints.Count -ne 1 -or $script:removedThumbprints[0] -cne $script:previousThumb -or
       $script:liveThumb -cne $script:targetThumb -or $script:saved -cne $script:targetThumb){throw 'Owned SNI renewal did not replace the live IIS child.'}
    $script:renewalCases=1
    Restore-HyperWatchIisCertificateIfChanged $ledger
    Restore-HyperWatchIisCertificateIfChanged $ledger
    if($script:removedThumbprints.Count -ne 2 -or $script:removedThumbprints[1] -cne $script:targetThumb -or
       $script:liveThumb -cne $script:previousThumb -or $script:saved -cne $script:previousThumb){throw 'Owned SNI compensation did not restore the original mapping.'}
    $script:renewalCases++

    $ledger=Initialize-RenewalCase
    $script:replacementFailure='empty'
    try{Ensure-IisSite $ledger;throw 'Expected replacement failure.'}catch{if($_.Exception.Message -cne 'Injected replacement failure'){throw}}
    if($script:removedThumbprints.Count -ne 1 -or $script:liveThumb -cne $script:previousThumb -or
       $script:saved -cne $script:previousThumb -or $script:IisCertificateChangedThisRun){throw 'Failed creation did not restore the removed original.'}
    $script:renewalCases++

    $ledger=Initialize-RenewalCase
    $script:replacementFailure='foreign-entry'
    try{Ensure-IisSite $ledger;throw 'Expected replacement failure.'}catch{
        if($_.Exception.Message -notlike '*cannot prove the reservation belongs to this transaction*'){throw}
    }
    if($script:removedThumbprints.Count -ne 1 -or $script:liveThumb -cne $script:foreignThumb -or $script:createdThumbprints.Count){
        throw 'Compensation changed an unowned reservation.'
    }
    $script:renewalCases++

    $ledger=Initialize-RenewalCase
    $ledger.iis.sniReservationCreated=$false
    try{Ensure-IisSite $ledger;throw 'Expected ownership refusal.'}catch{
        if($_.Exception.Message -notlike '*requires a Setup-owned IIS site and SNI reservation*'){throw}
    }
    if($script:removedThumbprints.Count -or $script:createdThumbprints.Count){throw 'An explicitly unowned SNI reservation was mutated.'}
    $script:renewalCases++

    $ledger=Initialize-RenewalCase
    $ledger.iis.PSObject.Properties.Remove('sniReservationCreated')
    Ensure-IisSite $ledger
    if($script:liveThumb -cne $script:targetThumb){throw 'Older protected ledger lost owned certificate renewal.'}
    $script:renewalCases++

    $ledger=Initialize-RenewalCase
    $script:IisCertificateChangedThisRun=$true
    $script:PreviousIisCertificateThumbprint=$script:previousThumb
    Restore-HyperWatchIisCertificateIfChanged $ledger
    if($script:removedThumbprints.Count -or $script:createdThumbprints.Count -or
       $script:liveThumb -cne $script:previousThumb -or $script:IisCertificateChangedThisRun){throw 'Compensation churned an already-correct original reservation.'}
    $script:renewalCases++

    foreach($unexpected in @('store','child')){
        $ledger=Initialize-RenewalCase
        $script:IisCertificateChangedThisRun=$true
        $script:PreviousIisCertificateThumbprint=$script:previousThumb
        if($unexpected -ceq 'store'){$script:liveStore='WebHosting'}
        else{$script:liveChild='0.0.0.0!443!'+$HostName}
        try{Restore-HyperWatchIisCertificateIfChanged $ledger;throw 'Expected refusal to credit matching thumbprint alone.'}catch{
            if($_.Exception.Message -notlike '*Unexpected IIS SSL provider child name or certificate store*'){throw}
        }
        if($script:removedThumbprints.Count -or $script:createdThumbprints.Count -or -not $script:IisCertificateChangedThisRun){
            throw 'An unexpected store or provider name was credited as proven restoration.'
        }
        $script:renewalCases++
    }

    $ledger=Initialize-RenewalCase
    $script:sharedHost=$true
    try{Ensure-IisSite $ledger;throw 'Expected shared host refusal before renewal.'}catch{
        if($_.Exception.Message -notlike '*Another IIS site references the selected HTTPS hostname*'){throw}
    }
    if($script:removedThumbprints.Count -or $script:createdThumbprints.Count){throw 'Renewal touched a shared reservation.'}
    $script:renewalCases++

    $ledger=Initialize-RenewalCase
    Ensure-IisSite $ledger
    $script:sharedHost=$true
    try{Restore-HyperWatchIisCertificateIfChanged $ledger;throw 'Expected shared host refusal before compensation.'}catch{
        if($_.Exception.Message -notlike '*Another IIS site references the selected HTTPS hostname*'){throw}
    }
    if($script:removedThumbprints.Count -ne 1 -or $script:liveThumb -cne $script:targetThumb -or
       -not $script:IisCertificateChangedThisRun){throw 'Compensation touched a shared reservation.'}
    $script:renewalCases++

    $ledger=Initialize-RenewalCase
    $script:IisCertificateChangedThisRun=$true
    $script:PreviousIisCertificateThumbprint=$script:previousThumb
    $script:duplicateBinding=$true
    try{Restore-HyperWatchIisCertificateIfChanged $ledger;throw 'Expected ambiguous IIS site refusal.'}catch{
        if($_.Exception.Message -notlike '*Expected exactly one IIS site binding for certificate maintenance*'){throw}
    }
    if($script:removedThumbprints.Count -or $script:createdThumbprints.Count -or
       -not $script:IisCertificateChangedThisRun){throw 'Ambiguous IIS site was credited as proven restoration.'}
    $script:renewalCases++
}
@{verdict='PASS';cases=$cases;renewalCases=$script:renewalCases;productionBlockExecuted=$true;systemResourcesMutated=$false}|ConvertTo-Json -Compress
