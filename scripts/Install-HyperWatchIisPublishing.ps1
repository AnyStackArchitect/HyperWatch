# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [string]$SitePath = '',
    [string]$IisAppPoolIdentity = '',
    [string]$AdminGroupSid = '',
    [string]$OperatorGroupSid = '',
    [string]$ReaderGroupSid = '',
    [Parameter(Mandatory=$true)][string]$StatePath,
    [switch]$Restore,
    [switch]$TestMode
)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
$PowerShellExe=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$IcaclsExe=Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe'
$FsutilExe=Join-Path ([Environment]::GetFolderPath('System')) 'fsutil.exe'
if(-not(Test-Path -LiteralPath $PowerShellExe -PathType Leaf)){throw 'Windows PowerShell was not found in System32.'}
if(-not(Test-Path -LiteralPath $IcaclsExe -PathType Leaf)){throw 'icacls.exe was not found in System32.'}
if(-not(Test-Path -LiteralPath $FsutilExe -PathType Leaf)){throw 'fsutil.exe was not found in System32.'}

Import-Module WebAdministration -ErrorAction Stop
$Root=Split-Path -Parent $PSScriptRoot

function Get-NormalizedPath([string]$Path) {
    $expanded=[Environment]::ExpandEnvironmentVariables($Path)
    return [IO.Path]::GetFullPath($expanded).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
}

function Assert-HyperWatchPathNoReparse([string]$Path,[string]$Label) {
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    $current=$full
    while($current -and -not $current.Equals($root,[StringComparison]::OrdinalIgnoreCase)){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "$Label cannot traverse a reparse point or junction: $current"
            }
        }
        $parent=Split-Path -Parent $current
        if(-not $parent -or $parent.Equals($current,[StringComparison]::OrdinalIgnoreCase)){break}
        $current=$parent
    }
}

function Assert-HyperWatchManagedFileTarget([string]$Path,[string]$Label) {
    Assert-HyperWatchPathNoReparse $Path $Label
    if(-not(Test-Path -LiteralPath $Path)){return}
    if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){throw "$Label must be a regular file: $Path"}
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "$Label must not be a reparse point: $Path"}
    $links=@(& $FsutilExe hardlink list $Path 2>$null | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if($LASTEXITCODE -ne 0){throw "$Label hard-link identity could not be proven: $Path"}
    if($links.Count -ne 1){throw "$Label must be a single-link regular file: $Path"}
}

function Set-HyperWatchProtectedWebConfigAcl([string]$Path,[string]$PoolSid) {
    Assert-HyperWatchManagedFileTarget $Path 'Protected IIS web.config'
    [void][System.Security.Principal.SecurityIdentifier]::new($PoolSid)
    $systemSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-18'
    $adminsSid=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $poolSecuritySid=[System.Security.Principal.SecurityIdentifier]$PoolSid
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }
    $acl.SetOwner($adminsSid)
    foreach($entry in @(
        [pscustomobject]@{Sid=$systemSid;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$adminsSid;Rights=[System.Security.AccessControl.FileSystemRights]::FullControl},
        [pscustomobject]@{Sid=$poolSecuritySid;Rights=[System.Security.AccessControl.FileSystemRights]::Read}
    )){
        $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
            $entry.Sid,$entry.Rights,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop

    $verify=Get-Acl -LiteralPath $Path -ErrorAction Stop
    if(-not $verify.AreAccessRulesProtected){throw 'Protected IIS web.config still inherits permissions.'}
    try {
        $verifyOwner=([System.Security.Principal.NTAccount]::new([string]$verify.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value
    } catch {
        try { $verifyOwner=([System.Security.Principal.SecurityIdentifier]::new([string]$verify.Owner)).Value }
        catch { throw 'Protected IIS web.config owner SID could not be resolved.' }
    }
    if($verifyOwner -ne 'S-1-5-32-544'){throw "Protected IIS web.config owner is not local Administrators: $verifyOwner"}

    $allowed=@('S-1-5-18','S-1-5-32-544',$PoolSid) | Select-Object -Unique
    $seen=@{}
    $dangerous=[System.Security.AccessControl.FileSystemRights]::Write -bor
        [System.Security.AccessControl.FileSystemRights]::Delete -bor
        [System.Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
    foreach($rule in @($verify.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        $sid=[string]$rule.IdentityReference.Value
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or $sid -notin $allowed){
            throw "Protected IIS web.config contains an unexpected ACE for SID $sid."
        }
        if($rule.InheritanceFlags -ne [System.Security.AccessControl.InheritanceFlags]::None -or
           $rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None){
            throw "Protected IIS web.config contains inherited/propagating rights for SID $sid."
        }

        if($sid -in @('S-1-5-18','S-1-5-32-544')){
            if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::FullControl) -ne [System.Security.AccessControl.FileSystemRights]::FullControl){
                throw "Protected IIS web.config does not grant FullControl to trusted SID $sid."
            }
        } else {
            if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Read) -ne [System.Security.AccessControl.FileSystemRights]::Read){
                throw "Protected IIS web.config does not grant required read access to app-pool SID $sid."
            }
            if(($rule.FileSystemRights -band $dangerous) -ne 0){
                throw "Protected IIS web.config grants mutable access to app-pool SID $sid."
            }
        }
        $seen[$sid]=$true
    }
    foreach($requiredSid in @('S-1-5-18','S-1-5-32-544',$PoolSid) | Select-Object -Unique){
        if(-not $seen.ContainsKey([string]$requiredSid)){throw "Protected IIS web.config is missing required SID $requiredSid."}
    }
}

function Get-HyperWatchSite([string]$Path) {
    $normalized=Get-NormalizedPath $Path
    $matches=@(Get-Website | Where-Object {
        try { (Get-NormalizedPath ([string]$_.PhysicalPath)).Equals($normalized,[StringComparison]::OrdinalIgnoreCase) }
        catch { $false }
    })
    if ($matches.Count -ne 1) {
        throw "IIS publication requires exactly one IIS site whose physical path is '$normalized'. Matches=$($matches.Count)."
    }
    return $matches[0]
}

function Get-AuthSetting([string]$Location,[string]$Kind) {
    return [bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Location -Filter "system.webServer/security/authentication/$Kind" -Name enabled).Value
}

function Set-AuthSetting([string]$Location,[string]$Kind,[bool]$Value) {
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Location -Filter "system.webServer/security/authentication/$Kind" -Name enabled -Value $Value
}

function Get-AnonymousUserName([string]$Location) {
    return [string](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Location -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name userName).Value
}

function Set-AnonymousUserName([string]$Location,[string]$Value) {
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Location -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name userName -Value $Value
}

function ConvertTo-HyperWatchSslFlagsName {
    param($RawValue)
    if ($null -eq $RawValue) { return 'None' }

    $text=([string]$RawValue).Trim()
    if (-not $text) { return 'None' }

    $numeric=0
    if (-not ([int]::TryParse($text,[ref]$numeric))) { return $text }
    if ($numeric -eq 0) { return 'None' }

    $knownMask=8 -bor 32 -bor 64 -bor 256
    if (($numeric -bor $knownMask) -ne $knownMask) {
        throw "IIS returned unsupported numeric sslFlags value '$numeric'."
    }

    $names=@()
    if (($numeric -band 8) -ne 0) { $names += 'Ssl' }
    if (($numeric -band 32) -ne 0) { $names += 'SslNegotiateCert' }
    if (($numeric -band 64) -ne 0) { $names += 'SslRequireCert' }
    if (($numeric -band 256) -ne 0) { $names += 'Ssl128' }
    return [string]::Join(',', $names)
}

function Get-SslFlags([string]$Location) {
    $raw=(Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Location -Filter 'system.webServer/security/access' -Name sslFlags).Value
    return (ConvertTo-HyperWatchSslFlagsName -RawValue $raw)
}

function Set-SslFlags([string]$Location,[string]$Value) {
    $normalized=ConvertTo-HyperWatchSslFlagsName -RawValue $Value
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $Location -Filter 'system.webServer/security/access' -Name sslFlags -Value $normalized
}
function Save-ManagedFile([string]$Path,[string]$Key) {
    Assert-HyperWatchManagedFileTarget $Path "IIS managed file '$Key'"
    $record=[ordered]@{path=$Path;existed=$false;backup=$null;acl=$null}
    if (Test-Path $Path -PathType Leaf) {
        $record.existed=$true
        $backup=Join-Path $StatePath ("file-$Key.bin")
        [IO.File]::WriteAllBytes($backup,[IO.File]::ReadAllBytes($Path))
        $record.backup=$backup
        $acl=Join-Path $StatePath ("file-$Key.acl.xml")
        Get-Acl -LiteralPath $Path | Export-Clixml -LiteralPath $acl
        $record.acl=$acl
    }
    return $record
}

function Restore-ManagedFile($Record) {
    $path=[string]$Record.path
    Assert-HyperWatchManagedFileTarget $path 'IIS rollback target'
    if ($Record.existed) {
        $parent=Split-Path -Parent $path
        if ($parent) { Assert-HyperWatchPathNoReparse $parent 'IIS rollback parent'; New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        Assert-HyperWatchManagedFileTarget ([string]$Record.backup) 'IIS rollback backup'
        [IO.File]::WriteAllBytes($path,[IO.File]::ReadAllBytes([string]$Record.backup))
        if ($Record.acl -and (Test-Path ([string]$Record.acl) -PathType Leaf)) {
            Set-Acl -LiteralPath $path -AclObject (Import-Clixml -LiteralPath ([string]$Record.acl))
        }
    } else {
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force -ErrorAction Stop
        }
        if (Test-Path -LiteralPath $path) {
            throw "IIS rollback could not remove transaction-created file: $path"
        }
    }
}

function ConvertTo-HyperWatchCertificateHashHex {
    param($Binding)
    $raw=$Binding.certificateHash
    if ($null -eq $raw) { return '' }

    $rawType=$raw.GetType()
    if ($raw -is [System.Array] -and $rawType.GetElementType() -eq [byte]) {
        if ($raw.Length -eq 0) { return '' }
        return ([BitConverter]::ToString($raw)).Replace('-','').ToLowerInvariant()
    }

    $text=([string]$raw).Trim().Replace('-','').Replace(' ','')
    if (-not $text) { return '' }
    if ($text -notmatch '^[0-9A-Fa-f]+$' -or ($text.Length % 2) -ne 0) {
        throw "IIS binding returned an invalid TLS certificate hash representation: '$([string]$raw)'"
    }
    return $text.ToLowerInvariant()
}

function Get-BindingFingerprint {
    param([string]$SiteName)
    return @(
        Get-WebBinding -Name $SiteName | ForEach-Object {
            $normalizedHash=ConvertTo-HyperWatchCertificateHashHex -Binding $_
            [ordered]@{
                protocol=[string]$_.protocol
                bindingInformation=[string]$_.bindingInformation
                certificateHash=$normalizedHash
                certificateStoreName=[string]$_.certificateStoreName
            }
        } | Sort-Object protocol,bindingInformation | ForEach-Object { $_ | ConvertTo-Json -Compress }
    ) -join '|'
}

function Assert-ProductionHttps {
    param([string]$SiteName)
    if ($TestMode) { return }
    $bindings=@(Get-WebBinding -Name $SiteName)
    if ($bindings.Count -eq 0) { throw 'HyperWatch IIS site has no bindings.' }
    $nonHttps=@($bindings | Where-Object { [string]$_.protocol -ne 'https' })
    if ($nonHttps.Count -gt 0) { throw 'Production HyperWatch publication permits HTTPS bindings only.' }
    $withoutCertificate=@($bindings | Where-Object {
        $normalizedHash=ConvertTo-HyperWatchCertificateHashHex -Binding $_
        [string]::IsNullOrWhiteSpace($normalizedHash)
    })
    if ($withoutCertificate.Count -gt 0) { throw 'Production HyperWatch HTTPS binding must retain a TLS certificate.' }
}

function Assert-IisStaticPublishingPrerequisites {
    $missing=@()
    foreach ($moduleName in @('StaticFileModule','DefaultDocumentModule')) {
        $simulateMissing=$TestMode -and ([string]$env:HYPERWATCH_TEST_MISSING_IIS_MODULE).Equals($moduleName,[StringComparison]::OrdinalIgnoreCase)
        if ($simulateMissing -or -not (Get-WebGlobalModule -Name $moduleName -ErrorAction SilentlyContinue)) {
            $missing += $moduleName
        }
    }
    if ($missing.Count -gt 0) {
        throw ('HyperWatch IIS publication requires the IIS Static Content and Default Document role services. Missing modules: ' + ($missing -join ', ') + '.')
    }
}

function Restore-State([string]$Path) {
    Assert-HyperWatchStateTree $Path
    $stateFile=Join-Path $Path 'state.json'
    if (-not (Test-Path $stateFile -PathType Leaf)) { throw "IIS rollback state not found: $stateFile" }
    $state=Get-Content $stateFile -Raw -Encoding UTF8 | ConvertFrom-Json
    $site=Get-HyperWatchSite ([string]$state.sitePath)
    if ([string]$site.Name -ne [string]$state.siteName) { throw 'IIS rollback site identity changed.' }
    $location=[string]$state.siteName
    $appLocation="$location/app"

    foreach($record in @($state.files)) { Restore-ManagedFile $record }

    if ($state.appExisted) {
        $existing=Get-WebApplication -Site $location -Name 'app' -ErrorAction SilentlyContinue
        if (-not $existing) {
            New-WebApplication -Site $location -Name 'app' -PhysicalPath ([string]$state.appPhysicalPath) -ApplicationPool ([string]$state.appPool) | Out-Null
        } else {
            Set-ItemProperty "IIS:\Sites\$location\app" -Name physicalPath -Value ([string]$state.appPhysicalPath)
            Set-ItemProperty "IIS:\Sites\$location\app" -Name applicationPool -Value ([string]$state.appPool)
        }
        Set-AuthSetting $appLocation 'anonymousAuthentication' ([bool]$state.appAnonymous)
        Set-AuthSetting $appLocation 'windowsAuthentication' ([bool]$state.appWindows)
        Set-SslFlags $appLocation ([string]$state.appSslFlags)
    } else {
        if (Get-WebApplication -Site $location -Name 'app' -ErrorAction SilentlyContinue) {
            Remove-WebApplication -Site $location -Name 'app'
        }
    }

    if ($state.PSObject.Properties.Name -contains 'directories') {
        foreach ($record in @($state.directories)) {
            if ([bool]$record.existed) { continue }
            $directory=[string]$record.path
            if (-not (Test-Path -LiteralPath $directory -PathType Container)) { continue }
            if (@(Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop).Count -gt 0) {
                throw "IIS rollback cannot remove a migration-created directory because it now contains unmanaged content: $directory"
            }
            Remove-Item -LiteralPath $directory -Force -ErrorAction Stop
        }
    }
    if($state.PSObject.Properties.Name -contains 'directorySecurity'){
        foreach($record in @($state.directorySecurity)){
            $security=[System.Security.AccessControl.DirectorySecurity]::new()
            $security.SetSecurityDescriptorSddlForm([string]$record.sddl)
            Set-Acl -LiteralPath ([string]$record.path) -AclObject $security -ErrorAction Stop
        }
    }

    Set-AnonymousUserName $location ([string]$state.rootAnonymousUserName)
    Set-AuthSetting $location 'anonymousAuthentication' ([bool]$state.rootAnonymous)
    Set-AuthSetting $location 'windowsAuthentication' ([bool]$state.rootWindows)
    Set-SslFlags $location ([string]$state.rootSslFlags)

    $bindingAfter=Get-BindingFingerprint $location
    if ($bindingAfter -ne [string]$state.bindingFingerprint) {
        throw 'IIS rollback detected binding/certificate drift. Managed HyperWatch tasks must remain stopped until publication is repaired.'
    }
}

if ($Restore) {
    # Ignored outside the gated Windows test path, so a stray variable cannot fail a real install.
    if ($env:HYPERWATCH_TEST_FAIL_IIS_RESTORE -eq 'true' -and $TestMode -and $env:NODE_ENV -ceq 'test') {
        throw 'Injected IIS publication restore failure for regression validation.'
    }
    Restore-State $StatePath
    Write-Host "HyperWatch IIS publication restored from $StatePath"
    exit 0
}

if (-not $SitePath) { throw 'SitePath is required.' }
if (-not $IisAppPoolIdentity) { throw 'IisAppPoolIdentity is required.' }
$ProxySecret=[string]$env:HYPERWATCH_PROXY_SECRET
if (-not $ProxySecret -or $ProxySecret.Length -lt 32 -or $ProxySecret.Length -gt 1024 -or $ProxySecret -match '[\r\n\0]') {
    throw 'A valid HyperWatch proxy secret is required in the process environment for IIS publication.'
}
$roleSidValues=@([string]$AdminGroupSid,[string]$OperatorGroupSid,[string]$ReaderGroupSid)
$roleSidProvided=@($roleSidValues | Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
if($TestMode){
    if($roleSidProvided.Count -notin @(0,3)){throw 'IIS role-group SID test configuration must supply either zero SIDs or Admin, Operator, and Reader SIDs together.'}
}elseif($roleSidProvided.Count -ne 3){
    throw 'Production IIS publication requires Admin, Operator, and Reader HyperWatch local role-group SIDs.'
}
if($roleSidProvided.Count -eq 3){
    $normalizedRoleSids=@()
    foreach($value in $roleSidValues){
        try{$normalizedRoleSids += [string]([System.Security.Principal.SecurityIdentifier]::new($value.Trim())).Value}
        catch{throw "IIS role-group SID is invalid: $value"}
    }
    if(@($normalizedRoleSids | Select-Object -Unique).Count -ne 3){throw 'IIS role-group SIDs must be distinct.'}
    $AdminGroupSid=$normalizedRoleSids[0]
    $OperatorGroupSid=$normalizedRoleSids[1]
    $ReaderGroupSid=$normalizedRoleSids[2]
}
$SitePath=Get-NormalizedPath $SitePath
Assert-HyperWatchPathNoReparse $SitePath 'IIS SitePath'
$site=Get-HyperWatchSite $SitePath
$siteName=[string]$site.Name
Assert-ProductionHttps $siteName
Assert-IisStaticPublishingPrerequisites
$rootPool=[string]$site.ApplicationPool
if (-not $rootPool) { throw 'HyperWatch IIS site must use a dedicated application pool.' }
$pool=Get-Item "IIS:\AppPools\$rootPool" -ErrorAction Stop
if ([string]$pool.managedPipelineMode -ne 'Integrated' -or [string]$pool.managedRuntimeVersion -ne 'v4.0') {
    throw 'HyperWatch IIS publication requires the existing site application pool to use Integrated pipeline mode and .NET CLR v4.0.'
}
if (-not $TestMode) {
    if (-not (Get-WebGlobalModule -Name 'RewriteModule' -ErrorAction SilentlyContinue)) {
        throw 'HyperWatch IIS publication requires IIS URL Rewrite.'
    }
    $proxyEnabled=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/proxy' -Name enabled -ErrorAction Stop).Value
    if (-not $proxyEnabled) { throw 'HyperWatch IIS publication requires ARR proxying to be enabled at the server level.' }
    $allowedSection=Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/rewrite/allowedServerVariables'
    $allowedNames=@($allowedSection.Collection | ForEach-Object { [string]$_.name })
    foreach($requiredVariable in @('HTTP_X_HYPERWATCH_USER','HTTP_X_HYPERWATCH_USER_SID','HTTP_X_HYPERWATCH_ROLE','HTTP_X_HYPERWATCH_PROXY_SECRET','HTTP_X_HYPERWATCH_PROXY_REQUEST')) {
        if ($allowedNames -notcontains $requiredVariable) {
            throw "HyperWatch IIS publication requires URL Rewrite server variable '$requiredVariable' to be allowlisted at server scope."
        }
    }
}
$poolIdentity="IIS AppPool\$rootPool"
if (-not $IisAppPoolIdentity.Equals($poolIdentity,[StringComparison]::OrdinalIgnoreCase)) {
    throw "IisAppPoolIdentity '$IisAppPoolIdentity' does not match the IIS site application pool identity '$poolIdentity'."
}
try {
    $poolSid=([System.Security.Principal.NTAccount]::new($poolIdentity)).Translate([System.Security.Principal.SecurityIdentifier]).Value
} catch {
    throw "IIS application pool identity SID could not be resolved for '$poolIdentity': $($_.Exception.Message)"
}

$appPath=Join-Path $SitePath 'app'
$appBinPath=Join-Path $appPath 'bin'
$appWebConfig=Join-Path $appPath 'web.config'
$publicationReaders=@($poolSid,'S-1-5-32-545','S-1-5-32-568','S-1-5-17')
$rootWebConfig=Join-Path $SitePath 'web.config'
$rootBridge=Join-Path (Join-Path $SitePath 'bin') 'HyperWatch.WindowsAuthBridge.dll'
$rootIndex=Join-Path $SitePath 'index.html'
$rootCss=Join-Path $SitePath 'signin.css'
$rootJs=Join-Path $SitePath 'signin.js'
$rootAppearance=Join-Path $SitePath 'assets\appearance.js'
$rootAssets=Join-Path $SitePath 'assets'
$rootMark=Join-Path $rootAssets 'hyperwatch-mark.svg'
$rootLockup=Join-Path $rootAssets 'hyperwatch-lockup.svg'
$rootMarkPng=Join-Path $rootAssets 'hyperwatch-mark-64.png'
$rootSplashBackground=Join-Path $rootAssets 'hyperwatch-splash-background.svg'
$appBridge=Join-Path $appBinPath 'HyperWatch.WindowsAuthBridge.dll'

Assert-HyperWatchPathNoReparse $appPath 'IIS protected application path'
Assert-HyperWatchManagedFileTarget $appWebConfig 'Protected IIS web.config'

$app=Get-WebApplication -Site $siteName -Name 'app' -ErrorAction SilentlyContinue
$appExisted=$null -ne $app
if (-not $appExisted -and (Test-Path $appPath -PathType Container) -and @(Get-ChildItem $appPath -Force -ErrorAction SilentlyContinue).Count -gt 0) {
    throw "IIS protected application path already contains unmanaged content: $appPath"
}
if ($appExisted) {
    $existingPath=Get-NormalizedPath ([string]$app.PhysicalPath)
    if (-not $existingPath.Equals((Get-NormalizedPath $appPath),[StringComparison]::OrdinalIgnoreCase)) {
        throw "IIS child application '$siteName/app' already exists at an unmanaged path: $existingPath"
    }
    if (-not (Test-Path $appWebConfig -PathType Leaf) -or
        -not (Select-String -LiteralPath $appWebConfig -Pattern 'HyperWatchWindowsAuthBridge' -Quiet)) {
        throw "IIS child application '$siteName/app' exists but is not a recognized HyperWatch protected application."
    }
}

$directorySecurity=@()
foreach($directory in @($SitePath,$appPath,$appBinPath,$rootAssets)){
    Assert-HyperWatchStatePath $directory
    if(Test-Path -LiteralPath $directory){
        Assert-HyperWatchStateObject $directory $publicationReaders
        $original=Get-Acl -LiteralPath $directory
        $directorySecurity+= [ordered]@{path=$directory;sddl=$original.GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]'Access,Owner,Group')}
    }
}

Assert-HyperWatchPathNoReparse $StatePath 'IIS rollback state path'
if (Test-Path $StatePath) { throw "IIS state path already exists: $StatePath" }
Initialize-HyperWatchStateDirectory $StatePath
Assert-HyperWatchPathNoReparse $StatePath 'IIS rollback state path'
& $IcaclsExe $StatePath /inheritance:r /grant:r "SYSTEM:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" | Out-Null
if ($LASTEXITCODE -ne 0) {
    Remove-Item $StatePath -Recurse -Force -ErrorAction SilentlyContinue
    throw 'Failed to harden IIS rollback-state ACL before capturing publication state.'
}
$location=$siteName
$appLocation="$siteName/app"
$state=[ordered]@{
    formatVersion=2
    directorySecurity=$directorySecurity
    siteName=$siteName
    sitePath=$SitePath
    bindingFingerprint=(Get-BindingFingerprint $siteName)
    rootPool=$rootPool
    rootAnonymous=(Get-AuthSetting $location 'anonymousAuthentication')
    rootAnonymousUserName=(Get-AnonymousUserName $location)
    rootWindows=(Get-AuthSetting $location 'windowsAuthentication')
    rootSslFlags=(Get-SslFlags $location)
    appExisted=$appExisted
    appPhysicalPath=if($appExisted){[string]$app.PhysicalPath}else{$null}
    appPool=if($appExisted){[string]$app.ApplicationPool}else{$null}
    appAnonymous=if($appExisted){Get-AuthSetting $appLocation 'anonymousAuthentication'}else{$false}
    appWindows=if($appExisted){Get-AuthSetting $appLocation 'windowsAuthentication'}else{$false}
    appSslFlags=if($appExisted){Get-SslFlags $appLocation}else{''}
    directories=@(
        [ordered]@{path=$appBinPath;existed=(Test-Path -LiteralPath $appBinPath -PathType Container)}
        [ordered]@{path=$appPath;existed=(Test-Path -LiteralPath $appPath -PathType Container)}
        [ordered]@{path=$rootAssets;existed=(Test-Path -LiteralPath $rootAssets -PathType Container)}
    )
    files=@(
        Save-ManagedFile $rootWebConfig 'root-webconfig'
        Save-ManagedFile $rootBridge 'root-bridge'
        Save-ManagedFile $rootIndex 'root-index'
        Save-ManagedFile $rootCss 'root-css'
        Save-ManagedFile $rootJs 'root-js'
        Save-ManagedFile $rootAppearance 'root-appearance'
        Save-ManagedFile $rootMark 'root-mark'
        Save-ManagedFile $rootLockup 'root-lockup'
        Save-ManagedFile $rootMarkPng 'root-mark-png'
        Save-ManagedFile $rootSplashBackground 'root-splash-background'
        Save-ManagedFile $appWebConfig 'app-webconfig'
        Save-ManagedFile $appBridge 'app-bridge'
    )
}
$state | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $StatePath 'state.json') -Encoding UTF8

try {
    foreach($directory in @($SitePath,$appPath,$rootAssets,$appBinPath)){Initialize-HyperWatchStateDirectory $directory $publicationReaders}
    foreach($file in @($rootWebConfig,$rootBridge,$rootIndex,$rootCss,$rootJs,$rootAppearance,$rootMark,$rootLockup,$rootMarkPng,$rootSplashBackground,$appWebConfig,$appBridge)){
        if(Test-Path -LiteralPath $file){Assert-HyperWatchStateObject $file $publicationReaders}
    }
    Copy-Item (Join-Path $Root 'iis\public\index.html') $rootIndex -Force
    Copy-Item (Join-Path $Root 'iis\public\signin.css') $rootCss -Force
    Copy-Item (Join-Path $Root 'iis\public\signin.js') $rootJs -Force
    Copy-Item (Join-Path $Root 'public\assets\appearance.js') $rootAppearance -Force
    Copy-Item (Join-Path $Root 'public\assets\hyperwatch-mark.svg') $rootMark -Force
    Copy-Item (Join-Path $Root 'public\assets\hyperwatch-lockup.svg') $rootLockup -Force
    Copy-Item (Join-Path $Root 'public\assets\hyperwatch-mark-64.png') $rootMarkPng -Force
    Copy-Item (Join-Path $Root 'public\assets\hyperwatch-splash-background.svg') $rootSplashBackground -Force
    Copy-Item (Join-Path $Root 'config\iis-hyperwatch-public.web.config.example') $rootWebConfig -Force

    & $PowerShellExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $Root 'scripts\Install-HyperWatchIisAuthBridge.ps1') -SitePath $appPath -IisAppPoolSid $poolSid
    if ($LASTEXITCODE -ne 0) { throw 'IIS authentication bridge installation failed for the protected application.' }

    $protected=Get-Content (Join-Path $Root 'config\iis-hyperwatch.web.config.example') -Raw
    $safeSecret=[System.Security.SecurityElement]::Escape($ProxySecret)
    $protected=$protected.Replace('REPLACE_WITH_THE_HYPERWATCH_PROXY_SECRET',$safeSecret)
    if($roleSidProvided.Count -eq 3){
        $protected=$protected.Replace('REPLACE_WITH_HYPERWATCH_ADMIN_GROUP_SID',[System.Security.SecurityElement]::Escape($AdminGroupSid))
        $protected=$protected.Replace('REPLACE_WITH_HYPERWATCH_OPERATOR_GROUP_SID',[System.Security.SecurityElement]::Escape($OperatorGroupSid))
        $protected=$protected.Replace('REPLACE_WITH_HYPERWATCH_READER_GROUP_SID',[System.Security.SecurityElement]::Escape($ReaderGroupSid))
    }elseif($TestMode){
        $protected=[regex]::Replace($protected,'(?m)^\s*<add key="HyperWatch(?:Admin|Operator|Reader)GroupSid"[^\r\n]*\r?\n','')
    }else{
        throw 'Production IIS publication cannot generate a protected application without HyperWatch role-group SIDs.'
    }
    Assert-HyperWatchManagedFileTarget $appWebConfig 'Protected IIS web.config'
    if(Test-Path -LiteralPath $appWebConfig){Assert-HyperWatchStateObject $appWebConfig $publicationReaders}
    Set-Content -LiteralPath $appWebConfig -Value $protected -Encoding UTF8
    Set-HyperWatchProtectedWebConfigAcl -Path $appWebConfig -PoolSid $poolSid
    foreach($file in @($rootWebConfig,$rootIndex,$rootCss,$rootJs,$rootAppearance,$rootMark,$rootLockup,$rootMarkPng,$rootSplashBackground,$appBridge)){
        Protect-HyperWatchStateObject $file @($poolSid)
    }
    foreach($file in @(Get-ChildItem -LiteralPath $StatePath -File)){Protect-HyperWatchStateObject $file.FullName}

    if (-not $appExisted) {
        New-WebApplication -Site $siteName -Name 'app' -PhysicalPath $appPath -ApplicationPool $rootPool | Out-Null
    } else {
        Set-ItemProperty "IIS:\Sites\$siteName\app" -Name applicationPool -Value $rootPool
    }

    Set-AnonymousUserName $siteName ''
    Set-AuthSetting $siteName 'anonymousAuthentication' $true
    Set-AuthSetting $siteName 'windowsAuthentication' $false
    Set-AuthSetting "$siteName/app" 'anonymousAuthentication' $false
    Set-AuthSetting "$siteName/app" 'windowsAuthentication' $true
    if (-not $TestMode) {
        Set-SslFlags $siteName 'Ssl'
        Set-SslFlags "$siteName/app" 'Ssl'
    }

    if (Test-Path -LiteralPath $rootBridge) {
        Remove-Item -LiteralPath $rootBridge -Force -ErrorAction Stop
    }
    if (Test-Path -LiteralPath $rootBridge) {
        throw 'IIS publication could not remove the root-level authentication bridge artifact.'
    }
    $rootBin=Split-Path -Parent $rootBridge
    if ((Test-Path $rootBin -PathType Container) -and @(Get-ChildItem $rootBin -Force -ErrorAction Stop).Count -eq 0) {
        Remove-Item -LiteralPath $rootBin -Force -ErrorAction Stop
        if (Test-Path -LiteralPath $rootBin) {
            throw 'IIS publication could not remove the now-empty root bin directory.'
        }
    }

    if ((Get-AuthSetting $siteName 'anonymousAuthentication') -ne $true -or
        (Get-AuthSetting $siteName 'windowsAuthentication') -ne $false -or
        -not [string]::IsNullOrEmpty((Get-AnonymousUserName $siteName))) {
        throw 'IIS public root authentication posture was not applied.'
    }
    if ((Get-AuthSetting "$siteName/app" 'anonymousAuthentication') -ne $false -or (Get-AuthSetting "$siteName/app" 'windowsAuthentication') -ne $true) {
        throw 'IIS protected application authentication posture was not applied.'
    }
    if ((Get-BindingFingerprint $siteName) -ne [string]$state.bindingFingerprint) {
        throw 'IIS publication changed HTTPS binding or certificate state unexpectedly.'
    }
    if ([string](Get-Website -Name $siteName).ApplicationPool -ne $rootPool) {
        throw 'IIS publication changed the site application pool unexpectedly.'
    }
    Write-Host "HyperWatch IIS publication configured: public=$siteName/ protected=$siteName/app"
}
catch {
    $failure=$_.Exception
    try { Restore-State $StatePath }
    catch { throw "IIS publication failed and rollback could not be proven. Original: $($failure.Message) Rollback: $($_.Exception.Message)" }
    throw $failure
}
