# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [string]$InstallPath='C:\Program Files\HyperWatch',
    [string]$DataPath='C:\ProgramData\HyperWatch',
    [string]$SetupStateRoot='',
    [switch]$RemoveData,
    [switch]$RecoverRetainedData,
    [switch]$RemoveOwnedPrerequisites,
    [string]$RetainedEvidenceRoot=''
)
$ErrorActionPreference='Stop'
if($RecoverRetainedData -and -not $RemoveData){throw 'Retained recovery requires explicit application data removal.'}
if($RetainedEvidenceRoot -and -not $RecoverRetainedData){throw 'Retained data preservation requires retained recovery.'}
$MsiExecExe=Join-Path ([Environment]::GetFolderPath('System')) 'msiexec.exe'
if(-not(Test-Path -LiteralPath $MsiExecExe -PathType Leaf)){throw 'msiexec.exe was not found in System32.'}
Set-StrictMode -Version Latest

function Test-PathWithin([string]$Candidate,[string]$Parent){
    $candidatePath=[IO.Path]::GetFullPath($Candidate).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    $parentPath=[IO.Path]::GetFullPath($Parent).TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)
    return $candidatePath.Equals($parentPath,[StringComparison]::OrdinalIgnoreCase) -or
        $candidatePath.StartsWith($parentPath+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
}
function Assert-SafeManagedPath([string]$Path,[string]$Label){
    $root=[IO.Path]::GetPathRoot($Path)
    if($Path.TrimEnd('\').Equals($root.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)){
        throw "$Label cannot be a drive root."
    }
    $windowsRoot=[IO.Path]::GetFullPath([Environment]::GetFolderPath('Windows'))
    if(Test-PathWithin $Path $windowsRoot){throw "$Label cannot be inside the Windows directory."}
}

function Assert-NoManagedReparsePoint([string]$Path,[string]$Label){
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    $current=$full
    while($current -and -not $current.Equals($root,[StringComparison]::OrdinalIgnoreCase)){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "$Label cannot traverse an existing reparse point or junction: $current"
            }
        }
        $parent=Split-Path -Parent $current
        if(-not $parent -or $parent.Equals($current,[StringComparison]::OrdinalIgnoreCase)){break}
        $current=$parent
    }
}

function Assert-NoManagedReparseDescendants([string]$Path,[string]$Label){
    if(-not(Test-Path -LiteralPath $Path -PathType Container)){return}
    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([IO.Path]::GetFullPath($Path))
    while($pending.Count -gt 0){
        $current=$pending.Pop()
        foreach($item in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "$Label contains a reparse point or junction; refusing recursive deletion: $($item.FullName)"
            }
            if($item.PSIsContainer){$pending.Push([string]$item.FullName)}
        }
    }
}

function Assert-HyperWatchIisObjectName([string]$Value,[string]$Label){
    if([string]::IsNullOrWhiteSpace($Value) -or $Value.Length -gt 128 -or $Value -match '[\r\n\0\\/:*?\[\]]'){
        throw "$Label is invalid. IIS object names cannot contain path separators, provider wildcards, or control characters."
    }
    if($Value -ne $Value.Trim()){throw "$Label must not have leading or trailing whitespace."}
    if($Value -in @('.','..')){throw "$Label cannot be an IIS provider navigation segment."}
}

function Assert-SafeOwnedIisPath([string]$Path,[string]$Install,[string]$Data,[string]$StateRoot){
    $full=[IO.Path]::GetFullPath($Path)
    Assert-SafeManagedPath $full 'IIS site path'
    Assert-NoManagedReparsePoint $full 'IIS site path'
    foreach($protected in @($Install,$Data,$StateRoot)){
        if(-not $protected){continue}
        if((Test-PathWithin $full $protected) -or (Test-PathWithin $protected $full)){
            throw 'IIS site path in the Setup ownership ledger overlaps a protected HyperWatch path; refusing destructive uninstall.'
        }
    }
    return $full
}

function Assert-HyperWatchInstalledApplication([string]$Path,[string]$ExpectedVersion='',[switch]$Unfinished){
    if(-not(Test-Path $Path -PathType Container)){return}
    Assert-NoManagedReparsePoint $Path 'InstallPath'
    Assert-NoManagedReparseDescendants $Path 'InstallPath'
    $packagePath=Join-Path $Path 'package.json'
    if(-not(Test-Path -LiteralPath $packagePath -PathType Leaf)){
        if($Unfinished){return}
        throw 'InstallPath exists but is no longer recognizable as HyperWatch; refusing recursive application deletion.'
    }
    $packageItem=Get-Item -LiteralPath $packagePath -Force -ErrorAction Stop
    if(($packageItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
        throw 'Installed HyperWatch package.json must not be a reparse point.'
    }
    try{$package=Get-Content -LiteralPath $packagePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop}
    catch{throw "Installed HyperWatch package identity is unreadable; refusing recursive application deletion: $($_.Exception.Message)"}
    if([string]$package.name -ne 'hyperwatch'){
        throw 'InstallPath package identity is not HyperWatch; refusing recursive application deletion.'
    }
    if($ExpectedVersion -and [string]$package.version -ne $ExpectedVersion){
        throw "InstallPath HyperWatch version does not match the Setup ownership ledger. Installed=$([string]$package.version) Ledger=$ExpectedVersion"
    }
    # The Uninstall that stopped had proven the complete application.
    if($Unfinished){return}
    $requiredFiles=if([string]$package.version -in @('1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9')){
        @('scripts\Start-HyperWatchCore.ps1','scripts\Start-HyperWatchCollector.ps1',
          'scripts\Start-HyperWatchHostHelper.ps1','scripts\Manage-HyperWatchServices.ps1',
          'runtime\service\HyperWatch.ServiceHost.exe','runtime\node\node.exe','src\bootstrap.mjs')
    }else{@('scripts\Start-HyperWatch.ps1','src\bootstrap.mjs')}
    foreach($relative in $requiredFiles){
        if(-not(Test-Path -LiteralPath (Join-Path $Path $relative) -PathType Leaf)){
            throw "InstallPath is missing required HyperWatch-owned file $relative; refusing recursive application deletion. Uninstall in Setup from the package that installed HyperWatch puts it back."
        }
    }
}

function Get-HyperWatchTrustedPrerequisiteProductCode([string]$FileName){
    if($FileName -notin @('iis-url-rewrite.msi','iis-arr.msi')){
        throw "Safety invariant violated: unrecognized Setup-owned MSI prerequisite $FileName"
    }
    # The reviewed catalog records exact ProductCodes for source-verified MSIs.
    # Downloaded MSI payloads are intentionally removed from staging before rollback.
    $catalogPath=Join-Path $PSScriptRoot 'HyperWatch.IisPrerequisiteDownloads.psm1'
    if(-not(Test-Path -LiteralPath $catalogPath -PathType Leaf)){
        throw 'Cannot prove Setup-owned MSI prerequisite identity because the pinned package catalog is unavailable.'
    }
    Import-Module $catalogPath -ErrorAction Stop
    $spec=Get-HyperWatchIisMsiSpec -FileName $FileName
    $code=[string]$spec.productCode
    if($code -notmatch '^[{][0-9A-Fa-f-]{36}[}]$'){
        throw "Pinned prerequisite ProductCode is missing or invalid for $FileName"
    }
    return $code.ToUpperInvariant()
}
function Remove-PackageOwnedFile([string]$LivePath,[string]$PackageRelativePath){
    if(-not(Test-Path $LivePath -PathType Leaf)){return}
    $source=Join-Path $script:PublicationPackageRoot $PackageRelativePath
    if(-not(Test-Path $source -PathType Leaf)){
        Write-Warning "Preserving $LivePath because its packaged ownership source is unavailable."
        return
    }
    $liveHash=(Get-FileHash -LiteralPath $LivePath -Algorithm SHA256).Hash
    $sourceHash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    if($liveHash -ne $sourceHash){
        Write-Warning "Preserving modified IIS file during uninstall: $LivePath"
        return
    }
    Remove-Item -LiteralPath $LivePath -Force
}
function Remove-HyperWatchGeneratedProtectedWebConfig([string]$LivePath){
    if(-not(Test-Path -LiteralPath $LivePath -PathType Leaf)){return}
    $source=Join-Path $script:PublicationPackageRoot 'config\iis-hyperwatch.web.config.example'
    if(-not(Test-Path -LiteralPath $source -PathType Leaf)){
        Write-Warning "Preserving $LivePath because its protected web.config template is unavailable."
        return
    }
    $live=Get-Content -LiteralPath $LivePath -Raw -ErrorAction Stop
    $template=Get-Content -LiteralPath $source -Raw -ErrorAction Stop
    $generatedSettings=[ordered]@{
        HyperWatchProxySecret='REPLACE_WITH_THE_HYPERWATCH_PROXY_SECRET'
        HyperWatchAdminGroupSid='REPLACE_WITH_HYPERWATCH_ADMIN_GROUP_SID'
        HyperWatchOperatorGroupSid='REPLACE_WITH_HYPERWATCH_OPERATOR_GROUP_SID'
        HyperWatchReaderGroupSid='REPLACE_WITH_HYPERWATCH_READER_GROUP_SID'
    }
    $normalizedLive=$live
    $normalizedTemplate=$template
    foreach($entry in $generatedSettings.GetEnumerator()){
        $key=[regex]::Escape([string]$entry.Key)
        $pattern=('(<add\s+key="{0}"\s+value=")[^"]*("\s*/>)' -f $key)
        if($normalizedTemplate -notmatch $pattern){
            Write-Warning "Preserving modified IIS file during uninstall because the package template is missing generated setting $($entry.Key): $LivePath"
            return
        }
        $replacement='$1'+[string]$entry.Value+'$2'
        $normalizedLive=[regex]::Replace($normalizedLive,$pattern,$replacement)
        $normalizedTemplate=[regex]::Replace($normalizedTemplate,$pattern,$replacement)
    }
    $normalizedLive=$normalizedLive.Replace([Environment]::NewLine,[string][char]10).TrimEnd()
    $normalizedTemplate=$normalizedTemplate.Replace([Environment]::NewLine,[string][char]10).TrimEnd()
    if($normalizedLive -ne $normalizedTemplate){
        Write-Warning "Preserving modified IIS file during uninstall: $LivePath"
        return
    }
    Remove-Item -LiteralPath $LivePath -Force -ErrorAction Stop
}

function Remove-EmptyOwnedDirectory([string]$Path){
    if((Test-Path $Path -PathType Container) -and @(Get-ChildItem $Path -Force -ErrorAction Stop).Count -eq 0){
        Remove-Item -LiteralPath $Path -Force
    }
}
function Assert-HyperWatchOwnedIisRemovalComplete($Iis){
    if(-not $Iis){return}
    # Files that somebody added or changed keep the site and its folder in place.
    $left=''
    if($Iis.PSObject.Properties['sitePath'] -and $Iis.sitePath -and (Test-Path -LiteralPath ([string]$Iis.sitePath) -PathType Container)){
        $names=@(Get-ChildItem -LiteralPath ([string]$Iis.sitePath) -Force -ErrorAction Stop | ForEach-Object {[string]$_.Name})
        if($names.Count){
            $left=" Move or delete what is left in $($Iis.sitePath): "+(@($names | Select-Object -First 5) -join ', ')
            if($names.Count -gt 5){$left+=" and $($names.Count-5) more"}
            $left+='.'
        }
    }
    if($Iis.siteCreated -eq $true -and @(
        Get-Website -ErrorAction Stop | Where-Object {([string]$_.Name).Equals([string]$Iis.siteName,[StringComparison]::OrdinalIgnoreCase)}
    ).Count){throw ('HyperWatch-owned IIS site remains after cleanup; retaining application and Setup ownership ledger for safe recovery.'+$left)}
    if($Iis.appPoolCreated -eq $true -and (Test-Path ("IIS:\AppPools\"+[string]$Iis.appPoolName))){
        throw 'HyperWatch-owned IIS application pool remains after cleanup; retaining application and Setup ownership ledger for safe recovery.'
    }
    if($Iis.sitePathCreated -eq $true -and (Test-Path -LiteralPath ([string]$Iis.sitePath))){
        throw ('HyperWatch-owned IIS publication directory remains after cleanup; retaining application and Setup ownership ledger for safe recovery.'+$left)
    }
}
function Remove-AdoptedHyperWatchPublication([string]$SiteName,[string]$SitePath){
    if(-not $SiteName -or -not $SitePath){return}
    $siteRoot=[IO.Path]::GetFullPath($SitePath)
    Assert-SafeManagedPath $siteRoot 'IIS site path'
    Assert-NoManagedReparsePoint $siteRoot 'IIS site path'
    $site=@(Get-Website -ErrorAction Stop | Where-Object { ([string]$_.Name).Equals($SiteName,[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)
    if($site){
        $actual=[IO.Path]::GetFullPath([string]$site.PhysicalPath)
        if(-not $actual.Equals($siteRoot,[StringComparison]::OrdinalIgnoreCase)){
            throw "Existing IIS site $SiteName no longer matches the Setup ownership ledger; refusing to remove publication content."
        }
    }

    $appPath=Join-Path $siteRoot 'app'
    $appConfig=Join-Path $appPath 'web.config'
    $app=$(if($site){@(Get-WebApplication -Site $SiteName -ErrorAction Stop | Where-Object { [string]$_.Path -eq '/app' } | Select-Object -First 1)}else{$null})
    if($app){
        $actualApp=[IO.Path]::GetFullPath([string]$app.PhysicalPath)
        $expectedApp=[IO.Path]::GetFullPath($appPath)
        if(-not $actualApp.Equals($expectedApp,[StringComparison]::OrdinalIgnoreCase)){
            throw "Existing IIS protected application $SiteName/app moved to an unmanaged path; refusing to remove it."
        }
        if(-not(Test-Path $appConfig -PathType Leaf) -or
           -not(Select-String -LiteralPath $appConfig -Pattern 'HyperWatchWindowsAuthBridge' -Quiet)){
            throw "Existing IIS protected application $SiteName/app is no longer recognizable as HyperWatch; refusing to remove it."
        }

        # Re-fetch immediately before deletion. IIS objects can be changed by another
        # administrator after the earlier ownership proof.
        $commitSite=@(Get-Website -ErrorAction Stop | Where-Object { ([string]$_.Name).Equals($SiteName,[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)
        $commitApp=$(if($commitSite){@(Get-WebApplication -Site $SiteName -ErrorAction Stop | Where-Object { [string]$_.Path -eq '/app' } | Select-Object -First 1)}else{$null})
        if(-not $commitSite -or -not $commitApp){
            throw "IIS protected application $SiteName/app changed during uninstall; refusing stale-object deletion."
        }
        $commitSitePath=[IO.Path]::GetFullPath([string]$commitSite.PhysicalPath)
        $commitAppPath=[IO.Path]::GetFullPath([string]$commitApp.PhysicalPath)
        if(-not $commitSitePath.Equals($siteRoot,[StringComparison]::OrdinalIgnoreCase) -or
           -not $commitAppPath.Equals($expectedApp,[StringComparison]::OrdinalIgnoreCase)){
            throw "IIS protected application $SiteName/app changed ownership/path during uninstall; refusing deletion."
        }
        if(-not(Test-Path $appConfig -PathType Leaf) -or
           -not(Select-String -LiteralPath $appConfig -Pattern 'HyperWatchWindowsAuthBridge' -Quiet)){
            throw "IIS protected application $SiteName/app changed content identity during uninstall; refusing deletion."
        }
        Remove-WebApplication -Site $SiteName -Name 'app'
    }

    Remove-HyperWatchGeneratedProtectedWebConfig $appConfig
    Remove-PackageOwnedFile (Join-Path $appPath 'bin\HyperWatch.WindowsAuthBridge.dll') 'iis\bin\HyperWatch.WindowsAuthBridge.dll'

    foreach($entry in @(
        @('index.html','iis\public\index.html'),
        @('signin.css','iis\public\signin.css'),
        @('signin.js','iis\public\signin.js'),
        @('assets\appearance.js','public\assets\appearance.js'),
        @('web.config','config\iis-hyperwatch-public.web.config.example'),
        @('assets\hyperwatch-mark.svg','public\assets\hyperwatch-mark.svg'),
        @('assets\hyperwatch-lockup.svg','public\assets\hyperwatch-lockup.svg'),
        @('assets\hyperwatch-mark-64.png','public\assets\hyperwatch-mark-64.png'),
        @('assets\hyperwatch-splash-background.svg','public\assets\hyperwatch-splash-background.svg')
    )){
        Remove-PackageOwnedFile (Join-Path $siteRoot $entry[0]) $entry[1]
    }
    Remove-EmptyOwnedDirectory (Join-Path $appPath 'bin')
    Remove-EmptyOwnedDirectory $appPath
    Remove-EmptyOwnedDirectory (Join-Path $siteRoot 'assets')
}

# Uninstall can stop halfway, for example because a file is in use or a program
# still holds one of the services. HyperWatch cannot run any more by then. The
# protected ledger records it, so that the next Uninstall accepts what is already
# missing and finishes, and Setup offers nothing else.
function Save-HyperWatchUninstallProgress($State,[bool]$IisRemoved){
    $State | Add-Member -NotePropertyName uninstall -NotePropertyValue ([pscustomobject]@{iisRemoved=$IisRemoved}) -Force
    Write-HyperWatchStateJson $StatePath $State
    $script:partlyRemoved=$true
}
function Remove-HyperWatchRegisteredServices([int]$Expected){
    $removeRaw=& $env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $InstallPath 'scripts\Manage-HyperWatchServices.ps1') -Mode Remove -InstallPath $InstallPath -StartupType Disabled
    if($LASTEXITCODE -ne 0){
        $held=@($managedServiceNames | Where-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue})
        throw ('HyperWatch Windows service removal helper returned a failure.'+$(if($held.Count){' Still registered: '+($held -join ', ')+'. Close the Services window, Task Manager and Event Viewer, because Windows keeps a deleted service while one of them is open.'}))
    }
    try{$removeResult=$removeRaw | Select-Object -Last 1 | ConvertFrom-Json -ErrorAction Stop}
    catch{throw "HyperWatch Windows service removal returned invalid state: $($_.Exception.Message)"}
    if(-not $removeResult.ok -or @($removeResult.removed).Count -ne $Expected){
        throw 'HyperWatch Windows service removal did not prove all three owned services were deleted.'
    }
    foreach($serviceName in $managedServiceNames){
        if((Get-Service -Name $serviceName -ErrorAction SilentlyContinue) -or
           (Test-Path -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$serviceName")){
            throw "HyperWatch Windows service remained registered after removal: $serviceName"
        }
    }
}

$script:PackageRoot=Split-Path -Parent $PSScriptRoot
$InstallPath=[IO.Path]::GetFullPath($InstallPath)
$DataPath=[IO.Path]::GetFullPath($DataPath)
Assert-SafeManagedPath $InstallPath 'InstallPath'
Assert-NoManagedReparsePoint $InstallPath 'InstallPath'
Assert-SafeManagedPath $DataPath 'DataPath'
Assert-NoManagedReparsePoint $DataPath 'DataPath'
if((Test-PathWithin $InstallPath $DataPath) -or (Test-PathWithin $DataPath $InstallPath)){
    throw 'InstallPath and DataPath must be separate, non-overlapping directories.'
}
if(-not $SetupStateRoot){$SetupStateRoot=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup'}
$SetupStateRoot=[IO.Path]::GetFullPath($SetupStateRoot)
Assert-SafeManagedPath $SetupStateRoot 'SetupStateRoot'
Assert-NoManagedReparsePoint $SetupStateRoot 'SetupStateRoot'
if((Test-PathWithin $SetupStateRoot $InstallPath) -or (Test-PathWithin $InstallPath $SetupStateRoot) -or
   (Test-PathWithin $SetupStateRoot $DataPath) -or (Test-PathWithin $DataPath $SetupStateRoot)){
    throw 'SetupStateRoot must be isolated from HyperWatch InstallPath and DataPath.'
}
$StatePath=Join-Path $SetupStateRoot 'setup-state.json'
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySetupSafety.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Lifecycle.psm1') -ErrorAction Stop
$HyperWatchLifecycleLease=Enter-HyperWatchLifecycle -ScriptPath $PSCommandPath -Action 'Uninstall' -IntentOnly
$script:partlyRemoved=$false
try {
Assert-HyperWatchStateObject $SetupStateRoot
if(-not(Test-Path $StatePath -PathType Leaf)){
    throw 'HyperWatch Setup ownership ledger is missing; refusing destructive uninstall of unmanaged paths.'
}
$stateItem=Get-Item -LiteralPath $StatePath -Force -ErrorAction Stop
if(($stateItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
    throw 'HyperWatch Setup ownership ledger must not be a reparse point.'
}
Assert-HyperWatchStateObject $StatePath
try{$state=Get-Content $StatePath -Raw -Encoding UTF8 | ConvertFrom-Json}
catch{throw "HyperWatch Setup ownership ledger is unreadable; refusing destructive uninstall: $($_.Exception.Message)"}
if(-not $state.installPath -or -not $state.dataPath){throw 'HyperWatch Setup ownership ledger is incomplete; refusing destructive uninstall.'}
$ownedInstall=[IO.Path]::GetFullPath([string]$state.installPath)
$ownedData=[IO.Path]::GetFullPath([string]$state.dataPath)
if(-not $ownedInstall.Equals($InstallPath,[StringComparison]::OrdinalIgnoreCase) -or
   -not $ownedData.Equals($DataPath,[StringComparison]::OrdinalIgnoreCase)){
    throw 'HyperWatch Setup ownership ledger does not match the requested InstallPath/DataPath; refusing destructive uninstall.'
}
$freshTransaction=Get-Variable -Name HyperWatchFreshInstallTransaction -Scope Global -ValueOnly -ErrorAction SilentlyContinue
$continued=$null -eq $freshTransaction -and $null -ne $state.PSObject.Properties['uninstall'] -and $null -ne $state.uninstall
$iisRemoved=$continued -and $state.uninstall.iisRemoved -eq $true
$script:partlyRemoved=$continued
# The application goes after all three services. While one is left, it is complete.
$applicationReduced=$continued -and -not @(@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper') | Where-Object {Get-Service -Name $_ -ErrorAction SilentlyContinue}).Count
$hasApplicationPayload=Test-Path -LiteralPath $InstallPath -PathType Container
if($null -ne $freshTransaction){
    if(-not $RemoveData -or $RecoverRetainedData -or
       $HyperWatchLifecycleLease.GetType().FullName -cne 'HyperWatch.Lifecycle.NativeLease+Borrow' -or
       $HyperWatchLifecycleLease.GetType().Assembly -ne [HyperWatch.Lifecycle.NativeLease].Assembly -or
       -not $state.PSObject.Properties['freshRootCustody']){
        throw 'Fresh rollback requires the active delegated Setup transaction and protected original destinations.'
    }
    if(-not (Test-HyperWatchFreshCustodyCheckpoint $state.freshRootCustody $freshTransaction.original)){
        throw 'The protected fresh destinations do not match the delegated rollback transaction.'
    }
    foreach($kind in @('application','data')){
        $path=if($kind -ceq 'application'){$InstallPath}else{$DataPath}
        $original=$state.freshRootCustody.$kind
        $claim=$freshTransaction[$kind]
        if($claim){
            if($claim.path -ine [IO.Path]::GetFullPath($path) -or
               ($null -eq $claim.original) -ne ($null -eq $original) -or
               ($original -and ($claim.original.path -ine $path -or $claim.identity -cne $original.identity -or
                                $claim.original.identity -cne $original.identity -or $claim.original.security -cne $original.security))){
                throw 'The rollback claim does not match the protected original destination and filesystem identity.'
            }
        }
        if($original){Assert-HyperWatchRootIdentity $path $original}
        if($claim -and (Test-Path -LiteralPath $path)){
            Assert-HyperWatchRootIdentity $path $claim
            if(-not $freshTransaction.committed -or $kind -ceq 'application'){Test-HyperWatchFreshClaimEntries $claim}
        }elseif($original){
            $current=Get-HyperWatchFreshRootCustody $path -Application:($kind -ceq 'application')
            if($current.security -cne $original.security){throw 'The original destination access policy changed outside this transaction.'}
        }elseif(Test-Path -LiteralPath $path){throw 'An unclaimed destination appeared during Setup. Its contents were preserved.'}
    }
    $hasApplicationPayload=$freshTransaction.committed
}
if($hasApplicationPayload){
    $ledgerPackageVersion=[string]$state.packageVersion
    if([string]::IsNullOrWhiteSpace($ledgerPackageVersion)){
        throw 'HyperWatch Setup ownership ledger has no package version for an existing application tree; refusing recursive application deletion.'
    }
    Assert-HyperWatchInstalledApplication -Path $InstallPath -ExpectedVersion $ledgerPackageVersion -Unfinished:$applicationReduced
}
# A separately built same-version installer can contain different compiled DLL
# bytes. Publication belongs to the installed payload, not the caller's build.
# Before application publication exists during failed-install rollback, only the
# verified caller package can supply the transaction's ownership reference.
$script:PublicationPackageRoot=$script:PackageRoot
if($hasApplicationPayload){$script:PublicationPackageRoot=$InstallPath}

# Validate every destructive ownership claim before stopping runtime or removing any HyperWatch/IIS content.
# Preflight the fixed all-users shortcut location and fingerprint before any removals.
$ownedDesktopShortcutPath=''
$ownedDesktopShortcutSha256=''
if($state.PSObject.Properties.Name -contains 'desktopShortcut' -and $state.desktopShortcut){
    $shortcut=$state.desktopShortcut
    if($shortcut.createdBySetup -ne $true){throw 'Desktop shortcut ownership is not a recognized Setup-created link.'}
    $desktop=[Environment]::GetFolderPath('CommonDesktopDirectory')
    if([string]::IsNullOrWhiteSpace($desktop) -or -not(Test-Path -LiteralPath $desktop -PathType Container)){
        throw 'Cannot verify the Windows Common Desktop for a recorded HyperWatch shortcut.'
    }
    $expectedPath=Join-Path ([IO.Path]::GetFullPath($desktop)) 'HyperWatch.url'
    $recordedPath=[IO.Path]::GetFullPath([string]$shortcut.path)
    if(-not [string]::Equals($recordedPath,$expectedPath,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Desktop shortcut ownership points outside the expected Common Desktop HyperWatch.url.'
    }
    $fingerprint=[string]$shortcut.sha256
    if($fingerprint -notmatch '^[0-9a-fA-F]{64}$'){throw 'Desktop shortcut ownership SHA-256 is invalid.'}
    $expectedUrl='https://'+[string]$state.iis.hostName+'/'
    if(-not [string]::Equals([string]$shortcut.url,$expectedUrl,[StringComparison]::Ordinal)){
        throw 'Desktop shortcut URL does not match the owned IIS hostname.'
    }
    Assert-NoManagedReparsePoint $recordedPath 'HyperWatch desktop shortcut'
    $ownedDesktopShortcutPath=$recordedPath
    $ownedDesktopShortcutSha256=$fingerprint
}

$ownedAccessGroups=@()
$AccessGroupStatePath=Join-Path $SetupStateRoot 'access-groups.json'
$groupsRemoved=$false
if($continued -and -not(Test-Path -LiteralPath $AccessGroupStatePath)){
    # The groups and then their record go last, right before the ledger itself.
    Import-Module -Name (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.LocalAccounts') -ErrorAction Stop
    $groupsRemoved=-not @(@('HyperWatch Administrators','HyperWatch Operators','HyperWatch Readers') | Where-Object {Get-LocalGroup -Name $_ -ErrorAction SilentlyContinue}).Count
}
if($state.PSObject.Properties.Name -contains 'accessGroups' -and $state.accessGroups -and -not $groupsRemoved){
    $recordedAccessPath=[IO.Path]::GetFullPath([string]$state.accessGroups.statePath)
    if(-not $recordedAccessPath.Equals($AccessGroupStatePath,[StringComparison]::OrdinalIgnoreCase)){
        throw 'HyperWatch access-group ownership ledger path does not match the fixed Setup state path.'
    }
    Assert-NoManagedReparsePoint $AccessGroupStatePath 'AccessGroupStatePath'
    if(-not(Test-Path -LiteralPath $AccessGroupStatePath -PathType Leaf)){
        throw 'HyperWatch access-group ownership ledger is missing; refusing destructive uninstall of local role groups.'
    }
    Assert-HyperWatchStateObject $AccessGroupStatePath
    try{$accessLedger=Get-Content -LiteralPath $AccessGroupStatePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop}
    catch{throw "HyperWatch access-group ownership ledger is unreadable: $($_.Exception.Message)"}
    if([int]$accessLedger.formatVersion -ne 1 -or @($accessLedger.groups).Count -ne 3){
        throw 'HyperWatch access-group ownership ledger format is invalid.'
    }
    # The delegated rollback runspace cannot rely on command auto-loading.
    Import-Module -Name (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.LocalAccounts') -ErrorAction Stop
    $fixedNames=@{
        Admin='HyperWatch Administrators'
        Operator='HyperWatch Operators'
        Reader='HyperWatch Readers'
    }
    foreach($role in @('Admin','Operator','Reader')){
        $ledgerGroup=@($accessLedger.groups | Where-Object {$_.role -eq $role}) | Select-Object -First 1
        $stateGroup=@($state.accessGroups.groups | Where-Object {$_.role -eq $role}) | Select-Object -First 1
        if(-not $ledgerGroup -or -not $stateGroup -or [string]$ledgerGroup.name -ne [string]$fixedNames[$role] -or
           [string]$stateGroup.name -ne [string]$fixedNames[$role] -or
           [string]$ledgerGroup.sid -ne [string]$stateGroup.sid){
            throw "HyperWatch access-group ownership state is inconsistent for role $role."
        }
        try{[void][System.Security.Principal.SecurityIdentifier]::new([string]$ledgerGroup.sid)}
        catch{throw "HyperWatch access-group SID is invalid for role $role."}
        if([string]$ledgerGroup.sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -or @($ownedAccessGroups | Where-Object {$_.sid -eq [string]$ledgerGroup.sid}).Count){
            throw 'HyperWatch role ownership must reference distinct SAM group SIDs.'
        }
        $existing=Get-LocalGroup -Name ([string]$ledgerGroup.name) -ErrorAction SilentlyContinue
        if($existing -and [string]$existing.SID.Value -ne [string]$ledgerGroup.sid){
            throw "HyperWatch local role group '$([string]$ledgerGroup.name)' has a different SID; refusing destructive uninstall."
        }
        $ownedAccessGroups += [pscustomobject]@{role=$role;name=[string]$ledgerGroup.name;sid=[string]$ledgerGroup.sid}
    }
}

# Only an active, verified fresh transaction can prove it never entered IIS publication.
$beforeIisPublication=$null -ne $freshTransaction -and $freshTransaction['iisPublicationStarted'] -is [bool] -and -not $freshTransaction['iisPublicationStarted']
$ownedServerVariables=@('HTTP_X_HYPERWATCH_USER','HTTP_X_HYPERWATCH_USER_SID','HTTP_X_HYPERWATCH_ROLE','HTTP_X_HYPERWATCH_PROXY_SECRET','HTTP_X_HYPERWATCH_PROXY_REQUEST')
if($state.iis){
    foreach($flag in @('siteCreated','appPoolCreated','sitePathCreated','proxyEnabledBySetup','sniReservationCreated')){
        if($state.iis.PSObject.Properties.Name -contains $flag -and $state.iis.$flag -isnot [bool]){throw "HyperWatch Setup ownership ledger contains a non-boolean IIS ownership flag: $flag"}
    }
    $preflightSiteName=[string]$state.iis.siteName
    $preflightPoolName=[string]$state.iis.appPoolName
    $preflightSitePath=[string]$state.iis.sitePath
    if($beforeIisPublication -and ($preflightSitePath -or $state.iis.siteCreated -or $state.iis.appPoolCreated -or
       $state.iis.sitePathCreated -or $state.iis.proxyEnabledBySetup -or $state.iis.sniReservationCreated -or
       @($state.iis.allowedServerVariablesAdded | Where-Object {$_}).Count)){
        throw 'The fresh transaction reports no IIS publication but its ownership ledger records IIS changes.'
    }
    if($preflightSiteName){Assert-HyperWatchIisObjectName $preflightSiteName 'Setup-owned IIS site name'}
    if($preflightPoolName){Assert-HyperWatchIisObjectName $preflightPoolName 'Setup-owned IIS application pool name'}
    if($preflightSitePath){$null=Assert-SafeOwnedIisPath $preflightSitePath $InstallPath $DataPath $SetupStateRoot}
    if($state.iis.siteCreated -eq $true -and (-not $preflightSiteName -or -not $preflightSitePath)){throw 'Setup-owned IIS site state is incomplete; refusing destructive uninstall.'}
    if($state.iis.appPoolCreated -eq $true -and -not $preflightPoolName){throw 'Setup-owned IIS application-pool state is incomplete; refusing destructive uninstall.'}
    foreach($name in @($state.iis.allowedServerVariablesAdded)){
        $value=[string]$name
        if(-not $value){continue}
        if($value -notin $ownedServerVariables){throw "Safety invariant violated: Setup state attempted to own an unrecognized IIS rewrite server variable $value"}
    }
}
$allowedOwnedFeatures=@('Web-Server','Web-Static-Content','Web-Default-Doc','Web-Http-Errors','Web-Windows-Auth','Web-WebSockets','Web-Mgmt-Tools','Web-Scripting-Tools','Web-Net-Ext45','Web-Asp-Net45','Web-ISAPI-Ext','Web-ISAPI-Filter','Hyper-V-PowerShell','RSAT-Clustering','RSAT-Clustering-PowerShell')
if($RemoveOwnedPrerequisites -and $state.prerequisites){
    foreach($package in @($state.prerequisites.addedPackages)){
        $packageName=[string]$package.name
        if($packageName -notin @('iis-url-rewrite.msi','iis-arr.msi')){throw "Safety invariant violated: unrecognized Setup-owned MSI prerequisite $packageName"}
        $productCode=[string]$package.productCode
        if($productCode -notmatch '^\{[0-9A-Fa-f-]{36}\}$'){throw "Safety invariant violated: invalid Setup-owned MSI ProductCode $productCode"}
        if($productCode.ToUpperInvariant() -ne (Get-HyperWatchTrustedPrerequisiteProductCode $packageName)){throw "Safety invariant violated: Setup-owned MSI ProductCode does not match the trusted $packageName payload."}
    }
    foreach($name in @($state.prerequisites.addedFeatures)){
        $featureName=[string]$name
        if($featureName -notin $allowedOwnedFeatures){throw "Safety invariant violated: Setup state attempted to own an unrecognized Windows feature $featureName"}
    }
}

$ownedCollectorVaultPath=''
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.SetupCleanup.psm1') -Force
if($RemoveData -and $state.PSObject.Properties.Name -contains 'auxiliaryStorage'){
    foreach($record in @($state.auxiliaryStorage)){Assert-HyperWatchAuxiliaryOwnership $record $InstallPath $DataPath}
}
if($RemoveData -and $state.PSObject.Properties.Name -contains 'collectorVault' -and $state.collectorVault){
    $ownedCollectorVaultPath=[IO.Path]::GetFullPath([string]$state.collectorVault.vaultPath)
    $expectedVault=[IO.Path]::GetFullPath((Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-CollectorVault'))
    if(-not $ownedCollectorVaultPath.Equals($expectedVault,[StringComparison]::OrdinalIgnoreCase)){throw 'Setup ledger contains an unexpected Collector vault path.'}
    Assert-NoManagedReparsePoint $ownedCollectorVaultPath 'Collector vault'
    Assert-NoManagedReparseDescendants $ownedCollectorVaultPath 'Collector vault'
}

if($HyperWatchLifecycleLease -is [HyperWatch.Lifecycle.NativeLease+SetupLease]){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.GatewaySelection.psm1') -ErrorAction Stop
    $null=Invoke-HyperWatchGatewayRemoval -Lease $HyperWatchLifecycleLease -InstallPath $InstallPath -SetupStateRoot $SetupStateRoot -ForUninstall
}
Assert-HyperWatchNoGatewayResidue
$offlineLease=$null
$offlineStates=@{}
$vaultAfterApplication=$false
$managedTaskNames=@('HyperWatch','HyperWatch Identity Helper')
$presentTasks=@($managedTaskNames | Where-Object { Get-ScheduledTask -TaskName $_ -TaskPath '\' -ErrorAction SilentlyContinue })
$managedServiceNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
$presentServices=@($managedServiceNames | Where-Object { Get-Service -Name $_ -ErrorAction SilentlyContinue })
if($presentServices.Count -gt 0 -and $presentServices.Count -ne $managedServiceNames.Count){
    if(-not $continued -or -not $hasApplicationPayload){throw 'HyperWatch Windows service runtime is only partially registered; refusing uninstall.'}
    # All three were proven, stopped and disabled before the first one was deleted.
    Remove-HyperWatchRegisteredServices $presentServices.Count
    $presentServices=@()
}
if($presentServices.Count -gt 0 -and $presentTasks.Count -gt 0){
    throw 'HyperWatch service and legacy task runtimes coexist; refusing ambiguous destructive uninstall.'
}
if(($presentTasks.Count -or $presentServices.Count) -and
   (-not $hasApplicationPayload -or -not(Test-Path $DataPath -PathType Container))){
    throw 'Managed HyperWatch runtime still exists but InstallPath/DataPath is incomplete; refusing uninstall because quiescence cannot be proven.'
}
if($hasApplicationPayload -and (Test-Path $DataPath -PathType Container)){
    Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -Force -ErrorAction Stop
    $offlineLease=Enter-HyperWatchOffline -InstallPath $InstallPath -DataPath $DataPath -TaskNames @($presentTasks)
    Assert-HyperWatchOffline -Lease $offlineLease
    foreach($before in @($offlineLease.States)){$offlineStates[[string]$before.Name]=$before}
}

try{
    if($null -ne $freshTransaction -and $freshTransaction.committed){
        if(-not $offlineLease -or -not $offlineLease.Gate){throw 'The fresh runtime could not be proven offline for rollback.'}
        Test-HyperWatchFreshClaimEntries $freshTransaction.data $offlineLease.Gate
    }
    if($offlineLease -and [string]$offlineLease.Mode -eq 'services'){
        foreach($before in @($offlineLease.States)){
            $null=Assert-HyperWatchServiceLeaseIdentity -State $before -InstallPath $InstallPath
        }
    }
    # A retained failed Install and explicit retained recovery have their own proofs.
    if($null -eq $freshTransaction -and -not $RecoverRetainedData){Save-HyperWatchUninstallProgress $state $iisRemoved}
    if($ownedCollectorVaultPath -and (Test-Path -LiteralPath $ownedCollectorVaultPath)){
        # Vault ownership requires the registered Collector SID. Remove only
        # under proven quiescence, before unregistering any of its services.
        if($continued -and (-not $offlineLease -or [string]$offlineLease.Mode -ne 'services')){
            # The Uninstall that stopped was to keep the vault and has removed the
            # services. The proof without them needs the application folder gone.
            $vaultAfterApplication=$true
        }elseif($RecoverRetainedData -and -not $offlineLease){
            # A retained-data uninstall has already removed SCM registration.
            # This distinct proof checks absent runtime, original protected
            # ownership, fixed SID, tree ACLs/links and a held data gate.
            & $env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $script:PackageRoot 'scripts\Manage-HyperWatchCollectorVault.ps1') -Mode Remove -VaultPath $ownedCollectorVaultPath -RetiredSetupStatePath $StatePath | Out-Null
        }else{
            if(-not $offlineLease -or [string]$offlineLease.Mode -ne 'services'){throw 'Collector vault removal requires a proven native service offline lease.'}
            Assert-HyperWatchOffline -Lease $offlineLease
            & $env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $script:PackageRoot 'scripts\Manage-HyperWatchCollectorVault.ps1') -Mode Remove -VaultPath $ownedCollectorVaultPath | Out-Null
        }
        if(-not $vaultAfterApplication){
            if($LASTEXITCODE -ne 0){throw 'Collector vault removal could not be proven.'}
            if(Test-Path -LiteralPath $ownedCollectorVaultPath){throw 'Collector vault remained after removal.'}
        }
    }
    if($offlineLease -and [string]$offlineLease.Mode -eq 'services'){
        Remove-HyperWatchRegisteredServices 3
    }else{
        foreach($taskName in $presentTasks){
            $task=Get-ScheduledTask -TaskName $taskName -TaskPath '\' -ErrorAction Stop
            if(-not $offlineStates.ContainsKey([string]$taskName)){
                throw "Managed task '$taskName' has no offline ownership proof; refusing to unregister it."
            }
            $allowedScript=if($taskName -eq 'HyperWatch'){@('scripts\Start-HyperWatch.ps1')}else{@('scripts\Manage-HyperWatchCollectionIdentity.ps1')}
            try{
                Assert-HyperWatchTaskOwner -Task $task -InstallPath $InstallPath -AllowedRelativeScripts $allowedScript
                Assert-HyperWatchTaskLeaseIdentity -Task $task -State $offlineStates[[string]$taskName]
            }catch{
                throw "Managed task '$taskName' ownership changed after offline proof; refusing to unregister it. $($_.Exception.Message)"
            }
            Unregister-ScheduledTask -TaskName $taskName -TaskPath '\' -Confirm:$false -ErrorAction Stop
        }
    }
}finally{
    if($offlineLease -and -not $offlineLease.Closed){
        Exit-HyperWatchOffline -Lease $offlineLease -KeepStopped
        $offlineLease=$null
    }
}

# A continued Uninstall may have removed IIS itself, with its management tools.
if(-not $iisRemoved){
if($state -and $state.iis -and -not $beforeIisPublication){
    Import-Module WebAdministration -ErrorAction Stop

    $siteName=[string]$state.iis.siteName
    $poolName=[string]$state.iis.appPoolName
    $sitePath=[string]$state.iis.sitePath

    if($siteName){Assert-HyperWatchIisObjectName $siteName 'Setup-owned IIS site name'}
    if($poolName){Assert-HyperWatchIisObjectName $poolName 'Setup-owned IIS application pool name'}
    if($sitePath){$sitePath=Assert-SafeOwnedIisPath $sitePath $InstallPath $DataPath $SetupStateRoot}
    if($state.iis.siteCreated -eq $true -and (-not $siteName -or -not $sitePath)){
        throw 'Setup-owned IIS site state is incomplete; refusing to remove an unproven site.'
    }
    if($state.iis.appPoolCreated -eq $true -and -not $poolName){
        throw 'Setup-owned IIS application-pool state is incomplete; refusing destructive cleanup.'
    }

    $site=$(if($siteName){@(Get-Website -ErrorAction Stop | Where-Object { ([string]$_.Name).Equals($siteName,[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)}else{$null})
    if($site){
        if(-not $sitePath){throw 'Existing Setup-owned IIS site has no recorded physical path; refusing to remove it.'}
        $actualSitePath=[IO.Path]::GetFullPath([string]$site.PhysicalPath)
        if(-not $actualSitePath.Equals($sitePath,[StringComparison]::OrdinalIgnoreCase)){
            throw "Existing IIS site $siteName no longer matches the Setup ownership ledger path; refusing to remove it."
        }
        if($poolName -and -not ([string]$site.ApplicationPool).Equals($poolName,[StringComparison]::OrdinalIgnoreCase)){
            throw "Existing IIS site $siteName no longer uses the Setup-owned application pool; refusing to remove it."
        }
    }

    if($sitePath){
        # Remove only recognizable HyperWatch publication files first. Modified or
        # unrelated files are preserved and prevent deletion of a Setup-created site.
        Remove-AdoptedHyperWatchPublication -SiteName $siteName -SitePath $sitePath
    }

    if($state.iis.siteCreated -eq $true -and $site){
        # StrictMode must not unwrap a zero/single-file site directory into
        # a scalar before the count check during ownership-aware rollback.
        $remaining=@()
        if(Test-Path $sitePath -PathType Container){
            $remaining=@(Get-ChildItem -LiteralPath $sitePath -Force -ErrorAction Stop)
        }
        if($remaining.Count -eq 0){
            $commitSite=@(Get-Website -ErrorAction Stop | Where-Object { ([string]$_.Name).Equals($siteName,[StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1)
            if($commitSite){
                $commitSitePath=[IO.Path]::GetFullPath([string]$commitSite.PhysicalPath)
                if(-not $commitSitePath.Equals($sitePath,[StringComparison]::OrdinalIgnoreCase) -or
                   ($poolName -and -not ([string]$commitSite.ApplicationPool).Equals($poolName,[StringComparison]::OrdinalIgnoreCase))){
                    throw "Setup-owned IIS site $siteName changed ownership/path during uninstall; refusing deletion."
                }
                $remainingAtCommit=@()
                if(Test-Path $sitePath -PathType Container){
                    $remainingAtCommit=@(Get-ChildItem -LiteralPath $sitePath -Force -ErrorAction Stop)
                }
                if($remainingAtCommit.Count -ne 0){
                    throw "Setup-owned IIS site $siteName gained content during uninstall; refusing deletion."
                }
                Remove-Website -Name $siteName
            }
        } else {
            Write-Warning "Preserving Setup-created IIS site $siteName because its physical path contains non-HyperWatch or modified content."
        }
    }

    # If Setup created the site and it has now been safely removed, also
    # remove only its proven exact-host IIS/HTTP.SYS certificate reservation.
    # Remove-Website leaves host-specific entries in IIS:\SslBindings on
    # Windows Server 2025, which otherwise breaks the next clean install.
    $remainingOwnedSite=@()
    if($state.iis.siteCreated -eq $true -and $siteName){
        # IIS enumeration errors must stop rollback; a null response is not
        # proof that the Setup-owned site has been removed.
        $remainingOwnedSite=@(Get-Website -ErrorAction Stop | Where-Object {
            ([string]$_.Name).Equals($siteName,[StringComparison]::OrdinalIgnoreCase)
        })
    }
    # Older protected ledgers coupled reservation ownership to site creation.
    # New transactions explicitly distinguish a successfully created mapping
    # from one detected concurrently after site creation but before New-Item.
    $ownsSniReservation=$state.iis.siteCreated -eq $true
    if($state.iis.PSObject.Properties.Name -contains 'sniReservationCreated'){
        $ownsSniReservation=$state.iis.sniReservationCreated -eq $true
    }
    if($state.iis.siteCreated -eq $true -and $ownsSniReservation -and $siteName -and $remainingOwnedSite.Count -eq 0){
        $ownedHost=[string]$state.iis.hostName
        if($ownedHost -notmatch '^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$'){
            throw 'Setup-owned IIS hostname in the ledger is invalid; refusing SSL binding deletion.'
        }
        $ownedSslMappings=@(Get-ChildItem -Path 'IIS:\SslBindings' -ErrorAction Stop | Where-Object {
            ([string]$_.Host).Equals($ownedHost,[StringComparison]::OrdinalIgnoreCase) -and
            [int]$_.Port -eq 443
        })
        if($ownedSslMappings.Count -gt 1){
            throw 'Multiple IIS SSL bindings match the Setup-owned hostname; refusing ambiguous deletion.'
        }
        if($ownedSslMappings.Count -eq 1){
            $recordedThumb=([string]$state.iis.certificateThumbprint).Replace(' ','').ToUpperInvariant()
            if($recordedThumb -notmatch '^[0-9A-F]{40}$' -or
                -not ([string]$ownedSslMappings[0].Thumbprint).Equals($recordedThumb,[StringComparison]::OrdinalIgnoreCase)){
                throw 'IIS SSL binding does not match Setup-owned certificate identity; refusing deletion.'
            }
            foreach($otherSite in @(Get-Website -ErrorAction Stop)){
                foreach($otherBinding in @(Get-WebBinding -Name ([string]$otherSite.Name) -Protocol https -ErrorAction Stop)){
                    if(([string]$otherBinding.bindingInformation).EndsWith((':443:'+$ownedHost),[StringComparison]::OrdinalIgnoreCase)){
                        throw 'Another IIS site still references the owned HTTPS hostname; refusing SSL binding deletion.'
                    }
                }
            }
            $child=[string]$ownedSslMappings[0].PSChildName
            if($child -notmatch '^!443![A-Za-z0-9.-]+$'){
                throw 'Unexpected IIS SSL provider child name; refusing deletion.'
            }
            Remove-Item -Path ('IIS:\SslBindings\'+$child) -Force -ErrorAction Stop
            $verify=@(Get-ChildItem -Path 'IIS:\SslBindings' -ErrorAction Stop | Where-Object {
                ([string]$_.Host).Equals($ownedHost,[StringComparison]::OrdinalIgnoreCase) -and
                [int]$_.Port -eq 443
            })
            if($verify.Count -ne 0){
                throw 'Setup-owned HTTPS SNI SSL binding remained after attempted deletion.'
            }
        }
    }

    if($state.iis.appPoolCreated -eq $true -and $poolName -and (Test-Path "IIS:\AppPools\$poolName")){
        $poolReferences=New-Object System.Collections.Generic.List[string]
        foreach($candidateSite in @(Get-Website)){
            if(([string]$candidateSite.ApplicationPool).Equals($poolName,[StringComparison]::OrdinalIgnoreCase)){
                [void]$poolReferences.Add("site:$([string]$candidateSite.Name)")
            }
            foreach($candidateApp in @(Get-WebApplication -Site ([string]$candidateSite.Name) -ErrorAction Stop)){
                if(([string]$candidateApp.ApplicationPool).Equals($poolName,[StringComparison]::OrdinalIgnoreCase)){
                    [void]$poolReferences.Add("app:$([string]$candidateSite.Name)$([string]$candidateApp.Path)")
                }
            }
        }
        if($poolReferences.Count -eq 0){
            # Re-scan at the destructive boundary so a newly attached site/app cannot
            # be deleted out from under a same-name pool ownership decision.
            $commitPoolReferences=New-Object System.Collections.Generic.List[string]
            foreach($candidateSite in @(Get-Website)){
                if(([string]$candidateSite.ApplicationPool).Equals($poolName,[StringComparison]::OrdinalIgnoreCase)){
                    [void]$commitPoolReferences.Add("site:$([string]$candidateSite.Name)")
                }
                foreach($candidateApp in @(Get-WebApplication -Site ([string]$candidateSite.Name) -ErrorAction Stop)){
                    if(([string]$candidateApp.ApplicationPool).Equals($poolName,[StringComparison]::OrdinalIgnoreCase)){
                        [void]$commitPoolReferences.Add("app:$([string]$candidateSite.Name)$([string]$candidateApp.Path)")
                    }
                }
            }
            if($commitPoolReferences.Count -ne 0){
                throw ("Setup-owned IIS application pool $poolName gained references during uninstall; refusing deletion: "+($commitPoolReferences -join ', '))
            }
            if(Test-Path "IIS:\AppPools\$poolName"){Remove-WebAppPool -Name $poolName}
        } else {
            Write-Warning ("Preserving Setup-created IIS application pool $poolName because it is still referenced by: "+($poolReferences -join ', '))
        }
    }

    $ledgerServerVariables=@()
    foreach($name in @($state.iis.allowedServerVariablesAdded)){
        $value=[string]$name
        if(-not $value){continue}
        if($value -notin $ownedServerVariables){throw "Safety invariant violated: Setup state attempted to own an unrecognized IIS rewrite server variable $value"}
        if($ledgerServerVariables -notcontains $value){$ledgerServerVariables += $value}
    }

    # ARR proxy enablement and the rewrite-variable allowlist are machine-wide IIS state.
    # Roll them back only when no website remains after HyperWatch cleanup.
    $remainingWebsites=@(Get-Website)
    if($remainingWebsites.Count -eq 0){
        $filter='system.webServer/rewrite/allowedServerVariables'
        $config=Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $filter -ErrorAction SilentlyContinue
        $existingVariables=$(if($config){@($config.Collection|ForEach-Object{[string]$_.name})}else{@()})
        foreach($value in $ledgerServerVariables){
            if($existingVariables -contains $value){
                Remove-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $filter -Name '.' -AtElement @{name=$value}
            }
        }
        if($state.iis.proxyEnabledBySetup -eq $true){
            $proxy=Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/proxy' -Name enabled -ErrorAction SilentlyContinue
            if($null -eq $proxy){
                throw 'Setup-owned ARR proxy configuration is unavailable; cannot prove owned proxy rollback.'
            }
            if($proxy -is [bool]){
                $enabled=[bool]$proxy
            }elseif($proxy.PSObject.Properties.Name -contains 'Value'){
                $enabled=[bool]$proxy.Value
            }else{
                throw 'Setup-owned ARR proxy configuration has an unsupported representation.'
            }
            if($enabled){Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.webServer/proxy' -Name enabled -Value $false}
        }
    } elseif($ledgerServerVariables.Count -gt 0 -or $state.iis.proxyEnabledBySetup -eq $true){
        Write-Warning 'Preserving machine-wide IIS rewrite/proxy configuration because one or more websites remain after HyperWatch cleanup.'
    }

    if($state.iis.sitePathCreated -eq $true -and $sitePath -and (Test-Path $sitePath -PathType Container)){
        Remove-EmptyOwnedDirectory $sitePath
        if(Test-Path $sitePath -PathType Container){
            Write-Warning "Preserving non-empty Setup-created IIS site directory after removing recognized HyperWatch publication content: $sitePath"
        }
    }
}

Assert-HyperWatchOwnedIisRemovalComplete $state.iis
if($null -eq $freshTransaction -and -not $RecoverRetainedData){Save-HyperWatchUninstallProgress $state $true}
}

# Bindings must be gone before a generated leaf can be removed. Existing or
# shared certificates have no creation receipt and are never inferred by CN.
Remove-HyperWatchGeneratedCertificates $SetupStateRoot

if($null -ne $freshTransaction){
    Restore-HyperWatchFreshClaim $freshTransaction.application
}elseif(Test-Path $InstallPath -PathType Container){
    # Re-prove immediately before the destructive operation; the path may have
    # changed after task/IIS cleanup.
    Assert-HyperWatchInstalledApplication -Path $InstallPath -ExpectedVersion $ledgerPackageVersion -Unfinished:$applicationReduced
    try{Remove-Item -LiteralPath $InstallPath -Recurse -Force -ErrorAction Stop}
    catch{throw [InvalidOperationException]::new("The application folder $InstallPath could not be removed. Close every window and program that uses it. "+$_.Exception.Message,$_.Exception)}
}
if($vaultAfterApplication){
    & $env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $script:PackageRoot 'scripts\Manage-HyperWatchCollectorVault.ps1') -Mode Remove -VaultPath $ownedCollectorVaultPath -RetiredSetupStatePath $StatePath | Out-Null
    if($LASTEXITCODE -ne 0){throw 'Collector vault removal could not be proven. Without data removal, Uninstall keeps the vault and finishes.'}
    if(Test-Path -LiteralPath $ownedCollectorVaultPath){throw 'Collector vault remained after removal.'}
}

function Test-HyperWatchUntouchedIisDefaultSite($Site,$State){
    # HW-44: when Setup itself added Web-Server, IIS created its own Default Web Site.
    # That site does not make the IIS role shared while it is still exactly IIS's
    # untouched default: id 1, http *:80:, the stock wwwroot and only IIS's start page,
    # with the same bytes Setup recorded when IIS created it. No record, no proof.
    if(@($State.prerequisites.addedFeatures | ForEach-Object {[string]$_}) -cnotcontains 'Web-Server'){return $false}
    if([string]$Site.Name -cne 'Default Web Site' -or [int64]$Site.Id -ne 1){return $false}
    $expected=[Environment]::ExpandEnvironmentVariables('%SystemDrive%\inetpub\wwwroot')
    $path=[Environment]::ExpandEnvironmentVariables([string]$Site.PhysicalPath)
    if(-not $path.Equals($expected,[StringComparison]::OrdinalIgnoreCase)){return $false}
    $bindings=@($Site.Bindings.Collection)
    if($bindings.Count -ne 1 -or [string]$bindings[0].protocol -cne 'http' -or [string]$bindings[0].bindingInformation -cne '*:80:'){return $false}
    if(@(Get-WebApplication -Site $Site.Name -ErrorAction Stop).Count -or @(Get-WebVirtualDirectory -Site $Site.Name -ErrorAction Stop).Count){return $false}
    if(-not(Test-Path -LiteralPath $path -PathType Container)){return $false}
    $recorded=@{}
    if($State.prerequisites.PSObject.Properties['iisDefaultContent']){
        foreach($file in @($State.prerequisites.iisDefaultContent)){if($null -ne $file){$recorded[[string]$file.path]=[string]$file.sha256}}
    }
    if(-not $recorded.Count){return $false}
    $present=0
    # Web-Asp-Net45 also creates the empty aspnet_client\system_web\<version> folders.
    $root=$path.TrimEnd('\')
    foreach($item in @(Get-ChildItem -LiteralPath $path -Force -Recurse -ErrorAction Stop)){
        $relative=$item.FullName.Substring($root.Length).TrimStart('\')
        if($item.PSIsContainer){
            if($relative -cnotmatch '^aspnet_client(\\system_web(\\[0-9_]+)?)?$'){return $false}
        }else{
            if($relative -cnotin @('iisstart.htm','iisstart.png') -or -not $recorded.ContainsKey($relative)){return $false}
            if((Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256 -ErrorAction Stop).Hash -ine $recorded[$relative]){return $false}
            $present++
        }
    }
    return $present -eq $recorded.Count
}

if($RemoveOwnedPrerequisites -and $state -and $state.prerequisites){
    # Setup may have originally installed IIS prerequisites, but ownership does not
    # mean they are still exclusively HyperWatch dependencies. Preserve them when
    # other IIS websites remain after HyperWatch publication cleanup.
    $remainingSitesForPrerequisites=@()
    $hasIisPrerequisiteClaims=@($state.prerequisites.addedPackages | Where-Object {$_}).Count -gt 0 -or
        @($state.prerequisites.addedFeatures | Where-Object {$_ -like 'Web-*'}).Count -gt 0
    if($hasIisPrerequisiteClaims -and $continued){
        # The Uninstall that stopped may have removed IIS, and then no website is
        # left, or only its management tools, and then the rest stays in place.
        Import-Module ServerManager -ErrorAction Stop
        $webServer=Get-WindowsFeature -Name Web-Server -ErrorAction Stop
        if([string]$webServer.InstallState -cne 'Installed'){$hasIisPrerequisiteClaims=$false}
        elseif(-not(Get-Module -ListAvailable -Name WebAdministration)){
            $hasIisPrerequisiteClaims=$false
            $remainingSitesForPrerequisites=@('unknown')
        }
    }
    if($hasIisPrerequisiteClaims){
        try{
            Import-Module WebAdministration -ErrorAction Stop
            $remainingSitesForPrerequisites=@(Get-Website -ErrorAction Stop | Where-Object {-not(Test-HyperWatchUntouchedIisDefaultSite $_ $state)})
        }catch{
            throw "Unable to determine whether IIS prerequisites are still shared by other websites: $($_.Exception.Message)"
        }
    }

    foreach($package in @($state.prerequisites.addedPackages)){
        $packageName=[string]$package.name
        if($packageName -notin @('iis-url-rewrite.msi','iis-arr.msi')){throw "Safety invariant violated: unrecognized Setup-owned MSI prerequisite $packageName"}
        $productCode=[string]$package.productCode
        if($productCode -notmatch '^\{[0-9A-Fa-f-]{36}\}$'){throw "Safety invariant violated: invalid Setup-owned MSI ProductCode $productCode"}
        $productCode=$productCode.ToUpperInvariant()
        $expectedProductCode=Get-HyperWatchTrustedPrerequisiteProductCode $packageName
        if($productCode -ne $expectedProductCode){throw "Safety invariant violated: Setup-owned MSI ProductCode does not match the trusted $packageName payload."}
        if($remainingSitesForPrerequisites.Count -gt 0){
            Write-Warning "Preserving Setup-owned IIS prerequisite $packageName because other IIS websites remain."
            continue
        }
        $p=Start-Process -FilePath $MsiExecExe -ArgumentList @('/x',$productCode,'/qn','/norestart') -PassThru -Wait
        if($p.ExitCode -notin @(0,1605,3010)){throw "Failed to remove HyperWatch-owned MSI prerequisite $($package.name) exit=$($p.ExitCode)"}
        if($p.ExitCode -eq 3010){Write-Warning "Windows requires a restart after removing HyperWatch-owned MSI prerequisite $($package.name)."}
    }

    if($state.prerequisites.addedFeatures){
        Import-Module ServerManager -ErrorAction Stop
        foreach($name in @($state.prerequisites.addedFeatures)){
            $featureName=[string]$name
            if($featureName -notin $allowedOwnedFeatures){
                throw "Safety invariant violated: Setup state attempted to own an unrecognized Windows feature $featureName"
            }
            if($featureName -like 'Web-*' -and $remainingSitesForPrerequisites.Count -gt 0){
                Write-Warning "Preserving Setup-owned IIS Windows feature $featureName because other IIS websites remain."
                continue
            }
            $feature=Get-WindowsFeature -Name $featureName -ErrorAction SilentlyContinue
            if($feature -and $feature.Installed){
                $result=Uninstall-WindowsFeature -Name $featureName -ErrorAction Stop
                if(-not $result.Success){throw "Failed to remove HyperWatch-owned prerequisite $featureName"}
                if($result.RestartNeeded -eq 'Yes'){
                    Write-Warning "Windows requires a restart after removing HyperWatch-owned feature $featureName."
                }
            }
        }
    }
}

if($null -ne $state -and $state.PSObject.Properties['prerequisites'] -and $null -ne $state.prerequisites -and
   (($state.prerequisites -is [Collections.IDictionary] -and $null -ne $state.prerequisites['wslPlatform']) -or
    ($state.prerequisites -isnot [Collections.IDictionary] -and $state.prerequisites.PSObject.Properties['wslPlatform']))){
    Write-Host 'Microsoft WSL and Virtual Machine Platform are shared Windows prerequisites and were retained. HyperWatch removal does not uninstall another user''s WSL platform.'
}
if(-not $RemoveData -and $state.PSObject.Properties.Name -contains 'collectorVault' -and $state.collectorVault -and
   (Test-Path -LiteralPath ([string]$state.collectorVault.vaultPath))){
    Write-Host ("HyperWatch Collector vault preserved at "+[string]$state.collectorVault.vaultPath)
}

if($RemoveData){
    # HW-09: a failed clean Install that never created a Collector vault has
    # no retired runtime to prove. Preserve its whole data folder as evidence.
    $preserveRetainedData=$RecoverRetainedData -and $RetainedEvidenceRoot -and (Test-Path -LiteralPath $DataPath) -and
        $null -eq $freshTransaction -and -not $hasApplicationPayload -and
        -not ($state.PSObject.Properties.Name -contains 'collectorVault' -and $state.collectorVault) -and
        $state.PSObject.Properties['freshRootCustody'] -and $null -eq $state.freshRootCustody.data
    if($preserveRetainedData){
        Assert-HyperWatchRetainedEvidenceRoot $RetainedEvidenceRoot
        Assert-SafeManagedPath $DataPath 'DataPath'
        Assert-NoManagedReparsePoint $DataPath 'DataPath'
        Assert-NoManagedReparseDescendants $DataPath 'DataPath'
        $preserved=Move-HyperWatchRetainedFailedInstallData $DataPath $RetainedEvidenceRoot
        Write-Host "HyperWatch failed-Install data preserved unchanged at $preserved"
    }elseif($RecoverRetainedData -and (Test-Path -LiteralPath $DataPath)){
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.RetiredRuntime.psm1') -Force -ErrorAction Stop
        $retiredDataLease=Enter-HyperWatchRetiredRuntime -StatePath $StatePath
        try{Assert-HyperWatchRetiredRuntime $retiredDataLease}finally{$retiredDataLease.Gate.Dispose()}
    }
    if($state.PSObject.Properties.Name -contains 'auxiliaryStorage'){
        foreach($record in @($state.auxiliaryStorage)){Remove-HyperWatchAuxiliaryStorage $record $InstallPath $DataPath}
    }
    if($null -ne $freshTransaction){
        Restore-HyperWatchFreshClaim $freshTransaction.data
        Complete-HyperWatchFreshRootRollback @($InstallPath,$DataPath) $freshTransaction.created $state.freshRootCustody.initiallyAbsent
        Assert-HyperWatchFreshRootRestored $InstallPath $state.freshRootCustody.application
        Assert-HyperWatchFreshRootRestored $DataPath $state.freshRootCustody.data
    }elseif(Test-Path $DataPath -PathType Container){
        Assert-SafeManagedPath $DataPath 'DataPath'
        Assert-NoManagedReparsePoint $DataPath 'DataPath'
        Assert-NoManagedReparseDescendants $DataPath 'DataPath'
        Remove-Item -LiteralPath $DataPath -Recurse -Force -ErrorAction Stop
    }
}else{
    Write-Host "HyperWatch data preserved at $DataPath"
}

if($ownedDesktopShortcutPath -and (Test-Path -LiteralPath $ownedDesktopShortcutPath)){
    Assert-NoManagedReparsePoint $ownedDesktopShortcutPath 'HyperWatch desktop shortcut'
    $link=Get-Item -LiteralPath $ownedDesktopShortcutPath -Force -ErrorAction Stop
    if($link.PSIsContainer){throw 'A directory replaced the owned HyperWatch desktop shortcut; refusing deletion.'}
    $current=(Get-FileHash -LiteralPath $ownedDesktopShortcutPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if([string]::Equals($current,$ownedDesktopShortcutSha256,[StringComparison]::OrdinalIgnoreCase)){
        Remove-Item -LiteralPath $ownedDesktopShortcutPath -Force -ErrorAction Stop
        if(Test-Path -LiteralPath $ownedDesktopShortcutPath){throw 'Setup-owned desktop shortcut could not be removed.'}
    }else{
        Write-Warning 'Preserving a modified HyperWatch desktop shortcut; only exact Setup-created bytes may be deleted.'
    }
}

if($ownedAccessGroups.Count -gt 0){
    foreach($record in @($ownedAccessGroups | Sort-Object @{Expression={
        if($_.role -eq 'Reader'){0}elseif($_.role -eq 'Operator'){1}else{2}
    }})){
        $existing=Get-LocalGroup -Name $record.name -ErrorAction SilentlyContinue
        if(-not $existing){continue}
        if([string]$existing.SID.Value -ne [string]$record.sid){
            throw "HyperWatch local role group '$($record.name)' changed SID before final removal; refusing deletion."
        }
        Remove-LocalGroup -Name $record.name -ErrorAction Stop
        if(Get-LocalGroup -Name $record.name -ErrorAction SilentlyContinue){
            throw "HyperWatch local role group remained after removal: $($record.name)"
        }
    }
    if(Test-Path -LiteralPath $AccessGroupStatePath -PathType Leaf){
        Assert-HyperWatchStateObject $AccessGroupStatePath
        Remove-Item -LiteralPath $AccessGroupStatePath -Force -ErrorAction Stop
    }
    if(Test-Path -LiteralPath $AccessGroupStatePath){
        throw 'HyperWatch access-group ownership ledger remained after local role-group removal.'
    }
}

if(Test-Path $StatePath -PathType Leaf){
    Assert-HyperWatchStateObject $StatePath
    $finalStateItem=Get-Item -LiteralPath $StatePath -Force -ErrorAction Stop
    if(($finalStateItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
        throw 'HyperWatch Setup ownership ledger changed to a reparse point before final removal.'
    }
    Remove-Item -LiteralPath $StatePath -Force -ErrorAction Stop
    if(Test-Path $StatePath -PathType Leaf){throw 'HyperWatch application content was removed but the Setup ownership ledger could not be cleared.'}
}
Write-Host 'HyperWatch application uninstall completed.'

} catch {
    if(-not $script:partlyRemoved){throw}
    $where=([string]$_.ScriptStackTrace -split '\r?\n')[0]
    throw [InvalidOperationException]::new("Uninstall stopped, and HyperWatch is only partly removed. Correct the problem, then choose Uninstall again to finish. $($_.Exception.Message) ($where)",$_.Exception)
} finally { $HyperWatchLifecycleLease.Dispose() }
