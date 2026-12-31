# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [Parameter(Mandatory=$true)][string]$PackagePath,
    [string]$ExpectedVersion = '',
    [string]$ExpectedSourceCommit = '',
    [ValidatePattern('^[0-9a-f]{40}$')][string]$ExpectedSourceTree = '',
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$ExpectedPackageSha256,
    [ValidatePattern('\A[0-9a-f]{64}\z')][string]$ExpectedPackageManifestSha256,
    [string]$StagingParent = '',
    [switch]$RequireSignedPayload
)
$ErrorActionPreference='Stop'

function Assert-HyperWatchPackageHasNoReparseEntries([string]$Path){
    $rootItem=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
        throw 'Package root must not be a reparse point or junction.'
    }
    if(-not $rootItem.PSIsContainer){return}

    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([IO.Path]::GetFullPath($Path))
    while($pending.Count -gt 0){
        $current=$pending.Pop()
        foreach($item in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "Package contains a reparse point or junction: $($item.FullName)"
            }
            if($item.PSIsContainer){$pending.Push([string]$item.FullName)}
        }
    }
}

# Data-file resource mapping never executes the payload or resolves its imports.
function Read-HyperWatchConfigurationManifest([string]$Path){
    if(-not ('HyperWatchReadOnlyManifest' -as [type])){
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class HyperWatchReadOnlyManifest {
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr LoadLibraryExW(string path,IntPtr file,uint flags);
 [DllImport("kernel32.dll",SetLastError=true)] static extern bool FreeLibrary(IntPtr module);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr FindResourceW(IntPtr module,IntPtr name,IntPtr type);
 [DllImport("kernel32.dll",SetLastError=true)] static extern uint SizeofResource(IntPtr module,IntPtr resource);
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr LoadResource(IntPtr module,IntPtr resource);
 [DllImport("kernel32.dll")] static extern IntPtr LockResource(IntPtr resource);
 public static byte[] Read(string path){
  IntPtr module=LoadLibraryExW(path,IntPtr.Zero,0x22);if(module==IntPtr.Zero)throw new InvalidOperationException("Manifest data mapping failed");
  try{IntPtr resource=FindResourceW(module,new IntPtr(1),new IntPtr(24));uint count=resource==IntPtr.Zero?0:SizeofResource(module,resource);if(count<1 || count>65536)throw new InvalidOperationException("Manifest resource bound");IntPtr loaded=LoadResource(module,resource),data=loaded==IntPtr.Zero?IntPtr.Zero:LockResource(loaded);if(data==IntPtr.Zero)throw new InvalidOperationException("Manifest resource missing");byte[] result=new byte[(int)count];Marshal.Copy(data,result,0,result.Length);return result;}finally{FreeLibrary(module);}
 }
}
'@
    }
    $bytes=[HyperWatchReadOnlyManifest]::Read($Path)
    $settings=New-Object Xml.XmlReaderSettings
    $settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver=$null
    $settings.MaxCharactersInDocument=65536
    $stream=New-Object IO.MemoryStream (,$bytes)
    $reader=$null
    try{$reader=[Xml.XmlReader]::Create($stream,$settings);$document=New-Object Xml.XmlDocument;$document.XmlResolver=$null;$document.Load($reader);return $document}
    finally{if($reader){$reader.Dispose()};$stream.Dispose()}
}

$resolved=(Resolve-Path -LiteralPath $PackagePath).ProviderPath
if($PSVersionTable.PSEdition -ne 'Desktop' -and (Test-Path -LiteralPath $resolved -PathType Leaf)){
    # Archives are read with Windows PowerShell's own .NET.
    $arguments=@(foreach($name in $PSBoundParameters.Keys){
        if($PSBoundParameters[$name] -is [switch]){if($PSBoundParameters[$name]){"-$name"}}else{"-$name";[string]$PSBoundParameters[$name]}
    })
    & (Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath @arguments
    if($LASTEXITCODE -ne 0){throw 'Package verification failed in Windows PowerShell.'}
    return
}
$staging=$null
$archive=$null
$failure=$null
try {
    if (Test-Path -LiteralPath $resolved -PathType Leaf) {
        if ([IO.Path]::GetExtension($resolved) -ne '.zip') { throw 'PackagePath file must be a .zip archive.' }
        Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ReleaseArchive.psm1') -ErrorAction Stop
        $limits=New-HyperWatchArchiveLimits
        # Hash and expand through one handle that denies writes and replacement.
        $archive=[HyperWatch.ReleaseArchive]::Hold($resolved,$limits)
        if($ExpectedPackageSha256 -and [HyperWatch.ReleaseArchive]::Sha256($archive) -cne $ExpectedPackageSha256){
            throw 'Package archive SHA-256 does not match the authenticated digest.'
        }
        $staging=if($StagingParent){New-HyperWatchVerificationDirectory -Parent $StagingParent -Nested}else{New-HyperWatchVerificationDirectory}
        [HyperWatch.ReleaseArchive]::Extract($archive,$staging.path,$limits)
        $root=$staging.path
    } else {
        if($ExpectedPackageSha256){throw 'ExpectedPackageSha256 applies only to a .zip archive.'}
        $root=$resolved
    }

    Assert-HyperWatchPackageHasNoReparseEntries $root
    $manifestPath=Join-Path $root 'PACKAGE-MANIFEST.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'PACKAGE-MANIFEST.json is missing.' }
    # A 1.3.7 manifest has 246 files in 60 KB. Parsing takes many times its size in memory.
    if ((Get-Item -LiteralPath $manifestPath -Force).Length -gt 2MB) { throw 'PACKAGE-MANIFEST.json is too large.' }
    if($ExpectedPackageManifestSha256 -and (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedPackageManifestSha256){
        throw 'PACKAGE-MANIFEST.json SHA-256 does not match the authenticated digest.'
    }
    $manifest=Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.formatVersion -ne 1) { throw 'Package manifest format is unsupported.' }
    if (-not $manifest.sourceCommit -or [string]$manifest.sourceCommit -notmatch '^[0-9a-f]{40}$') {
        throw 'Package manifest sourceCommit is invalid.'
    }
    if ($ExpectedVersion -and $manifest.packageVersion -ne $ExpectedVersion) {
        throw "Package version $($manifest.packageVersion) does not match expected $ExpectedVersion."
    }
    if ($ExpectedSourceCommit -and $manifest.sourceCommit -ne $ExpectedSourceCommit.ToLowerInvariant()) {
        throw "Package source commit $($manifest.sourceCommit) does not match expected $ExpectedSourceCommit."
    }

    if (@($manifest.files).Count -gt 2000) { throw 'Package manifest lists too many files.' }
    $declared=@{}
    foreach ($entry in $manifest.files) {
        $key=([string]$entry.path).Replace('\','/')
        if (-not $key -or $key.StartsWith('/') -or $key -match '^[A-Za-z]:' -or $key.Contains('~') -or $key -match '(^|/)([^/]*[. ])?(/|$)') {
            throw "Unsafe manifest path: $key"
        }
        if ($declared.ContainsKey($key)) { throw "Duplicate manifest entry: $key" }
        $declared[$key]=$entry

        $file=Join-Path $root ($key.Replace('/','\'))
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Manifest payload is missing: $key" }
        $resolvedFile=(Resolve-Path -LiteralPath $file).Path
        if (-not ($resolvedFile.StartsWith($root + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase))) {
            throw "Manifest payload escapes package root: $key"
        }
        $hash=(Get-FileHash -LiteralPath $resolvedFile -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($hash -ne [string]$entry.sha256) { throw "Package hash mismatch: $key" }
        if ((Get-Item -LiteralPath $resolvedFile).Length -ne [int64]$entry.bytes) { throw "Package size mismatch: $key" }
    }

    # Do not subtract path-string lengths across Windows short/long aliases.
    $actual=@(Get-ChildItem -LiteralPath $root -Force -Recurse -File -Name | Where-Object { $_ -ne 'PACKAGE-MANIFEST.json' } | ForEach-Object {
        ([string]$_).Replace('\','/')
    })
    foreach ($file in $actual) {
        if (-not $declared.ContainsKey($file)) { throw "Undeclared package payload: $file" }
    }
    if ($actual.Count -ne $declared.Count) { throw 'Package manifest file count does not match payload.' }

    $requiredFiles=@(
        'package.json',
        'README.md',
        'SECURITY.md',
        'LICENSE',
        'NOTICE.md',
        'config/hyperwatch.env.example.ps1',
        'scripts/Install-HyperWatch.ps1',
        'scripts/Backup-HyperWatch.ps1',
        'scripts/Restore-HyperWatchBackup.ps1',
        'scripts/Setup-HyperWatch.ps1',
        'scripts/Uninstall-HyperWatch.ps1',
        'scripts/HyperWatch.CollectorIdentity.psm1',
        'scripts/HyperWatch.ServiceIpc.psm1',
        'scripts/HyperWatch.CollectorWorker.psm1',
        'scripts/HyperWatch.RetiredRuntime.psm1',
        'scripts/Invoke-HyperWatchUnattended.ps1',
        'scripts/Start-HyperWatchCollectorControl.ps1',
        'scripts/HyperWatch.SetupPrerequisites.psm1',
        'scripts/HyperWatch.GatewaySetup.psm1',
        'scripts/HyperWatch.GatewayPreparation.psm1',
        'docs/GATEWAY-SETUP.md',
        'scripts/HyperWatch.TrustedHosts.psm1',
        'scripts/Manage-HyperWatchAccessGroups.ps1',
        'scripts/Manage-HyperWatchCollectorVault.ps1',
        'scripts/Manage-HyperWatchServices.ps1',
        'scripts/Start-HyperWatchCore.ps1',
        'scripts/Start-HyperWatchCollector.ps1',
        'scripts/Start-HyperWatchHostHelper.ps1',
        'scripts/Test-HyperWatchInstallation.ps1',
        'scripts/Test-HyperWatchPackage.ps1',
        'scripts/Test-HyperWatchSetupPrerequisites.ps1',
        'scripts/hyperwatch-lifecycle.mjs',
        'runtime/node/node.exe',
        'runtime/service/HyperWatch.ServiceHost.exe',
        'iis/bin/HyperWatch.WindowsAuthBridge.dll',
        'HyperWatch.PackageTrust.ps1',
        'HyperWatch-Setup.exe'
    )
    if([version]$manifest.packageVersion -ge [version]'1.3.6'){
        $requiredFiles += 'runtime/service/HyperWatch.CollectorProcess.dll'
        $requiredFiles += @('scripts/HyperWatch.GatewayPublicationRecovery.psm1','scripts/Repair-HyperWatchGatewayPublication.ps1')
        $requiredFiles += 'scripts/HyperWatch.WslPrerequisites.psm1'
        $requiredFiles += @('scripts/HyperWatch.Publication.psm1','scripts/HyperWatch.GatewaySetupSafety.psm1','scripts/HyperWatch.GatewaySelection.psm1','scripts/HyperWatch.Lifecycle.psm1','scripts/HyperWatch.LifecycleNative.cs','runtime/service/HyperWatch.GatewayOwner.dll','runtime/service/HyperWatch.GatewayConfigurationHelper.exe','src/gateway-linux-supervisor.py','scripts/HyperWatch.ChildLaunch.psm1','scripts/HyperWatch.GatewayHost.psm1')
    }
    if([version]$manifest.packageVersion -ge [version]'1.3.7'){
        $requiredFiles += @('scripts/HyperWatch.HelperOperations.psm1','scripts/HyperWatch.GatewayPackage.psm1','runtime/service/HyperWatch.GatewayBundleInspector.exe')
        $requiredFiles += @('scripts/HyperWatch.MsiIdentity.psm1','scripts/Prepare-HyperWatchPrerequisites.ps1','FIRST-PARTY-ATTRIBUTION.json','SUPPORT.md','docs/PUBLIC-DISTRIBUTION.md','docs/COMPONENT-DISTRIBUTION.md','docs/third-party/IIS/ARR-EULA.rtf','docs/third-party/IIS/URL-REWRITE-EULA.rtf')
    }
    # 1.3.7 packages built before this module was added stay verifiable.
    if([version]$manifest.packageVersion -ge [version]'1.3.8'){$requiredFiles += 'scripts/HyperWatch.ReleaseArchive.psm1'}
    # Preserve verification of the immutable privately published 1.3.0 package,
    # which predates third-party notice packaging. Only that exact tagged source
    # may lack the notices; all other source commits/builds must carry them.
    # Preserve verification of immutable earlier packages. Packages from 1.3.9 on
    # require the refreshed security runtime and its exact notices.
    $currentNodeSecurityBaseline=([version]$manifest.packageVersion -ge [version]'1.3.9')
    $earlierNodeSecurityBaseline=([version]$manifest.packageVersion -ge [version]'1.3.6')
    $expectedNodeRuntimeVersion=if($currentNodeSecurityBaseline){'24.24.0'}elseif($earlierNodeSecurityBaseline){'24.22.3'}else{'24.21.0'}
    $expectedNodeEngine=if($currentNodeSecurityBaseline){'>=22.23.5 <23 || >=24.24.0 <25'}elseif($earlierNodeSecurityBaseline){'>=22.23.5 <23 || >=24.22.3 <25'}else{'>=22.23.3 <23 || >=24.21.0 <25'}
    $expectedNodeLicensePath='THIRD-PARTY-NOTICES/Node.js-'+$expectedNodeRuntimeVersion+'-LICENSE.txt'
    # Node.js 24.21.0 and 24.22.3 have the same license file.
    $expectedNodeLicenseSha256=if($currentNodeSecurityBaseline){'0d3371e921ea91519c5fb046f169eb2fb3ac3a9cee53d06a7e87604425dc491b'}else{'5888dbb9a1d2b18f2c3e6c5f6af1b39de658372b402a0577b002777f14c62ace'}
    $legacy130NoNotice=([string]$manifest.packageVersion -eq '1.3.0' -and
                        [string]$manifest.sourceCommit -eq '30d52d8741b39ec1c83214440940252816122d4d')
    if(-not $legacy130NoNotice){
        $requiredFiles += $expectedNodeLicensePath
    }
    if ([version]$manifest.packageVersion -ge [version]'0.9.0') {
        $requiredFiles += @(
            'docs/THREAT-MODEL.md',
            'docs/OPERATIONS.md',
            'docs/TROUBLESHOOTING.md'
        )
    }
    foreach ($required in $requiredFiles) {
        if (-not $declared.ContainsKey($required)) { throw "Required deployment payload is missing: $required" }
    }

    foreach ($forbidden in @(
        'config/hyperwatch.env.ps1',
        'data/.secret-key',
        'data/hyperwatch.db',
        'docs/GITHUB-PRIVATE-REPO.md',
        'docs/ROADMAP.md',
        'docs/STEP12-INSTALLER-FIRST-RUN.md',
        'docs/STEP12-IMPLEMENTATION-CONTRACT.md',
        'scripts/Upgrade-HyperWatch.ps1',
        'scripts/Migrate-HyperWatchServiceRuntime.ps1',
        'scripts/Install-HyperWatchTask.ps1',
        'scripts/Manage-HyperWatchCollectionIdentity.ps1',
        'scripts/Get-HyperWatchLegacyAccessMappings.mjs',
        'scripts/Get-HyperWatchUserGroups.ps1',
        'scripts/Start-HyperWatch.ps1',
        'scripts/dev.mjs',
        'scripts/Test-HyperWatchRelease.ps1',
        'scripts/Test-HyperWatchPublicReadiness.ps1',
        'CONTRIBUTING.md'
    )) {
        if ($declared.ContainsKey($forbidden)) { throw "Package contains forbidden host state or private material: $forbidden" }
    }

    foreach ($entry in $declared.Keys) {
        if ($entry -match '(^|/)(\.secret-key|hyperwatch\.db|lifecycle-state\.json)$' -or
            $entry -match '\.(db|sqlite|sqlite3|pfx|p12|key|pem)$') {
            throw "Package contains mutable, secret, certificate, or database state: $entry"
        }
        if ($entry -match '(^|/)(tests?|artifacts?|logs?|node_modules)(/|$)' -or
            $entry -match '(^|/)(backup|backups|tmp|temp|debug)(/|$)' -or
            $entry -match '\.(bak|tmp|temp)$') {
            throw "Package contains non-release development/runtime material: $entry"
        }
    }

    $textExtensions=@('.md','.txt','.json','.yml','.yaml','.js','.mjs','.ps1','.psm1','.cs','.html','.css')
    $secretPatterns=@(
        ('-----BEGIN ' + '(RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----'),
        ('\bA' + 'KIA[0-9A-Z]{16}\b'),
        ('\bgh' + 'p_[A-Za-z0-9]{20,}\b'),
        ('\bgithub_' + 'pat_[A-Za-z0-9_]{20,}\b'),
        ('\bxox' + '[baprs]-[A-Za-z0-9-]{10,}\b')
    )
    foreach ($entry in $declared.Keys) {
        $file=Join-Path $root ($entry.Replace('/','\'))
        if ($textExtensions -notcontains [IO.Path]::GetExtension($file).ToLowerInvariant()) { continue }
        # The largest text file of a release has 4 MB. Reading takes many times that in memory.
        if((Get-Item -LiteralPath $file -Force).Length -gt 32MB){throw "Package text file is too large: $file"}
        $content=Get-Content -LiteralPath $file -Raw
        foreach ($pattern in $secretPatterns) {
            if ($content -match $pattern) { throw "Potential secret pattern found in package payload: $entry" }
        }
        if ($content -match 'C:\\Users\\[A-Za-z0-9._-]+\\') {
            throw "User-profile path found in package payload: $entry"
        }
    }

    $runtimeNode=Join-Path $root 'runtime\node\node.exe'
    # Package validation must never execute package payload. Read the PE version
    # resource directly; installation/runtime validation can execute the private
    # Node binary only after the operator has chosen to install the package.
    $runtimeVersionInfo=[System.Diagnostics.FileVersionInfo]::GetVersionInfo($runtimeNode)
    $expectedNodePeVersion=[version]$expectedNodeRuntimeVersion
    if($runtimeVersionInfo.FileMajorPart -ne $expectedNodePeVersion.Major -or
       $runtimeVersionInfo.FileMinorPart -ne $expectedNodePeVersion.Minor -or
       $runtimeVersionInfo.FileBuildPart -ne $expectedNodePeVersion.Build){
        throw ("Private Node runtime metadata validation failed. Found {0}.{1}.{2}.{3}." -f
            $runtimeVersionInfo.FileMajorPart,
            $runtimeVersionInfo.FileMinorPart,
            $runtimeVersionInfo.FileBuildPart,
            $runtimeVersionInfo.FilePrivatePart)
    }
    # A release manifest's internal hash is insufficient if an attacker can
    # rebuild the manifest. Pin the exact upstream license for the bundled Node.
    if((-not $legacy130NoNotice) -or $manifest.privateNodeRuntime.licensePath -or
       $declared.ContainsKey($expectedNodeLicensePath)){
    if([string]$manifest.privateNodeRuntime.licensePath -cne $expectedNodeLicensePath -or
       [string]$manifest.privateNodeRuntime.licenseSha256 -cne $expectedNodeLicenseSha256){
        throw "Private Node.js v$expectedNodeRuntimeVersion runtime license provenance is missing or inconsistent."
    }
    if(-not $declared.ContainsKey($expectedNodeLicensePath)){
        throw "Required Node.js v$expectedNodeRuntimeVersion upstream license is not declared in the package manifest."
    }
    $actualNodeLicenseSha256=(Get-FileHash -LiteralPath (Join-Path $root ($expectedNodeLicensePath.Replace('/','\'))) -Algorithm SHA256).Hash.ToLowerInvariant()
    if($actualNodeLicenseSha256 -cne $expectedNodeLicenseSha256 -or
       [string]$declared[$expectedNodeLicensePath].sha256 -cne $expectedNodeLicenseSha256){
        throw 'Private Node.js runtime license differs from the pinned upstream release.'
    }
    }
    $bridgePath=Join-Path $root 'iis\bin\HyperWatch.WindowsAuthBridge.dll'
    if([System.Reflection.AssemblyName]::GetAssemblyName($bridgePath).Name -ne 'HyperWatch.WindowsAuthBridge'){throw 'Prebuilt IIS authentication bridge assembly identity is invalid.'}
    $setupPath=Join-Path $root 'HyperWatch-Setup.exe'
    if(-not(Test-Path -LiteralPath $setupPath -PathType Leaf)){throw 'Prebuilt HyperWatch-Setup.exe is missing.'}
    $setupAssembly=[System.Reflection.AssemblyName]::GetAssemblyName($setupPath)
    $expectedAssemblyVersion=([string]$manifest.packageVersion)+'.0'
    if($setupAssembly.Name -ne 'HyperWatch-Setup' -or $setupAssembly.Version.ToString() -ne $expectedAssemblyVersion){throw 'HyperWatch Setup bootstrapper assembly identity is invalid.'}

    $packageJson=Get-Content -LiteralPath (Join-Path $root 'package.json') -Raw | ConvertFrom-Json
    if ($packageJson.version -ne $manifest.packageVersion) { throw 'package.json version does not match package manifest.' }

    if ([version]$manifest.packageVersion -ge [version]'0.9.0') {
        foreach ($requiredPublic in @(
            'LICENSE',
            'NOTICE.md',
            'SECURITY.md',
            'README.md',
            'docs/README.md',
            'docs/DEPLOYMENT-WINDOWS.md',
            'docs/THREAT-MODEL.md',
            'docs/OPERATIONS.md',
            'docs/ADMINISTRATION.md',
            'docs/TROUBLESHOOTING.md',
            'docs/SUPPLY-CHAIN.md',
            'docs/LEAST-PRIVILEGE-COLLECTION.md'
        )) {
            if (-not $declared.ContainsKey($requiredPublic)) { throw "Public-readiness payload is missing: $requiredPublic" }
        }
        if ($manifest.schemaVersion -ne 9) { throw 'HyperWatch 1.3 package manifest must declare schema version 9.' }
        if (-not $manifest.privateNodeRuntime -or [string]$manifest.privateNodeRuntime.version -ne $expectedNodeRuntimeVersion -or [string]$manifest.privateNodeRuntime.path -ne 'runtime/node/node.exe') {
            throw "Package must declare the exact private Node.js $expectedNodeRuntimeVersion runtime."
        }
        if ([string]$manifest.privateNodeRuntime.sha256 -ne [string]$declared['runtime/node/node.exe'].sha256) {
            throw 'Private Node runtime provenance does not match the package file manifest.'
        }
        if (-not $manifest.authBridge.prebuilt -or [string]$manifest.authBridge.path -ne 'iis/bin/HyperWatch.WindowsAuthBridge.dll' -or
            [string]$manifest.authBridge.sha256 -ne [string]$declared['iis/bin/HyperWatch.WindowsAuthBridge.dll'].sha256) {
            throw 'Prebuilt IIS authentication bridge provenance is missing or inconsistent.'
        }
        $serviceHostPath=Join-Path $root 'runtime\service\HyperWatch.ServiceHost.exe'
        if(-not(Test-Path -LiteralPath $serviceHostPath -PathType Leaf)){throw 'Prebuilt HyperWatch Windows service host is missing.'}
        if([version]$manifest.packageVersion -ge [version]'1.3.6'){
        $collectorPath=Join-Path $root 'runtime\service\HyperWatch.CollectorProcess.dll'
        $collectorAssembly=[Reflection.AssemblyName]::GetAssemblyName($collectorPath)
        if($collectorAssembly.Name -cne 'HyperWatch.CollectorProcess' -or $collectorAssembly.Version.ToString() -cne $expectedAssemblyVersion -or
            -not $manifest.collectorProcess.prebuilt -or $manifest.collectorProcess.version -cne $expectedAssemblyVersion -or
            $manifest.collectorProcess.path -cne 'runtime/service/HyperWatch.CollectorProcess.dll' -or
            $manifest.collectorProcess.sha256 -cne $declared['runtime/service/HyperWatch.CollectorProcess.dll'].sha256){throw 'Collector process adapter provenance differs.'}
        }
        $serviceHostAssembly=[System.Reflection.AssemblyName]::GetAssemblyName($serviceHostPath)
        if($serviceHostAssembly.Name -ne 'HyperWatch.ServiceHost' -or $serviceHostAssembly.Version.ToString() -ne $expectedAssemblyVersion){
            throw 'HyperWatch Windows service host assembly identity is invalid.'
        }
        if (-not $manifest.serviceHost.prebuilt -or [string]$manifest.serviceHost.path -ne 'runtime/service/HyperWatch.ServiceHost.exe' -or
            [string]$manifest.serviceHost.version -ne $expectedAssemblyVersion -or
            [string]$manifest.serviceHost.sha256 -ne [string]$declared['runtime/service/HyperWatch.ServiceHost.exe'].sha256 -or
            (@($manifest.serviceHost.roles) -join ',') -ne 'core,collector,helper,probe') {
            throw 'Prebuilt HyperWatch Windows service host provenance is missing or inconsistent.'
        }
        if (-not $manifest.setupBootstrapper.prebuilt -or [string]$manifest.setupBootstrapper.path -ne 'HyperWatch-Setup.exe' -or
            [string]$manifest.setupBootstrapper.version -ne $expectedAssemblyVersion -or $manifest.setupBootstrapper.requiresAdministrator -ne $true -or
            [string]$manifest.setupBootstrapper.sha256 -ne [string]$declared['HyperWatch-Setup.exe'].sha256) {
            throw 'Prebuilt HyperWatch Setup bootstrapper provenance is missing or inconsistent.'
        }

        if([version]$manifest.packageVersion -ge [version]'1.3.6'){
            $ownerPath=Join-Path $root 'runtime\service\HyperWatch.GatewayOwner.dll'
            $ownerPe=[IO.File]::ReadAllBytes($ownerPath)
            $ownerPeOffset=if($ownerPe.Length -ge 64){[BitConverter]::ToInt32($ownerPe,60)}else{-1}
            if($ownerPeOffset -lt 64 -or $ownerPeOffset -gt ($ownerPe.Length-26) -or $ownerPe[0] -ne 77 -or $ownerPe[1] -ne 90 -or
                [BitConverter]::ToUInt32($ownerPe,$ownerPeOffset) -ne 17744 -or [BitConverter]::ToUInt16($ownerPe,$ownerPeOffset+4) -ne 0x8664 -or
                [BitConverter]::ToUInt16($ownerPe,$ownerPeOffset+24) -ne 0x20b -or ([BitConverter]::ToUInt16($ownerPe,$ownerPeOffset+22) -band 0x2000) -eq 0){
                throw 'Gateway owner admission library is not an x64 PE DLL.'
            }
            $ownerAssembly=[System.Reflection.AssemblyName]::GetAssemblyName($ownerPath)
            if($ownerAssembly.Name -ne 'HyperWatch.GatewayOwner' -or $ownerAssembly.Version.ToString() -ne $expectedAssemblyVersion -or
                $manifest.gatewayOwner.prebuilt -isnot [bool] -or $manifest.gatewayOwner.prebuilt -ne $true -or [string]$manifest.gatewayOwner.path -ne 'runtime/service/HyperWatch.GatewayOwner.dll' -or
                [string]$manifest.gatewayOwner.version -ne $expectedAssemblyVersion -or [string]$manifest.gatewayOwner.architecture -ne 'x64' -or
                [string]$manifest.gatewayOwner.sha256 -ne [string]$declared['runtime/service/HyperWatch.GatewayOwner.dll'].sha256 -or
                [string]$manifest.gatewayOwner.sourceCommit -cnotmatch '^[0-9a-f]{40}$' -or
                [string]$manifest.gatewayOwner.sourceCommit -cne [string]$manifest.sourceCommit -or
                [string]$manifest.gatewayOwner.sourceTree -cnotmatch '^[0-9a-f]{40}$' -or
                ($ExpectedSourceTree -and [string]$manifest.gatewayOwner.sourceTree -cne $ExpectedSourceTree) -or
                [string]$manifest.gatewayOwner.supervisorSha256 -cnotmatch '^[0-9a-f]{64}$' -or
                [string]$manifest.gatewayOwner.supervisorSha256 -cne [string]$declared['src/gateway-linux-supervisor.py'].sha256 -or
                $manifest.gatewayOwner.hostHelperIntegrated -isnot [bool] -or $manifest.gatewayOwner.hostHelperIntegrated -ne $false -or
                $manifest.gatewayOwner.nativeQualified -isnot [bool] -or $manifest.gatewayOwner.nativeQualified -ne $false){
                throw 'Gateway owner admission library provenance or qualification status is inconsistent.'
            }
        }
        if([version]$manifest.packageVersion -ge [version]'1.3.6'){
            $helperRelative='runtime/service/HyperWatch.GatewayConfigurationHelper.exe'
            $helperPath=Join-Path $root ($helperRelative.Replace('/','\'))
            $helperPe=[IO.File]::ReadAllBytes($helperPath)
            $helperOffset=if($helperPe.Length -ge 64){[BitConverter]::ToInt32($helperPe,60)}else{-1}
            if($helperOffset -lt 64 -or $helperOffset -gt ($helperPe.Length-26) -or $helperPe[0] -ne 77 -or $helperPe[1] -ne 90 -or [BitConverter]::ToUInt32($helperPe,$helperOffset) -ne 17744 -or [BitConverter]::ToUInt16($helperPe,$helperOffset+4) -ne 0x8664 -or [BitConverter]::ToUInt16($helperPe,$helperOffset+24) -ne 0x20b -or ([BitConverter]::ToUInt16($helperPe,$helperOffset+22) -band 0x2000) -ne 0){throw 'Gateway configuration helper is not an x64 PE executable.'}
            $helperAssembly=[System.Reflection.AssemblyName]::GetAssemblyName($helperPath)
            try{
                $helperXml=Read-HyperWatchConfigurationManifest $helperPath
                $helperNs=New-Object Xml.XmlNamespaceManager($helperXml.NameTable)
                $helperNs.AddNamespace('a1','urn:schemas-microsoft-com:asm.v1');$helperNs.AddNamespace('a3','urn:schemas-microsoft-com:asm.v3')
                $helperIdentities=$helperXml.SelectNodes('/a1:assembly/a1:assemblyIdentity',$helperNs)
                $helperLevels=$helperXml.SelectNodes('/a1:assembly/a3:trustInfo/a3:security/a3:requestedPrivileges/a3:requestedExecutionLevel',$helperNs)
                if($helperIdentities.Count -ne 1 -or $helperLevels.Count -ne 1 -or $helperXml.SelectNodes("//*[local-name()='assemblyIdentity']").Count -ne 1 -or $helperXml.SelectNodes("//*[local-name()='requestedExecutionLevel']").Count -ne 1 -or $helperXml.SelectNodes("//*[local-name()='trustInfo']").Count -ne 1){throw 'Ambiguous configuration manifest'}
                $helperIdentity=$helperIdentities[0]
                $helperLevel=$helperLevels[0]
                if(-not $helperIdentity -or -not $helperLevel -or $helperIdentity.GetAttribute('version') -cne $expectedAssemblyVersion -or $helperIdentity.GetAttribute('name') -cne 'HyperWatch.GatewayConfigurationHelper' -or $helperIdentity.GetAttribute('processorArchitecture') -cne 'amd64' -or $helperIdentity.GetAttribute('type') -cne 'win32' -or $helperLevel.GetAttribute('level') -cne 'asInvoker' -or $helperLevel.GetAttribute('uiAccess') -cne 'false'){throw 'invalid'}
            }catch{throw 'Gateway configuration helper embedded execution manifest is inconsistent.'}
            $helper=$manifest.gatewayConfigurationHelper
            if($helperAssembly.Name -ne 'HyperWatch.GatewayConfigurationHelper' -or $helperAssembly.Version.ToString() -ne $expectedAssemblyVersion -or
                $helper.prebuilt -isnot [bool] -or $helper.prebuilt -ne $true -or [string]$helper.path -cne $helperRelative -or
                [string]$helper.version -cne $expectedAssemblyVersion -or [string]$helper.architecture -cne 'x64' -or [string]$helper.sha256 -cne [string]$declared[$helperRelative].sha256 -or
                [string]$helper.sourceCommit -cnotmatch '^[0-9a-f]{40}$' -or [string]$helper.sourceCommit -cne [string]$manifest.sourceCommit -or
                [string]$helper.sourceTree -cnotmatch '^[0-9a-f]{40}$' -or [string]$helper.sourceTree -cne [string]$manifest.gatewayOwner.sourceTree -or
                [string]$helper.supervisorSha256 -cnotmatch '^[0-9a-f]{64}$' -or [string]$helper.supervisorSha256 -cne [string]$declared['src/gateway-linux-supervisor.py'].sha256 -or
                $helper.requiresAdministrator -isnot [bool] -or $helper.requiresAdministrator -ne $false -or
                $helper.parentIntegrated -isnot [bool] -or $helper.parentIntegrated -ne $false -or $helper.nativeQualified -isnot [bool] -or $helper.nativeQualified -ne $false){throw 'Gateway configuration helper provenance or qualification status is inconsistent.'}
        }
        $manifestSigningRequired=$manifest.signing -and $manifest.signing.required -eq $true
        if($RequireSignedPayload -and -not $manifestSigningRequired){throw 'Signed-payload validation requires a package manifest that marks signing as required.'}
        if($manifestSigningRequired -or $RequireSignedPayload){
            if(-not $manifest.signing.signed -or -not [string]$manifest.signing.certificateThumbprint){throw 'Package signing provenance is incomplete.'}
            $signedFiles=@('HyperWatch-Setup.exe','iis/bin/HyperWatch.WindowsAuthBridge.dll','runtime/service/HyperWatch.ServiceHost.exe','HyperWatch.PackageTrust.ps1')
            if([version]$manifest.packageVersion -ge [version]'1.3.6'){$signedFiles += 'runtime/service/HyperWatch.GatewayOwner.dll'}
            if([version]$manifest.packageVersion -ge [version]'1.3.6'){$signedFiles += 'runtime/service/HyperWatch.GatewayConfigurationHelper.exe'}
            if([version]$manifest.packageVersion -ge [version]'1.3.7'){$signedFiles += 'runtime/service/HyperWatch.GatewayBundleInspector.exe'}
            if([version]$manifest.packageVersion -ge [version]'1.3.6'){$signedFiles += 'runtime/service/HyperWatch.CollectorProcess.dll'}
            foreach($signedFile in $signedFiles){
                $signature=Get-AuthenticodeSignature -LiteralPath (Join-Path $root ($signedFile.Replace('/','\')))
                if($signature.Status -ne 'Valid'){throw "Authenticode signature is not valid: $signedFile status=$($signature.Status)"}
                if(-not ([string]$signature.SignerCertificate.Thumbprint).Equals([string]$manifest.signing.certificateThumbprint,[StringComparison]::OrdinalIgnoreCase)){
                    throw "Authenticode signer does not match package signing provenance: $signedFile"
                }
            }
        }

        if([version]$manifest.packageVersion -ge [version]'1.3.7'){
            if(@($manifest.offlinePrerequisites).Count -ne 0 -or @($declared.Keys | Where-Object {$_ -like 'prerequisites/*'}).Count){
                throw 'Microsoft prerequisite installers belong in administrator-owned inputs outside the release archive.'
            }
        }else{
            if([version]$manifest.packageVersion -ge [version]'1.3.7' -and @($manifest.offlinePrerequisites).Count){throw 'Public packages do not redistribute Microsoft prerequisite installers.'}
        Import-Module (Join-Path $root 'scripts\HyperWatch.IisPrerequisiteDownloads.psm1') -Force -ErrorAction Stop
            foreach($prerequisite in @($manifest.offlinePrerequisites)){
                $path=[string]$prerequisite.path
                if(-not $path.StartsWith('prerequisites/',[StringComparison]::Ordinal) -or -not $declared.ContainsKey($path)){
                    throw "Offline prerequisite manifest path is invalid or missing from payload: $path"
                }
                if([string]$prerequisite.sha256 -ne [string]$declared[$path].sha256){throw "Offline prerequisite hash provenance mismatch: $path"}
                $signature=Get-AuthenticodeSignature -LiteralPath (Join-Path $root ($path.Replace('/','\')))
                $msiName=[IO.Path]::GetFileName($path)
                $exact=$false
                if($msiName -ceq 'wsl.3.0.5.0.x64.msi'){
                    if(-not $declared.ContainsKey('gateway-bundle/MANAGED-GATEWAY-BUNDLE.json')){throw 'A Core-only package must not acquire a WSL runtime dependency.'}
                    Import-Module (Join-Path $root 'scripts\HyperWatch.WslPrerequisites.psm1') -Force -ErrorAction Stop
                    $exact=Test-HyperWatchWslMsiExact -Path (Join-Path $root ($path.Replace('/','\')))
                }else{$exact=Test-HyperWatchIisMsiExact -Path (Join-Path $root ($path.Replace('/','\'))) -FileName $msiName}
                if(-not $exact){
                    throw "Offline prerequisite fails the pinned Microsoft MSI verification: $path"
                }
                if(-not ([string]$signature.SignerCertificate.Thumbprint).Equals([string]$prerequisite.signerThumbprint,[StringComparison]::OrdinalIgnoreCase)){
                    throw "Offline prerequisite signer provenance mismatch: $path"
                }
            }
            if($declared.ContainsKey('gateway-bundle/MANAGED-GATEWAY-BUNDLE.json')){
                Import-Module (Join-Path $root 'scripts\HyperWatch.WslPrerequisites.psm1') -Force -ErrorAction Stop
                $wslSpec=Get-HyperWatchWslMsiSpec
                if([version]$manifest.packageVersion -lt [version]'1.3.7' -and @($manifest.offlinePrerequisites|Where-Object name -ceq $wslSpec.fileName).Count -ne 1){throw 'Historical Managed package is missing its pinned offline Windows WSL runtime.'}
                foreach($notice in @(@($wslSpec.licensePath,$wslSpec.licenseSha256),@($wslSpec.noticePath,$wslSpec.noticeSha256))){
                    if(-not $declared.ContainsKey($notice[0]) -or [string]$declared[$notice[0]].sha256 -cne $notice[1]){throw 'WSL license/third-party notice provenance mismatch.'}
                }
            }
        }
        if($declared.ContainsKey('gateway-bundle/MANAGED-GATEWAY-BUNDLE.json')){
            Import-Module (Join-Path $root 'scripts\HyperWatch.WslPrerequisites.psm1') -Force -ErrorAction Stop
            $wslSpec=Get-HyperWatchWslMsiSpec
            foreach($notice in @(@($wslSpec.licensePath,$wslSpec.licenseSha256),@($wslSpec.noticePath,$wslSpec.noticeSha256))){
                if(-not $declared.ContainsKey($notice[0]) -or [string]$declared[$notice[0]].sha256 -cne $notice[1]){throw 'WSL license/third-party notice provenance mismatch.'}
            }
        }
        if ($manifest.packageVersion -notin @('1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9') -and @($manifest.supportedSchemaUpgradeFrom) -notcontains 7) { throw 'Pre-1.3 Step 2 package must declare schema 7 as its supported migration source.' }
        if ([string]$manifest.nodeEngine -ne [string]$packageJson.engines.node) { throw 'Release package manifest Node engine does not match package.json.' }
        if ($manifest.packageVersion -in @('1.0.0','1.0.1','1.1.0','1.2.0','1.2.1','1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9') -and [string]$manifest.nodeEngine -ne $expectedNodeEngine) {
            throw '1.0 release-line package Node engine does not match the supported runtime policy.'
        }
    }
    if ($manifest.packageVersion -in @('1.3.6','1.3.7','1.3.8','1.3.9')) {
        Import-Module (Join-Path $root 'scripts\HyperWatch.SetupIcon.psm1') -Force
        Assert-HyperWatchSetupIcon -ExecutablePath (Join-Path $root 'HyperWatch-Setup.exe') -LogoPath (Join-Path $root 'public\assets\hyperwatch-mark-64.png')
        if (-not $declared.ContainsKey('public/assets/hyperwatch-mark.ico')) {
            throw 'HyperWatch package is missing its packaged desktop shortcut icon.'
        }
        $iconPath=Join-Path $root 'public\assets\hyperwatch-mark.ico'
        [byte[]]$icoBytes=[IO.File]::ReadAllBytes($iconPath)
        if($icoBytes.Length -lt 122 -or [BitConverter]::ToString($icoBytes,0,14) -ne '00-00-01-00-01-00-40-40-00-00-01-00-20-00'){
            throw 'HyperWatch desktop ICO header is invalid.'
        }
        $iconPayloadSize=[BitConverter]::ToUInt32($icoBytes,14)
        $iconPayloadOffset=[BitConverter]::ToUInt32($icoBytes,18)
        if($iconPayloadOffset -ne 22 -or $iconPayloadSize -ne ($icoBytes.Length-22) -or
           [BitConverter]::ToString($icoBytes,22,8) -ne '89-50-4E-47-0D-0A-1A-0A'){
            throw 'HyperWatch packaged desktop icon payload is malformed.'
        }
    }

    if ($manifest.packageVersion -eq '0.9.0' -and @($manifest.supportedUpgradeFrom) -notcontains '0.8.0') {
        throw '0.9 package manifest must declare the supported 0.8.0 upgrade source.'
    }
    if ($manifest.packageVersion -eq '1.0.0' -and @($manifest.supportedUpgradeFrom) -notcontains '0.9.0') {
        throw '1.0.0 package manifest must declare the supported 0.9.0 upgrade source.'
    }
    if ($manifest.packageVersion -eq '1.0.1' -and @($manifest.supportedUpgradeFrom) -notcontains '1.0.0') {
        throw '1.0.1 package manifest must declare the supported 1.0.0 upgrade source.'
    }
    if ($manifest.packageVersion -eq '1.1.0' -and @($manifest.supportedUpgradeFrom) -notcontains '1.0.1') {
        throw '1.1.0 package manifest must declare the supported 1.0.1 upgrade source.'
    }
    if ($manifest.packageVersion -eq '1.2.0' -and @($manifest.supportedUpgradeFrom) -notcontains '1.1.0') {
        throw '1.2.0 package manifest must declare the supported 1.1.0 upgrade source.'
    }
    if ($manifest.packageVersion -eq '1.2.1' -and (@($manifest.supportedUpgradeFrom) -notcontains '1.1.0' -or @($manifest.supportedUpgradeFrom) -notcontains '1.2.0')) {
        throw '1.2.1 package manifest must declare both supported 1.1.0 and 1.2.0 upgrade sources.'
    }
    if ($manifest.packageVersion -in @('1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9') -and @($manifest.supportedUpgradeFrom).Count -ne 0) {
        throw '1.3.0 establishes the forward-upgrade baseline and must not declare any pre-1.3 supported upgrade source.'
    }
    if ($manifest.packageVersion -in @('1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9') -and @($manifest.supportedSchemaUpgradeFrom).Count -ne 0) {
        throw '1.3.0 establishes schema 9 as the forward-upgrade baseline and must not declare pre-1.3 schema migration sources.'
    }
    if ($manifest.packageVersion -in @('1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9') -and [string]$manifest.upgradeBaselineVersion -ne '1.3.0') {
        throw '1.3.0 package manifest must declare upgradeBaselineVersion=1.3.0.'
    }
    if ($manifest.packageVersion -in @('1.2.0','1.2.1','1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9') -and $manifest.releaseVersionResolved -ne $true) {
        throw 'Release package manifest must declare the release version resolved.'
    }

    $result=[pscustomobject]@{
        ok=$true
        packageVersion=$manifest.packageVersion
        sourceCommit=$manifest.sourceCommit
        payloadFiles=$declared.Count
    } | ConvertTo-Json -Compress
}
catch { $failure=$_; throw }
finally {
    if($archive){$archive.Dispose()}
    if($staging){
        try{Remove-HyperWatchVerificationDirectory $staging}
        catch{if($failure){Write-Warning $_.Exception.Message}else{throw}}
    }
}
$result
