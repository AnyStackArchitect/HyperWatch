# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [string]$SourcePath = '',
    [string]$OutputDirectory = '',
    [string]$SourceCommit = '',
    [string]$PrerequisiteDirectory = '',
    [string]$GatewayBundleDirectory = '',
    [string]$CodeSigningCertificateThumbprint = '',
    [string]$TimestampServer = '',
    [switch]$RequireSigning,
    [switch]$Reproducible,
    [string]$CompilerToolchainManifest='',
    [string]$ExpectedToolchainSha256=''
)
$ErrorActionPreference='Stop'
if($PrerequisiteDirectory){throw 'PUBLIC_PREREQUISITE_PAYLOAD_FORBIDDEN: Microsoft MSI inputs are administrator-acquired files, not build/release inputs. Do not create an alternate prerequisite bundle.'}
if($Reproducible -and ($RequireSigning -or $CodeSigningCertificateThumbprint -or $TimestampServer)){throw 'The reproducible evaluation profile is unsigned; signing profiles retain their separate existing gates.'}
if($Reproducible -and (-not $CompilerToolchainManifest -or $ExpectedToolchainSha256 -cnotmatch '\A[a-f0-9]{64}\z')){throw 'Reproducible construction requires the reviewed compiler-input manifest and exact digest.'}
function Sort-HyperWatchPackageNames {
    [CmdletBinding()]param([Parameter(ValueFromPipeline)]$InputObject)
    begin{$items=New-Object 'System.Collections.Generic.List[object]'}
    process{$items.Add($InputObject)}
    end{if($Reproducible){Get-HyperWatchOrdinalNames @($items|ForEach-Object {([string]$_).Replace([char]92,[char]47)})}else{$items|Sort-Object}}
}

if (-not $SourcePath) { $SourcePath=Split-Path -Parent $PSScriptRoot }
$SourcePath=(Resolve-Path $SourcePath).Path
if (-not $OutputDirectory) { $OutputDirectory=Join-Path $SourcePath 'artifacts' }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$OutputDirectory=(Resolve-Path $OutputDirectory).Path

function Resolve-HyperWatchCodeSigningCertificate([string]$Thumbprint) {
    if([string]::IsNullOrWhiteSpace($Thumbprint)){return $null}
    $wanted=$Thumbprint.Replace(' ','').ToUpperInvariant()
    $matches=@()
    foreach($store in @('Cert:\CurrentUser\My','Cert:\LocalMachine\My')){
        if(Test-Path $store){
            $matches += @(Get-ChildItem $store | Where-Object {$_.Thumbprint.Replace(' ','').ToUpperInvariant() -eq $wanted})
        }
    }
    if($matches.Count -ne 1){throw "Code-signing certificate thumbprint resolved to $($matches.Count) certificates; expected exactly one."}
    $cert=$matches[0]
    if(-not $cert.HasPrivateKey){throw 'Code-signing certificate does not have an accessible private key.'}
    $eku=@($cert.EnhancedKeyUsageList | ForEach-Object {[string]$_.ObjectId})
    if($eku -notcontains '1.3.6.1.5.5.7.3.3'){throw 'Selected certificate is not valid for Code Signing EKU.'}
    return $cert
}
function Set-HyperWatchAuthenticodeSignature([string]$File,[System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate) {
    $args=@{FilePath=$File;Certificate=$Certificate;HashAlgorithm='SHA256'}
    if($TimestampServer){$args.TimestampServer=$TimestampServer}
    $result=Set-AuthenticodeSignature @args
    if($result.Status -ne 'Valid'){throw "Authenticode signing failed for $File. Status=$($result.Status) Message=$($result.StatusMessage)"}
    return $result
}
function Resolve-HyperWatchGitExecutable {
    $roots=@(
        [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFiles),
        [Environment]::GetFolderPath([Environment+SpecialFolder]::ProgramFilesX86)
    ) | Where-Object {-not [string]::IsNullOrWhiteSpace($_)} | ForEach-Object {[IO.Path]::GetFullPath([string]$_)} | Select-Object -Unique

    $matches=New-Object System.Collections.Generic.List[string]
    foreach($root in $roots){
        $current=$root
        $trusted=$true
        foreach($segment in @('Git','cmd','git.exe')){
            $current=Join-Path $current $segment
            if(-not(Test-Path -LiteralPath $current)){ $trusted=$false; break }
            $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "Release Git trust path contains a reparse point: $current"
            }
        }
        if($trusted -and (Test-Path -LiteralPath $current -PathType Leaf)){
            [void]$matches.Add([IO.Path]::GetFullPath($current))
        }
    }

    $resolved=@($matches | Select-Object -Unique)
    if($resolved.Count -ne 1){
        throw "Release package construction requires exactly one Git for Windows executable under Windows Program Files known folders. Matches=$($resolved.Count)."
    }
    return $resolved[0]
}

$GitExe=Resolve-HyperWatchGitExecutable

function Assert-HyperWatchCleanGitEnvironment {
    foreach($name in @(
        'GIT_DIR','GIT_WORK_TREE','GIT_COMMON_DIR','GIT_INDEX_FILE',
        'GIT_OBJECT_DIRECTORY','GIT_ALTERNATE_OBJECT_DIRECTORIES',
        'GIT_NAMESPACE','GIT_SHALLOW_FILE','GIT_GRAFT_FILE'
    )){
        $value=[Environment]::GetEnvironmentVariable($name,'Process')
        if(-not [string]::IsNullOrWhiteSpace($value)){
            throw "Release package construction refuses inherited Git repository override: $name"
        }
    }
}
Assert-HyperWatchCleanGitEnvironment

function Resolve-HyperWatchGitRoot {
    foreach($candidate in @($SourcePath,(Split-Path -Parent $PSScriptRoot))){
        try {
            $root=(& $GitExe --no-replace-objects -c "safe.directory=$candidate" -C $candidate rev-parse --show-toplevel 2>$null | Select-Object -Last 1)
            if($LASTEXITCODE -eq 0 -and $root){
                return (Resolve-Path ([string]$root).Trim()).Path
            }
        } catch {}
    }
    throw 'Release package construction requires a Git repository containing the recorded source commit.'
}

$GitRoot=Resolve-HyperWatchGitRoot
$SigningCertificate=Resolve-HyperWatchCodeSigningCertificate $CodeSigningCertificateThumbprint
if($RequireSigning -and -not $SigningCertificate){throw 'Production package build requires a code-signing certificate thumbprint.'}
if (-not $SourceCommit) {
    $SourceCommit=(& $GitExe --no-replace-objects -c "safe.directory=$GitRoot" -C $GitRoot rev-parse HEAD | Select-Object -Last 1).Trim()
    if ($LASTEXITCODE -ne 0) { throw 'Unable to determine source commit from Git.' }
}
$SourceCommit=$SourceCommit.ToLowerInvariant()
if ($SourceCommit -notmatch '^[0-9a-f]{40}$') { throw "SourceCommit is not a full Git SHA: $SourceCommit" }

$commitRevision=$SourceCommit + '^{commit}'
& $GitExe --no-replace-objects -c "safe.directory=$GitRoot" -C $GitRoot cat-file -e $commitRevision
if($LASTEXITCODE -ne 0){ throw "SourceCommit is not reachable in the packaging repository: $SourceCommit" }
$peeledCommit=(& $GitExe --no-replace-objects -c "safe.directory=$GitRoot" -C $GitRoot rev-parse $commitRevision | Select-Object -Last 1).Trim().ToLowerInvariant()
if($LASTEXITCODE -ne 0 -or $peeledCommit -notmatch '^[0-9a-f]{40}$'){
    throw "Unable to peel source object to an exact commit: $SourceCommit"
}
$SourceCommit=$peeledCommit

$headRevision=(& $GitExe --no-replace-objects -c "safe.directory=$GitRoot" -C $GitRoot rev-parse 'HEAD^{commit}' | Select-Object -Last 1).Trim().ToLowerInvariant()
if($LASTEXITCODE -ne 0 -or $headRevision -notmatch '^[0-9a-f]{40}$'){
    throw 'Unable to resolve checked-out HEAD to an exact commit for release provenance.'
}
$containsArg="--contains=$SourceCommit"
$reachableRefs=@(
    & $GitExe --no-replace-objects -c "safe.directory=$GitRoot" -C $GitRoot for-each-ref '--format=%(refname)' $containsArg refs/remotes refs/tags
)
if($LASTEXITCODE -ne 0){throw "Unable to prove repository reachability for source commit $SourceCommit."}
$reachableRefs=@($reachableRefs | ForEach-Object {[string]$_} | Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
if($SourceCommit -ne $headRevision -and $reachableRefs.Count -eq 0){
    throw "SourceCommit is neither checked-out HEAD nor reachable from a remote or tag ref: $SourceCommit"
}


$materialized=Join-Path $env:TEMP ("HyperWatchPackageSource." + [guid]::NewGuid().ToString('N'))
$sourceArchive=Join-Path $env:TEMP ("HyperWatchPackageSource." + [guid]::NewGuid().ToString('N') + '.zip')
try {
    New-Item -ItemType Directory -Path $materialized -Force | Out-Null
    & $GitExe --no-replace-objects -c "safe.directory=$GitRoot" -C $GitRoot archive --format=zip --output=$sourceArchive $SourceCommit
    if($LASTEXITCODE -ne 0 -or -not (Test-Path $sourceArchive -PathType Leaf)){
        throw "Unable to materialize source commit $SourceCommit."
    }
    Expand-Archive -Path $sourceArchive -DestinationPath $materialized -Force
    $compilerInputs=$null;$sourceBuildTime=$null
    Import-Module (Join-Path $materialized 'scripts\HyperWatch.ReproduciblePackage.psm1') -Force -ErrorAction Stop
    if($Reproducible){
        $compilerInputs=Get-HyperWatchCompilerInputs $CompilerToolchainManifest $ExpectedToolchainSha256
        $packagingEnvironment=Get-HyperWatchPackagingEnvironment
        $epoch=(& $GitExe --no-replace-objects -c "safe.directory=$GitRoot" -C $GitRoot show -s '--format=%ct' $SourceCommit|Select-Object -Last 1)
        if($LASTEXITCODE){throw 'Unable to read immutable source timestamp.'}
        $sourceBuildTime=Get-HyperWatchBuildTime ([string]$epoch)
    }

    $packagePath=Join-Path $materialized 'package.json'
    if(-not (Test-Path $packagePath -PathType Leaf)){ throw 'Recorded source commit does not contain package.json.' }
    $package=Get-Content $packagePath -Raw | ConvertFrom-Json
    if (-not $package.version) { throw 'package.json does not contain a version.' }
    $expectedAssemblyVersion=([string]$package.version)+'.0'

    $stage=Join-Path $OutputDirectory ("HyperWatch-{0}-windows" -f $package.version)
    $zip=$stage+'.zip'
    $releaseManifestPath=Join-Path $OutputDirectory ("HyperWatch-{0}-windows.release.json" -f $package.version)
    if($Reproducible -and ((Test-Path -LiteralPath $stage) -or (Test-Path -LiteralPath $zip) -or (Test-Path -LiteralPath $releaseManifestPath))){throw 'Reproducible build outputs must be fresh; existing work is retained.'}
    Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $zip -Force -ErrorAction SilentlyContinue
    Remove-Item $releaseManifestPath -Force -ErrorAction SilentlyContinue
    New-Item -ItemType Directory -Path $stage -Force | Out-Null

    $tracked=@(& $GitExe --no-replace-objects -c "safe.directory=$GitRoot" -C $GitRoot ls-tree -r --name-only $SourceCommit)
    if($LASTEXITCODE -ne 0){ throw 'Unable to enumerate source commit files for package construction.' }
    # Customer artifact contents are explicitly allowlisted. Repository-only
    # build/test/prerelease migration files never become customer-callable merely
    # because they live under a broadly copied source directory.
    $allowedRoots=@('collector/','public/','src/','iis/public/')
    $allowedTop=@('package.json','README.md','CHANGELOG.md','SECURITY.md','SUPPORT.md','FIRST-PARTY-ATTRIBUTION.json','LICENSE','NOTICE.md')
    $allowedFiles=@(
        'config/hyperwatch.env.example.ps1',
        'config/iis-hyperwatch-public.web.config.example',
        'config/iis-hyperwatch.web.config.example',
        'docs/ADMINISTRATION.md',
        'docs/PUBLIC-DISTRIBUTION.md',
        'docs/COMPONENT-DISTRIBUTION.md','docs/CORRESPONDING-SOURCE.md',
        'docs/third-party/IIS/ARR-EULA.rtf',
        'docs/third-party/IIS/URL-REWRITE-EULA.rtf',
        'docs/ARCHITECTURE.md',
        'docs/DEPLOYMENT-WINDOWS.md',
        'docs/GATEWAY-SETUP.md',
        'docs/LEAST-PRIVILEGE-COLLECTION.md',
        'docs/CLIPBOARD-RULES.md',
        'docs/MANAGED-RDP-ARCHITECTURE.md',
        'docs/OPERATIONS.md',
        'docs/BUILDING.md',
        'docs/SCREENSHOTS.md',
        'docs/MONITORING.md',
        'docs/images/hyperwatch-architecture.png',
        'docs/images/hyperwatch-banner.png',
        'docs/images/hyperwatch-clipboard.png',
        'docs/images/hyperwatch-gateways.png',
        'docs/screenshots/access.png',
        'docs/screenshots/alert-policy.png',
        'docs/screenshots/alerts.png',
        'docs/screenshots/cluster.png',
        'docs/screenshots/connections.png',
        'docs/screenshots/dashboard.png',
        'docs/screenshots/history.png',
        'docs/screenshots/remote-desktop.png',
        'docs/screenshots/setup-monitoring.png',
        'docs/screenshots/setup-review.png',
        'docs/screenshots/setup-system-check.png',
        'docs/screenshots/setup-welcome.png',
        'docs/screenshots/standalone.png',
        'docs/screenshots/storage.png',
        'docs/screenshots/system.png',
        'docs/README.md',
        'docs/RELEASE-VERIFICATION.md',
        'docs/SOURCE-DELIVERY-CONTENTS.md',
        'docs/SUPPLY-CHAIN.md',
        'docs/third-party/Managed-Java/NOTICES.txt',
        'docs/third-party/WSL/LICENSE',
        'docs/third-party/WSL/NOTICE.txt',
        'docs/THREAT-MODEL.md',
        'docs/TROUBLESHOOTING.md',
        'scripts/Backup-HyperWatch.ps1',
        'scripts/HyperWatch.MsiIdentity.psm1',
        'scripts/Prepare-HyperWatchPrerequisites.ps1',
        'scripts/Test-HyperWatchGatewayBundle.mjs',
        'scripts/Enable-HyperWatchFirewall.ps1',
        'scripts/HyperWatch.CollectorIdentity.psm1',
        'scripts/HyperWatch.Config.psm1',
        'scripts/HyperWatch.Publication.psm1',
        'scripts/HyperWatch.GatewayArchives.psm1',
        'scripts/HyperWatch.GatewaySetupSafety.psm1',
        'scripts/HyperWatch.GatewaySelection.psm1',
        'scripts/HyperWatch.Lifecycle.psm1',
        'scripts/HyperWatch.Offline.psm1',
        'scripts/HyperWatch.RestoreProof.psm1',
        'scripts/HyperWatch.ServiceIpc.psm1',
        'scripts/HyperWatch.ChildLaunch.psm1','scripts/HyperWatch.HelperOperations.psm1','scripts/HyperWatch.GatewayHost.psm1',
        'scripts/HyperWatch.CollectorWorker.psm1',
        'scripts/HyperWatch.RetiredRuntime.psm1',
        'scripts/Invoke-HyperWatchUnattended.ps1',
        'scripts/Start-HyperWatchCollectorControl.ps1',
        'scripts/HyperWatch.ProtectedState.psm1',
        'scripts/HyperWatch.ReleaseArchive.psm1',
        'scripts/HyperWatch.SetupPrerequisites.psm1',
        'scripts/HyperWatch.WslPrerequisites.psm1',
        'scripts/HyperWatch.GatewaySetup.psm1',
        'scripts/HyperWatch.GatewayPackage.psm1',
        'scripts/HyperWatch.GatewayPreparation.psm1',
        'scripts/HyperWatch.GatewayPublicationRecovery.psm1',
        'scripts/Repair-HyperWatchGatewayPublication.ps1',
        'scripts/HyperWatch.SetupIcon.psm1',
        'scripts/HyperWatch.SetupCleanup.psm1',
        'scripts/HyperWatch.IisPrerequisiteDownloads.psm1',
        'scripts/HyperWatch.SetupResume.ps1',
        'scripts/New-HyperWatchLocalCertificate.ps1',
        'scripts/HyperWatch.TrustedHosts.psm1',
        'scripts/Install-HyperWatch.ps1',
        'scripts/Install-HyperWatchIisAuthBridge.ps1',
        'scripts/Install-HyperWatchIisPublishing.ps1',
        'scripts/Manage-HyperWatchAccessGroups.ps1',
        'scripts/Manage-HyperWatchCollectorVault.ps1',
        'scripts/Manage-HyperWatchGatewayArchives.ps1',
        'scripts/Manage-HyperWatchServices.ps1',
        'scripts/Restore-HyperWatchBackup.ps1',
        'scripts/Setup-HyperWatch.ps1',
        'scripts/Start-HyperWatchCollector.ps1',
        'scripts/Start-HyperWatchCore.ps1',
        'scripts/Start-HyperWatchHostHelper.ps1',
        'scripts/Test-HyperWatchInstallation.ps1',
        'scripts/Test-HyperWatchPackage.ps1',
        'scripts/Test-HyperWatchSetupPrerequisites.ps1',
        'scripts/Uninstall-HyperWatch.ps1',
        'scripts/hyperwatch-lifecycle.mjs',
        'THIRD-PARTY-NOTICES/Node.js-24.24.0-LICENSE.txt'
    )

    foreach($entry in $tracked){
        $normalized=([string]$entry).Replace('\','/')
        if($normalized -match '(^|/)\.\.?(/|$)'){ throw "Unsafe tracked package path: $entry" }

        $eligible=($allowedTop -contains $normalized) -or ($allowedFiles -contains $normalized)
        if(-not $eligible){
            foreach($root in $allowedRoots){
                if($normalized.StartsWith($root,[System.StringComparison]::Ordinal)){
                    $eligible=$true
                    break
                }
            }
        }
        if(-not $eligible){ continue }
        if($normalized -match '(^|/)(\.secret-key|hyperwatch\.db|lifecycle-state\.json)$' -or
           $normalized -match '\.(db|sqlite|sqlite3|pfx|p12|key|pem)$'){
            continue
        }

        $source=Join-Path $materialized ($normalized.Replace('/','\'))
        if(-not (Test-Path $source -PathType Leaf)){ throw "Recorded package input is missing after Git materialization: $normalized" }
        $destination=Join-Path $stage ($normalized.Replace('/','\'))
        $destinationDir=Split-Path -Parent $destination
        if($destinationDir){ New-Item -ItemType Directory -Path $destinationDir -Force | Out-Null }
        Copy-Item $source $destination -Force
    }

    # Windows Internet Shortcuts require a real .ico for a branded desktop icon.
    # Package a single 64x64 PNG-in-ICO from the existing reviewed logo asset.
    # This is derived build output, never downloaded at customer install time.
    $logoPng=Join-Path $stage 'public\assets\hyperwatch-mark-64.png'
    if(-not(Test-Path -LiteralPath $logoPng -PathType Leaf)){throw 'Required HyperWatch desktop logo PNG is missing.'}
    [byte[]]$logoBytes=[IO.File]::ReadAllBytes($logoPng)
    if($logoBytes.Length -lt 100 -or
       [BitConverter]::ToString($logoBytes,0,8) -ne '89-50-4E-47-0D-0A-1A-0A' -or
       [BitConverter]::ToString($logoBytes,16,8) -ne '00-00-00-40-00-00-00-40'){
        throw 'The HyperWatch desktop logo must be the exact reviewed 64x64 PNG.'
    }
    $iconPath=Join-Path $stage 'public\assets\hyperwatch-mark.ico'
    [byte[]]$icoHeader=@(0,0,1,0,1,0,64,64,0,0,1,0,32,0)
    [byte[]]$icoBytes=New-Object byte[] (22+$logoBytes.Length)
    [Array]::Copy($icoHeader,0,$icoBytes,0,$icoHeader.Length)
    [Array]::Copy([BitConverter]::GetBytes([uint32]$logoBytes.Length),0,$icoBytes,14,4)
    [Array]::Copy([BitConverter]::GetBytes([uint32]22),0,$icoBytes,18,4)
    [Array]::Copy($logoBytes,0,$icoBytes,22,$logoBytes.Length)
    [IO.File]::WriteAllBytes($iconPath,$icoBytes)
    Add-Type -AssemblyName System.Drawing -ErrorAction Stop
    try{
        $iconHandle=New-Object System.Drawing.Icon($iconPath)
        try{
            if($iconHandle.Width -ne 64 -or $iconHandle.Height -ne 64){
                throw 'Generated HyperWatch desktop icon dimensions are invalid.'
            }
        }finally{$iconHandle.Dispose()}
    }catch{throw ('Generated HyperWatch desktop icon cannot be decoded by Windows: '+$_.Exception.Message)}

    # Step 2 owns a private, exact Node runtime. Build only from the pinned
    # runtime already provisioned on the release runner; package construction never
    # downloads runtime assets from the Internet.
    $PinnedNodeVersion='24.24.0'
    # Official Node.js v24.24.0 win-x64/node.exe SHA-256 from the signed release SHASUMS.
    # Version output alone is not a supply-chain proof; a substituted executable can lie.
    $PinnedNodeSha256='48d1892809ac34d21aed7b21b3fbf6d6a4273b34a6637215e02f2d8fcefcb38e'
    $NodeSource=(Get-Command node.exe -ErrorAction Stop).Source
    $NodeSource=[IO.Path]::GetFullPath([string]$NodeSource)
    $NodeHash=(Get-FileHash -LiteralPath $NodeSource -Algorithm SHA256).Hash.ToLowerInvariant()
    if($NodeHash -ne $PinnedNodeSha256){
        throw "HyperWatch release runner Node.js binary hash does not match the pinned official v$PinnedNodeVersion win-x64 runtime."
    }
    $NodeVersion=([string](& $NodeSource --version)).Trim().TrimStart('v')
    if($LASTEXITCODE -ne 0 -or $NodeVersion -ne $PinnedNodeVersion){
        throw "HyperWatch package construction requires pinned Node.js $PinnedNodeVersion on the release runner. Found $NodeVersion."
    }
    $NodeDestination=Join-Path $stage 'runtime\node\node.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $NodeDestination) -Force | Out-Null
    Copy-Item $NodeSource $NodeDestination -Force

    # Ship the exact upstream Node.js v24.24.0 license, including embedded
    # third-party notices, alongside the redistributed private runtime.
    # Source content and stage content are bound to this fixed official release.
    $NodeLicenseRelative='THIRD-PARTY-NOTICES/Node.js-24.24.0-LICENSE.txt'
    $PinnedNodeLicenseSha256='0d3371e921ea91519c5fb046f169eb2fb3ac3a9cee53d06a7e87604425dc491b'
    $NodeLicenseDestination=Join-Path $stage ($NodeLicenseRelative.Replace('/','\'))
    if(-not(Test-Path -LiteralPath $NodeLicenseDestination -PathType Leaf)){
        throw 'Node.js v24.24.0 upstream license/third-party notices are missing from the release package.'
    }
    $NodeLicenseHash=(Get-FileHash -LiteralPath $NodeLicenseDestination -Algorithm SHA256).Hash.ToLowerInvariant()
    if($NodeLicenseHash -ne $PinnedNodeLicenseSha256){
        $ActualNodeLicenseBytes=(Get-Item -LiteralPath $NodeLicenseDestination).Length
        throw "Node.js v24.24.0 license/third-party notices do not match pinned upstream bytes. expected=$PinnedNodeLicenseSha256 actual=$NodeLicenseHash bytes=$ActualNodeLicenseBytes"
    }

    # Compile the Windows-auth bridge at build time, never on a customer server.
    $BridgeSource=Join-Path $materialized 'iis\HyperWatch.WindowsAuthBridge.cs'
    if(-not (Test-Path $BridgeSource -PathType Leaf)){throw 'IIS authentication bridge source is missing from the exact source commit.'}
    $csc=@(
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),
        (Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe')
    ) | Where-Object {Test-Path $_ -PathType Leaf} | Select-Object -First 1
    if(-not $csc){throw 'Release runner is missing the .NET Framework C# compiler required to prebuild the IIS authentication bridge.'}
    if($Reproducible){$csc=New-HyperWatchPinnedCompiler $compilerInputs $materialized $stage}
    $BridgeDestination=Join-Path $stage 'iis\bin\HyperWatch.WindowsAuthBridge.dll'
    New-Item -ItemType Directory -Path (Split-Path -Parent $BridgeDestination) -Force | Out-Null
    & $csc /nologo /target:library /optimize+ "/out:$BridgeDestination" /reference:System.Web.dll /reference:System.Configuration.dll /reference:System.DirectoryServices.Protocols.dll $BridgeSource
    if($LASTEXITCODE -ne 0 -or -not (Test-Path $BridgeDestination -PathType Leaf)){throw 'Failed to prebuild IIS authentication bridge.'}
    if([System.Reflection.AssemblyName]::GetAssemblyName($BridgeDestination).Name -ne 'HyperWatch.WindowsAuthBridge'){
        throw 'Prebuilt IIS authentication bridge manifest name is invalid.'
    }

    # Prebuild the fixed-role Windows service supervisor. The service host never
    # accepts an arbitrary launcher path; each installed SCM service chooses one
    # package-owned role and the executable derives its launcher from the package root.
    $ServiceHostSource=Join-Path $materialized 'services\HyperWatch.ServiceHost.cs'
    if(-not(Test-Path $ServiceHostSource -PathType Leaf)){throw 'HyperWatch Windows service host source is missing from the exact source commit.'}
    $ServiceHostDestination=Join-Path $stage 'runtime\service\HyperWatch.ServiceHost.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $ServiceHostDestination) -Force | Out-Null
    & $csc /nologo /target:winexe /platform:x64 /optimize+ "/out:$ServiceHostDestination" /reference:System.dll /reference:System.Core.dll /reference:System.ServiceProcess.dll $ServiceHostSource
    if($LASTEXITCODE -ne 0 -or -not(Test-Path $ServiceHostDestination -PathType Leaf)){throw 'Failed to prebuild HyperWatch Windows service host.'}
    $serviceHostAssembly=[System.Reflection.AssemblyName]::GetAssemblyName($ServiceHostDestination)
    if($serviceHostAssembly.Name -ne 'HyperWatch.ServiceHost' -or $serviceHostAssembly.Version.ToString() -ne $expectedAssemblyVersion){
        throw "HyperWatch Windows service host assembly identity is invalid: $($serviceHostAssembly.FullName)"
    }

    # Prebuilt bounded Collector process adapter; no customer-side compilation.
    $CollectorProcessDestination=Join-Path $stage 'runtime\service\HyperWatch.CollectorProcess.dll'
    & $csc /nologo /target:library /platform:x64 /optimize+ /warnaserror+ "/out:$CollectorProcessDestination" /reference:System.dll /reference:System.Core.dll (Join-Path $materialized 'services\CollectorProcess.cs') (Join-Path $materialized 'services\OwnedProcess.cs')
    if($LASTEXITCODE -ne 0 -or -not(Test-Path -LiteralPath $CollectorProcessDestination -PathType Leaf)){throw 'Failed to prebuild Collector process adapter.'}
    $collectorAssembly=[Reflection.AssemblyName]::GetAssemblyName($CollectorProcessDestination)
    if($collectorAssembly.Name -cne 'HyperWatch.CollectorProcess' -or $collectorAssembly.Version.ToString() -cne $expectedAssemblyVersion){throw 'Collector process adapter identity differs.'}

    # Dormant owner-admission library; HostHelper does not load it until the
    # remaining provisioning/worker integration has been implemented/qualified.
    $GatewayOwnerDestination=Join-Path $stage 'runtime\service\HyperWatch.GatewayOwner.dll'
    $GatewayOwnerSources=@('Policy','Native','Profile','Worker','WorkerNative','Pipe','Protocol','Supervision','State','StateNative','Provision','Removal','RemovalArchive','InterruptedRemoval','Inspection','WslControl','WslOwnership','OwnerConfig','Controller','Bundle','Staging','ImportInput','ImportAttempt','InitializationKey','KeyRecovery','InterruptedImport','InitializedRollback','InitializedRollback.Native','InitializedRollback.Client','InitializedRollback.Archive','ImportCompletion','ImportOrigin','ImportStop','ImportTransition','ImportPublication','PublicationRecovery','RecoveryStop','CommittedWitness','Retirement','RetirementNative','RetirementStop','RetirementExecution','RuntimeAdmission','RuntimeAdmissionNative','RuntimeController','Configuration','ImportHistoryV2','ImportNamespace','ProcessKernel','ImportClient','ImportSession','ImportHardening','ConfigurationImage','ConfigurationImageNative','ConfigurationImageMetadata','ConfigurationResource','ConfigurationParent','InitializationParent','Exchange','ExchangeClient','ImportCoordinator','RuntimeKey','RuntimeKeyNative','Completion','CompletionNative','TokenBroker','TokenBrokerNative','WebAdmission','TransportGrant','HostRuntime','Preparation','PreparationNative','Installation','InstallationNative','InstallationDirectories','InstallationStore','Setup','SetupNative','LifecycleNative') | ForEach-Object {
        $file=Join-Path $materialized ("services\GatewayOwner.$_.cs")
        if(-not(Test-Path -LiteralPath $file -PathType Leaf)){throw "Gateway owner source is missing: $_"}
        $file
    }
    $ownerSourceTree=(& $GitExe --no-replace-objects -c "safe.directory=$GitRoot" -C $GitRoot rev-parse ($SourceCommit+'^{tree}')).Trim()
    if($LASTEXITCODE -ne 0 -or $ownerSourceTree -cnotmatch '^[0-9a-f]{40}$'){throw 'Cannot bind gateway owner to the exact source tree.'}
    $ownerSupervisorHash=(Get-FileHash -LiteralPath (Join-Path $materialized 'src\gateway-linux-supervisor.py') -Algorithm SHA256).Hash.ToLowerInvariant()
    $ownerStamp=Join-Path $materialized 'GatewayOwner.SourceBinding.cs'
    @"
[assembly:System.Reflection.AssemblyMetadata("HyperWatch.SourceCommit","$SourceCommit")]
[assembly:System.Reflection.AssemblyMetadata("HyperWatch.SourceTree","$ownerSourceTree")]
[assembly:System.Reflection.AssemblyMetadata("HyperWatch.SupervisorSha256","$ownerSupervisorHash")]
"@ | Set-Content -LiteralPath $ownerStamp -Encoding UTF8
    $GatewayOwnerSources+=@($ownerStamp)
    Copy-Item -LiteralPath (Join-Path $materialized 'services/GatewayOwner.LifecycleNative.cs') -Destination (Join-Path $stage 'scripts/HyperWatch.LifecycleNative.cs') -ErrorAction Stop
    & $csc /nologo /target:library /platform:x64 /optimize+ /warnaserror+ "/out:$GatewayOwnerDestination" /reference:System.dll /reference:System.Core.dll /reference:System.Security.dll @GatewayOwnerSources
    if($LASTEXITCODE -ne 0 -or -not(Test-Path $GatewayOwnerDestination -PathType Leaf)){throw 'Failed to prebuild gateway owner admission library.'}
    # Read actual PE architecture; AssemblyName.ProcessorArchitecture returns
    # None on newer .NET hosts, including PowerShell 7.
    $ownerPe=[IO.File]::ReadAllBytes($GatewayOwnerDestination)
    $ownerPeOffset=if($ownerPe.Length -ge 64){[BitConverter]::ToInt32($ownerPe,60)}else{-1}
    if($ownerPeOffset -lt 64 -or $ownerPeOffset -gt ($ownerPe.Length-26) -or $ownerPe[0] -ne 77 -or $ownerPe[1] -ne 90 -or
        [BitConverter]::ToUInt32($ownerPe,$ownerPeOffset) -ne 17744 -or [BitConverter]::ToUInt16($ownerPe,$ownerPeOffset+4) -ne 0x8664 -or
        [BitConverter]::ToUInt16($ownerPe,$ownerPeOffset+24) -ne 0x20b -or ([BitConverter]::ToUInt16($ownerPe,$ownerPeOffset+22) -band 0x2000) -eq 0){
        throw 'Gateway owner admission library is not an x64 PE DLL.'
    }
    $gatewayOwnerAssembly=[System.Reflection.AssemblyName]::GetAssemblyName($GatewayOwnerDestination)
    if($gatewayOwnerAssembly.Name -ne 'HyperWatch.GatewayOwner' -or $gatewayOwnerAssembly.Version.ToString() -ne $expectedAssemblyVersion){
        throw 'Gateway owner admission assembly identity is invalid.'
    }

    # Read-only Setup bundle inspector built from the same native verifier.
    $GatewayBundleInspector=Join-Path $stage 'runtime\service\HyperWatch.GatewayBundleInspector.exe'
    & $csc /nologo /target:exe /main:HyperWatch.GatewayOwner.GatewayBundleInspectionProgram /platform:x64 /optimize+ /warnaserror+ "/out:$GatewayBundleInspector" /reference:System.dll /reference:System.Core.dll /reference:System.Security.dll @GatewayOwnerSources
    if($LASTEXITCODE -ne 0 -or -not(Test-Path -LiteralPath $GatewayBundleInspector -PathType Leaf)){throw 'Failed to prebuild the gateway bundle inspector.'}

    # Fixed finite ordinary-owner configure child; never a Windows service/task.
    $GatewayConfigurationDestination=Join-Path $stage 'runtime\service\HyperWatch.GatewayConfigurationHelper.exe'
    $configurationManifest=Join-Path $materialized 'services\GatewayOwner.Configuration.manifest'
    if(-not(Test-Path -LiteralPath $configurationManifest -PathType Leaf)){throw 'Gateway configuration helper manifest is missing.'}
    [xml]$configurationXml=Get-Content -LiteralPath $configurationManifest -Raw
    $configurationNs=New-Object Xml.XmlNamespaceManager($configurationXml.NameTable)
    $configurationNs.AddNamespace('a1','urn:schemas-microsoft-com:asm.v1');$configurationNs.AddNamespace('a3','urn:schemas-microsoft-com:asm.v3')
    $configurationIdentities=$configurationXml.SelectNodes('/a1:assembly/a1:assemblyIdentity',$configurationNs)
    $configurationLevels=$configurationXml.SelectNodes('/a1:assembly/a3:trustInfo/a3:security/a3:requestedPrivileges/a3:requestedExecutionLevel',$configurationNs)
    if($configurationIdentities.Count -ne 1 -or $configurationLevels.Count -ne 1 -or $configurationXml.SelectNodes("//*[local-name()='assemblyIdentity']").Count -ne 1 -or $configurationXml.SelectNodes("//*[local-name()='requestedExecutionLevel']").Count -ne 1 -or $configurationXml.SelectNodes("//*[local-name()='trustInfo']").Count -ne 1){throw 'Ambiguous configuration manifest'}
    $configurationIdentity=$configurationIdentities[0]
    $configurationLevel=$configurationLevels[0]
    if(-not $configurationIdentity -or -not $configurationLevel -or $configurationIdentity.GetAttribute('version') -cne $expectedAssemblyVersion -or $configurationIdentity.GetAttribute('name') -cne 'HyperWatch.GatewayConfigurationHelper' -or $configurationIdentity.GetAttribute('processorArchitecture') -cne 'amd64' -or $configurationIdentity.GetAttribute('type') -cne 'win32' -or $configurationLevel.GetAttribute('level') -cne 'asInvoker' -or $configurationLevel.GetAttribute('uiAccess') -cne 'false'){throw 'Gateway configuration helper must have an exact asInvoker manifest.'}
    & $csc /nologo /target:exe /main:HyperWatch.GatewayOwner.GatewayConfigurationProgram /platform:x64 "/win32manifest:$configurationManifest" /optimize+ /warnaserror+ "/out:$GatewayConfigurationDestination" /reference:System.dll /reference:System.Core.dll /reference:System.Security.dll @GatewayOwnerSources
    if($LASTEXITCODE -ne 0 -or -not(Test-Path $GatewayConfigurationDestination -PathType Leaf)){throw 'Failed to prebuild gateway configuration helper.'}
    $configurationAssembly=[System.Reflection.AssemblyName]::GetAssemblyName($GatewayConfigurationDestination)
    if($configurationAssembly.Name -ne 'HyperWatch.GatewayConfigurationHelper' -or $configurationAssembly.Version.ToString() -ne $expectedAssemblyVersion){throw 'Gateway configuration helper assembly identity is invalid.'}

    # The Setup bootstrapper is compiled only after the package trust allowlist is
    # finalized so the signed EXE can embed the exact signed trust-script digest.
    $SetupSource=Join-Path $materialized 'installer\HyperWatch.Setup.cs'
    $SetupManifestSource=Join-Path $materialized 'installer\HyperWatch.Setup.manifest'
    if(-not(Test-Path $SetupSource -PathType Leaf) -or -not(Test-Path $SetupManifestSource -PathType Leaf)){
        throw 'HyperWatch Setup bootstrapper source or application manifest is missing from the exact source commit.'
    }
    [xml]$SetupManifestXml=Get-Content -LiteralPath $SetupManifestSource -Raw
    $SetupManifestIdentity=$SetupManifestXml.SelectSingleNode("/*[local-name()='assembly']/*[local-name()='assemblyIdentity']")
    if(-not$SetupManifestIdentity){throw 'HyperWatch Setup application manifest is missing assemblyIdentity.'}
    $SetupManifestVersion=[string]$SetupManifestIdentity.GetAttribute('version')
    if($SetupManifestVersion -ne $expectedAssemblyVersion){
        throw "HyperWatch Setup application manifest version $SetupManifestVersion does not match package version $expectedAssemblyVersion."
    }
    $SetupDestination=Join-Path $stage 'HyperWatch-Setup.exe'

    if($SigningCertificate){
        $null=Set-HyperWatchAuthenticodeSignature $BridgeDestination $SigningCertificate
        $null=Set-HyperWatchAuthenticodeSignature $CollectorProcessDestination $SigningCertificate
        $null=Set-HyperWatchAuthenticodeSignature $ServiceHostDestination $SigningCertificate
        $null=Set-HyperWatchAuthenticodeSignature $GatewayOwnerDestination $SigningCertificate
        $null=Set-HyperWatchAuthenticodeSignature $GatewayBundleInspector $SigningCertificate
        $null=Set-HyperWatchAuthenticodeSignature $GatewayConfigurationDestination $SigningCertificate
    }
    $bridgeSignature=Get-AuthenticodeSignature $BridgeDestination
    $collectorSignature=Get-AuthenticodeSignature $CollectorProcessDestination
    if($RequireSigning -and $collectorSignature.Status -ne 'Valid'){throw 'Signed package requires a valid signature on the Collector process adapter.'}
    $serviceHostSignature=Get-AuthenticodeSignature $ServiceHostDestination
    $gatewayOwnerSignature=Get-AuthenticodeSignature $GatewayOwnerDestination
    $configurationSignature=Get-AuthenticodeSignature $GatewayConfigurationDestination
    if($RequireSigning -and $configurationSignature.Status -ne 'Valid'){throw 'Signed package requires a valid signature on the gateway configuration helper.'}
    if($RequireSigning -and $gatewayOwnerSignature.Status -ne 'Valid'){
        throw 'Signed package requires a valid signature on the gateway owner admission library.'
    }
    if($RequireSigning -and $bridgeSignature.Status -ne 'Valid'){
        throw 'Production package requires a valid Authenticode signature on the IIS authentication bridge.'
    }
    if($RequireSigning -and $serviceHostSignature.Status -ne 'Valid'){
        throw 'Production package requires a valid Authenticode signature on the HyperWatch Windows service host.'
    }

    $offlinePrerequisites=@()
    $verifiedGatewayBundleDigest='none'

    if($GatewayBundleDirectory){
        # Optional offline acquisition is bound to this exact package. Selection
        # never supplies a URL, executable or alternate source identity.
        $bundleSource=[IO.Path]::GetFullPath($GatewayBundleDirectory)
        $bundleManifest=Join-Path $bundleSource 'MANAGED-GATEWAY-BUNDLE.json'
        $manifestInput=[IO.File]::Open($bundleManifest,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try{
            if($manifestInput.Length -lt 1 -or $manifestInput.Length -gt 65536){throw 'Gateway bundle manifest exceeds its bound.'}
            $manifestBytes=New-Object byte[] ([int]$manifestInput.Length);$offset=0
            while($offset -lt $manifestBytes.Length){$count=$manifestInput.Read($manifestBytes,$offset,$manifestBytes.Length-$offset);if($count -lt 1){throw 'Gateway bundle manifest was truncated.'};$offset+=$count}
            if($manifestInput.ReadByte() -ne -1){throw 'Gateway bundle manifest grew during capture.'}
        }finally{$manifestInput.Dispose()}
        $hasher=[Security.Cryptography.SHA256]::Create()
        try{$bundleDigest=[BitConverter]::ToString($hasher.ComputeHash($manifestBytes)).Replace('-','').ToLowerInvariant()}finally{$hasher.Dispose()}
        $bundleVerifier=Join-Path $stage 'scripts/Test-HyperWatchGatewayBundle.mjs'
        $verified=& $NodeDestination $bundleVerifier --bundle $bundleSource --manifest-sha256 $bundleDigest --source-commit $SourceCommit --source-tree $ownerSourceTree
        if($LASTEXITCODE -ne 0){throw 'Optional gateway bundle does not match the exact package source and payload contract.'}
        $bundleMetadata=[Text.UTF8Encoding]::new($false,$true).GetString($manifestBytes)|ConvertFrom-Json
        $bundleStage=Join-Path $stage 'gateway-bundle';$null=New-Item -ItemType Directory -Path $bundleStage -ErrorAction Stop
        $members=@([pscustomobject]@{path='MANAGED-GATEWAY-BUNDLE.json';bytes=$manifestBytes.Length})+@($bundleMetadata.files)
        foreach($member in $members){
            $inputFile=$null;$outputFile=$null
            try{
                $inputFile=[IO.File]::Open((Join-Path $bundleSource $member.path),[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
                if($inputFile.Length -ne [long]$member.bytes){throw 'Gateway bundle input changed during packaging.'}
                $outputFile=[IO.File]::Open((Join-Path $bundleStage $member.path),[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
                $buffer=New-Object byte[] 65536;$remaining=[long]$member.bytes
                while($remaining -gt 0){$count=$inputFile.Read($buffer,0,[int][Math]::Min($remaining,$buffer.Length));if($count -lt 1){throw 'Gateway bundle input was truncated.'};$outputFile.Write($buffer,0,$count);$remaining-=$count}
                if($inputFile.ReadByte() -ne -1){throw 'Gateway bundle input grew during packaging.'}
                $outputFile.Flush($true)
            }finally{if($outputFile){$outputFile.Dispose()};if($inputFile){$inputFile.Dispose()}}
        }
        $verified=& $NodeDestination $bundleVerifier --bundle $bundleStage --manifest-sha256 $bundleDigest --source-commit $SourceCommit --source-tree $ownerSourceTree
        if($LASTEXITCODE -ne 0){throw 'Packaged gateway bundle failed independent readback verification.'}
        $verifiedBundle=$verified|ConvertFrom-Json -ErrorAction Stop
        if($verifiedBundle.verdict -cne 'VERIFIED_BYTES_ONLY' -or $verifiedBundle.manifestSha256 -cne $bundleDigest -or
            $verifiedBundle.sourceCommit -cne $SourceCommit -or $verifiedBundle.sourceTree -cne $ownerSourceTree -or $verifiedBundle.filesVerified -ne 4){
            throw 'Packaged gateway bundle verification did not return the expected byte identities.'
        }
        $verifiedGatewayBundleDigest=$bundleDigest
        # All five files enter the bootstrapper trust allowlist and package
        # inventory below. No installed/native qualification flag is raised.
    }

    # Mandatory content inspection precedes trust generation and archive output.
    $policyPaths=Join-Path $materialized 'public-distribution-paths.json'
    ConvertTo-Json -InputObject @((Get-ChildItem -LiteralPath $stage -Recurse -File).FullName)|Set-Content -LiteralPath $policyPaths -Encoding UTF8
    $policy=@(& $NodeSource (Join-Path $materialized 'scripts/check-public-distribution.mjs') --paths-json $policyPaths 2>&1)
    if($LASTEXITCODE -ne 0){throw ('Public distribution rejected the staged payload. '+($policy -join ' '))}

    # The signed Setup bootstrapper trusts this generated, signed allowlist rather
    # than executing mutable package scripts directly from the extraction directory.
    # HyperWatch-Setup.exe, this trust script, and PACKAGE-MANIFEST.json are special:
    # the EXE is the signed trust root, this script is independently signed by the same
    # certificate, and the regular package validator checks the manifest after staging.
    $TrustScriptDestination=Join-Path $stage 'HyperWatch.PackageTrust.ps1'
    $trustedPayload=@()
    foreach($name in (Get-ChildItem -LiteralPath $stage -Recurse -File -Name | Sort-HyperWatchPackageNames)){
        $relative=([string]$name).Replace('\','/')
        if($relative -in @('HyperWatch-Setup.exe','HyperWatch.PackageTrust.ps1','PACKAGE-MANIFEST.json')){continue}
        $full=Join-Path $stage $name
        $item=Get-Item -LiteralPath $full -Force -ErrorAction Stop
        $trustedPayload += [pscustomobject]@{
            path=$relative
            sha256=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
            bytes=[int64]$item.Length
        }
    }
    $trustLines=New-Object System.Collections.Generic.List[string]
    [void]$trustLines.Add('# Copyright (c) 2026 Eric Black')
    [void]$trustLines.Add('# SPDX-License-Identifier: AGPL-3.0-only')
    [void]$trustLines.Add('')
    [void]$trustLines.Add('param([Parameter(Mandatory=$true)][string]$PackagePath)')
    [void]$trustLines.Add('$ErrorActionPreference=''Stop''')
    [void]$trustLines.Add('$expected=@{')
    foreach($entry in $trustedPayload){
        $pathLiteral=([string]$entry.path).Replace("'","''")
        $hashLiteral=([string]$entry.sha256).Replace("'","''")
        [void]$trustLines.Add(("    '{0}'='{1}'" -f $pathLiteral,$hashLiteral))
    }
    [void]$trustLines.Add('}')
    [void]$trustLines.Add(@'
function Assert-NoReparseTree([string]$Path){
    $rootItem=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if(($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Trusted package snapshot root is redirected.'}
    if(-not $rootItem.PSIsContainer){throw 'Trusted package snapshot root is not a directory.'}
    $pending=New-Object 'System.Collections.Generic.Stack[string]'
    $pending.Push([IO.Path]::GetFullPath($rootItem.FullName))
    while($pending.Count -gt 0){
        $current=$pending.Pop()
        foreach($item in @(Get-ChildItem -LiteralPath $current -Force -ErrorAction Stop)){
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
                throw "Trusted package snapshot contains a reparse point: $($item.FullName)"
            }
            if($item.PSIsContainer){$pending.Push([string]$item.FullName)}
        }
    }
}
$rootItem=Get-Item -LiteralPath $PackagePath -Force -ErrorAction Stop
Assert-NoReparseTree $rootItem.FullName
$root=[IO.Path]::GetFullPath($rootItem.FullName)
$special=@('HyperWatch-Setup.exe','HyperWatch.PackageTrust.ps1','PACKAGE-MANIFEST.json')
$actual=@(Get-ChildItem -LiteralPath $root -Force -Recurse -File -Name | ForEach-Object {([string]$_).Replace('\','/')})
$payloadActual=@($actual | Where-Object {$special -notcontains $_})
if($payloadActual.Count -ne $expected.Count){throw 'Trusted package payload file count changed after build.'}
foreach($relative in $expected.Keys){
    if($payloadActual -notcontains $relative){throw "Trusted package payload is missing: $relative"}
    $file=Join-Path $root ($relative.Replace('/','\'))
    $item=Get-Item -LiteralPath $file -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.PSIsContainer){throw "Trusted package payload is not a regular file: $relative"}
    $hash=(Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
    if($hash -ne [string]$expected[$relative]){throw "Trusted package payload hash mismatch: $relative"}
}
foreach($relative in $payloadActual){
    if(-not $expected.ContainsKey($relative)){throw "Unexpected trusted package payload: $relative"}
}
[pscustomobject]@{ok=$true;payloadFiles=$expected.Count} | ConvertTo-Json -Compress
'@)
    $trustLines | Set-Content -LiteralPath $TrustScriptDestination -Encoding UTF8
    if($SigningCertificate){
        $null=Set-HyperWatchAuthenticodeSignature $TrustScriptDestination $SigningCertificate
    }
    $trustSignature=Get-AuthenticodeSignature $TrustScriptDestination
    if($RequireSigning -and $trustSignature.Status -ne 'Valid'){
        throw 'Production package requires a valid Authenticode signature on HyperWatch.PackageTrust.ps1.'
    }

    $TrustScriptSha256=(Get-FileHash -LiteralPath $TrustScriptDestination -Algorithm SHA256).Hash.ToLowerInvariant()
    if($TrustScriptSha256 -notmatch '^[0-9a-f]{64}$'){throw 'Unable to compute final package trust allowlist digest.'}

    # Bind the exact pre-Setup payload namespace and byte lengths into the EXE.
    # Setup and the later manifest have fixed caps because they are finalized after
    # this point; every other staged file has an exact build-time length.
    $PackageMaximumFiles=65536
    $PackageMaximumFileBytes=8589934592L
    $PackageMaximumStagingBytes=34359738368L
    $PackageManifestMaximumBytes=1048576L
    $PackageSetupMaximumBytes=33554432L
    $bootstrapInventory=@($trustedPayload)+@([pscustomobject]@{
        path='HyperWatch.PackageTrust.ps1'
        bytes=[int64](Get-Item -LiteralPath $TrustScriptDestination -Force -ErrorAction Stop).Length
    })
    if($bootstrapInventory.Count+2 -gt $PackageMaximumFiles){throw 'Package file inventory exceeds the Setup bootstrapper count limit.'}
    [int64]$bootstrapMaximumBytes=$PackageManifestMaximumBytes+$PackageSetupMaximumBytes
    $inventoryLines=New-Object System.Collections.Generic.List[string]
    foreach($entry in $bootstrapInventory){
        $inventoryPath=[string]$entry.path
        [int64]$inventoryBytes=$entry.bytes
        if($inventoryPath.IndexOfAny([char[]]"`r`n`t") -ge 0 -or $inventoryBytes -lt 0 -or $inventoryBytes -gt $PackageMaximumFileBytes){
            throw "Package file cannot be represented in the Setup bootstrapper inventory: $inventoryPath"
        }
        if($inventoryBytes -gt $PackageMaximumStagingBytes-$bootstrapMaximumBytes){throw 'Package payload exceeds the Setup bootstrapper aggregate byte limit.'}
        $bootstrapMaximumBytes+=$inventoryBytes
        [void]$inventoryLines.Add($inventoryPath+"`t"+$inventoryBytes.ToString([Globalization.CultureInfo]::InvariantCulture))
    }
    $bootstrapInventoryText=$inventoryLines -join "`n"
    $bootstrapInventoryBase64=[Convert]::ToBase64String([Text.UTF8Encoding]::new($false).GetBytes($bootstrapInventoryText))

    $SetupBoundSource=Join-Path $materialized 'installer\HyperWatch.Setup.bound.cs'
    # Windows PowerShell 5.1 otherwise decodes BOM-less UTF-8 as the ANSI
    # codepage, permanently corrupting UI strings in the compiled installer.
    $SetupSourceText=[IO.File]::ReadAllText($SetupSource,[Text.UTF8Encoding]::new($false,$true))
    $placeholder='__PACKAGE_TRUST_SHA256__'
    if(([regex]::Matches($SetupSourceText,[regex]::Escape($placeholder))).Count -ne 1){
        throw 'Setup bootstrapper source must contain exactly one package trust digest placeholder.'
    }
    $SetupSourceText=$SetupSourceText.Replace($placeholder,$TrustScriptSha256)
    $inventoryPlaceholder='__PACKAGE_FILE_INVENTORY_BASE64__'
    if(([regex]::Matches($SetupSourceText,[regex]::Escape($inventoryPlaceholder))).Count -ne 1){
        throw 'Setup bootstrapper source must contain exactly one package file inventory placeholder.'
    }
    $SetupSourceText=$SetupSourceText.Replace($inventoryPlaceholder,$bootstrapInventoryBase64)
    $bundlePlaceholder='__PACKAGE_GATEWAY_BUNDLE_SHA256__'
    if(([regex]::Matches($SetupSourceText,[regex]::Escape($bundlePlaceholder))).Count -ne 1){
        throw 'Setup bootstrapper source must contain exactly one verified gateway bundle digest placeholder.'
    }
    $SetupSourceText=$SetupSourceText.Replace($bundlePlaceholder,$verifiedGatewayBundleDigest)
    $signingPlaceholder='__PACKAGE_SIGNING_MODE__'
    if(([regex]::Matches($SetupSourceText,[regex]::Escape($signingPlaceholder))).Count -ne 1){
        throw 'Setup bootstrapper source must contain exactly one signing mode placeholder.'
    }
    $signingMode=if($SigningCertificate -or $RequireSigning){'signed'}else{'unsigned'}
    $SetupSourceText=$SetupSourceText.Replace($signingPlaceholder,$signingMode)
    Set-Content -LiteralPath $SetupBoundSource -Value $SetupSourceText -Encoding UTF8

    $setupCompilerOutput=@(& $csc /nologo /target:winexe /optimize+ "/out:$SetupDestination" /reference:System.dll /reference:System.Core.dll /reference:System.Drawing.dll /reference:System.Security.dll /reference:System.Web.Extensions.dll /reference:System.Windows.Forms.dll "/win32manifest:$SetupManifestSource" "/win32icon:$iconPath" $SetupBoundSource (Join-Path $materialized 'services\OwnedProcess.cs') 2>&1)
    if($LASTEXITCODE -ne 0 -or -not(Test-Path $SetupDestination -PathType Leaf)){
        $compilerDetail=(@($setupCompilerOutput | ForEach-Object {[string]$_}) -join ' ') -replace '[\r\n\0]+',' '
        if($compilerDetail.Length -gt 4000){$compilerDetail=$compilerDetail.Substring(0,4000)}
        throw ('Failed to prebuild HyperWatch-Setup.exe.'+$(if($compilerDetail){' Compiler: '+$compilerDetail}else{''}))
    }
    $setupAssembly=[System.Reflection.AssemblyName]::GetAssemblyName($SetupDestination)
    Import-Module (Join-Path $materialized 'scripts\HyperWatch.SetupIcon.psm1') -Force
    Assert-HyperWatchSetupIcon -ExecutablePath $SetupDestination -LogoPath $logoPng
    if($setupAssembly.Name -ne 'HyperWatch-Setup' -or $setupAssembly.Version.ToString() -ne $expectedAssemblyVersion){
        throw "HyperWatch Setup bootstrapper assembly identity is invalid: $($setupAssembly.FullName)"
    }
    if($SigningCertificate){
        $null=Set-HyperWatchAuthenticodeSignature $SetupDestination $SigningCertificate
    }
    $setupSignature=Get-AuthenticodeSignature $SetupDestination
    if($RequireSigning -and $setupSignature.Status -ne 'Valid'){
        throw 'Production package requires a valid Authenticode signature on HyperWatch-Setup.exe.'
    }
    if((Get-Item -LiteralPath $SetupDestination -Force -ErrorAction Stop).Length -gt $PackageSetupMaximumBytes){
        throw 'HyperWatch-Setup.exe exceeds its bootstrap staging byte limit.'
    }

    $files=@()
    # Provider-relative names remain valid when Windows expands a short-path alias.
    foreach ($name in (Get-ChildItem -LiteralPath $stage -Recurse -File -Name | Sort-HyperWatchPackageNames)) {
        $relative=([string]$name).Replace('\','/')
        $item=Get-Item -LiteralPath (Join-Path $stage $name)
        $files += [ordered]@{
            path=$relative
            sha256=(Get-FileHash $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            bytes=[int64]$item.Length
        }
    }

    $supportedUpgradeFrom=switch ([string]$package.version) {
        '0.7.0' { @('0.6.0') }
        '0.8.0' { @('0.7.0') }
        '0.9.0' { @('0.8.0') }
        '1.0.0' { @('0.9.0') }
        '1.0.1' { @('1.0.0') }
        '1.1.0' { @('1.0.1') }
        '1.2.0' { @('1.1.0') }
        '1.2.1' { @('1.1.0','1.2.0') }
        '1.3.0' { @() }
        '1.3.5' { @() }
        '1.3.7' { @() }
        '1.3.8' { @() }
        '1.3.9' { @() }
        default { @() }
    }
    $supportedSchemaUpgradeFrom=if([string]$package.version -in @('1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9')){@()}else{@(7,8)}
    $upgradeBaselineVersion=if([string]$package.version -in @('1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9')){'1.3.0'}else{''}
    $manifest=[ordered]@{
        formatVersion=1
        packageVersion=[string]$package.version
        sourceCommit=$SourceCommit
        schemaVersion=9
        nodeEngine=[string]$package.engines.node
        privateNodeRuntime=[ordered]@{
            version=$PinnedNodeVersion
            path='runtime/node/node.exe'
            sha256=(Get-FileHash $NodeDestination -Algorithm SHA256).Hash.ToLowerInvariant()
            licensePath=$NodeLicenseRelative
            licenseSha256=$NodeLicenseHash
        }
        authBridge=[ordered]@{
            path='iis/bin/HyperWatch.WindowsAuthBridge.dll'
            sha256=(Get-FileHash $BridgeDestination -Algorithm SHA256).Hash.ToLowerInvariant()
            prebuilt=$true
        }
        serviceHost=[ordered]@{
            version=$expectedAssemblyVersion
            path='runtime/service/HyperWatch.ServiceHost.exe'
            sha256=(Get-FileHash $ServiceHostDestination -Algorithm SHA256).Hash.ToLowerInvariant()
            prebuilt=$true
            roles=@('core','collector','helper','probe')
        }
        collectorProcess=[ordered]@{
            signatureStatus=[string]$collectorSignature.Status
            version=$expectedAssemblyVersion
            path='runtime/service/HyperWatch.CollectorProcess.dll'
            sha256=(Get-FileHash -LiteralPath $CollectorProcessDestination -Algorithm SHA256).Hash.ToLowerInvariant()
            prebuilt=$true
        }
        gatewayOwner=[ordered]@{
            version=$expectedAssemblyVersion
            sourceCommit=$SourceCommit
            sourceTree=$ownerSourceTree
            supervisorSha256=$ownerSupervisorHash
            path='runtime/service/HyperWatch.GatewayOwner.dll'
            sha256=(Get-FileHash $GatewayOwnerDestination -Algorithm SHA256).Hash.ToLowerInvariant()
            prebuilt=$true
            architecture='x64'
            hostHelperIntegrated=$false
            nativeQualified=$false
        }
        gatewayConfigurationHelper=[ordered]@{
            version=$expectedAssemblyVersion
            sourceCommit=$SourceCommit
            sourceTree=$ownerSourceTree
            supervisorSha256=$ownerSupervisorHash
            path='runtime/service/HyperWatch.GatewayConfigurationHelper.exe'
            sha256=(Get-FileHash $GatewayConfigurationDestination -Algorithm SHA256).Hash.ToLowerInvariant()
            prebuilt=$true
            architecture='x64'
            parentIntegrated=$false
            nativeQualified=$false
            requiresAdministrator=$false
        }
        setupBootstrapper=[ordered]@{
            version=$expectedAssemblyVersion
            path='HyperWatch-Setup.exe'
            sha256=(Get-FileHash $SetupDestination -Algorithm SHA256).Hash.ToLowerInvariant()
            prebuilt=$true
            requiresAdministrator=$true
        }
        signing=[ordered]@{
            required=[bool]$RequireSigning
            signed=[bool]($SigningCertificate -and $setupSignature.Status -eq 'Valid' -and $bridgeSignature.Status -eq 'Valid' -and $collectorSignature.Status -eq 'Valid' -and $serviceHostSignature.Status -eq 'Valid' -and $gatewayOwnerSignature.Status -eq 'Valid' -and $configurationSignature.Status -eq 'Valid' -and $trustSignature.Status -eq 'Valid')
            certificateThumbprint=if($SigningCertificate){[string]$SigningCertificate.Thumbprint}else{''}
            certificateSubject=if($SigningCertificate){[string]$SigningCertificate.Subject}else{''}
            timestampServer=[string]$TimestampServer
            setupStatus=[string]$setupSignature.Status
            bridgeStatus=[string]$bridgeSignature.Status
            collectorProcessStatus=[string]$collectorSignature.Status
            serviceHostStatus=[string]$serviceHostSignature.Status
            gatewayOwnerStatus=[string]$gatewayOwnerSignature.Status
            gatewayConfigurationStatus=[string]$configurationSignature.Status
            packageTrustStatus=[string]$trustSignature.Status
        }
        offlinePrerequisites=@($offlinePrerequisites)
        releaseVersionResolved=$true
        upgradeBaselineVersion=$upgradeBaselineVersion
        supportedSchemaUpgradeFrom=@($supportedSchemaUpgradeFrom)
        supportedUpgradeFrom=@($supportedUpgradeFrom)
        createdAt=if($Reproducible){$sourceBuildTime.ToString('o',[Globalization.CultureInfo]::InvariantCulture)}else{(Get-Date).ToUniversalTime().ToString('o')}
        files=$files
    }
    $packageManifestPath=Join-Path $stage 'PACKAGE-MANIFEST.json'
    if($Reproducible){
        $manifest['reproducibleBuild']=[ordered]@{profile=$compilerInputs.profile;sourceTimestamp=$sourceBuildTime.ToString('o',[Globalization.CultureInfo]::InvariantCulture);toolchainManifestSha256=$compilerInputs.manifestSha256;compilerSha256=$compilerInputs.compilerSha256;targetFramework=$compilerInputs.targetFramework;languageVersion='5';zipTimestamp=(Get-HyperWatchZipTime $sourceBuildTime).ToString('o');environment=$packagingEnvironment;binaryInputsScope='Same exact selected binary inputs and recorded Windows build implementation; not independent upstream Linux rebuilds';signed=$false}
    }
    $manifest | ConvertTo-Json -Depth 6 | Set-Content $packageManifestPath -Encoding UTF8
    if((Get-Item -LiteralPath $packageManifestPath -Force -ErrorAction Stop).Length -gt $PackageManifestMaximumBytes){
        throw 'PACKAGE-MANIFEST.json exceeds its bootstrap staging byte limit.'
    }

    # Exercise the real Core metadata consumer against generated package data.
    # Use source-owned code and the already hash-pinned build Node; this does
    # not execute the generated package or claim Windows/native admission.
    if([version]$package.version -ge [version]'1.3.7'){
        $metadataCheck=& $NodeSource (Join-Path $materialized 'tests\verify-packaged-gateway-metadata.mjs') $stage
        if($LASTEXITCODE -ne 0){throw 'Generated package is rejected by the Core gateway metadata consumer.'}
        $metadataResult=$metadataCheck|ConvertFrom-Json
        if(-not $metadataResult.ok -or $metadataResult.kind -cne 'PackageGatewayMetadataCompatibility' -or $metadataResult.nativeQualified -ne $false){throw 'Core gateway metadata compatibility result is invalid.'}

        # Check the native owner's pure manifest consumer as well. Compile
        # source-owned code with the same pinned compiler/source binding; do
        # not execute staged Owner/Helper code or acquire native authority.
        $imageCheck=Join-Path $materialized 'GatewayOwner.ConfigurationImage.Check.exe'
        & $csc /nologo /target:exe /main:GatewayConfigurationImagePackageCheck /platform:x64 /optimize+ /warnaserror+ "/out:$imageCheck" /reference:System.dll /reference:System.Core.dll /reference:System.Security.dll @GatewayOwnerSources (Join-Path $materialized 'tests\GatewayOwner.ConfigurationImage.cs')
        if($LASTEXITCODE -ne 0 -or -not(Test-Path -LiteralPath $imageCheck -PathType Leaf)){throw 'Failed to compile the source-owned configuration-image metadata check.'}
        $imageCheckArguments=@($packageManifestPath)
        $expectedImageResult='PASS_GENERATED_CONFIGURATION_IMAGE_MANIFEST_ONLY'
        if($GatewayBundleDirectory){
            $imageCheckArguments+=@($bundleStage,$verifiedGatewayBundleDigest)
            $expectedImageResult='PASS_GENERATED_CONFIGURATION_IMAGE_AND_GATEWAY_BUNDLE_BYTES'
        }
        $imageResult=& $imageCheck @imageCheckArguments
        if($LASTEXITCODE -ne 0 -or $imageResult -cne $expectedImageResult){throw 'Generated package is rejected by the native configuration-image or gateway-bundle consumer.'}
    }

    # Compress-Archive in Windows PowerShell writes backslashes in entry names,
    # which the distribution check below refuses.
    Write-HyperWatchCanonicalArchive $stage $zip $(if($Reproducible){$sourceBuildTime}else{[DateTime]::UtcNow})
    if($Reproducible){
        Assert-HyperWatchCompilerInputs $compilerInputs
        if(($packagingEnvironment|ConvertTo-Json -Depth 6 -Compress) -cne ((Get-HyperWatchPackagingEnvironment)|ConvertTo-Json -Depth 6 -Compress)){throw 'Recorded package/JSON/ZIP implementation changed during construction.'}
    }
    $finalPolicy=@(& $NodeSource (Join-Path $materialized 'scripts/check-public-distribution.mjs') $zip 2>&1)
    if($LASTEXITCODE -ne 0){throw ('Public distribution rejected the built ZIP. '+($finalPolicy -join ' '))}
    $zipSha256=(Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
    $packageManifestSha256=(Get-FileHash $packageManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $releaseManifest=[ordered]@{
        formatVersion=1
        packageVersion=[string]$package.version
        sourceCommit=$SourceCommit
        packageFile=(Split-Path $zip -Leaf)
        packageSha256=$zipSha256
        packageManifestSha256=$packageManifestSha256
        trustNote='Verify this digest manifest from the trusted GitHub release/source before installing. The in-package manifest proves payload consistency, not publisher authenticity.'
        createdAt=if($Reproducible){$sourceBuildTime.ToString('o',[Globalization.CultureInfo]::InvariantCulture)}else{(Get-Date).ToUniversalTime().ToString('o')}
    }
    $releaseManifest | ConvertTo-Json -Depth 5 | Set-Content $releaseManifestPath -Encoding UTF8

    [pscustomobject]@{
        packageVersion=$package.version
        sourceCommit=$SourceCommit
        stagePath=$stage
        zipPath=$zip
        zipSha256=$zipSha256
        releaseManifestPath=$releaseManifestPath
        payloadFiles=$files.Count
    } | ConvertTo-Json -Compress
}
finally {
    Remove-Item $sourceArchive -Force -ErrorAction SilentlyContinue
    Remove-Item $materialized -Recurse -Force -ErrorAction SilentlyContinue
}
