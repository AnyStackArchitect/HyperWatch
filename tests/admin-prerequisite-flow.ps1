# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][ValidateSet('installed','offline','tampered','missing','download-failed','declined','reboot','reboot-batch','reboot-module-pending','reboot-later-failure','reboot-windows-pending','reboot-initiated','vendor-failed','noninteractive','download','other-wsl-provider','wsl-installed','wsl-install','wsl-declined','wsl-notice-tampered','wsl-noninteractive','wsl-invalid-decision')][string]$Case,[Parameter(Mandatory)][string]$Fixture)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$root=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$module=Import-Module (Join-Path $root 'scripts/HyperWatch.MsiIdentity.psm1') -PassThru
Import-Module (Join-Path $root 'scripts/HyperWatch.IisPrerequisiteDownloads.psm1')
Import-Module (Join-Path $root 'scripts/HyperWatch.WslPrerequisites.psm1')
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'scripts/Prepare-HyperWatchPrerequisites.ps1'),[ref]$tokens,[ref]$errors)
if($errors){throw 'HELPER_PARSE_FAILED'}
foreach($node in $ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.FunctionDefinitionAst]}){. ([scriptblock]::Create($node.Extent.Text))}
$start=$ast.Extent.Text.IndexOf("`$specs=New-Object")
if($start-lt0){throw 'HELPER_BODY_MISSING'}
$body=$ast.Extent.Text.Substring($start)
$script:trace=[ordered]@{scope='Production helper body with Windows/download/installer leaves modeled';vendorArguments=@();downloads=0;staging=0;validation=0;installed=@{};hyperWatchOwnsPrerequisites=$false;wslReviewDecisions=0;reviewMaterialHashes=@()}
$script:PrerequisitePackageRoot=$root
$Action=if($Case-ceq'installed'){'Inspect'}else{'Install'};$Component=if($Case-ceq'other-wsl-provider'-or$Case.StartsWith('wsl-')){'WSL'}else{'IIS'}
$AcquisitionDirectory=Join-Path $Fixture 'acquired';$OfflineDirectory='';$DownloadStatusPath=Join-Path $Fixture 'download.json'
[void][IO.Directory]::CreateDirectory($Fixture)
if($Case-in@('offline','tampered','declined','reboot','vendor-failed','missing')){
    $OfflineDirectory=Join-Path $Fixture 'offline';[void][IO.Directory]::CreateDirectory($OfflineDirectory)
    foreach($name in @('iis-url-rewrite.msi','iis-arr.msi')){if($Case-cne'missing'){[IO.File]::WriteAllText((Join-Path $OfflineDirectory $name),'MODELED_INPUT')}}
}
if($Case-ceq'wsl-notice-tampered'){
    $materialRoot=Join-Path $Fixture 'material-package';$target=Join-Path $materialRoot 'docs/third-party/WSL'
    [void][IO.Directory]::CreateDirectory($target)
    foreach($name in @('LICENSE','NOTICE.txt')){Copy-Item -LiteralPath (Join-Path $root ('docs/third-party/WSL/'+$name)) -Destination (Join-Path $target $name)}
    Add-Content -LiteralPath (Join-Path $target 'NOTICE.txt') -Value 'MODELED_TAMPERING'
    $script:PrerequisitePackageRoot=$materialRoot
}
function Assert-HyperWatchPrerequisiteAdministrator {}
function Get-HyperWatchWslPrerequisiteState($SourcePath){[pscustomobject]@{otherProviderPresent=($Case-ceq'other-wsl-provider')}}
function Assert-HyperWatchInteractivePrerequisiteSession {if($Case-in@('noninteractive','wsl-noninteractive')){throw 'MICROSOFT_PREREQUISITE_INTERACTIVE_SESSION_REQUIRED'}}
function Initialize-AdministratorDirectory($Path){$script:trace.staging++;[void][IO.Directory]::CreateDirectory($Path);return [IO.Path]::GetFullPath($Path)}
function Test-HyperWatchInstalledMsiIdentity($ProductCode,$ProductVersion){return $Case-in@('installed','wsl-installed')-or$script:trace.installed.ContainsKey($ProductCode)}
function Test-HyperWatchIisMsiExact($Path,$FileName){$script:trace.validation++;return $Case-cne'tampered'}
function Test-HyperWatchWslMsiExact($Path){$script:trace.validation++;return $true}
function Save-WslOfficialMsi($Destination,$Spec){$script:trace.downloads++;[IO.File]::WriteAllText($Destination,'MODELED_WSL_INPUT')}
function Confirm-AdministratorWslInstallation($Spec,[object[]]$Materials){
    if($Spec.version-cne'3.0.5.0'-or$Materials.Count-ne2){throw 'WRONG_WSL_REVIEW_MATERIALS'}
    $script:trace.wslReviewDecisions++;$script:trace.reviewMaterialHashes=@($Materials|ForEach-Object sha256)
    if($Case-ceq'wsl-invalid-decision'){return 'true'}
    return $Case-cne'wsl-declined'
}
function Get-WindowsFeature {[CmdletBinding()]param($Name) [pscustomobject]@{Installed=$true}}
function Get-WebGlobalModule {
    [CmdletBinding()]param()
    if($Case -cne 'reboot-module-pending'){[pscustomobject]@{Name='RewriteModule'}}
}
function Save-HyperWatchIisOfficialMsi($FileName,$DestinationDirectory,$StatusPath){
    $script:trace.downloads++;if($Case-ceq'download-failed'){throw 'MODELED_DOWNLOAD_UNAVAILABLE'}
    [IO.File]::WriteAllText((Join-Path $DestinationDirectory $FileName),'MODELED_DOWNLOADED_INPUT')
}
function Test-Path {
    [CmdletBinding()]param([string]$LiteralPath,[string]$PathType)
    if($LiteralPath.StartsWith('HKLM:')){
        return $Case -ceq 'reboot-windows-pending' -and $script:trace.vendorArguments.Count -gt 0
    }
    if($PathType){return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath -PathType $PathType}
    return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
# Execute the real vendor command constructor inside its defining module.
& $module {param($Case,$trace,$WslProductCode)
    $script:case=$Case;$script:trace=$trace;$script:wslProductCode=$WslProductCode
    function script:Assert-HyperWatchInteractivePrerequisiteSession {}
    function script:Start-Process {
        param($FilePath,$ArgumentList,[switch]$PassThru)
        if(-not$FilePath.EndsWith('\System32\msiexec.exe',[StringComparison]::OrdinalIgnoreCase)-or-not$PassThru){throw 'VENDOR_COMMAND_WRONG'}
        $script:trace.vendorArguments+=,@($ArgumentList)
        $name=[IO.Path]::GetFileName(([string]$ArgumentList[1]).Trim('"'))
        $isRewrite=$name -ceq 'iis-url-rewrite.msi'
        $code=if($script:case -ceq 'declined'){1602}
            elseif($script:case -ceq 'reboot-initiated'){1641}
            elseif($script:case -ceq 'vendor-failed' -or ($script:case -ceq 'reboot-later-failure' -and -not $isRewrite)){1603}
            elseif($script:case.StartsWith('reboot')){3010}
            else{0}
        $registered=$code -eq 0 -or ($code -eq 3010 -and $script:case -cne 'reboot')
        $p=[pscustomobject]@{ExitCode=$code;name=$name;trace=$script:trace;wslProductCode=$script:wslProductCode;registered=$registered}
        $p|Add-Member ScriptMethod WaitForExit {
            if($this.registered){$key=if($this.name.StartsWith('wsl.')){$this.wslProductCode}elseif($this.name-ceq'iis-url-rewrite.msi'){'{9BCA2118-F753-4A1E-BCF3-5A820729965C}'}else{'{3C876E4D-B486-49FA-AB33-D94367357A69}'};$this.trace.installed[$key]=$true}
        }
        $p|Add-Member ScriptMethod Dispose {}
        return $p
    }
} $Case $script:trace (Get-HyperWatchWslMsiSpec).productCode
try{. ([scriptblock]::Create($body))}finally{$script:trace|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $Fixture 'trace.json') -Encoding UTF8}
