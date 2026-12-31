# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the shipped uninstaller against folders in the temporary directory. The
# Windows parts it asks (services, IIS, features, local groups) are stand-ins.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$repo=Split-Path -Parent $PSScriptRoot
$version=[string]((Get-Content -LiteralPath (Join-Path $repo 'package.json') -Raw|ConvertFrom-Json).version)
Add-Type -Path (Join-Path $repo 'services\GatewayOwner.LifecycleNative.cs')
function Read-Functions([string]$Script,[string[]]$Names){
    $tokens=$null;$errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $repo $Script),[ref]$tokens,[ref]$errors)
    foreach($name in $Names){
        $found=$ast.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true)
        if(-not $found){throw "Missing shipped function $name"}
        $found.Extent.Text.Replace('$PSScriptRoot','$packageScripts')
    }
}
foreach($text in @(Read-Functions 'scripts/HyperWatch.SetupPrerequisites.psm1' @('Get-HyperWatchSetupActionState'))+
    @(Read-Functions 'scripts/Manage-HyperWatchCollectorVault.ps1' @('Assert-HyperWatchVaultShape'))){. ([scriptblock]::Create($text))}

$services=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
$groupNames=@('HyperWatch Administrators','HyperWatch Operators','HyperWatch Readers')
$programData=[Environment]::GetFolderPath('CommonApplicationData')
$vaultPath=Join-Path $programData 'HyperWatch-CollectorVault'
$groupModule='Modules\Microsoft.PowerShell.LocalAccounts'
$world=$null;$base=Join-Path ([IO.Path]::GetTempPath()) ('hw-unfinished-uninstall-'+[guid]::NewGuid().ToString('N'))

function Import-Module{
    if($args -contains 'WebAdministration' -and -not $world.tools){throw 'The specified module WebAdministration was not loaded.'}
}
function Get-Module{param([switch]$ListAvailable,[string]$Name)if($Name -ceq 'WebAdministration' -and $world.tools){$Name}}
function Enter-HyperWatchLifecycle{param($ScriptPath,$Action,[switch]$IntentOnly)[pscustomobject]@{}|Add-Member -MemberType ScriptMethod -Name Dispose -Value {} -PassThru}
function Assert-HyperWatchStateObject{param($Path)}
function Assert-HyperWatchNoGatewayResidue{}
function Write-HyperWatchStateJson{param([string]$Path,$Value)[IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 8 -Compress),[Text.UTF8Encoding]::new($false))}
function Remove-HyperWatchGeneratedCertificates{param($Path)}
function Get-HyperWatchIisMsiSpec{param($FileName)@{productCode='{11111111-2222-3333-4444-555555555555}'}}
function Get-Registered{@([IO.File]::ReadAllLines($world.serviceFile)|Where-Object {$_})}
function Get-Service{[CmdletBinding()]param([string]$Name)if((Get-Registered) -contains $Name){[pscustomobject]@{Name=$Name;Status='Stopped'}}}
function Get-ScheduledTask{[CmdletBinding()]param($TaskName,$TaskPath)}
function Enter-HyperWatchOffline{
    param($InstallPath,$DataPath,$TaskNames)
    $registered=@(Get-Registered)
    if($registered.Count -and $registered.Count -ne 3){throw 'HyperWatch service runtime is only partially registered; offline lifecycle refuses mixed ownership.'}
    [pscustomobject]@{Mode=$(if($registered.Count){'services'}else{'tasks'});States=@($registered|ForEach-Object {[pscustomobject]@{Name=$_}});Closed=$false}
}
function Assert-HyperWatchOffline{param($Lease)}
function Exit-HyperWatchOffline{param($Lease,[switch]$KeepStopped)$Lease.Closed=$true}
function Assert-HyperWatchServiceLeaseIdentity{param($State,$InstallPath)$State}
function Resolve-Fixture([string]$Path){if($Path -like ($vaultPath+'*')){$world.vault+$Path.Substring($vaultPath.Length)}else{$Path}}
function Test-Path{
    [CmdletBinding()]param([Parameter(Position=0)][string]$Path,[string]$LiteralPath,[string]$PathType='Any')
    $given=if($LiteralPath){$LiteralPath}else{$Path}
    if($given -like 'HKLM:*'){return (Get-Registered) -contains (Split-Path -Leaf $given)}
    if($given -like 'IIS:\AppPools\*'){return [bool]$world.pool}
    Microsoft.PowerShell.Management\Test-Path -LiteralPath (Resolve-Fixture $given) -PathType $PathType
}
function Get-Item{[CmdletBinding()]param([string]$LiteralPath,[switch]$Force)Microsoft.PowerShell.Management\Get-Item -LiteralPath (Resolve-Fixture $LiteralPath) -Force}
function Get-ChildItem{
    [CmdletBinding()]param([Parameter(Position=0)][string]$Path,[string]$LiteralPath,[switch]$Force,[switch]$Recurse)
    Microsoft.PowerShell.Management\Get-ChildItem -LiteralPath (Resolve-Fixture $(if($LiteralPath){$LiteralPath}else{$Path})) -Force:$Force -Recurse:$Recurse
}
function Get-Website{[CmdletBinding()]param()if(-not $world.tools){throw 'IIS cmdlets are not available.'};if($world.site){$world.site}}
function Get-WebApplication{[CmdletBinding()]param($Site)if($world.app){[pscustomobject]@{Path='/app';PhysicalPath=(Join-Path $world.sitePath 'app');ApplicationPool='HyperWatch'}}}
function Remove-WebApplication{param($Site,$Name)$world.app=$false}
function Remove-Website{param($Name)$world.site=$null}
function Remove-WebAppPool{param($Name)$world.pool=$false}
function Get-WebConfiguration{[CmdletBinding()]param($PSPath,$Filter)}
function Get-LocalGroup{[CmdletBinding()]param([string]$Name)if($world.groups.ContainsKey($Name)){[pscustomobject]@{Name=$Name;SID=[pscustomobject]@{Value=$world.groups[$Name]}}}}
function Remove-LocalGroup{[CmdletBinding()]param([string]$Name)$world.groups.Remove($Name)}
function Get-WindowsFeature{[CmdletBinding()]param([string]$Name)$on=$world.features -contains $Name;[pscustomobject]@{Name=$Name;Installed=$on;InstallState=$(if($on){'Installed'}else{'Available'})}}
function Uninstall-WindowsFeature{
    [CmdletBinding()]param([string]$Name)
    if($world.featureFailure -ceq $Name){throw 'The server that you specified requires a restart.'}
    $world.features=@($world.features|Where-Object {$_ -cne $Name})
    # Removing the role also removes the management tools below it.
    if($Name -ceq 'Web-Server'){$world.tools=$false}
    [pscustomobject]@{Success=$true;RestartNeeded='No'}
}
function Start-Process{param($FilePath,$ArgumentList,[switch]$PassThru,[switch]$Wait)[pscustomobject]@{ExitCode=$world.msiExit}}
function Write-Warning{param($Message)$world.warnings.Add([string]$Message)}

function New-File([string]$Path,[string]$Text='fixture'){
    $null=[IO.Directory]::CreateDirectory((Split-Path -Parent $Path));[IO.File]::WriteAllText($Path,$Text)
}
function New-World{
    $root=Join-Path $base ([guid]::NewGuid().ToString('N'))
    $install=Join-Path $root 'HyperWatch';$site=Join-Path $root 'web';$data=Join-Path $root 'data';$setup=Join-Path $root 'setup';$package=Join-Path $root 'package'
    $script:packageScripts=Join-Path $package 'scripts'
    $script:world=@{root=$root;install=$install;sitePath=$site;data=$data;setup=$setup;state=(Join-Path $setup 'setup-state.json');vault=(Join-Path $root 'vault');
        serviceFile=(Join-Path $root 'services.txt');windowOpen=(Join-Path $root 'services-window-open');tools=$true;app=$true;pool=$true;msiExit=0;featureFailure='';
        site=[pscustomobject]@{Name='HyperWatch';PhysicalPath=$site;ApplicationPool='HyperWatch'};features=@('Web-Server','Web-WebSockets','Hyper-V-PowerShell');
        groups=@{};warnings=[Collections.Generic.List[string]]::new()}
    New-File (Join-Path $packageScripts 'HyperWatch.IisPrerequisiteDownloads.psm1')
    Copy-Item -LiteralPath (Join-Path $repo 'scripts\Uninstall-HyperWatch.ps1') -Destination $packageScripts
    # The real one needs the service SID while the services exist, and otherwise a removed application.
    New-File (Join-Path $packageScripts 'Manage-HyperWatchCollectorVault.ps1') @'
param($Mode,$VaultPath,$RetiredSetupStatePath='')
$root=Split-Path -Parent (Split-Path -Parent $PSScriptRoot);$count=@([IO.File]::ReadAllLines((Join-Path $root 'services.txt'))|Where-Object {$_}).Count
if($RetiredSetupStatePath){if($count -or [IO.Directory]::Exists((Join-Path $root 'HyperWatch'))){exit 1}}elseif($count -ne 3){exit 1}
[IO.Directory]::Delete((Join-Path $root 'vault'),$true)
'@
    foreach($file in 'scripts\Start-HyperWatchCore.ps1','scripts\Start-HyperWatchCollector.ps1','scripts\Start-HyperWatchHostHelper.ps1','runtime\service\HyperWatch.ServiceHost.exe',
        'runtime\node\node.exe','src\bootstrap.mjs','iis\public\index.html','iis\bin\HyperWatch.WindowsAuthBridge.dll'){New-File (Join-Path $install $file)}
    New-File (Join-Path $install 'package.json') ('{"name":"hyperwatch","version":"'+$version+'"}')
    # Deletes the last registered service first, as the real one does. While a
    # window holds it, Windows only marks it and the helper gives up.
    New-File (Join-Path $install 'scripts\Manage-HyperWatchServices.ps1') @'
param($Mode,$InstallPath,$StartupType)
$root=Split-Path -Parent $InstallPath;$file=Join-Path $root 'services.txt'
$names=@([IO.File]::ReadAllLines($file)|Where-Object {$_})
if($Mode -ne 'Remove' -or $StartupType -ne 'Disabled' -or [IO.File]::Exists((Join-Path $root 'services-window-open'))){exit 1}
[IO.File]::WriteAllText($file,'')
[pscustomobject]@{ok=$true;mode=$Mode;removed=$names}|ConvertTo-Json -Compress
'@
    [IO.File]::WriteAllLines($world.serviceFile,$services)
    $config=Join-Path $install 'config\iis-hyperwatch.web.config.example'
    $null=[IO.Directory]::CreateDirectory((Split-Path -Parent $config))
    Copy-Item -LiteralPath (Join-Path $repo 'config\iis-hyperwatch.web.config.example') -Destination $config
    New-File (Join-Path $site 'index.html');New-File (Join-Path $site 'app\bin\HyperWatch.WindowsAuthBridge.dll')
    Copy-Item -LiteralPath $config -Destination (Join-Path $site 'app\web.config')
    New-File (Join-Path $data 'hyperwatch.db');New-File (Join-Path $world.vault 'vault.key');New-File (Join-Path $world.vault 'secrets\one.json')
    $groups=@();$sid=1001
    foreach($role in 'Admin','Operator','Reader'){$name=$groupNames[$groups.Count];$world.groups[$name]="S-1-5-21-1-2-3-$sid";$groups+=@{role=$role;name=$name;sid="S-1-5-21-1-2-3-$sid"};$sid++}
    $record=Join-Path $setup 'access-groups.json'
    New-File $record (@{formatVersion=1;groups=$groups}|ConvertTo-Json -Depth 5)
    New-File $world.state (@{formatVersion=2;installPath=$install;dataPath=$data;monitoringProfile='Standalone';packageVersion=$version;pendingAction='';pendingRunId='';
        prerequisites=@{addedFeatures=@('Web-Server','Web-WebSockets','Hyper-V-PowerShell');addedPackages=@(@{name='iis-arr.msi';productCode='{11111111-2222-3333-4444-555555555555}'});rebootRequired=$false}
        iis=@{siteName='HyperWatch';appPoolName='HyperWatch';siteCreated=$true;appPoolCreated=$true;sitePathCreated=$true;sniReservationCreated=$false;sitePath=$site;
            hostName='hw.example';certificateThumbprint=('A'*40);proxyEnabledBySetup=$false;allowedServerVariablesAdded=@()}
        accessGroups=@{statePath=$record;groups=$groups};collectorVault=@{vaultPath=$vaultPath}}|ConvertTo-Json -Depth 8)
}
function Invoke-Uninstall([switch]$RemoveData,[switch]$RemoveOwnedPrerequisites){
    & (Join-Path $packageScripts 'Uninstall-HyperWatch.ps1') -InstallPath $world.install -DataPath $world.data -SetupStateRoot $world.setup `
        -RemoveData:$RemoveData -RemoveOwnedPrerequisites:$RemoveOwnedPrerequisites 6>$null
}
function Assert-Stops([string]$Label,[string]$Reason,[scriptblock]$Run){
    $message='';try{& $Run}catch{$message=$_.Exception.Message}
    if(-not $message){throw "$Label did not stop"}
    if($message -notlike "*$Reason*"){throw "$Label stopped for another reason: $message"}
    if($message -notlike 'Uninstall stopped, and HyperWatch is only partly removed.*choose Uninstall again to finish.*'){throw "$Label did not say how to go on: $message"}
    $offer=Get-HyperWatchSetupActionState -SetupStateRoot $world.setup -InstallPath $world.install -ExpectedVersion $version
    if($offer.state -cne 'unfinished-uninstall' -or ($offer.validActions -join ',') -cne 'Uninstall' -or $offer.installPath -ine $world.install -or $offer.dataPath -ine $world.data){
        throw "$Label left Setup without a way to finish: $($offer|ConvertTo-Json -Compress)"
    }
}
function Assert-Gone([string]$Label,[switch]$DataKept,[switch]$PrerequisitesKept){
    if(@(Get-Registered).Count -or $world.site -or $world.app -or $world.pool -or $world.groups.Count){throw "$Label left a service, IIS object or group behind"}
    foreach($path in $world.install,$world.sitePath,$world.state,(Join-Path $world.setup 'access-groups.json')){if(Test-Path -LiteralPath $path){throw "$Label left $path behind"}}
    foreach($path in $world.data,$world.vault){if((Test-Path -LiteralPath $path) -ne [bool]$DataKept){throw "$Label treated the data wrongly: $path"}}
    if(-not $PrerequisitesKept -and $world.features.Count){throw "$Label left prerequisites behind: $($world.features -join ', ')"}
    $offer=Get-HyperWatchSetupActionState -SetupStateRoot $world.setup -InstallPath $world.install -ExpectedVersion $version
    if(($offer.validActions -join ',') -cne 'Install'){throw "$Label does not lead to a clean start"}
}
$cases=0
$startFolder=[IO.Directory]::GetCurrentDirectory()
try{
    New-World
    Invoke-Uninstall -RemoveData -RemoveOwnedPrerequisites
    Assert-Gone 'An undisturbed Uninstall';$cases++

    # A window whose current folder is the application folder, or one below it.
    foreach($folder in '.','scripts'){
        New-World
        [IO.Directory]::SetCurrentDirectory([IO.Path]::GetFullPath((Join-Path $world.install $folder)))
        try{Assert-Stops "A window in $folder" 'Close every window and program that uses it' {Invoke-Uninstall}}finally{[IO.Directory]::SetCurrentDirectory($startFolder)}
        if(@(Get-Registered).Count -or $world.site){throw 'The services and the site were expected to be gone at this point'}
        if($folder -ceq 'scripts' -and (Test-Path -LiteralPath (Join-Path $world.install 'runtime\node\node.exe'))){throw 'The fixture did not leave a half removed application'}
        Invoke-Uninstall
        Assert-Gone "Uninstall after a window in $folder" -DataKept -PrerequisitesKept;$cases++
    }

    # The person decides only the second time that the data is to go as well.
    New-World
    [IO.Directory]::SetCurrentDirectory((Join-Path $world.install 'scripts'))
    try{Assert-Stops 'A window in scripts' 'could not be removed' {Invoke-Uninstall}}finally{[IO.Directory]::SetCurrentDirectory($startFolder)}
    if(-not(Test-Path -LiteralPath $world.vault)){throw 'The first Uninstall was to keep the data'}
    Invoke-Uninstall -RemoveData -RemoveOwnedPrerequisites
    Assert-Gone 'Uninstall that removes the data the second time';$cases++

    # A program still reads a file in the data folder.
    New-World
    $log=Join-Path $world.data 'logs\core.log';New-File $log
    $open=[IO.File]::Open($log,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
    try{Assert-Stops 'An open file in the data folder' 'core.log' {Invoke-Uninstall -RemoveData}}finally{$open.Dispose()}
    Invoke-Uninstall -RemoveData
    Assert-Gone 'Uninstall after the file was closed' -PrerequisitesKept;$cases++

    # Windows deletes a service only when the last window that uses it is closed.
    New-World
    [IO.File]::WriteAllText($world.windowOpen,'')
    Assert-Stops 'An open Services window' 'Close the Services window' {Invoke-Uninstall -RemoveData}
    [IO.File]::Delete($world.windowOpen);[IO.File]::WriteAllLines($world.serviceFile,[string[]]$services[0..1])
    $offer=Get-HyperWatchSetupActionState -SetupStateRoot $world.setup -InstallPath $world.install -ExpectedVersion $version
    if(($offer.validActions -join ',') -cne 'Uninstall'){throw 'Two remaining services left Setup without a way to finish'}
    # The application is deleted after the services. A part of it missing now is not Uninstall's work.
    [IO.File]::Move((Join-Path $world.install 'runtime\node\node.exe'),(Join-Path $world.root 'node.exe'))
    Assert-Stops 'A damaged application beside remaining services' 'missing required HyperWatch-owned file runtime\node\node.exe' {Invoke-Uninstall -RemoveData}
    [IO.File]::Move((Join-Path $world.root 'node.exe'),(Join-Path $world.install 'runtime\node\node.exe'))
    Invoke-Uninstall -RemoveData
    Assert-Gone 'Uninstall after an open Services window' -PrerequisitesKept;$cases++

    # Something else stored a file in the site folder that Setup created.
    New-World
    New-File (Join-Path $world.sitePath '.well-known\acme-challenge\token')
    Assert-Stops 'A file of another program' ('Move or delete what is left in '+$world.sitePath+': .well-known.') {Invoke-Uninstall}
    if(-not $world.site -or -not(Test-Path -LiteralPath (Join-Path $world.sitePath '.well-known\acme-challenge\token'))){throw 'Uninstall removed a file or a site that is still in use'}
    Assert-Stops 'The same file the second time' '.well-known' {Invoke-Uninstall}
    [IO.Directory]::Delete((Join-Path $world.sitePath '.well-known'),$true)
    Invoke-Uninstall
    Assert-Gone 'Uninstall after the file was moved' -DataKept -PrerequisitesKept;$cases++

    # Another installer runs, then a restart is due after IIS itself was removed.
    New-World
    $world.msiExit=1618
    Assert-Stops 'A busy Windows Installer' 'exit=1618' {Invoke-Uninstall -RemoveData -RemoveOwnedPrerequisites}
    $world.msiExit=0;$world.featureFailure='Hyper-V-PowerShell'
    Assert-Stops 'A pending restart' 'requires a restart' {Invoke-Uninstall -RemoveData -RemoveOwnedPrerequisites}
    if($world.tools -or $world.features -contains 'Web-Server'){throw 'The fixture did not remove IIS'}
    $world.featureFailure='';$world.msiExit=1605
    Invoke-Uninstall -RemoveData -RemoveOwnedPrerequisites
    Assert-Gone 'Uninstall after the restart';$cases++

    # Without the management tools nobody can tell whether another site needs IIS.
    New-World
    $world.featureFailure='Hyper-V-PowerShell'
    Assert-Stops 'A pending restart' 'requires a restart' {Invoke-Uninstall -RemoveOwnedPrerequisites}
    $world.featureFailure='';$world.features=@('Web-Server','Web-WebSockets','Hyper-V-PowerShell')
    Invoke-Uninstall -RemoveOwnedPrerequisites
    if(($world.features -join ',') -cne 'Web-Server,Web-WebSockets' -or -not @($world.warnings|Where-Object {$_ -like '*other IIS websites remain*'}).Count){throw 'IIS features were removed without knowing the websites'}
    Assert-Gone 'Uninstall that keeps IIS' -DataKept -PrerequisitesKept;$cases++

    # Cut off between the last two files.
    New-World
    [IO.Directory]::SetCurrentDirectory((Join-Path $world.install 'scripts'))
    try{Assert-Stops 'A window in scripts' 'could not be removed' {Invoke-Uninstall}}finally{[IO.Directory]::SetCurrentDirectory($startFolder)}
    [IO.File]::Delete((Join-Path $world.setup 'access-groups.json'))
    Assert-Stops 'A missing group record while a group exists' 'access-group ownership ledger is missing' {Invoke-Uninstall}
    $world.groups=@{}
    Invoke-Uninstall
    Assert-Gone 'Uninstall without the group record' -DataKept -PrerequisitesKept;$cases++

    # Without the record of a stopped Uninstall, nothing changes.
    New-World
    [IO.File]::Delete((Join-Path $world.install 'runtime\node\node.exe'))
    $message='';try{Invoke-Uninstall}catch{$message=$_.Exception.Message}
    if($message -notlike 'InstallPath is missing required HyperWatch-owned file runtime\node\node.exe;*'){throw "An incomplete application was accepted: $message"}
    New-File (Join-Path $world.install 'runtime\node\node.exe');[IO.File]::WriteAllLines($world.serviceFile,[string[]]$services[0..1])
    $message='';try{Invoke-Uninstall}catch{$message=$_.Exception.Message}
    if($message -notlike 'HyperWatch Windows service runtime is only partially registered; refusing uninstall.*'){throw "Two of three services were accepted: $message"}
    if((Get-Content -LiteralPath $world.state -Raw) -match '"uninstall"' -or -not $world.site){throw 'A refused Uninstall changed something'};$cases++

    # The vault removal can be cut off too. Only its own two entries may be missing.
    New-World
    $VaultPath=$world.vault;$SecretsPath=Join-Path $VaultPath 'secrets';$KeyPath=Join-Path $VaultPath 'vault.key'
    function Assert-HyperWatchSafePath{param($Path)}
    [IO.File]::WriteAllBytes($KeyPath,(New-Object byte[] 32))
    Assert-HyperWatchVaultShape;Assert-HyperWatchVaultShape -Removal
    [IO.Directory]::Delete($SecretsPath,$true);Assert-HyperWatchVaultShape -Removal
    $rejected=$false;try{Assert-HyperWatchVaultShape}catch{$rejected=$true};if(-not $rejected){throw 'A vault without secrets passed as complete'}
    [IO.File]::Delete($KeyPath);Assert-HyperWatchVaultShape -Removal
    New-File (Join-Path $VaultPath 'notes.txt')
    $rejected=$false;try{Assert-HyperWatchVaultShape -Removal}catch{$rejected=$true};if(-not $rejected){throw 'A foreign file in the vault was accepted'};$cases++
    [pscustomobject]@{verdict='PASS';cases=$cases}|ConvertTo-Json -Compress
}finally{
    [IO.Directory]::SetCurrentDirectory($startFolder)
    if([IO.Directory]::Exists($base)){[IO.Directory]::Delete($base,$true)}
}
