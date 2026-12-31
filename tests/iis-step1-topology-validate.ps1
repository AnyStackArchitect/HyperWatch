# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
if(Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue){
    Import-Module ServerManager -ErrorAction Stop
    $required=@('Web-Static-Content','Web-Default-Doc')
    $missing=@(Get-WindowsFeature -Name $required | Where-Object {-not $_.Installed} | Select-Object -ExpandProperty Name)
    if($missing.Count){
        $result=Install-WindowsFeature -Name $missing -ErrorAction Stop
        if(-not $result.Success){throw ('Unable to install IIS topology test prerequisites: '+($missing -join ', '))}
        if($result.RestartNeeded -eq 'Yes'){throw 'IIS topology test prerequisites require a restart before validation can continue.'}
    }
}elseif(Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue){
    foreach($name in @('IIS-StaticContent','IIS-DefaultDocument')){
        $feature=Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction Stop
        if($feature.State -ne 'Enabled'){Enable-WindowsOptionalFeature -Online -FeatureName $name -All -NoRestart -ErrorAction Stop | Out-Null}
    }
}else{
    throw 'No supported Windows feature-management surface is available for IIS topology validation.'
}
Import-Module WebAdministration -ErrorAction Stop
foreach($moduleName in @('StaticFileModule','DefaultDocumentModule')){
    if(-not(Get-WebGlobalModule -Name $moduleName -ErrorAction SilentlyContinue)){throw "IIS topology test prerequisite module is unavailable after feature enablement: $moduleName"}
}

$repoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$expectedVersion=[string]((Get-Content -LiteralPath (Join-Path $repoRoot 'package.json') -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop).version)
if([string]::IsNullOrWhiteSpace($expectedVersion)){throw 'Unable to resolve exact candidate version for IIS topology validation.'}
Import-Module (Join-Path $repoRoot 'scripts\HyperWatch.ProtectedState.psm1') -ErrorAction Stop
$packageTemp=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) ('HyperWatchStep1TopologyPackage.'+[guid]::NewGuid().ToString('N'))
Initialize-HyperWatchStateDirectory $packageTemp
$sourceCommit=(& git -c "safe.directory=$repoRoot" -C $repoRoot rev-parse HEAD).Trim().ToLowerInvariant()
if($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$'){throw 'Unable to resolve exact candidate SHA for IIS topology validation.'}
$buildRaw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'scripts\Build-HyperWatchPackage.ps1') -SourcePath $repoRoot -OutputDirectory (Join-Path $packageTemp 'artifacts') -SourceCommit $sourceCommit
if($LASTEXITCODE -ne 0){throw 'Unable to build exact candidate package for IIS topology validation.'}
$build=$buildRaw|Select-Object -Last 1|ConvertFrom-Json
$packageRoot=Join-Path $packageTemp 'package'
New-Item -ItemType Directory -Path $packageRoot -Force | Out-Null
Expand-Archive -Path ([string]$build.zipPath) -DestinationPath $packageRoot -Force
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $packageRoot 'scripts\Test-HyperWatchPackage.ps1') -PackagePath $packageRoot -ExpectedVersion $expectedVersion -ExpectedSourceCommit $sourceCommit | Out-Host
if($LASTEXITCODE -ne 0){throw 'Exact candidate package failed validation before IIS topology execution.'}
$publishScript=Join-Path $packageRoot 'scripts\Install-HyperWatchIisPublishing.ps1'

$listener=New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback,0)
$listener.Start()
$port=([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$listener.Stop()

$token=[guid]::NewGuid().ToString('N')
$siteName="HyperWatch-Step1-$token"
$poolName="HyperWatch-Step1-$token"
$sitePath=Join-Path $packageTemp $siteName
$statePath=Join-Path $packageTemp ("HyperWatch-Step1-State-$token")
$secret='step1-iis-proxy-secret-0123456789abcdef'
$previousProxySecret=$env:HYPERWATCH_PROXY_SECRET
$previousMissingIisModule=$env:HYPERWATCH_TEST_MISSING_IIS_MODULE
$env:HYPERWATCH_PROXY_SECRET=$secret
$oldConfig='<configuration><!-- legacy-101-protected-root --></configuration>'
$rewriteFilter='system.webServer/rewrite/allowedServerVariables'
$addedRewriteVariables=@()
Initialize-HyperWatchStateDirectory $sitePath
Set-Content (Join-Path $sitePath 'web.config') -Value $oldConfig -Encoding UTF8
try {
    foreach($name in @('HTTP_X_HYPERWATCH_USER','HTTP_X_HYPERWATCH_USER_SID','HTTP_X_HYPERWATCH_ROLE','HTTP_X_HYPERWATCH_PROXY_SECRET','HTTP_X_HYPERWATCH_PROXY_REQUEST')) {
        $section=Get-WebConfiguration -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $rewriteFilter
        $existing=@($section.Collection | ForEach-Object { [string]$_.name })
        if ($existing -notcontains $name) {
            Add-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $rewriteFilter -Name '.' -Value @{name=$name}
            $addedRewriteVariables += $name
        }
    }

    New-WebAppPool -Name $poolName | Out-Null
    Set-ItemProperty "IIS:\AppPools\$poolName" -Name managedRuntimeVersion -Value 'v4.0'
    Set-ItemProperty "IIS:\AppPools\$poolName" -Name managedPipelineMode -Value 'Integrated'
    New-Website -Name $siteName -PhysicalPath $sitePath -ApplicationPool $poolName -IPAddress '127.0.0.1' -Port $port -Force | Out-Null

    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name userName -Value 'IUSR'
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -Value $false
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled -Value $true
    $beforeBinding=@(Get-WebBinding -Name $siteName | ForEach-Object { "$($_.protocol)|$($_.bindingInformation)" }) -join ';'

    # Required IIS static-serving role services must fail preflight before any
    # HyperWatch publication state or authentication topology is mutated.
    $missingModuleState=Join-Path $packageTemp ("HyperWatch-Step1-MissingStatic-$token")
    $env:HYPERWATCH_TEST_MISSING_IIS_MODULE='StaticFileModule'
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $publishScript `
        -SitePath $sitePath `
        -IisAppPoolIdentity "IIS AppPool\$poolName" `
        -StatePath $missingModuleState `
        -TestMode
    $missingModuleExit=$LASTEXITCODE
    Remove-Item Env:\HYPERWATCH_TEST_MISSING_IIS_MODULE -ErrorAction SilentlyContinue
    if ($missingModuleExit -eq 0) { throw 'IIS publication unexpectedly accepted a host without Static Content.' }
    if (Test-Path $missingModuleState) { throw 'Missing-static-content preflight created rollback state before rejecting the host.' }
    $preflightAnon=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled).Value
    $preflightWindows=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled).Value
    if ($preflightAnon -or -not $preflightWindows) { throw 'Missing-static-content preflight changed root authentication state.' }

    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $publishScript `
        -SitePath $sitePath `
        -IisAppPoolIdentity "IIS AppPool\$poolName" `
        -StatePath $statePath `
        -TestMode
    if ($LASTEXITCODE -ne 0) { throw 'Step 1 IIS topology migration failed.' }

    $rootAnon=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled).Value
    $rootWindows=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled).Value
    $rootAnonUser=[string](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name userName).Value
    $appAnon=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location "$siteName/app" -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled).Value
    $appWindows=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location "$siteName/app" -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled).Value
    if (-not $rootAnon -or $rootWindows) { throw 'Public IIS root is not anonymous-only after migration.' }
    if (-not [string]::IsNullOrEmpty($rootAnonUser)) { throw "Public IIS root did not switch anonymous access to the application pool identity. userName='$rootAnonUser'" }
    if ($appAnon -or -not $appWindows) { throw 'Protected /app application is not Windows-authenticated after migration.' }
    if (-not (Get-WebApplication -Site $siteName -Name 'app')) { throw 'Protected /app IIS application was not created.' }

    Add-Type -AssemblyName System.Net.Http
    $handler=[System.Net.Http.HttpClientHandler]::new()
    $handler.UseProxy=$false
    $handler.AllowAutoRedirect=$false
    $client=[System.Net.Http.HttpClient]::new($handler)
    $client.Timeout=[TimeSpan]::FromSeconds(15)
    try {
        $root=$client.GetAsync("http://127.0.0.1:$port/").GetAwaiter().GetResult()
        $rootBody=$root.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        if ([int]$root.StatusCode -ne 200 -or $rootBody -notmatch '<h1 id="sign-in-title">Sign in</h1>') {
            throw "Public root did not serve the branded splash anonymously. Status=$([int]$root.StatusCode)"
        }
        if ($root.Headers.WwwAuthenticate.Count -ne 0) { throw 'Public root unexpectedly issued an authentication challenge.' }

        $asset=$client.GetAsync("http://127.0.0.1:$port/assets/hyperwatch-mark.svg").GetAwaiter().GetResult()
        if ([int]$asset.StatusCode -ne 200) { throw 'Approved anonymous brand asset was not served.' }

        $blocked=$client.GetAsync("http://127.0.0.1:$port/api/clusters").GetAwaiter().GetResult()
        if ([int]$blocked.StatusCode -ne 404) { throw "Anonymous root /api path was not blocked. Status=$([int]$blocked.StatusCode)" }

        $protected=$client.GetAsync("http://127.0.0.1:$port/app/").GetAwaiter().GetResult()
        if ([int]$protected.StatusCode -ne 401) { throw "Protected /app did not issue Windows Authentication challenge. Status=$([int]$protected.StatusCode)" }
        if ($protected.Headers.WwwAuthenticate.Count -eq 0) { throw 'Protected /app 401 did not include a Windows authentication challenge.' }
    } finally {
        $client.Dispose()
        $handler.Dispose()
    }

    $afterBinding=@(Get-WebBinding -Name $siteName | ForEach-Object { "$($_.protocol)|$($_.bindingInformation)" }) -join ';'
    if ($afterBinding -ne $beforeBinding) { throw 'IIS topology migration changed the site binding.' }
    if ([string](Get-Website -Name $siteName).ApplicationPool -ne $poolName) { throw 'IIS topology migration changed the site application pool.' }

    $rootConfig=Get-Content (Join-Path $sitePath 'web.config') -Raw
    if ($rootConfig -notmatch 'Deny all other anonymous HyperWatch paths' -or $rootConfig -match 'REPLACE_WITH_THE_HYPERWATCH_PROXY_SECRET') {
        throw 'Public root web.config is not the static allowlist configuration.'
    }
    $protectedConfig=Get-Content (Join-Path $sitePath 'app\web.config') -Raw
    if ($protectedConfig -notmatch 'HyperWatchWindowsAuthBridge' -or $protectedConfig -notmatch [regex]::Escape($secret)) {
        throw 'Protected child application did not receive the trusted bridge configuration.'
    }
    if (Test-Path (Join-Path $sitePath 'bin\HyperWatch.WindowsAuthBridge.dll')) {
        throw 'Legacy protected bridge remained in the anonymous public root.'
    }

    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $publishScript -Restore -StatePath $statePath
    if ($LASTEXITCODE -ne 0) { throw 'Step 1 IIS topology rollback failed.' }
    if (Get-WebApplication -Site $siteName -Name 'app' -ErrorAction SilentlyContinue) { throw 'Rollback left the new /app application behind.' }
    if (Test-Path (Join-Path $sitePath 'app') -PathType Container) { throw 'Rollback left the migration-created physical app directory behind.' }
    if (Test-Path (Join-Path $sitePath 'assets') -PathType Container) { throw 'Rollback left the migration-created public assets directory behind.' }
    if (Test-Path (Join-Path $sitePath 'signin.js') -PathType Leaf) { throw 'Rollback left the migration-created sign-in helper behind.' }
    if (-not (Select-String -Path (Join-Path $sitePath 'web.config') -Pattern 'legacy-101-protected-root' -Quiet)) {
        throw 'Rollback did not restore the legacy 1.0.1 root web.config.'
    }
    $restoredAnon=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled).Value
    $restoredWindows=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled).Value
    $restoredAnonUser=[string](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name userName).Value
    if ($restoredAnon -or -not $restoredWindows) { throw 'Rollback did not restore the legacy root Windows Authentication posture.' }
    if ($restoredAnonUser -ne 'IUSR') { throw "Rollback did not restore the legacy anonymous identity. userName='$restoredAnonUser'" }

    # Existing child applications are external IIS state. Refuse to adopt one
    # unless it already carries the HyperWatch protected-app marker.
    $unmanagedAppPath=Join-Path $sitePath 'app'
    Initialize-HyperWatchStateDirectory $unmanagedAppPath
    New-WebApplication -Site $siteName -Name 'app' -PhysicalPath $unmanagedAppPath -ApplicationPool $poolName | Out-Null
    $unmanagedState=Join-Path $packageTemp ("HyperWatch-Step1-Unmanaged-$token")
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $publishScript `
        -SitePath $sitePath `
        -IisAppPoolIdentity "IIS AppPool\$poolName" `
        -StatePath $unmanagedState `
        -TestMode
    $unmanagedExit=$LASTEXITCODE
    if ($unmanagedExit -eq 0) { throw 'Step 1 IIS migration silently adopted an unmanaged existing /app application.' }
    if (Test-Path $unmanagedState -PathType Container) { throw 'Rejected unmanaged IIS topology created rollback state despite failing preflight.' }
    $afterRejectAnon=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled).Value
    $afterRejectWindows=[bool](Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled).Value
    if ($afterRejectAnon -or -not $afterRejectWindows) { throw 'Rejected unmanaged IIS topology changed root authentication state.' }
    Remove-WebApplication -Site $siteName -Name 'app'
    Remove-Item $unmanagedAppPath -Recurse -Force -ErrorAction SilentlyContinue

    # Production-mode HTTPS regression: IIS can expose certificateHash as a
    # hex string rather than byte[]. The publishing helper must normalize either
    # representation without losing binding/certificate identity.
    $httpsSiteName="HyperWatch-Step1-Https-$token"
    $httpsPoolName="HyperWatch-Step1-Https-$token"
    $httpsSitePath=Join-Path $packageTemp $httpsSiteName
    $httpsStatePath=Join-Path $packageTemp ("HyperWatch-Step1-Https-State-$token")
    $httpsCert=$null
    $httpsRoleGroups=@()
    $httpsPortListener=New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback,0)
    $httpsPortListener.Start()
    $httpsPort=([System.Net.IPEndPoint]$httpsPortListener.LocalEndpoint).Port
    $httpsPortListener.Stop()
    Initialize-HyperWatchStateDirectory $httpsSitePath
    Set-Content (Join-Path $httpsSitePath 'web.config') -Value $oldConfig -Encoding UTF8
    try {
        foreach($role in @('Admin','Operator','Reader')){
            $groupName='HWStep12-'+$role+'-'+$token.Substring(0,12)
            $group=New-LocalGroup -Name $groupName -Description 'HyperWatch IIS test role' -ErrorAction Stop
            $httpsRoleGroups+=@{Name=$groupName;Sid=[string]$group.SID.Value}
        }
        New-WebAppPool -Name $httpsPoolName | Out-Null
        Set-ItemProperty "IIS:\AppPools\$httpsPoolName" -Name managedRuntimeVersion -Value 'v4.0'
        Set-ItemProperty "IIS:\AppPools\$httpsPoolName" -Name managedPipelineMode -Value 'Integrated'
        New-Website -Name $httpsSiteName -PhysicalPath $httpsSitePath -ApplicationPool $httpsPoolName -IPAddress '127.0.0.1' -Port $httpsPort -Force | Out-Null
        Remove-WebBinding -Name $httpsSiteName -Protocol http -Port $httpsPort -IPAddress '127.0.0.1'
        New-WebBinding -Name $httpsSiteName -Protocol https -IPAddress '127.0.0.1' -Port $httpsPort -SslFlags 0
        $httpsCert=New-SelfSignedCertificate -DnsName 'localhost' -CertStoreLocation 'Cert:\LocalMachine\My' -NotAfter (Get-Date).AddHours(2) -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256
        $httpsBinding=Get-WebBinding -Name $httpsSiteName -Protocol https -Port $httpsPort
        if (-not $httpsBinding) { throw 'Production HTTPS regression binding was not created.' }
        $httpsBinding.AddSslCertificate($httpsCert.Thumbprint,'My')
        $boundBefore=Get-WebBinding -Name $httpsSiteName -Protocol https -Port $httpsPort
        if (-not $boundBefore.certificateHash) { throw 'Production HTTPS regression certificate was not attached.' }

        Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $httpsSiteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -Value $false
        Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $httpsSiteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled -Value $true

        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $publishScript `
            -SitePath $httpsSitePath `
            -IisAppPoolIdentity "IIS AppPool\$httpsPoolName" `
            -AdminGroupSid $httpsRoleGroups[0].Sid `
            -OperatorGroupSid $httpsRoleGroups[1].Sid `
            -ReaderGroupSid $httpsRoleGroups[2].Sid `
            -StatePath $httpsStatePath
        if ($LASTEXITCODE -ne 0) { throw 'Production HTTPS/certificate hash migration regression failed.' }

        $boundAfter=Get-WebBinding -Name $httpsSiteName -Protocol https -Port $httpsPort
        if (-not $boundAfter.certificateHash) { throw 'Production HTTPS migration lost the certificate binding.' }
        if ([string]$boundAfter.certificateHash -ne [string]$boundBefore.certificateHash) {
            throw 'Production HTTPS migration changed the bound certificate hash.'
        }

        & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $publishScript -Restore -StatePath $httpsStatePath
        if ($LASTEXITCODE -ne 0) { throw 'Production HTTPS regression rollback failed.' }
    }
    finally {
        if (Test-Path "IIS:\Sites\$httpsSiteName") { Remove-Website -Name $httpsSiteName -ErrorAction SilentlyContinue }
        if (Test-Path "IIS:\AppPools\$httpsPoolName") { Remove-WebAppPool -Name $httpsPoolName -ErrorAction SilentlyContinue }
        foreach($group in $httpsRoleGroups){Remove-LocalGroup -Name $group.Name -ErrorAction SilentlyContinue}
        if ($httpsCert) { Remove-Item "Cert:\LocalMachine\My\$($httpsCert.Thumbprint)" -Force -ErrorAction SilentlyContinue }
        Remove-Item $httpsSitePath -Recurse -Force -ErrorAction SilentlyContinue
        Remove-Item $httpsStatePath -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-Host 'Step 1 IIS public/protected topology migration and rollback validation passed.'
}
finally {
    if (Test-Path "IIS:\Sites\$siteName") { Remove-Website -Name $siteName -ErrorAction SilentlyContinue }
    if (Test-Path "IIS:\AppPools\$poolName") { Remove-WebAppPool -Name $poolName -ErrorAction SilentlyContinue }
    Remove-Item $sitePath -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $statePath -Recurse -Force -ErrorAction SilentlyContinue
    foreach($name in $addedRewriteVariables) {
        Remove-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter $rewriteFilter -Name '.' -AtElement @{name=$name} -ErrorAction SilentlyContinue
    }
    if ($null -eq $previousProxySecret) { Remove-Item Env:\HYPERWATCH_PROXY_SECRET -ErrorAction SilentlyContinue }
    else { $env:HYPERWATCH_PROXY_SECRET=$previousProxySecret }
    if ($null -eq $previousMissingIisModule) { Remove-Item Env:\HYPERWATCH_TEST_MISSING_IIS_MODULE -ErrorAction SilentlyContinue }
    else { $env:HYPERWATCH_TEST_MISSING_IIS_MODULE=$previousMissingIisModule }
    Remove-Item $packageTemp -Recurse -Force -ErrorAction SilentlyContinue
}

# Expected negative-path child processes can leave LASTEXITCODE non-zero after all assertions pass.
exit 0
