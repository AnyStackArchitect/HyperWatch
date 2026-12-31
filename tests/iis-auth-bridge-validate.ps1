# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference = 'Stop'
function ConvertTo-HyperWatchAssertionField([string]$Value) {
    return [Text.Encoding]::UTF8.GetByteCount($Value).ToString([Globalization.CultureInfo]::InvariantCulture) + ':' + $Value
}
function Get-HyperWatchAssertionSignature([string]$Secret,[string]$Timestamp,[string]$Nonce,[string]$Username,[string]$UserSid,[string]$Role) {
    $payload='HW1'+(ConvertTo-HyperWatchAssertionField $Timestamp)+(ConvertTo-HyperWatchAssertionField $Nonce)+
        (ConvertTo-HyperWatchAssertionField $Username)+(ConvertTo-HyperWatchAssertionField $UserSid)+(ConvertTo-HyperWatchAssertionField $Role)
    $hmac=[Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($Secret))
    try{return -join @($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($payload))|ForEach-Object{$_.ToString('x2',[Globalization.CultureInfo]::InvariantCulture)})}
    finally{$hmac.Dispose()}
}

$serverRequired = @('Web-Server','Web-Static-Content','Web-Windows-Auth','Web-Asp-Net45','Web-Mgmt-Tools')
$clientRequired = @('IIS-WebServerRole','IIS-StaticContent','IIS-WindowsAuthentication','IIS-ASPNET45','IIS-ManagementScriptingTools')
$featureMode = $null

if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) {
    Import-Module ServerManager
    $featureMode = 'Server'
    $missing = @(Get-WindowsFeature $serverRequired | Where-Object { -not $_.Installed } | Select-Object -ExpandProperty Name)
    if ($missing.Count -gt 0) {
        $result = Install-WindowsFeature -Name $missing -IncludeManagementTools
        if (-not $result.Success) {
            throw "Unable to install IIS validation features: $($missing -join ', ')"
        }
    }
}
elseif (Get-Command Get-WindowsOptionalFeature -ErrorAction SilentlyContinue) {
    $featureMode = 'Client'
    $missing = @(
        foreach ($feature in $clientRequired) {
            $state = Get-WindowsOptionalFeature -Online -FeatureName $feature
            if ($state.State -ne 'Enabled') {
                $feature
            }
        }
    )
    if ($missing.Count -gt 0) {
        Enable-WindowsOptionalFeature -Online -FeatureName $missing -All -NoRestart | Out-Null
        $stillMissing = @(
            foreach ($feature in $missing) {
                $state = Get-WindowsOptionalFeature -Online -FeatureName $feature
                if ($state.State -ne 'Enabled') {
                    $feature
                }
            }
        )
        if ($stillMissing.Count -gt 0) {
            throw "Unable to enable IIS validation features: $($stillMissing -join ', ')"
        }
    }
}
else {
    throw 'Neither Windows Server feature management nor Windows optional feature management is available'
}

Import-Module WebAdministration

$repoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Import-Module (Join-Path $repoRoot 'scripts\HyperWatch.ProtectedState.psm1') -ErrorAction Stop
$packageTemp=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) ('HyperWatchIisBridgePackage.'+[guid]::NewGuid().ToString('N'))
Initialize-HyperWatchStateDirectory $packageTemp
$sourceCommit=(& git -c "safe.directory=$repoRoot" -C $repoRoot rev-parse HEAD).Trim().ToLowerInvariant()
if($LASTEXITCODE -ne 0 -or $sourceCommit -notmatch '^[0-9a-f]{40}$'){throw 'Unable to resolve exact candidate SHA for IIS bridge package validation.'}
$buildRaw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $repoRoot 'scripts\Build-HyperWatchPackage.ps1') -SourcePath $repoRoot -OutputDirectory (Join-Path $packageTemp 'artifacts') -SourceCommit $sourceCommit
if($LASTEXITCODE -ne 0){throw 'Unable to build exact candidate package for IIS bridge validation.'}
$build=$buildRaw|Select-Object -Last 1|ConvertFrom-Json
$packageRoot=Join-Path $packageTemp 'package'
New-Item -ItemType Directory -Path $packageRoot -Force | Out-Null
Expand-Archive -Path ([string]$build.zipPath) -DestinationPath $packageRoot -Force
& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $packageRoot 'scripts\Test-HyperWatchPackage.ps1') -PackagePath $packageRoot -ExpectedVersion '1.3.9' -ExpectedSourceCommit $sourceCommit | Out-Host
if($LASTEXITCODE -ne 0){throw 'Exact candidate package failed validation before IIS bridge execution.'}


$listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
$listener.Start()
$port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
$listener.Stop()

$token = [guid]::NewGuid().ToString('N')
$siteName = "HyperWatch-CI-$token"
$poolName = "HyperWatch-CI-$token"
$sitePath = Join-Path $packageTemp 'site'
$binPath = Join-Path $sitePath 'bin'
$secret = 'f05daf2f8a414698acdc16823fd66ea8'
$adminRoleSid = 'S-1-5-32-544'
$operatorRoleSid = 'S-1-5-32-545'
$readerRoleSid = 'S-1-5-32-546'
$expectedUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

Initialize-HyperWatchStateDirectory $sitePath
Initialize-HyperWatchStateDirectory $binPath

try {
    & (Join-Path $packageRoot 'scripts\Install-HyperWatchIisAuthBridge.ps1') -SitePath $sitePath
    $assembly = Join-Path $binPath 'HyperWatch.WindowsAuthBridge.dll'
    if (-not (Test-Path $assembly -PathType Leaf)) {
        throw 'IIS bridge bootstrap helper did not produce the expected assembly'
    }

    $echoSource = Join-Path $sitePath 'HyperWatch.TestEcho.cs'
    @"
using System;
using System.Web;

namespace HyperWatch.Test
{
    public sealed class EchoModule : IHttpModule
    {
        public void Init(HttpApplication application)
        {
            application.PreRequestHandlerExecute += OnPreRequestHandlerExecute;
        }

        public void Dispose()
        {
        }

        private static void OnPreRequestHandlerExecute(object sender, EventArgs args)
        {
            HttpApplication application = sender as HttpApplication;
            if (application == null) return;

            HttpContext context = application.Context;
            if (!context.Request.AppRelativeCurrentExecutionFilePath.EndsWith("echo.txt", StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            context.Response.Clear();
            context.Response.StatusCode = 200;
            context.Response.ContentType = "text/plain";
            context.Response.Write(
                (context.User == null || context.User.Identity == null ? "" : context.User.Identity.Name) + "|" +
                (context.Request.Headers["X-HyperWatch-User"] ?? "") + "|" +
                (context.Request.Headers["X-HyperWatch-Proxy-Secret"] ?? "") + "|" +
                (context.Request.Headers["X-HyperWatch-Role"] ?? "") + "|" +
                (context.Request.Headers["X-HyperWatch-User-Sid"] ?? "")
            );
            context.ApplicationInstance.CompleteRequest();
        }
    }
}
"@ | Set-Content $echoSource -Encoding ASCII

    $csc = @(
        (Join-Path $env:WINDIR 'Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe'),
        (Join-Path $env:WINDIR 'Microsoft.NET\\Framework\\v4.0.30319\\csc.exe')
    ) | Where-Object { Test-Path $_ -PathType Leaf } | Select-Object -First 1
    if (-not $csc) {
        throw 'The .NET Framework 4.x C# compiler was not found for the IIS validation echo handler'
    }
    $echoAssembly = Join-Path $binPath 'HyperWatch.TestEcho.dll'
    & $csc /nologo /target:library /optimize+ "/out:$echoAssembly" /reference:System.Web.dll $echoSource
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $echoAssembly -PathType Leaf)) {
        throw "Failed to compile the IIS validation echo handler. csc.exe exited with code $LASTEXITCODE."
    }
    Remove-Item $echoSource -Force
    'hyperwatch-auth-test-endpoint' | Set-Content (Join-Path $sitePath 'echo.txt') -Encoding ASCII


    @"
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <appSettings>
    <add key="HyperWatchProxySecret" value="$secret" />
    <add key="HyperWatchAdminGroupSid" value="$adminRoleSid" />
    <add key="HyperWatchOperatorGroupSid" value="$operatorRoleSid" />
    <add key="HyperWatchReaderGroupSid" value="$readerRoleSid" />
  </appSettings>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" />
  </system.web>
  <system.webServer>
    <httpErrors errorMode="Detailed" existingResponse="PassThrough" />
    <modules runAllManagedModulesForAllRequests="true">
      <add name="HyperWatchWindowsAuthBridge" type="HyperWatch.Iis.WindowsAuthBridgeModule, HyperWatch.WindowsAuthBridge" />
      <add name="HyperWatchTestEcho" type="HyperWatch.Test.EchoModule, HyperWatch.TestEcho" />
    </modules>
  </system.webServer>
</configuration>
"@ | Set-Content (Join-Path $sitePath 'web.config') -Encoding UTF8

    New-WebAppPool -Name $poolName | Out-Null
    Set-ItemProperty "IIS:\AppPools\$poolName" -Name managedRuntimeVersion -Value 'v4.0'
    Set-ItemProperty "IIS:\AppPools\$poolName" -Name managedPipelineMode -Value 'Integrated'

    $poolIdentity = "IIS AppPool\$poolName"
    & icacls.exe $sitePath /grant:r "${poolIdentity}:(OI)(CI)(RX)" /T /C | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Unable to grant the temporary IIS app-pool identity read/execute access to $sitePath"
    }

    New-Website -Name $siteName -PhysicalPath $sitePath -ApplicationPool $poolName -IPAddress '*' -Port $port -HostHeader 'localhost' -Force | Out-Null

    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name enabled -Value $false
    Set-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $siteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name enabled -Value $true

    Start-WebAppPool -Name $poolName
    Start-Website -Name $siteName

    $site = Get-Website -Name $siteName
    if ($site.State -ne 'Started') {
        throw "Temporary IIS validation site did not start. State=$($site.State)"
    }
    $expectedBinding = "*:${port}:localhost"
    $bindings = @(Get-WebBinding -Name $siteName | Select-Object -ExpandProperty bindingInformation)
    if ($bindings -notcontains $expectedBinding) {
        throw "Temporary IIS validation binding mismatch. Expected=$expectedBinding Actual=$($bindings -join ',')"
    }

    $echoUri = "http://localhost:$port/echo.txt"
    $appcmd = Join-Path $env:WINDIR 'System32\inetsrv\appcmd.exe'
    $writeDiagnostics = {
        param([string]$Reason)
        Write-Host "=== IIS validation diagnostics: $Reason ==="
        Write-Host "SitePath=$sitePath EchoUri=$echoUri"
        Write-Host "Features:"
        if ($featureMode -eq 'Server') {
            Get-WindowsFeature $serverRequired | Format-Table Name,Installed -AutoSize | Out-String | Write-Host
        }
        else {
            $featureRows = @(
                foreach ($feature in $clientRequired) {
                    Get-WindowsOptionalFeature -Online -FeatureName $feature |
                        Select-Object FeatureName,State
                }
            )
            $featureRows | Format-Table FeatureName,State -AutoSize | Out-String | Write-Host
        }
        Write-Host "AppPool:"
        Get-ItemProperty "IIS:\AppPools\$poolName" | Select-Object managedRuntimeVersion,managedPipelineMode,enable32BitAppOnWin64 | Format-List | Out-String | Write-Host
        if (Test-Path $appcmd -PathType Leaf) {
            & $appcmd list site $siteName '/text:*' 2>&1 | Out-String | Write-Host
            & $appcmd list app "$siteName/" '/text:*' 2>&1 | Out-String | Write-Host
            & $appcmd list config $siteName '/section:system.webServer/security/authentication/anonymousAuthentication' 2>&1 | Out-String | Write-Host
            & $appcmd list config $siteName '/section:system.webServer/security/authentication/windowsAuthentication' 2>&1 | Out-String | Write-Host
            & $appcmd list config $siteName '/section:system.webServer/modules' 2>&1 | Out-String | Write-Host
        }
        Write-Host "AssemblyExists=$([bool](Test-Path $assembly -PathType Leaf)) EchoAssemblyExists=$([bool](Test-Path $echoAssembly -PathType Leaf)) EchoFileExists=$([bool](Test-Path (Join-Path $sitePath 'echo.txt') -PathType Leaf))"
        $siteId = (Get-Website -Name $siteName).Id
        $logDir = Join-Path $env:SystemDrive "inetpub\logs\LogFiles\W3SVC$siteId"
        if (Test-Path $logDir -PathType Container) {
            $latestLog = Get-ChildItem $logDir -Filter '*.log' -File | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($null -ne $latestLog) {
                Write-Host "IIS log tail:"
                Get-Content $latestLog.FullName -Tail 20 | Out-String | Write-Host
            }
        }
        Write-Host "=== End IIS validation diagnostics ==="
    }
    Add-Type -AssemblyName System.Net.Http

    $response = $null
    $authHandler = [System.Net.Http.HttpClientHandler]::new()
    $authHandler.UseProxy = $false
    $authHandler.UseDefaultCredentials = $true
    $authClient = [System.Net.Http.HttpClient]::new($authHandler)
    $authClient.Timeout = [TimeSpan]::FromSeconds(15)
    $authClient.DefaultRequestHeaders.Add('X-HyperWatch-User', 'ATTACKER\spoofed')
    $authClient.DefaultRequestHeaders.Add('X-HyperWatch-Proxy-Secret', 'attacker-value')
    $authClient.DefaultRequestHeaders.Add('X-HyperWatch-Role', 'Reader')
    $authClient.DefaultRequestHeaders.Add('X-HyperWatch-User-Sid', 'S-1-5-21-1-2-3-4')
    try {
        $response = $authClient.GetAsync($echoUri).GetAwaiter().GetResult()
        if ([int]$response.StatusCode -ne 200) {
            $body = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $headers = ($response.Headers | ForEach-Object { "$($_.Key)=$([string]::Join(',', $_.Value))" }) -join '; '
            & $writeDiagnostics "authenticated status $([int]$response.StatusCode)"
            throw "IIS bridge authenticated request returned HTTP $([int]$response.StatusCode). Reason=$($response.ReasonPhrase) Headers=$headers Body: $body"
        }
        $responseContent = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    }
    finally {
        if ($null -ne $response) { $response.Dispose() }
        $authClient.Dispose()
        $authHandler.Dispose()
    }

    $parts = [string]$responseContent -split '\|', 5
    if ($parts.Count -ne 5) {
        throw "IIS bridge returned unexpected payload: $responseContent"
    }
    if ([string]::IsNullOrWhiteSpace($parts[0])) {
        throw 'IIS Windows Authentication did not expose an authenticated identity'
    }
    if ($parts[1] -ne $parts[0]) {
        throw "IIS bridge did not forward the authenticated Windows identity. Auth=$($parts[0]) Header=$($parts[1])"
    }
    if ($parts[1] -eq 'ATTACKER\spoofed') {
        throw 'IIS bridge preserved a client-supplied spoofed identity'
    }
    if ($parts[3] -ne 'Admin') {
        throw "IIS bridge did not resolve the authenticated Windows token through the HyperWatch Admin role SID. Role=$($parts[3])"
    }
    if ($parts[4] -ne $expectedUserSid) {
        throw "IIS bridge did not overwrite the client-supplied user SID with the authenticated Windows SID. Expected=$expectedUserSid Actual=$($parts[4])"
    }
    if ($parts[2] -eq $secret -or $parts[2] -eq 'attacker-value') {
        throw 'IIS bridge exposed a reusable trust secret instead of a per-request assertion'
    }
    $assertionParts=@([string]$parts[2] -split '\.',4)
    if ($assertionParts.Count -ne 4 -or $assertionParts[0] -cne 'v1' -or
        $assertionParts[1] -cnotmatch '^\d{10}$' -or $assertionParts[2] -cnotmatch '^[0-9a-f]{32}$' -or
        $assertionParts[3] -cnotmatch '^[0-9a-f]{64}$') {
        throw 'IIS bridge did not emit the bounded signed-assertion format'
    }
    $assertedAt=[DateTimeOffset]::FromUnixTimeSeconds([long]$assertionParts[1])
    if ([Math]::Abs(([DateTimeOffset]::UtcNow-$assertedAt).TotalSeconds) -gt 30) {
        throw 'IIS bridge emitted a stale signed assertion'
    }
    $expectedSignature=Get-HyperWatchAssertionSignature $secret $assertionParts[1] $assertionParts[2] $parts[1] $parts[4] $parts[3]
    if ($assertionParts[3] -cne $expectedSignature) {
        throw 'IIS bridge assertion does not bind the authenticated username, SID, and role'
    }

    $anonymousTcp = [System.Net.Sockets.TcpClient]::new()
    $anonymousStream = $null
    $anonymousReader = $null
    try {
        $anonymousTcp.Connect('127.0.0.1', $port)
        $anonymousStream = $anonymousTcp.GetStream()
        $requestBytes = [System.Text.Encoding]::ASCII.GetBytes(
            "GET /echo.txt HTTP/1.1`r`nHost: localhost:$port`r`nConnection: close`r`n`r`n"
        )
        $anonymousStream.Write($requestBytes, 0, $requestBytes.Length)
        $anonymousStream.Flush()
        $anonymousReader = [System.IO.StreamReader]::new($anonymousStream, [System.Text.Encoding]::ASCII)
        $rawResponse = $anonymousReader.ReadToEnd()
        $statusLine = ($rawResponse -split "`r`n", 2)[0]
        if ($statusLine -notmatch '^HTTP/\d\.\d 401\b') {
            & $writeDiagnostics "anonymous response $statusLine"
            throw "IIS bridge test expected anonymous HTTP 401, got: $statusLine. Raw response: $rawResponse"
        }
    }
    finally {
        if ($null -ne $anonymousReader) { $anonymousReader.Dispose() }
        elseif ($null -ne $anonymousStream) { $anonymousStream.Dispose() }
        $anonymousTcp.Dispose()
    }

    Write-Host "IIS Windows Authentication bridge validation passed for $($parts[0]) as role $($parts[3]) SID $($parts[4])."
}
finally {
    if (Test-Path "IIS:\Sites\$siteName") {
        Remove-Website -Name $siteName -ErrorAction SilentlyContinue
    }
    if (Test-Path "IIS:\AppPools\$poolName") {
        Remove-WebAppPool -Name $poolName -ErrorAction SilentlyContinue
    }
    Remove-Item $sitePath -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $packageTemp -Recurse -Force -ErrorAction SilentlyContinue
}
