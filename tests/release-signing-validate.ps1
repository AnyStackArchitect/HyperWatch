# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
function Add-HyperWatchCertificateToStore(
    [string]$StoreName,
    [System.Security.Cryptography.X509Certificates.StoreLocation]$StoreLocation,
    [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
) {
    $store=[System.Security.Cryptography.X509Certificates.X509Store]::new($StoreName,$StoreLocation)
    try{
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $store.Add($Certificate)
    } finally {
        $store.Close()
        $store.Dispose()
    }
}
function Remove-HyperWatchCertificateFromStore(
    [string]$StoreName,
    [System.Security.Cryptography.X509Certificates.StoreLocation]$StoreLocation,
    [string]$Thumbprint
) {
    if([string]::IsNullOrWhiteSpace($Thumbprint)){return}
    $store=[System.Security.Cryptography.X509Certificates.X509Store]::new($StoreName,$StoreLocation)
    try{
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        foreach($match in @($store.Certificates | Where-Object {$_.Thumbprint -eq $Thumbprint})){
            $store.Remove($match)
        }
    } finally {
        $store.Close()
        $store.Dispose()
    }
}
$RepoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$subject='CN=HyperWatch CI Signing '+[guid]::NewGuid().ToString('N')
$cert=$null
$rootCert=$null
$temp=Join-Path $env:TEMP ('HyperWatchSigning.'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -Force | Out-Null
try{
    $certParams=@{
        Type='Custom'
        Subject=$subject
        CertStoreLocation='Cert:\CurrentUser\My'
        KeyAlgorithm='RSA'
        KeyLength=2048
        HashAlgorithm='SHA256'
        KeyUsage='DigitalSignature'
        TextExtension=@('2.5.29.37={text}1.3.6.1.5.5.7.3.3')
        NotAfter=(Get-Date).AddDays(2)
    }
    $createdCert=New-SelfSignedCertificate @certParams
    if(-not $createdCert -or -not $createdCert.HasPrivateKey){throw 'Unable to create the disposable CI code-signing certificate.'}
    $cert=Get-Item ('Cert:\CurrentUser\My\'+$createdCert.Thumbprint) -ErrorAction Stop
    $eku=@($cert.EnhancedKeyUsageList | ForEach-Object {[string]$_.ObjectId})
    if($eku -notcontains '1.3.6.1.5.5.7.3.3'){throw 'Disposable CI certificate is missing the Code Signing EKU after store reload.'}
    $cer=Join-Path $temp 'ci-signing.cer'
    Export-Certificate -Cert $cert -FilePath $cer -Type CERT | Out-Null
    $rootCert=[System.Security.Cryptography.X509Certificates.X509Certificate2]::new($cer)
    Add-HyperWatchCertificateToStore 'Root' ([System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine) $rootCert
    $trusted=Get-ChildItem 'Cert:\LocalMachine\Root' | Where-Object {$_.Thumbprint -eq $cert.Thumbprint} | Select-Object -First 1
    if(-not $trusted){throw 'Unable to trust the disposable CI code-signing certificate noninteractively.'}

    $commit=(& git -c "safe.directory=$RepoRoot" -C $RepoRoot rev-parse HEAD).Trim().ToLowerInvariant()
    $out=Join-Path $temp 'artifacts'
    $raw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Build-HyperWatchPackage.ps1') -SourcePath $RepoRoot -OutputDirectory $out -SourceCommit $commit -CodeSigningCertificateThumbprint $cert.Thumbprint -RequireSigning
    if($LASTEXITCODE -ne 0){throw 'Signed Step 2 package build failed.'}
    $build=$raw|Select-Object -Last 1|ConvertFrom-Json

    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Test-HyperWatchPackage.ps1') -PackagePath ([string]$build.zipPath) -ExpectedVersion '1.3.9' -ExpectedSourceCommit $commit -RequireSignedPayload | Out-Host
    if($LASTEXITCODE -ne 0){throw 'Signed Step 2 package validation failed.'}

    $expanded=Join-Path $temp 'expanded'
    Expand-Archive -Path ([string]$build.zipPath) -DestinationPath $expanded -Force
    $manifest=Get-Content (Join-Path $expanded 'PACKAGE-MANIFEST.json') -Raw|ConvertFrom-Json
    if(-not $manifest.signing.required -or -not $manifest.signing.signed){throw 'Signed package manifest did not record required signing provenance.'}
    if(-not ([string]$manifest.signing.certificateThumbprint).Equals([string]$cert.Thumbprint,[StringComparison]::OrdinalIgnoreCase)){throw 'Signed package manifest recorded the wrong signing certificate.'}
    if([string]$manifest.signing.packageTrustStatus -ne 'Valid'){throw 'Signed package manifest did not record a valid package-trust signature.'}
    if([string]$manifest.signing.serviceHostStatus -ne 'Valid'){throw 'Signed package manifest did not record a valid service-host signature.'}
    foreach($file in @('HyperWatch-Setup.exe','iis\bin\HyperWatch.WindowsAuthBridge.dll','runtime\service\HyperWatch.ServiceHost.exe','HyperWatch.PackageTrust.ps1')){
        $signature=Get-AuthenticodeSignature (Join-Path $expanded $file)
        if($signature.Status -ne 'Valid'){throw "CI signing proof is not valid for $($file): $($signature.Status)"}
    }
    $exe=Join-Path $expanded 'HyperWatch-Setup.exe'
    $start=New-Object Diagnostics.ProcessStartInfo
    $start.FileName=$exe
    $start.Arguments='--verify-package'
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $process=[Diagnostics.Process]::Start($start)
    $null=$process.Handle
    try{
        if(-not $process.WaitForExit(90000)){ $process.Kill(); throw 'Signed Setup verification timed out.' }
        if($process.ExitCode -ne 0){throw 'Signed Setup EXE rejected its valid signed package.'}
    }finally{$process.Dispose()}
    # Mutable package metadata cannot downgrade the policy bound into this EXE.
    $manifest.signing.required=$false
    $manifest.signing.signed=$false
    $manifest | ConvertTo-Json -Depth 8 | Set-Content (Join-Path $expanded 'PACKAGE-MANIFEST.json') -Encoding UTF8
    $stream=[IO.File]::Open($exe,[IO.FileMode]::Append,[IO.FileAccess]::Write)
    try{$stream.WriteByte(1)}finally{$stream.Dispose()}
    if((Get-AuthenticodeSignature $exe).Status -eq 'Valid'){throw 'Executable signature tamper fixture did not invalidate signature.'}
    $start=New-Object Diagnostics.ProcessStartInfo
    $start.FileName=$exe
    $start.Arguments='--verify-package'
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $process=[Diagnostics.Process]::Start($start)
    $null=$process.Handle
    try{
        if(-not $process.WaitForExit(90000)){ $process.Kill(); throw 'Signed Setup tamper verification timed out.' }
        if($process.ExitCode -eq 0){throw 'Signed Setup EXE accepted invalid signing after metadata downgrade.'}
    }finally{$process.Dispose()}
    Write-Host "Step 2 Authenticode signing validation passed for exact candidate $commit."
}
finally{
    try{
        if($rootCert){
            Remove-HyperWatchCertificateFromStore 'Root' ([System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine) $rootCert.Thumbprint
        } elseif($cert){
            Remove-HyperWatchCertificateFromStore 'Root' ([System.Security.Cryptography.X509Certificates.StoreLocation]::LocalMachine) $cert.Thumbprint
        }
    } catch {
        Write-Warning "Unable to remove disposable CI trust certificate from LocalMachine Root: $($_.Exception.Message)"
    }
    try{
        if($cert){
            Remove-HyperWatchCertificateFromStore 'My' ([System.Security.Cryptography.X509Certificates.StoreLocation]::CurrentUser) $cert.Thumbprint
        }
    } catch {
        Write-Warning "Unable to remove disposable CI signing certificate from CurrentUser My: $($_.Exception.Message)"
    }
    Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue
}
