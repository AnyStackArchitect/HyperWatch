# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Exact Microsoft IIS prerequisites for HyperWatch Windows Setup.
# Downloads are never embedded in the project source or the public ZIP.
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.MsiIdentity.psm1') -ErrorAction Stop
Set-StrictMode -Version Latest

function Get-HyperWatchIisMsiSpec {
    param([Parameter(Mandatory=$true)][ValidateSet('iis-url-rewrite.msi','iis-arr.msi')][string]$FileName)
    switch($FileName){
        'iis-url-rewrite.msi' {
            return [pscustomobject]@{
                fileName='iis-url-rewrite.msi'
                url='https://download.microsoft.com/download/1/2/8/128E2E22-C1B9-44A4-BE2A-5859ED1D4592/rewrite_amd64_en-US.msi'
                sha256='37342ff2f585f263f34f48e9de59eb1051d61015a8e967dbde4075716230a32a'
                length=6078464L
                productCode='{9BCA2118-F753-4A1E-BCF3-5A820729965C}'
                productName='IIS URL Rewrite Module 2'
                productVersion='7.2.1993'
            }
        }
        'iis-arr.msi' {
            return [pscustomobject]@{
                fileName='iis-arr.msi'
                url='https://download.microsoft.com/download/e/9/8/e9849d6a-020e-47e4-9fd0-a023e99b54eb/requestRouter_amd64.msi'
                sha256='fb61fdb7101795a34d5129cb37eee43ab675c7ed76ba3a3b23b039d8c90c2a4b'
                length=2498560L
                productCode='{3C876E4D-B486-49FA-AB33-D94367357A69}'
                productName='Microsoft Application Request Routing 3.0'
                productVersion='3.0.05311'
            }
        }
    }
    throw 'Unsupported IIS prerequisite identity.'
}

function Test-HyperWatchIisMsiExact {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][ValidateSet('iis-url-rewrite.msi','iis-arr.msi')][string]$FileName
    )
    if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){return $false}
    try {
        $spec=Get-HyperWatchIisMsiSpec -FileName $FileName
        $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -ne $spec.length){return $false}
        if((Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() -cne $spec.sha256){return $false}
        $signature=Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        if($signature.Status -ne 'Valid' -or $null -eq $signature.SignerCertificate -or
            [string]$signature.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation, O=Microsoft Corporation,'){return $false}
        $identity=Get-HyperWatchMsiIdentity -Path $Path
        return $identity['ProductCode'] -ieq $spec.productCode -and $identity['ProductName'] -ceq $spec.productName -and
            [version]$identity['ProductVersion'] -eq [version]$spec.productVersion
    }catch{return $false}
}

function Write-HyperWatchDownloadStatus {
    # A small file the Setup wizard polls to show which Microsoft file is
    # downloading and how far it has got. It is replaced whole each time, so
    # a reader never sees a partial record. Display only: never trusted.
    param(
        [string]$Path,
        [Parameter(Mandatory=$true)][string]$FileName,
        [Parameter(Mandatory=$true)][string]$ProductName,
        [Parameter(Mandatory=$true)][string]$SourceHost,
        [Parameter(Mandatory=$true)][long]$Bytes,
        [Parameter(Mandatory=$true)][long]$Total,
        [Parameter(Mandatory=$true)][ValidateSet('downloading','retrying','verifying','verified','failed')][string]$State
    )
    if([string]::IsNullOrWhiteSpace($Path)){return}
    $temp=$null
    try{
        $record=[ordered]@{formatVersion=1;fileName=$FileName;productName=$ProductName;sourceHost=$SourceHost;
            bytes=$Bytes;totalBytes=$Total;state=$State;timestamp=[DateTime]::UtcNow.ToString('o')}
        $temp=$Path+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
        [IO.File]::WriteAllText($temp,($record|ConvertTo-Json -Compress),(New-Object Text.UTF8Encoding($false)))
        if([IO.File]::Exists($Path)){[IO.File]::Replace($temp,$Path,[NullString]::Value)}else{[IO.File]::Move($temp,$Path)}
    }catch{
        # Progress display must never fail or slow a verified download.
        if($temp -and [IO.File]::Exists($temp)){try{[IO.File]::Delete($temp)}catch{}}
    }
}

function Copy-HyperWatchIisMsiBody {
    param(
        [Parameter(Mandatory=$true)][IO.Stream]$InputStream,
        [Parameter(Mandatory=$true)][IO.Stream]$OutputStream,
        [Parameter(Mandatory=$true)][long]$ExpectedLength,
        [ValidateRange(1,1800000)][int]$TimeoutMilliseconds=900000,
        [ValidateRange(1,1800000)][int]$StallMilliseconds=60000,
        [scriptblock]$OnProgress=$null
    )
    # ResponseHeadersRead ends HttpClient.Timeout at the headers. Bound the
    # whole body separately, including streams that ignore cancellation. A slow
    # link may take minutes; a link that delivers nothing for a minute has stalled.
    $timer=[Diagnostics.Stopwatch]::StartNew()
    $cancellation=New-Object Threading.CancellationTokenSource
    $buffer=New-Object byte[] 65536
    $total=0L
    $reported=[Diagnostics.Stopwatch]::StartNew()
    try{
        while($true){
            $remaining=$TimeoutMilliseconds-[int]$timer.ElapsedMilliseconds
            if($remaining -le 0){throw 'Microsoft prerequisite body download timed out.'}
            $read=$InputStream.ReadAsync($buffer,0,$buffer.Length,$cancellation.Token)
            if(-not $read.Wait([Math]::Min($remaining,$StallMilliseconds))){
                if($remaining -le $StallMilliseconds){throw 'Microsoft prerequisite body download timed out.'}
                throw 'Microsoft prerequisite body download stalled and timed out.'
            }
            $count=$read.GetAwaiter().GetResult()
            if($count -eq 0){break}
            $total += $count
            if($total -gt $ExpectedLength){throw 'Microsoft prerequisite download exceeded the pinned file size.'}
            $OutputStream.Write($buffer,0,$count)
            if($OnProgress -and $reported.ElapsedMilliseconds -ge 500){& $OnProgress $total;$reported.Restart()}
        }
        if($OnProgress){& $OnProgress $total}
        if($total -ne $ExpectedLength){throw 'Microsoft prerequisite download was incomplete.'}
    }finally{
        $cancellation.Cancel()
        $cancellation.Dispose()
        $timer.Stop()
    }
}

function Save-HyperWatchIisOfficialMsi {
    param(
        [Parameter(Mandatory=$true)][ValidateSet('iis-url-rewrite.msi','iis-arr.msi')][string]$FileName,
        [Parameter(Mandatory=$true)][string]$DestinationDirectory,
        [string]$StatusPath=''
    )
    $spec=Get-HyperWatchIisMsiSpec -FileName $FileName
    if(-not(Test-Path -LiteralPath $DestinationDirectory -PathType Container)){
        throw 'A protected prerequisite staging directory is required.'
    }
    $destination=Join-Path $DestinationDirectory $spec.fileName
    if(Test-Path -LiteralPath $destination){throw 'A prerequisite download already exists at the destination.'}
    $uri=[uri]$spec.url
    if($uri.Scheme -cne 'https' -or $uri.Host -cne 'download.microsoft.com' -or $uri.Port -ne 443){
        throw 'IIS prerequisite download is not pinned to the Microsoft HTTPS host.'
    }
    Add-Type -AssemblyName System.Net.Http -ErrorAction Stop
    [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
    $handler=New-Object System.Net.Http.HttpClientHandler
    $handler.AllowAutoRedirect=$false
    $client=New-Object System.Net.Http.HttpClient($handler)
    $response=$null
    $inputStream=$null
    $outputStream=$null
    $ok=$false
    $created=$false
    try {
        $client.Timeout=[TimeSpan]::FromSeconds(75)
        $response=$client.GetAsync($uri,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if([int]$response.StatusCode -ne 200){throw "Microsoft prerequisite endpoint returned HTTP $([int]$response.StatusCode); redirects are not accepted."}
        $length=$response.Content.Headers.ContentLength
        if($null -ne $length -and [long]$length -ne $spec.length){throw 'Microsoft prerequisite download advertised an unexpected file size.'}
        $inputStream=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $outputStream=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        $created=$true
        $sourceFile=[IO.Path]::GetFileName($uri.AbsolutePath)
        $report={param($done) Write-HyperWatchDownloadStatus -Path $StatusPath -FileName $sourceFile -ProductName $spec.productName -SourceHost $uri.Host -Bytes $done -Total $spec.length -State 'downloading'}
        & $report 0L
        Copy-HyperWatchIisMsiBody -InputStream $inputStream -OutputStream $outputStream -ExpectedLength $spec.length -OnProgress $report
        $outputStream.Dispose();$outputStream=$null
        Write-HyperWatchDownloadStatus -Path $StatusPath -FileName $sourceFile -ProductName $spec.productName -SourceHost $uri.Host -Bytes $spec.length -Total $spec.length -State 'verifying'
        if(-not(Test-HyperWatchIisMsiExact -Path $destination -FileName $FileName)){
            throw 'Downloaded IIS prerequisite failed pinned SHA-256 or Microsoft Authenticode verification.'
        }
        Write-HyperWatchDownloadStatus -Path $StatusPath -FileName $sourceFile -ProductName $spec.productName -SourceHost $uri.Host -Bytes $spec.length -Total $spec.length -State 'verified'
        $ok=$true
        return $destination
    }catch{
        Write-HyperWatchDownloadStatus -Path $StatusPath -FileName ([IO.Path]::GetFileName($uri.AbsolutePath)) -ProductName $spec.productName -SourceHost $uri.Host -Bytes 0 -Total $spec.length -State 'failed'
        throw "Unable to securely download $FileName from Microsoft: $(Get-HyperWatchDownloadFailureReason $_.Exception). Use a network connection to download.microsoft.com or the supported verified offline MSI package."
    }finally{
        if($outputStream){$outputStream.Dispose()}
        if($inputStream){$inputStream.Dispose()}
        if($response){$response.Dispose()}
        $client.Dispose()
        $handler.Dispose()
        if($created -and -not $ok -and (Test-Path -LiteralPath $destination -PathType Leaf)){
            Remove-Item -LiteralPath $destination -Force -ErrorAction Stop
        }
    }
}

# PowerShell wraps a dropped or cancelled transfer as "One or more errors
# occurred." or "A task was canceled.". Report the real cause instead.
function Get-HyperWatchDownloadFailureReason([Exception]$Exception){
    $cause=$Exception.GetBaseException()
    if($cause -is [OperationCanceledException]){return 'The connection timed out before the server answered'}
    return ([string]$cause.Message).Trim().TrimEnd('.')
}

# Network failures are worth another try; integrity and pinning failures are not.
function Test-HyperWatchRetryableDownloadFailure([string]$Message){
    # A server that is briefly unavailable answers with one of these. Test it
    # first: that message also says "endpoint" and "redirects".
    if($Message -match 'endpoint returned HTTP (5\d\d|408|429)\b'){return $true}
    if($Message -match 'SHA-256|Authenticode|NOT_VERIFIED|MISMATCH|REJECTED|not pinned|exceeded the pinned|unexpected file size|ENDPOINT|REDIRECT'){return $false}
    return $Message -match 'timed out|TIMEOUT|incomplete|HTTP (5\d\d|408|429)|ACQUISITION_FAILED|HttpRequestException|connection|remote name|underlying|transport|network|forcibly closed|An error occurred while sending'
}

# Up to three attempts, 5 and then 15 seconds apart. The status file shows the
# retry so the operator sees why Setup is waiting.
function Invoke-HyperWatchDownloadWithRetry {
    param(
        [Parameter(Mandatory=$true)][scriptblock]$Download,
        [string]$StatusPath='',[string]$FileName='',[string]$ProductName='',[string]$SourceHost='',[long]$Total=0,
        [ValidateRange(1,5)][int]$Attempts=3,
        [int[]]$DelaySeconds=@(5,15)
    )
    for($attempt=1;;$attempt++){
        try{return (& $Download)}
        catch{
            $message=$_.Exception.Message
            if($attempt -ge $Attempts -or -not(Test-HyperWatchRetryableDownloadFailure $message)){throw}
            if($StatusPath -and $FileName -and $ProductName -and $SourceHost){
                Write-HyperWatchDownloadStatus -Path $StatusPath -FileName $FileName -ProductName $ProductName -SourceHost $SourceHost -Bytes 0 -Total $Total -State 'retrying'
            }
            Start-Sleep -Seconds $DelaySeconds[[Math]::Min($attempt-1,$DelaySeconds.Count-1)]
        }
    }
}

Export-ModuleMember -Function Get-HyperWatchIisMsiSpec,Test-HyperWatchIisMsiExact,Save-HyperWatchIisOfficialMsi,Write-HyperWatchDownloadStatus,Get-HyperWatchDownloadFailureReason,Test-HyperWatchRetryableDownloadFailure,Invoke-HyperWatchDownloadWithRetry
