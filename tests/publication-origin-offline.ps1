# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory=$true)][string]$Root)
$ErrorActionPreference='Stop'
Import-Module (Join-Path $Root 'scripts\HyperWatch.Publication.psm1') -Force -ErrorAction Stop
function Require($Value,[string]$Message){if(-not $Value){throw $Message}}
foreach($hostName in @('hw2025.hyperwatch.test','2025EXAMPLE','localhost','10.20.30.40')){
    $expected='https://'+$hostName.ToLowerInvariant()
    Require ((New-HyperWatchPublicationOrigin $hostName) -ceq $expected) 'Owned site origin mismatch'
    Require ((ConvertTo-HyperWatchPublicationOrigin $expected) -ceq $expected) 'Canonical origin mismatch'
}
foreach($origin in @('http://host.test','https://host.test/','https://host.test:443','https://host.test:444','https://user@host.test','https://host.test/path','https://host.test?x=y','https://host.test#fragment','https://host.test\path','https://host.test.','https://HOST.test','https://bad..test',"https://host.test`n",'https://host_test','https://[::1]')){
    $failed=$false;try{$null=ConvertTo-HyperWatchPublicationOrigin $origin}catch{$failed=$true}
    Require $failed 'Untrusted or ambiguous origin accepted'
}
$lines=@('# protected config','$env:HYPERWATCH_PROXY_SECRET = ''fixture-not-a-secret''','$env:HYPERWATCH_PUBLIC_ORIGIN = ''https://old.test'' # owned origin','$env:PORT = ''8787''')
$updated=@(Set-HyperWatchPublicationOriginLines $lines 'https://current.test')
Require ($updated.Count -eq 4) 'Unexpected config line count'
Require ($updated[0] -ceq $lines[0] -and $updated[1] -ceq $lines[1] -and $updated[3] -ceq $lines[3]) 'Unrelated config changed'
Require ($updated[2] -ceq '$env:HYPERWATCH_PUBLIC_ORIGIN = ''https://current.test'' # owned origin') 'Origin update lost its comment'
$again=@(Set-HyperWatchPublicationOriginLines $updated 'https://current.test')
Require (($again -join "`n") -ceq ($updated -join "`n")) 'Origin update is not idempotent'
$fresh=@(Set-HyperWatchPublicationOriginLines @('$env:PORT = ''8787''') 'https://current.test')
Require ($fresh.Count -eq 2) 'Missing config origin was not appended'
foreach($bad in @(@('$env:HYPERWATCH_PUBLIC_ORIGIN = ''https://old.test''','$env:hyperwatch_public_origin = ''https://another.test'''),@('$env:HYPERWATCH_PUBLIC_ORIGIN = $(Get-Date)'))){
    $failed=$false;try{$null=Set-HyperWatchPublicationOriginLines $bad 'https://current.test'}catch{$failed=$true}
    Require $failed 'Ambiguous or executable config target accepted'
}
# Literal loader process-scope exercise only, using an ordinary temporary file.
# No services, accounts, ACLs, credentials, IIS or installed config are touched.
Import-Module (Join-Path $Root 'scripts\HyperWatch.Config.psm1') -Force -ErrorAction Stop
$temp=Join-Path ([IO.Path]::GetTempPath()) ('hw-publication-config-'+[guid]::NewGuid().ToString('N')+'.ps1')
$prior=[Environment]::GetEnvironmentVariable('HYPERWATCH_PUBLIC_ORIGIN','Process')
try{
    $utf8=[Text.UTF8Encoding]::new($false,$true)
    $accent=[string][char]0xE9
    foreach($bom in @($false,$true)){
        foreach($ending in @('',"`n","`r`n")){
            $before='# caf'+$accent+"`r`n"+'$env:HYPERWATCH_PUBLIC_ORIGIN = ''https://old.test'' # origin'+"`n"+'$env:PORT = ''8787'''+$ending
            $expected=$before.Replace('https://old.test','https://current.test')
            if($bom){$before=([string][char]0xFEFF)+$before;$expected=([string][char]0xFEFF)+$expected}
            $bytes=Set-HyperWatchPublicationOriginBytes -Bytes $utf8.GetBytes($before) -Origin 'https://current.test'
            Require (Test-HyperWatchPublicationBytesEqual $bytes $utf8.GetBytes($expected)) 'UTF-8, BOM, mixed separators or unrelated bytes changed'
            Require (Test-HyperWatchPublicationBytesEqual $bytes (Set-HyperWatchPublicationOriginBytes $bytes 'https://current.test')) 'Byte update not idempotent'
        }
    }
    foreach($before in @('',('# caf'+$accent),('# caf'+$accent+"`n"))){
        $bytes=Set-HyperWatchPublicationOriginBytes -Bytes $utf8.GetBytes($before) -Origin 'https://current.test'
        Require ($utf8.GetString($bytes).StartsWith($before,[StringComparison]::Ordinal)) 'Append changed existing bytes'
        Require ($utf8.GetString($bytes).Contains('$env:HYPERWATCH_PUBLIC_ORIGIN = ''https://current.test''')) 'Byte append missed origin'
    }
    $failed=$false;try{$null=Set-HyperWatchPublicationOriginBytes ([byte[]]@(0xC3,0x28)) 'https://current.test'}catch{$failed=$true}
    Require $failed 'Malformed UTF-8 accepted'

    # Exercise the actual rollback helper on an ordinary temporary file,
    # including partial-write recovery and proof failures before/after writing.
    $original=$utf8.GetBytes('# caf'+$accent+"`r`n"+'$env:PORT = ''8787''')
    $broken=[byte[]]@(0xC3)
    [IO.File]::WriteAllBytes($temp,$broken)
    $proofs=New-Object 'System.Collections.Generic.List[string]'
    Restore-HyperWatchPublicationConfigBytes -Path $temp -Original $original -ProveOffline {$proofs.Add('offline')} -ProveConfig {$proofs.Add('config')}
    Require (($proofs -join ',') -ceq 'offline,config,offline,config') 'Rollback proof order mismatch'
    Require (Test-HyperWatchPublicationBytesEqual ([IO.File]::ReadAllBytes($temp)) $original) 'Partial-write rollback failed'
    [IO.File]::WriteAllBytes($temp,$broken)
    $failed=$false;try{Restore-HyperWatchPublicationConfigBytes -Path $temp -Original $original -ProveOffline {throw 'offline fixture rejection'} -ProveConfig {throw 'must not reach config proof'}}catch{$failed=$true}
    Require ($failed -and (Test-HyperWatchPublicationBytesEqual ([IO.File]::ReadAllBytes($temp)) $broken)) 'Offline proof failure allowed write'
    $failed=$false;try{Restore-HyperWatchPublicationConfigBytes -Path $temp -Original $original -ProveOffline {} -ProveConfig {throw 'config fixture rejection'}}catch{$failed=$true}
    Require ($failed -and (Test-HyperWatchPublicationBytesEqual ([IO.File]::ReadAllBytes($temp)) $broken)) 'Config proof failure allowed write'
    $counter=@{config=0;returned=$false}
    $failed=$false;try{
        Restore-HyperWatchPublicationConfigBytes -Path $temp -Original $original -ProveOffline {} -ProveConfig {$counter.config++;if($counter.config -eq 2){[IO.File]::WriteAllBytes($temp,$broken)}}
        $counter.returned=$true
    }catch{$failed=$true}
    Require ($failed -and -not $counter.returned -and $counter.config -eq 2) 'Post-write byte mismatch did not block rollback completion'
    [IO.File]::WriteAllLines($temp,[string[]]$fresh,[Text.UTF8Encoding]::new($false))
    [Environment]::SetEnvironmentVariable('HYPERWATCH_PUBLIC_ORIGIN','https://inherited.test','Process')
    $null=Import-HyperWatchLiteralEnvConfig $temp
    Require ($env:HYPERWATCH_PUBLIC_ORIGIN -ceq 'https://current.test') 'Protected config did not replace inherited origin'
    [IO.File]::WriteAllLines($temp,[string[]]@('$env:PORT = ''8787'''),[Text.UTF8Encoding]::new($false))
    $null=Import-HyperWatchLiteralEnvConfig $temp
    Require ([string]::IsNullOrEmpty($env:HYPERWATCH_PUBLIC_ORIGIN)) 'Absent protected origin trusted inherited state'
}finally{
    [Environment]::SetEnvironmentVariable('HYPERWATCH_PUBLIC_ORIGIN',$prior,'Process')
    if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Force}
}
@{status='PASS_PURE_ORIGIN_AND_LITERAL_CONFIG_ONLY';nativeQualified=$false} | ConvertTo-Json -Compress
