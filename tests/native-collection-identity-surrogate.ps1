# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop'
$RepoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'helpers\Assert-TestTaskOwnership.ps1')
. (Join-Path $PSScriptRoot 'helpers\Native-ServiceFixture.ps1')
function Wait-NativeCollectorIdentity($Headers,[string]$ExpectedSid){
  # Core/database readiness does not attest the newly started Collector. Poll
  # only read-only status; never replay Apply or change the production deadline.
  $watch=[Diagnostics.Stopwatch]::StartNew()
  $observations=@()
  while($watch.ElapsedMilliseconds -lt 30000){
    $remaining=30000-$watch.ElapsedMilliseconds
    try{
      $system=Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/system' -Method GET -Headers $Headers -TimeoutSec ([Math]::Max(1,[Math]::Ceiling($remaining/1000)))
    }catch{
      $observations+=@{elapsedMs=$watch.ElapsedMilliseconds;error=$_.Exception.Message}
      $system=$null
    }
    if($null -ne $system){
      $collector=$system.services.collector
      $observations+=@{elapsedMs=$watch.ElapsedMilliseconds;collector=$collector}
      if($collector.state -eq 'ready'){
        if($collector.sid -ne $ExpectedSid){
          throw ('Collector attested an unexpected runtime SID. '+(@{expectedSid=$ExpectedSid;observations=$observations}|ConvertTo-Json -Depth 7 -Compress))
        }
        if($watch.ElapsedMilliseconds -ge 30000){break}
        Write-Host ('Fresh native Collector identity attestation: '+(@{expectedSid=$ExpectedSid;observations=$observations}|ConvertTo-Json -Depth 7 -Compress))
        return $system
      }
    }
    $remaining=30000-$watch.ElapsedMilliseconds
    if($remaining -le 0){break}
    Start-Sleep -Milliseconds ([Math]::Min(500,$remaining))
  }
  throw ('Collector IPC did not attest the requested runtime SID within 30 seconds. '+(@{expectedSid=$ExpectedSid;observations=$observations}|ConvertTo-Json -Depth 7 -Compress))
}
$work=Join-Path $env:ProgramData ('HyperWatchIdentitySurrogate.'+[guid]::NewGuid().ToString('N'))
$install=Join-Path $work 'install';$data=Join-Path $work 'data';$logs=Join-Path $work 'logs'
$vault=Join-Path $env:ProgramData 'HyperWatch-CollectorVault'
$accessPath=Join-Path $env:ProgramData 'HyperWatch-Setup\access-groups.json'
$package=$null;$access=$null;$accounts=@();$oldMode=$env:HYPERWATCH_INSTALL_TEST_MODE;$oldNode=$env:NODE_ENV
$env:HYPERWATCH_INSTALL_TEST_MODE='true';$env:NODE_ENV='test'
try{
  Assert-HyperWatchLocalAccountTestHost
  . (Join-Path $PSScriptRoot 'helpers\Service-LogonFixture.ps1')
  Assert-HyperWatchTestHostIdle
  if(Test-Path $vault){throw 'BLOCKED: existing Collector vault.'}
  New-HyperWatchProtectedTestRoot $work
  $package=New-NativeFixturePackage $RepoRoot $work
  $access=New-NativeFixtureAccess $package $accessPath
  if((Install-NativeFixture $package $install $data $logs $access) -ne 0){throw 'Native collection-identity fixture install failed.'}
  Wait-NativeFixture $install
  $headers=Get-NativeFixtureHeaders $install
  $config=Join-Path $install 'config\hyperwatch.env.ps1'
  Set-NativeFixtureConfig $config 'NODE_ENV' 'test'
  Set-NativeFixtureConfig $config 'HYPERWATCH_COLLECTOR_MODE' 'mock'
  Restart-Service HyperWatchCollector
  Wait-NativeFixture $install
  $privateNode=[IO.Path]::GetFullPath((Join-Path $install 'runtime\node\node.exe'))
  # Installation self-test runs as the installer and can create trusted
  # Administrators-owned WAL/log files. Prove fresh Core creation instead.
  Stop-Service HyperWatchCore -ErrorAction Stop
  (Get-Service HyperWatchCore).WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(30))
  $database=Join-Path $data 'hyperwatch.db'
  # PowerShell 5.1 rewrites native-command -e quotes. Run a checked-in
  # module to keep SQLite SQL and import specifiers intact on Windows.
  & $privateNode (Join-Path $RepoRoot 'tests\helpers\checkpoint-offline-database.mjs') $database
  if($LASTEXITCODE-ne0){throw 'Unable to checkpoint offline fixture database before Core ownership proof.'}
  if(Test-Path -LiteralPath ($database+'-wal')){throw 'Offline fixture WAL did not close; refusing to remove it.'}
  $runtimeLog=Join-Path $logs 'hyperwatch.log'
  if(Test-Path -LiteralPath $runtimeLog){Move-Item -LiteralPath $runtimeLog -Destination (Join-Path $logs 'installer-self-test.log') -ErrorAction Stop}
  Start-Service HyperWatchCore -ErrorAction Stop
  Wait-NativeFixture $install
  $core=Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore'"
  $helper=Get-CimInstance Win32_Service -Filter "Name='HyperWatchHostHelper'"
  $corePid=$core.ProcessId;$helperPid=$helper.ProcessId
  $coreSid=([Security.Principal.NTAccount]::new('NT SERVICE\HyperWatchCore')).Translate([Security.Principal.SecurityIdentifier]).Value
  foreach($runtimeFile in @((Join-Path $data 'hyperwatch.db-wal'),(Join-Path $logs 'hyperwatch.log'))){
    if(-not(Test-Path -LiteralPath $runtimeFile)){throw "Core did not create ownership proof file: $runtimeFile"}
    $owner=(Get-Acl -LiteralPath $runtimeFile).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if($owner -ne $coreSid){throw "Runtime-created file retained unexpected ownership: $runtimeFile ($owner)"}
  }
  if(-not @(Get-CimInstance Win32_Process|Where-Object {$_.ExecutablePath -eq $privateNode}).Count){throw 'Core is not using the Step 2 private Node runtime.'}
  foreach($suffix in @('a','b')){
    $name='hwci'+[guid]::NewGuid().ToString('N').Substring(0,10)+$suffix
    $password='Hw!9-'+[guid]::NewGuid().ToString('N')+'z'
    $user=New-LocalUser -Name $name -Password (ConvertTo-SecureString $password -AsPlainText -Force) -Description 'HyperWatch disposable identity test'
    $record=[pscustomobject]@{Name=$name;Account=$env:COMPUTERNAME+'\'+$name;Sid=$user.Sid.Value;Password=$password;Granted=$false}
    $accounts+=$record
    [HyperWatchFixtureLogon]::Set($record.Sid,$true);$record.Granted=$true
  }
  $previous=$null
  $identityModule=Import-Module (Join-Path $package 'scripts\HyperWatch.CollectorIdentity.psm1') -Force -PassThru
  foreach($record in $accounts){
    $resolved=& $identityModule {param($account) Resolve-HyperWatchIdentityAccount -Account $account} ('.\'+$record.Name)
    if($resolved.sid -ne $record.Sid -or $resolved.qualifiedName -ne $record.Account){throw 'SCM local-account notation did not resolve to the exact disposable SAM SID.'}
    $request=@{kind='service-account';account=$record.Account;password=$record.Password}
    if($previous){$request.previousPassword=$previous.Password}
    $validation=Invoke-NativeFixtureApi POST '/api/settings/collection-identity/validate' $headers $request
    if(-not $validation.ok -or -not $validation.credentialValidated -or $validation.sid -ne $record.Sid){throw 'Actual service-logon validation failed.'}
    $applied=Invoke-NativeFixtureApi PUT '/api/settings/collection-identity' $headers $request
    if(-not $applied.ok -or -not $applied.collectorRestarted -or $applied.status.configuredSid -ne $record.Sid){throw 'Conventional account Apply did not restart the real Collector under the requested SID.'}
    Wait-NativeFixture $install
    $system=Wait-NativeCollectorIdentity $headers $record.Sid
    if($system.services.collector.sid -ne $record.Sid -or $system.services.collector.state -ne 'ready'){
      throw 'Collector IPC did not attest the new runtime SID.'
    }
    if((Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore'").ProcessId -ne $corePid -or (Get-CimInstance Win32_Service -Filter "Name='HyperWatchHostHelper'").ProcessId -ne $helperPid){throw 'Collector handoff restarted Core or HostHelper.'}
    $status=Invoke-NativeFixtureApi GET '/api/settings/collection-identity' $headers
    if($status.configuredSid -ne $record.Sid -or -not $status.serviceManaged -or -not $status.running){throw 'Collector configured/runtime identity mismatch.'}
    $restart=Invoke-NativeFixtureApi POST '/api/settings/collection-identity/restart' $headers @{}
    if(-not $restart.ok -or -not $restart.collectorRestarted){throw 'Native Collector restart failed.'}
    Wait-NativeFixture $install
    $null=Wait-NativeCollectorIdentity $headers $record.Sid
    $previous=$record
  }
  $backup=Invoke-RestMethod -Method POST -Uri 'http://127.0.0.1:8787/api/system/backup' -Headers $headers -ContentType 'application/json' -Body '{}' -TimeoutSec 125
  if($backup.validation -ne 'passed' -or -not $backup.sameHostRollbackReady -or -not $backup.backupPath){throw 'Native browser backup did not capture protected same-host recovery material.'}
  if((Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore'").ProcessId -ne $corePid){throw 'Native browser backup restarted Core.'}
  $before=Invoke-NativeFixtureApi GET '/api/settings/collection-identity' $headers
  $credentialRejected=$false
  try{
    $bad=Invoke-NativeFixtureApi PUT '/api/settings/collection-identity' $headers @{kind='service-account';account=$accounts[0].Account;password='IntentionallyWrong!';previousPassword=$accounts[1].Password}
    if($bad.ok){throw 'Invalid credentials unexpectedly applied.'}
  }catch{
    if($_.Exception.Message -eq 'Invalid credentials unexpectedly applied.'){throw}
    $response=$_.Exception.Response
    if($null -eq $response -or [int]$response.StatusCode -ne 502){throw}
    $body=$_.ErrorDetails.Message
    if(-not $body){
      $reader=New-Object IO.StreamReader($response.GetResponseStream())
      try{$body=$reader.ReadToEnd()}finally{$reader.Dispose()}
    }
    # SCM error 1069 proves service logon rejected the supplied password;
    # a busy request, transport failure, or unrelated helper error cannot pass.
    $credentialRejected=([string]$body -match 'Credential probe rejected service logon\. Windows error 1069\.')
    if(-not $credentialRejected){throw 'Wrong-password test did not prove SCM credential rejection.'}
  }
  if(-not $credentialRejected){throw 'Wrong-password request returned without proven credential rejection.'}
  $after=Invoke-NativeFixtureApi GET '/api/settings/collection-identity' $headers
  if($after.configuredSid -ne $before.configuredSid -or -not $after.running){throw 'Invalid credentials changed the live Collector identity.'}
  if(-not $after.restartRequired){throw 'Failed native Apply did not retain durable uncertainty.'}
  Restart-Service HyperWatchCore -ErrorAction Stop
  # A pending journal intentionally keeps /api/health at 503 after startup.
  # Wait for the recovery endpoint instead of requiring collection readiness.
  $reloaded=$null;$reloadWatch=[Diagnostics.Stopwatch]::StartNew()
  do{
    try{$reloaded=Invoke-NativeFixtureApi GET '/api/settings/collection-identity' $headers;break}catch{}
    Start-Sleep -Milliseconds 250
  }while($reloadWatch.Elapsed.TotalSeconds -lt 30)
  if(-not $reloaded){throw 'Core did not expose identity recovery after restart.'}
  if(-not $reloaded.restartRequired){throw 'Core restart discarded pending native identity operation state.'}
  $recovered=Invoke-NativeFixtureApi POST '/api/settings/collection-identity/restart' $headers @{}
  if(-not $recovered.collectorRestarted -or $recovered.status.restartRequired){throw 'Native Collector restart did not prove recovery.'}
  $recoveryStatus=Invoke-NativeFixtureApi GET '/api/settings/collection-identity' $headers
  if($recoveryStatus.restartRequired){throw 'Successful native recovery left the identity journal pending.'}
  $denied=$false
  try{Invoke-WebRequest 'http://127.0.0.1:8787/api/system' -Headers @{'x-hyperwatch-proxy-secret'=$headers['x-hyperwatch-proxy-secret']} -UseBasicParsing|Out-Null}catch{$denied=([int]$_.Exception.Response.StatusCode -in @(401,403))}
  if(-not $denied){throw 'Native identity fixture did not reject an unauthenticated system request.'}
  Write-Host 'Native conventional account validation, two-account handoff, Collector restart, invalid-credential preservation, durable uncertainty recovery, privileged browser backup and stable Core/HostHelper proof passed.'
}catch{
  if(Test-Path $work){Save-NativeFixtureFailure $work $install $logs $_.Exception.Message}
  throw
}finally{
  $env:HYPERWATCH_INSTALL_TEST_MODE=$oldMode;$env:NODE_ENV=$oldNode
  if(Test-Path $work){
    try{
    Remove-TestRuntime $work $install $vault
    if($access){Remove-NativeFixtureAccess $package $accessPath}
    foreach($record in $accounts){
      if($record.Granted){[HyperWatchFixtureLogon]::Set($record.Sid,$false)}
      $user=Get-LocalUser -Name $record.Name -ErrorAction Stop
      if($user.Sid.Value -ne $record.Sid){throw 'Disposable account SID changed; refusing cleanup.'}
      Remove-LocalUser -Name $record.Name -ErrorAction Stop
      $record.Password=$null
    }
    $resolved=[IO.Path]::GetFullPath($work)
    if($resolved -notmatch '\\HyperWatchIdentitySurrogate\.[0-9a-f]{32}$'){throw 'Unsafe identity cleanup root.'}
    Remove-Item -LiteralPath $resolved -Recurse -Force
    }catch{Save-NativeFixtureFailure $work $install $logs ('Cleanup: '+$_.Exception.Message);throw}
  }
}
exit 0
