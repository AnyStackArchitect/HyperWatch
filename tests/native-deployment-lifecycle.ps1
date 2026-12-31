# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# The supported 1.3 service baseline; pre-1.3 upgrades are rejected by Setup.
$ErrorActionPreference='Stop'
$RepoRoot=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
. (Join-Path $PSScriptRoot 'helpers\Assert-TestTaskOwnership.ps1')
. (Join-Path $PSScriptRoot 'helpers\Native-ServiceFixture.ps1')
. (Join-Path $PSScriptRoot 'helpers\Native-IisRollbackFixture.ps1')
$work=Join-Path $env:ProgramData ('HyperWatchLifecycleGate.'+[guid]::NewGuid().ToString('N'))
$install=Join-Path $work 'install';$data=Join-Path $work 'data';$logs=Join-Path $data 'logs'
$vault=Join-Path $env:ProgramData 'HyperWatch-CollectorVault'
$accessPath=Join-Path $env:ProgramData 'HyperWatch-Setup\access-groups.json'
$saved=@{}
foreach($name in @('NODE_ENV','HYPERWATCH_INSTALL_TEST_MODE','HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS','HYPERWATCH_TEST_FAIL_REPAIR_DURING_SNAPSHOT','HYPERWATCH_TEST_FAIL_REPAIR_AFTER_FILES','HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY','HYPERWATCH_TEST_FAIL_RESTORE_POST_START')){$saved[$name]=[Environment]::GetEnvironmentVariable($name,'Process')}
$env:NODE_ENV='test';$env:HYPERWATCH_INSTALL_TEST_MODE='true'
$package=$null;$access=$null
function Assert-NativeServices([string]$State='Running'){
  foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
    if([string](Get-Service -Name $name -ErrorAction Stop).Status -ne $State){throw "Native service state mismatch: $name expected $State"}
  }
  if(@(Get-ScheduledTask -TaskPath '\'|Where-Object TaskName -in @('HyperWatch','HyperWatch Identity Helper')).Count){throw 'Native lifecycle created legacy scheduled tasks.'}
}
function Assert-NativeCoreLogWrite($Headers){
  # This endpoint executes writableProbe inside the actual Core service,
  # rather than proving an elevated test runner can write to the directory.
  $response=$null
  try{
    $response=Invoke-WebRequest -Uri 'http://127.0.0.1:8787/api/system/self-test' -Method Post -Headers $Headers -ContentType 'application/json' -Body '{}' -UseBasicParsing -TimeoutSec 60
    $result=$response.Content|ConvertFrom-Json
  }catch{
    if(-not $_.Exception.Response){throw}
    $reader=[IO.StreamReader]::new($_.Exception.Response.GetResponseStream())
    try{$result=$reader.ReadToEnd()|ConvertFrom-Json}finally{$reader.Dispose()}
  }
  $check=@($result.checks|Where-Object id -eq 'log-write')
  if($check.Count -ne 1 -or $check[0].ok -ne $true){throw 'Actual Core service token cannot write its configured log directory'}
  Write-Host 'Actual Core service-token log write passed.'
}
function Assert-NativeCoreOnlyConfigAcl([string]$Path) {
  $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
  $coreSid=([System.Security.Principal.NTAccount]::new('NT SERVICE\HyperWatchCore')).Translate([System.Security.Principal.SecurityIdentifier]).Value
  $expected=@('S-1-5-18','S-1-5-32-544',$coreSid)
  $actual=@($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))
  if(-not $acl.AreAccessRulesProtected -or $actual.Count -ne 3){
    throw 'Rolled-back Core config did not retain exactly three protected access rules.'
  }
  foreach($rule in $actual){
    if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow -or
       $rule.IdentityReference.Value -notin $expected -or $rule.IsInherited){
      throw ('Rolled-back Core config grants unexpected access: '+$rule.IdentityReference.Value)
    }
    if($rule.IdentityReference.Value -eq $coreSid){
      $unsafe=[System.Security.AccessControl.FileSystemRights]::Write -bor
        [System.Security.AccessControl.FileSystemRights]::ChangePermissions -bor
        [System.Security.AccessControl.FileSystemRights]::TakeOwnership
      if(($rule.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::Read) -ne [System.Security.AccessControl.FileSystemRights]::Read -or
         ($rule.FileSystemRights -band $unsafe) -ne 0){
        throw 'Core config service principal did not retain read-only access.'
      }
    }
  }
}
function Assert-Record($Headers){
  $value=Invoke-NativeFixtureApi GET '/api/settings/smtp' $Headers
  if($value.username -ne 'svc-recovery' -or -not $value.passwordConfigured -or $value.PSObject.Properties.Name -contains 'password'){throw 'Encrypted SMTP application state was not restored or password leaked.'}
}
try{
  Assert-HyperWatchTestHostIdle
  if(Test-Path $vault){throw 'BLOCKED: existing Collector vault.'}
  New-HyperWatchProtectedTestRoot $work
  $package=New-NativeFixturePackage $RepoRoot $work
  $access=New-NativeFixtureAccess $package $accessPath
  # Invalid production role metadata must be rejected before any path or service mutation.
  $bad=Join-Path $work 'invalid-role-install'
  $oldPreference=$ErrorActionPreference
  try{
    $ErrorActionPreference='Continue'
    $invalidOutput=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $package 'scripts\Install-HyperWatch.ps1') -SourcePath $package -InstallPath $bad -DataPath ($bad+'-data') -LogPath ($bad+'-logs') -AuthorizationMode bridge-role -AdminGroupSid ('S-1-5-32-544'+[Environment]::NewLine+'Injected') -OperatorGroupSid 'S-1-5-32-545' -ReaderGroupSid 'S-1-5-32-546' 2>&1
    $invalidExit=$LASTEXITCODE;$invalidOutput|Out-Host
  }finally{$ErrorActionPreference=$oldPreference}
  if($invalidExit -eq 0 -or ($invalidOutput|Out-String) -notmatch 'Bridge-role authorization SID is invalid'){throw 'Invalid bridge role metadata did not fail specifically on SID preflight.'}
  foreach($path in @($bad,$bad+'-data',$bad+'-logs')){if(Test-Path $path){throw 'Invalid role preflight mutated host paths.'}}
  foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw 'Invalid role preflight registered service state.'}}
  $corrupt=Join-Path $work 'corrupt-package';Copy-Item $package $corrupt -Recurse
  Add-Content (Join-Path $corrupt 'public\app.js') '// invalid package fixture'
  if((Install-NativeFixture $corrupt $install $data $logs $access) -eq 0){throw 'Corrupt package was installed.'}
  if(Test-Path $install){throw 'Corrupt package mutated the install path.'}
  $missing=Join-Path $work 'missing-runtime-package';Copy-Item $package $missing -Recurse
  Remove-Item -LiteralPath (Join-Path $missing 'runtime\node\node.exe') -Force
  if((Install-NativeFixture $missing $install $data $logs $access) -eq 0 -or $script:NativeInstallLastOutput -notmatch 'node\.exe'){throw 'Missing private runtime did not fail package preflight.'}
  foreach($path in @($install,$data,$logs)){if(Test-Path $path){throw 'Missing runtime preflight mutated host paths.'}}
  $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS='true'
  if((Install-NativeFixture $package $install $data $logs $access) -eq 0){throw 'Injected installation failure succeeded.'}
  $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS=$null
  foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw "Installation rollback left $name registered."}}
  if((Test-Path $install) -or (Test-Path $data) -or (Test-Path $vault)){throw 'Installation rollback left owned application/data/vault behind.'}
  # Rollback must preserve caller-created empty paths, rather than adopting/deleting them.
  $emptyInstall=Join-Path $work 'empty-install';$emptyData=Join-Path $work 'empty-data';$emptyLogs=Join-Path $work 'empty-logs'
  Import-Module (Join-Path $package 'scripts\HyperWatch.ProtectedState.psm1') -ErrorAction Stop
  New-Item -ItemType Directory -Path $emptyInstall|Out-Null
  Initialize-HyperWatchStateDirectory $emptyData
  Initialize-HyperWatchStateDirectory $emptyLogs
  $before=@{}
  foreach($path in @($emptyInstall,$emptyData,$emptyLogs)){$before[$path]=Get-HyperWatchFreshRootCustody $path -Application:($path -eq $emptyInstall)}
  $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS='true'
  if((Install-NativeFixture $package $emptyInstall $emptyData $emptyLogs $access) -eq 0){throw 'Injected empty-destination failure succeeded.'}
  $env:HYPERWATCH_TEST_FAIL_INSTALL_AFTER_TASKS=$null
  if(($script:NativeInstallLastOutput -replace '\s+',' ') -notmatch 'Injected clean-install failure after task registration'){throw 'The clean Install did not reach the intended rollback point.'}
  foreach($path in @($emptyInstall,$emptyData,$emptyLogs)){
    $after=Get-HyperWatchFreshRootCustody $path -Application:($path -eq $emptyInstall)
    if($after.identity -cne $before[$path].identity -or $after.security -cne $before[$path].security){throw 'Rollback changed the identity or permissions of an existing destination.'}
    if(-not(Test-Path $path -PathType Container) -or @(Get-ChildItem $path -Force).Count){throw 'Rollback did not preserve a pre-existing empty destination.'}
  }
  # An unrelated ordinary file defeats the entire removal preflight. Keep both
  # files intact until the test owner explicitly removes its own extra file.
  $claim=Initialize-HyperWatchFreshRoot $emptyInstall $before[$emptyInstall] -Application
  $registered=Join-Path $emptyInstall 'recorded.txt'
  $unregistered=Join-Path $emptyInstall 'unregistered.txt'
  [IO.File]::WriteAllText($registered,'installer fixture')
  Add-HyperWatchFreshEntry $claim $registered $false
  [IO.File]::WriteAllText($unregistered,'caller fixture')
  $refused=$false
  try{Restore-HyperWatchFreshClaim $claim}catch{$refused=$_.Exception.Message -like '*unrecognized or replaced*'}
  if(-not $refused -or [IO.File]::ReadAllText($unregistered) -cne 'caller fixture' -or [IO.File]::ReadAllText($registered) -cne 'installer fixture'){
    throw 'Rollback did not preserve both files after the ownership mismatch.'
  }
  [IO.File]::Delete($unregistered)
  Restore-HyperWatchFreshClaim $claim
  $restored=Get-HyperWatchFreshRootCustody $emptyInstall -Application
  if($restored.identity -cne $before[$emptyInstall].identity -or $restored.security -cne $before[$emptyInstall].security){
    throw 'Selective rollback did not restore the same caller-owned directory and ACL.'
  }
  Test-NativeIisRollbackFixture $package $work $access
  if((Install-NativeFixture $package $install $data $logs $access) -ne 0){throw 'Current native deployment failed.'}
  Wait-NativeFixture $install;Assert-NativeServices
  $headers=Get-NativeFixtureHeaders $install
  Assert-NativeCoreLogWrite $headers
  Invoke-NativeFixtureApi PUT '/api/settings/smtp' $headers @{auth='login';security='starttls';username='svc-recovery';password='recovery-secret'}|Out-Null

  # Only this supported native fixture has a Setup-compatible, protected
  # ownership ledger. Prove the real browser API backup succeeds here, not
  # in the DC gMSA test that intentionally has no owned local role groups.
  $corePidBeforeBackup=[int](Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore'" -ErrorAction Stop).ProcessId
  $browserBackup=Invoke-RestMethod -Uri 'http://127.0.0.1:8787/api/system/backup' -Method Post -Headers (Get-NativeFixtureRequestHeaders $headers) -ContentType 'application/json' -Body '{}' -TimeoutSec 125
  if($browserBackup.validation -ne 'passed' -or -not$browserBackup.sameHostRollbackReady -or
     $browserBackup.completeForRestore -ne $false -or -not$browserBackup.backupPath){
    throw 'Supported browser backup did not produce a validated, same-host recoverable snapshot with external bootstrap requirements.'
  }
  $browserBackupPath=[IO.Path]::GetFullPath([string]$browserBackup.backupPath)
  $authEvidence=Join-Path $browserBackupPath 'authorization-recovery.json'
  $manifestPath=Join-Path $browserBackupPath 'manifest.json'
  if(-not(Test-Path -LiteralPath $authEvidence -PathType Leaf) -or -not(Test-Path -LiteralPath $manifestPath -PathType Leaf)){
    throw 'Supported browser backup did not capture the protected authorization recovery evidence.'
  }
  $browserManifest=Get-Content -LiteralPath $manifestPath -Raw|ConvertFrom-Json
  $authHash=(Get-FileHash -LiteralPath $authEvidence -Algorithm SHA256).Hash.ToLowerInvariant()
  if($browserManifest.authorizationRecovery.name -ne 'authorization-recovery.json' -or
     $browserManifest.authorizationRecovery.sha256 -ne $authHash -or
     $browserManifest.authorizationRecovery.restorePolicy -ne 'evidence-only-host-bootstrap'){
    throw 'Supported browser backup authorization recovery manifest does not match the captured evidence.'
  }
  $corePidAfterBackup=[int](Get-CimInstance Win32_Service -Filter "Name='HyperWatchCore'" -ErrorAction Stop).ProcessId
  if($corePidBeforeBackup -le 0 -or $corePidAfterBackup -ne $corePidBeforeBackup){
    throw 'Supported browser backup unexpectedly restarted HyperWatch Core.'
  }
  Write-Host 'Supported browser backup captured protected authorization evidence without restarting Core.'
  $config=Join-Path $install 'config\hyperwatch.env.ps1';$hash=(Get-FileHash $config).Hash
  $appFile=Join-Path $install 'public\app.js';$appHash=(Get-FileHash $appFile).Hash
  $env:HYPERWATCH_TEST_FAIL_REPAIR_DURING_SNAPSHOT='true'
  if((Install-NativeFixture $package $install $data $logs $access -Repair) -eq 0){throw 'Injected partial Repair snapshot failure succeeded.'}
  $env:HYPERWATCH_TEST_FAIL_REPAIR_DURING_SNAPSHOT=$null
  if((Get-FileHash $appFile).Hash -ne $appHash -or (Get-FileHash $config).Hash -ne $hash){throw 'Partial Repair snapshot changed original application/config.'}
  Wait-NativeFixture $install;Assert-NativeServices;Assert-Record $headers
  Assert-NativeCoreLogWrite $headers
  Add-Content (Join-Path $install 'public\app.js') '// damaged installed file'
  $damagedHash=(Get-FileHash $appFile).Hash
  $logSddlBeforeFailedRepair=(Get-Acl -LiteralPath $logs).Sddl
  $env:HYPERWATCH_TEST_FAIL_REPAIR_AFTER_FILES='true'
  if((Install-NativeFixture $package $install $data $logs $access -Repair) -eq 0){throw 'Injected Repair failure succeeded.'}
  $env:HYPERWATCH_TEST_FAIL_REPAIR_AFTER_FILES=$null
  if((Get-Acl -LiteralPath $logs).Sddl -ne $logSddlBeforeFailedRepair){throw 'Failed Repair changed the protected nested log ACL'}
  Wait-NativeFixture $install;Assert-NativeServices
  Assert-NativeCoreLogWrite $headers
  if((Get-FileHash $config).Hash -ne $hash){throw 'Failed Repair altered host configuration.'}
  if((Get-FileHash $appFile).Hash -ne $damagedHash){throw 'Failed Repair did not restore the exact pre-Repair application payload.'}
  $staleFile=Join-Path $install 'public\stale-package-fixture.js';'stale'|Set-Content $staleFile
  $publicDir=Join-Path $install 'public'
  $originalPublicAcl=Get-Acl -LiteralPath $publicDir -ErrorAction Stop
  $appBeforeUnsafeRepair=(Get-FileHash -LiteralPath $appFile -Algorithm SHA256).Hash
  $configBeforeUnsafeRepair=(Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
  # An untrusted writable installation must be rejected before any installed
  # helper is run. Do not let Repair itself execute from this unsafe tree.
  & (Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe') $publicDir /grant '*S-1-5-32-545:(OI)(CI)(M)'|Out-Host
  if($LASTEXITCODE -ne 0){throw 'Unsafe Repair ACL fixture could not be established.'}
  try{
    if((Install-NativeFixture $package $install $data $logs $access -Repair) -eq 0){
      throw 'Repair accepted an installation writable by untrusted Users.'
    }
    if($script:NativeInstallLastOutput -notmatch 'Installed execution path is mutable by an untrusted principal\.'){
      throw 'Unsafe Repair was rejected for a reason other than execution-path trust.'
    }
    if((Get-FileHash -LiteralPath $appFile -Algorithm SHA256).Hash -ne $appBeforeUnsafeRepair -or
       (Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash -ne $configBeforeUnsafeRepair -or
       -not(Test-Path -LiteralPath $staleFile)){
      throw 'Rejected unsafe Repair modified the installed application or configuration.'
    }
    Wait-NativeFixture $install;Assert-NativeServices;Assert-Record $headers
  }finally{
    # Restore only the test-owned ACL fixture from its captured known-good
    # descriptor; real operator remediation requires trusted ACL repair.
    Set-Acl -LiteralPath $publicDir -AclObject $originalPublicAcl -ErrorAction Stop
  }
  if((Get-Acl -LiteralPath $publicDir -ErrorAction Stop).Sddl -ne $originalPublicAcl.Sddl){
    throw 'Unsafe Repair ACL fixture was not restored to the original security descriptor.'
  }
  if((Install-NativeFixture $package $install $data $logs $access -Repair) -ne 0){throw 'Native Repair failed after restoring trusted ACLs.'}
  Wait-NativeFixture $install;Assert-NativeServices;Assert-Record $headers
  Assert-NativeCoreLogWrite $headers
  if((Get-FileHash (Join-Path $install 'public\app.js')).Hash -ne (Get-FileHash (Join-Path $package 'public\app.js')).Hash){throw 'Repair did not recover the package-owned file.'}
  if((Get-FileHash $config).Hash -ne $hash){throw 'Repair changed host configuration.'}
  if(Test-Path $staleFile){throw 'Repair left a stale package-owned public file.'}
  foreach($rule in (Get-Acl (Join-Path $install 'public')).Access){
    $sid=$rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
    if($sid -eq 'S-1-5-32-545' -and $rule.AccessControlType -eq 'Allow' -and ($rule.FileSystemRights -band [Security.AccessControl.FileSystemRights]::Write)){throw 'Repair left Users writable application ACLs.'}
  }
  Stop-Service HyperWatchHostHelper
  (Get-Service HyperWatchHostHelper).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20))
  if((Install-NativeFixture $package $install $data $logs $access -Repair) -ne 0){throw 'Repair with intentionally stopped HostHelper failed.'}
  if((Get-Service HyperWatchHostHelper).Status -ne 'Stopped' -or (Get-CimInstance Win32_Service -Filter "Name='HyperWatchHostHelper'").StartMode -ne 'Auto'){throw 'Repair failed to preserve stopped/enabled HostHelper state.'}
  Start-Service HyperWatchHostHelper
  Wait-NativeFixture $install
  Set-NativeFixtureConfig $config 'HYPERWATCH_AUTH_POWERSHELL' 'C:\Legacy\source-auth-override.exe'
  Set-NativeFixtureConfig $config 'HYPERWATCH_IDENTITY_HELPER_TIMEOUT_MS' '29999'
  Set-NativeFixtureConfig $config 'HYPERWATCH_LOG_MAX_BYTES' '1048576'
  Set-NativeFixtureConfig $config 'HYPERWATCH_LOG_KEEP_FILES' '2'
  $raw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $install 'scripts\Backup-HyperWatch.ps1') -InstallPath $install -Reason 'native-1.3-recovery-gate'
  if($LASTEXITCODE -ne 0){throw 'Native backup failed.'}
  $backup=$raw|Select-Object -Last 1|ConvertFrom-Json
  if(-not $backup.validation.ok -or -not $backup.manifest.sameHostRollbackReady -or $backup.manifest.completeForRestore){throw 'Backup provenance or external-bootstrap contract failed.'}
  $external=Join-Path $work 'external-recovery';Copy-Item $backup.backupDir $external -Recurse
  Remove-TestRuntime $work $install $vault
  $sourceRoleSids=@($access.groups|ForEach-Object sid)
  Remove-NativeFixtureAccess $package $accessPath
  $access=$null
  $access=New-NativeFixtureAccess $package $accessPath
  if(@($access.groups|Where-Object {$sourceRoleSids -contains $_.sid}).Count){throw 'Rebuilt-host role fixture reused a source role SID.'}
  foreach($path in @($install,$data,$logs)){
    $resolved=[IO.Path]::GetFullPath($path);if(-not $resolved.StartsWith($work+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'Unsafe disposable path.'}
    if(Test-Path $resolved){Remove-Item -LiteralPath $resolved -Recurse -Force}
  }
  $data=Join-Path $work 'rebuilt-data';$logs=Join-Path $work 'rebuilt-logs'
  if((Install-NativeFixture $package $install $data $logs $access) -ne 0){throw 'Clean-host native deployment failed.'}
  Wait-NativeFixture $install
  Assert-NativeCoreLogWrite (Get-NativeFixtureHeaders $install)
  $config=Join-Path $install 'config\hyperwatch.env.ps1';$targetProxy=(Get-NativeFixtureHeaders $install)['x-hyperwatch-proxy-secret']
  Set-NativeFixtureConfig $config 'HYPERWATCH_LOG_KEEP_FILES' '7'
  $restore=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $install 'scripts\Restore-HyperWatchBackup.ps1'),'-InstallPath',$install,'-BackupPath',$external)
  & powershell.exe @restore|Out-Host
  if($LASTEXITCODE -eq 0){throw 'Restore accepted missing external bootstrap confirmation.'}
  $restore+='-ExternalBootstrapReady'
  $targetAccessHash=(Get-FileHash -LiteralPath $accessPath).Hash
  Stop-Service HyperWatchHostHelper
  (Get-Service HyperWatchHostHelper).WaitForStatus('Stopped',[TimeSpan]::FromSeconds(20))
  & powershell.exe @restore|Out-Host
  if($LASTEXITCODE -ne 0){throw 'Native restore to rebuilt host failed.'}
  if((Get-Service HyperWatchHostHelper).Status -ne 'Stopped' -or (Get-CimInstance Win32_Service -Filter "Name='HyperWatchHostHelper'").StartMode -ne 'Auto'){throw 'Restore failed to preserve stopped/enabled HostHelper state.'}
  Start-Service HyperWatchHostHelper
  Wait-NativeFixture $install;Assert-NativeServices
  $headers=Get-NativeFixtureHeaders $install;Assert-Record $headers
  & (Join-Path $install 'runtime\node\node.exe') (Join-Path $PSScriptRoot 'helpers\Assert-RestoredSecret.mjs') $install $data
  if($LASTEXITCODE -ne 0){throw 'Restored encryption state could not recover the original synthetic SMTP credential.'}
  if($env:HYPERWATCH_DATA_DIR -ne $data -or $env:HYPERWATCH_LOG_DIR -ne $logs -or $headers['x-hyperwatch-proxy-secret'] -ne $targetProxy){throw 'Restore replaced rebuilt-host paths or proxy trust with stale source state.'}
  foreach($name in @('HYPERWATCH_AUTH_POWERSHELL','HYPERWATCH_IDENTITY_HELPER_TIMEOUT_MS','HYPERWATCH_LOG_MAX_BYTES')){
    if(Select-String -LiteralPath $config -Pattern ('^\s*\$env:'+$name+'\s*=') -Quiet){throw "Restore preserved stale source-host override $name"}
  }
  if($env:HYPERWATCH_LOG_KEEP_FILES -ne '7' -or $env:HYPERWATCH_GROUP_SOURCE -ne 'bridge-role'){throw 'Restore replaced rebuilt-host log retention or role authorization mode.'}
  $raw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $install 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode Status -StatePath $accessPath
  if($LASTEXITCODE -ne 0){throw 'Restored-host role state could not be validated.'}
  $restoredAccess=$raw|Select-Object -Last 1|ConvertFrom-Json
  if(-not $restoredAccess.ok){throw 'Restored-host role state is invalid.'}
  if((Get-FileHash -LiteralPath $accessPath).Hash -ne $targetAccessHash){throw 'Restore modified the target host authorization ownership ledger.'}
  foreach($group in $access.groups){
    $actual=@($restoredAccess.groups|Where-Object role -eq $group.role)
    if($actual.Count -ne 1 -or $actual[0].sid -ne $group.sid -or $sourceRoleSids -contains $actual[0].sid){throw 'Restore replaced rebuilt-host role SID ownership with source-host role state.'}
  }
  $env:NODE_ENV='test';$env:HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY='true'
  $preInjectedRollbackConfigHash=(Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash
  & powershell.exe @restore|Out-Host
  if($LASTEXITCODE -eq 0){throw 'Injected payload-apply Restore failure succeeded.'}
  $env:HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY=$null
  if((Get-FileHash -LiteralPath $config -Algorithm SHA256).Hash -ne $preInjectedRollbackConfigHash){
    throw 'Injected Restore rollback changed the rebuilt-host config content.'
  }
  Assert-NativeCoreOnlyConfigAcl $config
  Wait-NativeFixture $install;Assert-NativeServices;Assert-Record $headers
  $env:NODE_ENV='test';$env:HYPERWATCH_TEST_FAIL_RESTORE_POST_START='true'
  & powershell.exe @restore|Out-Host
  if($LASTEXITCODE -eq 0){throw 'Injected post-start Restore validation failure succeeded.'}
  $env:HYPERWATCH_TEST_FAIL_RESTORE_POST_START=$null
  Assert-NativeServices 'Stopped'
  foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
    if((Get-CimInstance Win32_Service -Filter "Name='$name'").StartMode -ne 'Disabled'){throw "Failed Restore left $name enabled."}
  }
  $raw=& (Join-Path $install 'runtime\node\node.exe') (Join-Path $install 'scripts\hyperwatch-lifecycle.mjs') status
  if($LASTEXITCODE -ne 0){throw 'Failed Restore lifecycle status could not be read.'}
  $status=$raw|ConvertFrom-Json
  if($status.lifecycle.lastRestore.status -ne 'failed-post-restore-validation' -or -not $status.lifecycle.lastRestore.validationFailedAt -or [IO.Path]::GetFullPath($status.lifecycle.lastRestore.source) -ne [IO.Path]::GetFullPath($external)){throw 'Post-restore failure was not recorded against the exact backup source.'}
  Write-Host 'Native 1.3 deployment, Repair rollback, encrypted backup/rebuilt-host restore, and fail-closed recovery validation passed.'
}catch{
  Save-NativeFixtureFailure $work $install $logs $_.Exception.Message
  throw
}finally{
  foreach($name in $saved.Keys){[Environment]::SetEnvironmentVariable($name,$saved[$name],'Process')}
  if(Test-Path $work){
    try{
    Remove-TestRuntime $work $install $vault
    if($access){Remove-NativeFixtureAccess $package $accessPath}
    $resolved=[IO.Path]::GetFullPath($work)
    if($resolved -notmatch '\\HyperWatchLifecycleGate\.[0-9a-f]{32}$'){throw 'Unsafe lifecycle cleanup root.'}
    Remove-Item -LiteralPath $resolved -Recurse -Force
    }catch{Save-NativeFixtureFailure $work $install $logs ('Cleanup: '+$_.Exception.Message);throw}
  }
}
exit 0
