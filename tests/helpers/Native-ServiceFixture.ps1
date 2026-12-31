# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

function Get-TestOwnedProcesses([string]$InstallPath){
  $full=[IO.Path]::GetFullPath($InstallPath)
  return @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue|Where-Object{
    $_.ProcessId-ne$PID -and $_.Name-in@('node.exe','powershell.exe','pwsh.exe','HyperWatch.ServiceHost.exe') -and
    -not[string]::IsNullOrWhiteSpace([string]$_.CommandLine) -and
    ([string]$_.CommandLine).IndexOf($full,[StringComparison]::OrdinalIgnoreCase)-ge0
  })
}
function Save-NativeFixtureFailure([string]$Root,[string]$Install,[string]$Logs,[string]$ErrorText){
  $evidence=$env:HYPERWATCH_NATIVE_EVIDENCE
  if(-not $evidence){$evidence=Join-Path ([IO.Path]::GetTempPath()) ('hw-native-'+$env:GITHUB_RUN_ID+'-'+$env:GITHUB_RUN_ATTEMPT)}
  $target=Join-Path $evidence (Split-Path -Leaf $Root)
  New-Item -ItemType Directory -Path $target -Force|Out-Null
  $source=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
  $commit=[string](& git -c "safe.directory=$source" -C $source rev-parse HEAD)
  $tree=[string](& git -c "safe.directory=$source" -C $source rev-parse 'HEAD^{tree}')
  @{commit=$commit.Trim();tree=$tree.Trim();runId=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT;error=$ErrorText;testRoot=$Root}|ConvertTo-Json|Set-Content (Join-Path $target 'failure.json') -Encoding UTF8
  Get-CimInstance Win32_Service|Where-Object Name -Like 'HyperWatch*'|Select-Object Name,State,StartMode,StartName,ProcessId,PathName|ConvertTo-Json|Set-Content (Join-Path $target 'services.json') -Encoding UTF8
  if($Logs -and (Test-Path $Logs)){Get-ChildItem -LiteralPath $Logs -File -Filter '*.log'|Copy-Item -Destination $target}
  if(Test-Path $Root){
    $ledgers=@(Get-ChildItem -LiteralPath $Root -Recurse -File -Filter 'access-groups.json')
    for($i=0;$i -lt $ledgers.Count;$i++){
      Copy-Item -LiteralPath $ledgers[$i].FullName -Destination (Join-Path $target ('owned-access-groups-'+$i+'.json'))
    }
  }
}

function New-NativeFixturePackage([string]$RepoRoot,[string]$Root){
  $commit=(& git -c "safe.directory=$RepoRoot" -C $RepoRoot rev-parse HEAD).Trim()
  if($LASTEXITCODE -ne 0){throw 'Candidate SHA unavailable.'}
  $raw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Build-HyperWatchPackage.ps1') -SourcePath $RepoRoot -OutputDirectory (Join-Path $Root 'artifacts') -SourceCommit $commit
  if($LASTEXITCODE -ne 0){throw 'Native fixture package build failed.'}
  $build=$raw|Select-Object -Last 1|ConvertFrom-Json
  & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\Test-HyperWatchPackage.ps1') -PackagePath $build.zipPath -ExpectedVersion '1.3.9' -ExpectedSourceCommit $commit|Out-Host
  if($LASTEXITCODE -ne 0){throw 'Native fixture package validation failed.'}
  $package=Join-Path $Root 'package'
  Expand-Archive -LiteralPath $build.zipPath -DestinationPath $package
  return $package
}
function New-NativeFixtureAccess([string]$Package,[string]$StatePath){
  Assert-HyperWatchLocalAccountTestHost
  Repair-OwnedNativeFixtureRoles
  if(Test-Path $StatePath){throw 'BLOCKED: existing access ownership ledger.'}
  foreach($name in @('HyperWatch Administrators','HyperWatch Operators','HyperWatch Readers')){
    if(Get-LocalGroup -Name $name -ErrorAction SilentlyContinue){throw "BLOCKED: existing access group $name"}
  }
  $raw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $Package 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode Ensure -StatePath $StatePath -BootstrapPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent().Name)
  if($LASTEXITCODE -ne 0){throw 'Native fixture role provisioning failed.'}
  return ($raw|Select-Object -Last 1|ConvertFrom-Json)
}
function Repair-OwnedNativeFixtureRoles {
  Assert-HyperWatchLocalAccountTestHost
  Assert-HyperWatchTestHostIdle
  $globalLedger=Join-Path $env:ProgramData 'HyperWatch-Setup/access-groups.json'
  if(Test-Path $globalLedger){return}
  $groups=@(Get-LocalGroup -Name 'HyperWatch*' -ErrorAction SilentlyContinue)
  if(-not $groups.Count){return}
  $source=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
  foreach($root in @(Get-ChildItem -LiteralPath $env:ProgramData -Directory | Where-Object Name -match '^HyperWatchStep2Setup\.[0-9a-f]{32}$')){
    foreach($ledger in @(Get-ChildItem -LiteralPath $root.FullName -Recurse -File -Filter 'access-groups.json')){
      Assert-ProtectedNativeFixtureLedger $root.FullName $ledger.FullName
      $state=Get-Content -LiteralPath $ledger.FullName -Raw|ConvertFrom-Json
      $records=@($state.groups)
      if($records.Count -ne 3){continue}
      $matches=@($records|Where-Object {
        $record=$_
        @($groups|Where-Object {$_.Name -eq $record.name -and $_.SID.Value -eq $record.sid}).Count -eq 1
      })
      if($matches.Count -ne 3){continue}
      # Preserve the protected ledger before the production ownership manager
      # validates and removes exactly these failed test-created group SIDs.
      $evidence=$env:HYPERWATCH_NATIVE_EVIDENCE
      if(-not $evidence){throw 'Owned role recovery requires a diagnostics destination.'}
      $target=Join-Path $evidence ('owned-role-recovery-'+$root.Name)
      New-Item -ItemType Directory -Path $target -Force|Out-Null
      Copy-Item -LiteralPath $ledger.FullName -Destination (Join-Path $target 'access-groups-before.json')
      @{sourceLedger=$ledger.FullName;testRoot=$root.FullName;commit=$env:GITHUB_SHA;runId=$env:GITHUB_RUN_ID}|ConvertTo-Json|Set-Content (Join-Path $target 'identity.json')
      & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $source 'scripts/Manage-HyperWatchAccessGroups.ps1') -Mode RemoveOwned -StatePath $ledger.FullName|Out-Host
      if($LASTEXITCODE -ne 0){throw 'Owned failed-test role recovery failed.'}
      return
    }
  }
  Save-NativeRoleConflictDiagnostics $groups
  throw 'BLOCKED: existing HyperWatch role groups have no matching preserved test ownership ledger.'
}
function Save-NativeRoleConflictDiagnostics($Groups){
  $evidence=$env:HYPERWATCH_NATIVE_EVIDENCE
  if(-not $evidence){throw 'Role conflict diagnostics require an evidence destination.'}
  $target=Join-Path $evidence 'unowned-role-conflict'
  New-Item -ItemType Directory -Path $target -Force|Out-Null
  $Groups|Select-Object Name,@{n='sid';e={$_.SID.Value}},Description|ConvertTo-Json|Set-Content (Join-Path $target 'groups.json') -Encoding UTF8
  @($Groups|ForEach-Object {
    @{group=$_.Name;sid=$_.SID.Value;members=@(Get-LocalGroupMember -Group $_.Name -ErrorAction Stop|Select-Object Name,@{n='sid';e={$_.SID.Value}},PrincipalSource)}
  })|ConvertTo-Json -Depth 5|Set-Content (Join-Path $target 'current-members.json') -Encoding UTF8
  $roots=@(Get-ChildItem -LiteralPath $env:ProgramData -Directory|Where-Object Name -match '^HyperWatch(?:Step2Setup|IdentitySurrogate|LifecycleGate)\.[0-9a-f]{32}$')
  @($roots|ForEach-Object {
    @{root=$_.FullName;ledgers=@(Get-ChildItem -LiteralPath $_.FullName -Recurse -File -Filter 'access-groups.json'|Select-Object -ExpandProperty FullName)}
  })|ConvertTo-Json -Depth 4|Set-Content (Join-Path $target 'historical-roots.json') -Encoding UTF8
  # Read-only audit evidence can explain creation; it is never permission to
  # delete a group or manufacture a replacement ownership ledger.
  try{
    $events=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(4731,4732,4733,4734,4735);StartTime=(Get-Date).AddDays(-7)} -ErrorAction Stop|ForEach-Object {
      $xml=[xml]$_.ToXml();$fields=@{}
      foreach($field in $xml.Event.EventData.Data){$fields[[string]$field.Name]=[string]$field.'#text'}
      if($fields.TargetSid -in @($Groups|ForEach-Object {$_.SID.Value}) -or $fields.TargetUserName -in @('HyperWatch Administrators','HyperWatch Operators','HyperWatch Readers')){
        @{eventId=$_.Id;time=$_.TimeCreated.ToUniversalTime().ToString('o');group=$fields.TargetUserName;sid=$fields.TargetSid;creator=$fields.SubjectUserName;recordId=$_.RecordId;fields=$fields;xml=$_.ToXml()}
      }
    })
    ConvertTo-Json -InputObject $events -Depth 3|Set-Content (Join-Path $target 'group-creation-events.json') -Encoding UTF8
    Get-WinEvent -LogName Security -Oldest -MaxEvents 1 -ErrorAction Stop|Select-Object RecordId,TimeCreated|ConvertTo-Json|Set-Content (Join-Path $target 'oldest-security-record.json') -Encoding UTF8
    try{
      @((Get-WinEvent -FilterHashtable @{LogName='Security';Id=@(1102,4719);StartTime=(Get-Date).AddDays(-7)} -ErrorAction Stop)|ForEach-Object {$_.ToXml()})|ConvertTo-Json|Set-Content (Join-Path $target 'audit-continuity-events.json') -Encoding UTF8
    }catch{$_.Exception.Message|Set-Content (Join-Path $target 'audit-continuity-status.txt') -Encoding UTF8}
  }catch{$_.Exception.Message|Set-Content (Join-Path $target 'audit-unavailable.txt') -Encoding UTF8}
  try{
    Get-VM -ErrorAction Stop|Select-Object Name,State,Generation|ConvertTo-Json|Set-Content (Join-Path $target 'available-vms.json') -Encoding UTF8
    Get-VMNetworkAdapter -All -ErrorAction Stop|Select-Object VMName,SwitchName,IPAddresses|ConvertTo-Json -Depth 4|Set-Content (Join-Path $target 'vm-network.json') -Encoding UTF8
  }catch{$_.Exception.Message|Set-Content (Join-Path $target 'vm-inventory-unavailable.txt') -Encoding UTF8}
  $source=(Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
  @{commit=(& git -c "safe.directory=$source" -C $source rev-parse HEAD).Trim();tree=(& git -c "safe.directory=$source" -C $source rev-parse 'HEAD^{tree}').Trim();runId=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT}|ConvertTo-Json|Set-Content (Join-Path $target 'identity.json') -Encoding UTF8
}
function Assert-ProtectedNativeFixtureLedger([string]$Root,[string]$Ledger){
  $boundary=[IO.Path]::GetFullPath($Root).TrimEnd('\')
  $current=[IO.Path]::GetFullPath($Ledger)
  if(-not $current.StartsWith($boundary+'\',[StringComparison]::OrdinalIgnoreCase)){
    throw 'Historical fixture ledger is outside its proven root.'
  }
  while($true){
    $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'Historical fixture ownership cannot traverse reparse points.'}
    $acl=Get-Acl -LiteralPath $current -ErrorAction Stop
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if(-not $acl.AreAccessRulesProtected -or $owner -notin @('S-1-5-18','S-1-5-32-544')){
      throw 'Historical fixture root and ledger require protected trusted ownership.'
    }
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
      if($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin @('S-1-5-18','S-1-5-32-544')){
        throw 'Historical fixture ownership admits an untrusted ACL principal.'
      }
    }
    if($current.Equals($boundary,[StringComparison]::OrdinalIgnoreCase)){break}
    $current=Split-Path -Parent $current
  }
}
function Remove-NativeFixtureAccess([string]$Package,[string]$StatePath){
  if(Test-Path $StatePath){
    & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File (Join-Path $Package 'scripts\Manage-HyperWatchAccessGroups.ps1') -Mode RemoveOwned -StatePath $StatePath|Out-Host
    if($LASTEXITCODE -ne 0){throw 'Owned native fixture role cleanup failed.'}
  }
}
function Install-NativeFixture([string]$Package,[string]$Install,[string]$Data,[string]$Logs,$Access,[switch]$Repair,[string]$IisSitePath='',[string]$IisIdentity=''){
  $args=@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',(Join-Path $Package 'scripts\Install-HyperWatch.ps1'),'-SourcePath',$Package,'-InstallPath',$Install,'-DataPath',$Data,'-LogPath',$Logs,'-MonitoringProfile','Both','-AuthorizationMode','bridge-role')
  foreach($role in @('Admin','Operator','Reader')){
    $record=@($Access.groups|Where-Object role -eq $role)[0]
    if(-not $record.sid){throw "Native fixture is missing the $role SID."}
    $args+=@(('-'+$role+'GroupSid'),[string]$record.sid)
  }
  if($Repair){$args+='-Repair'}
  if($IisSitePath){$args+=@('-IisSitePath',$IisSitePath,'-IisAppPoolIdentity',$IisIdentity)}
  $args+=@('-TestLocalSystem','-TestNativeService')
  $oldPreference=$ErrorActionPreference
  try{
    $ErrorActionPreference='Continue'
    $output=& powershell.exe @args 2>&1
    $code=[int]$LASTEXITCODE
    $script:NativeInstallLastOutput=($output|Out-String)
    $output|Out-Host
  }finally{$ErrorActionPreference=$oldPreference;$global:LASTEXITCODE=0}
  return $code
}
function Set-NativeFixtureConfig([string]$Path,[string]$Name,[string]$Value){
  $lines=@(Get-Content -LiteralPath $Path)
  $pattern='^\s*\$env:'+[regex]::Escape($Name)+'\s*='
  $lines=@($lines|Where-Object {$_ -notmatch $pattern})
  $lines+=('$env:'+$Name+" = '"+$Value.Replace("'","''")+"'")
  Set-Content -LiteralPath $Path -Value $lines -Encoding UTF8
}
function ConvertTo-NativeFixtureAssertionField([string]$Value){
  return [Text.Encoding]::UTF8.GetByteCount($Value).ToString([Globalization.CultureInfo]::InvariantCulture)+':'+$Value
}
function New-NativeFixtureProxyAssertion([string]$Secret,[string]$Username,[string]$UserSid,[string]$Role){
  $timestamp=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds().ToString([Globalization.CultureInfo]::InvariantCulture)
  $nonceBytes=New-Object byte[] 16;$random=[Security.Cryptography.RandomNumberGenerator]::Create()
  try{$random.GetBytes($nonceBytes)}finally{$random.Dispose()}
  $nonce=-join @($nonceBytes|ForEach-Object{$_.ToString('x2',[Globalization.CultureInfo]::InvariantCulture)})
  $payload='HW1'+(ConvertTo-NativeFixtureAssertionField $timestamp)+(ConvertTo-NativeFixtureAssertionField $nonce)+
    (ConvertTo-NativeFixtureAssertionField $Username)+(ConvertTo-NativeFixtureAssertionField $UserSid)+(ConvertTo-NativeFixtureAssertionField $Role)
  $hmac=[Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($Secret))
  try{$signature=-join @($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($payload))|ForEach-Object{$_.ToString('x2',[Globalization.CultureInfo]::InvariantCulture)})}
  finally{$hmac.Dispose()}
  return 'v1.'+$timestamp+'.'+$nonce+'.'+$signature
}
function Get-NativeFixtureHeaders([string]$Install){
  Import-Module (Join-Path $Install 'scripts\HyperWatch.Config.psm1') -Force
  # Import intentionally clears unconfigured HYPERWATCH_* values. Keep this
  # fixture's external evidence destination without changing production config.
  $evidence=$env:HYPERWATCH_NATIVE_EVIDENCE
  try{Import-HyperWatchLiteralEnvConfig -Path (Join-Path $Install 'config\hyperwatch.env.ps1')|Out-Null}
  finally{$env:HYPERWATCH_NATIVE_EVIDENCE=$evidence}
  $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
  return @{'x-hyperwatch-user'=$identity.Name;'x-hyperwatch-user-sid'=$identity.User.Value;'x-hyperwatch-role'='Admin';'x-hyperwatch-proxy-secret'=$env:HYPERWATCH_PROXY_SECRET}
}
function Get-NativeFixtureRequestHeaders($Headers){
  $requestHeaders=@{};foreach($key in $Headers.Keys){$requestHeaders[$key]=$Headers[$key]}
  $requestHeaders['x-hyperwatch-proxy-secret']=New-NativeFixtureProxyAssertion `
    ([string]$Headers['x-hyperwatch-proxy-secret']) ([string]$Headers['x-hyperwatch-user']) `
    ([string]$Headers['x-hyperwatch-user-sid']) ([string]$Headers['x-hyperwatch-role'])
  return $requestHeaders
}
function Invoke-NativeFixtureApi([string]$Method,[string]$Path,$Headers,$Body=$null){
  $params=@{Uri=('http://127.0.0.1:8787'+$Path);Method=$Method;Headers=(Get-NativeFixtureRequestHeaders $Headers);TimeoutSec=30;ContentType='application/json'}
  if($null -ne $Body){$params.Body=($Body|ConvertTo-Json -Depth 8)}
  return Invoke-RestMethod @params
}
function Wait-NativeFixture([string]$Install){
  $headers=Get-NativeFixtureHeaders $Install
  $last='not ready'
  for($i=0;$i -lt 120;$i++){
    try{$health=Invoke-NativeFixtureApi GET '/api/health' $headers;if($health.ok -and $health.version -eq '1.3.9' -and $health.database.ok){return}}catch{$last=$_.Exception.Message}
    Start-Sleep -Milliseconds 500
  }
  throw "Native HyperWatch 1.3.9 fixture did not become ready: $last"
}
function Remove-TestRuntime([string]$Root,[string]$InstallPath,[string]$CollectorVaultPath){
  Assert-HyperWatchTestTaskOwnership -WorkRoot $Root
  $legacyTasks=@(Get-ScheduledTask -TaskPath '\' -ErrorAction Stop|Where-Object{$_.TaskName-in@('HyperWatch','HyperWatch Identity Helper')})
  if($legacyTasks.Count){throw 'Service-runtime managed-identity validation unexpectedly created legacy HyperWatch scheduled tasks.'}

  $serviceNames=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')
  $present=@($serviceNames|Where-Object{(Get-Service -Name $_ -ErrorAction SilentlyContinue)-or(Test-Path -LiteralPath ("HKLM:\SYSTEM\CurrentControlSet\Services\"+$_))})
  if($present.Count){
    $manager=Join-Path $InstallPath 'scripts\Manage-HyperWatchServices.ps1'
    if(-not(Test-Path -LiteralPath $manager -PathType Leaf)){throw 'Owned HyperWatch service manager is unavailable during cleanup.'}
    $modes=@(Get-CimInstance Win32_Service|Where-Object Name -in $serviceNames|Select-Object -ExpandProperty StartMode -Unique)
    if($modes.Count -ne 1){throw 'Mixed startup modes prevent owned fixture cleanup.'}
    $startup=switch($modes[0]){'Auto'{'Automatic'}'Manual'{'Manual'}'Disabled'{'Disabled'}default{throw 'Unknown native service startup mode.'}}
    $statusRaw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $manager -Mode Status -InstallPath $InstallPath -StartupType $startup
    if($LASTEXITCODE-ne0){throw 'Disposable HyperWatch service ownership could not be proven before cleanup.'}
    $serviceStatus=$statusRaw|Select-Object -Last 1|ConvertFrom-Json
    if(-not$serviceStatus.ok-or@($serviceStatus.services).Count-ne3){throw 'Disposable HyperWatch service ownership state is incomplete.'}

    foreach($name in @('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper')){
      $service=Get-Service -Name $name -ErrorAction SilentlyContinue
      if($service-and$service.Status-ne'Stopped'){
        Stop-Service -Name $name -Force -ErrorAction Stop
        $service=Get-Service -Name $name -ErrorAction Stop
        $service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(20))
      }
    }

    if(Test-Path -LiteralPath $CollectorVaultPath){
      $vaultManager=Join-Path $InstallPath 'scripts\Manage-HyperWatchCollectorVault.ps1'
      & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $vaultManager -Mode Remove -VaultPath $CollectorVaultPath|Out-Host
      if($LASTEXITCODE-ne0-or(Test-Path -LiteralPath $CollectorVaultPath)){throw 'Disposable Collector vault cleanup failed.'}
    }

    $removeRaw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $manager -Mode Remove -InstallPath $InstallPath -StartupType $startup
    if($LASTEXITCODE-ne0){throw 'Disposable HyperWatch service removal failed.'}
    $removed=$removeRaw|Select-Object -Last 1|ConvertFrom-Json
    if(-not$removed.ok-or@($removed.removed).Count-ne3){throw 'Disposable HyperWatch service removal did not report all three owned services.'}
  }elseif(Test-Path -LiteralPath $CollectorVaultPath){
    throw 'Collector vault exists without owned HyperWatch service registrations; refusing unproven cleanup.'
  }

  for($i=0;$i-lt20;$i++){
    if((Get-TestOwnedProcesses $InstallPath).Count-eq0){return}
    Start-Sleep -Milliseconds 250
  }
  foreach($p in Get-TestOwnedProcesses $InstallPath){Stop-Process -Id ([int]$p.ProcessId) -Force -ErrorAction SilentlyContinue}
  for($i=0;$i-lt40;$i++){
    if((Get-TestOwnedProcesses $InstallPath).Count-eq0){return}
    Start-Sleep -Milliseconds 250
  }
  throw 'Disposable HyperWatch processes remained after service cleanup.'
}

