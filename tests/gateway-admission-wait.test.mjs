// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
const execute=promisify(execFile);

test('installer exits an unconfirmed admission after one minute without restarting services', {skip:process.platform!=='win32',timeout:15000},async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-admission-wait-'));
  try{
    const source=(await fs.readFile('scripts/HyperWatch.GatewaySelection.psm1','utf8')).replaceAll('\r\n','\n');
    const start=source.indexOf('function New-GatewayStartupFailure('),end=source.indexOf('function Read-GatewayMaintenanceConfig',start);
    assert.ok(start>=0 && end>start);
    const original=source.slice(start,end),clock='$clock=[Diagnostics.Stopwatch]::StartNew()';
    assert.equal(original.split(clock).length,2);
    // Replace only the observation clock. Execute the actual wait loop and
    // identity fences with service/event mocks; no Windows state is changed.
    const body=original.replace(clock,'$clock=[pscustomobject]@{ElapsedMilliseconds=60000}');
    const script=path.join(root,'observe.ps1');
    await fs.writeFile(script,`$ErrorActionPreference='Stop'\nSet-StrictMode -Version Latest
${body}
$script:effects=0;$script:written=$false;$script:authenticated=$false;$script:starting=$false;$script:coreState='Running';$script:failures=@()
function Test-GatewayCoreStarting {param($InstallPath) if($InstallPath -cne 'C:\\fixture'){throw 'Wrong installation'};$script:starting}
function Get-CimInstance {param($ClassName,$Filter,$ErrorAction)
 if($ClassName -eq 'Win32_Service'){return [pscustomobject]@{State=$(if($Filter -like '*HyperWatchCore*'){$script:coreState}else{'Running'});ProcessId=42;PathName='"C:\\fixture\\runtime\\service\\HyperWatch.ServiceHost.exe" helper'}}
 return [pscustomobject]@{ParentProcessId=42;ProcessId=43;SessionId=0;CommandLine='powershell C:\\fixture\\scripts\\Start-HyperWatchHostHelper.ps1'}
}
function Invoke-CimMethod {param($InputObject,$MethodName,$ErrorAction) [pscustomobject]@{ReturnValue=0;Sid='S-1-5-18'}}
function Get-WinEvent {param($FilterHashtable,$MaxEvents,$ErrorAction)
 if(@($FilterHashtable.Id) -contains 1368){return $script:failures}
 if($script:authenticated){[pscustomobject]@{RecordId=1;TimeCreated=[DateTime]::UtcNow;Properties=@([pscustomobject]@{Value=('HW_GATEWAY_NATIVE|1.3.9|9|'+('a'*40)+'|'+('b'*40)+'|43|11111111-1111-1111-1111-111111111111|CoreAuthenticated')})}}
}
function Write-HyperWatchStateJson {param($Path,$Value) if($Value.elapsedMilliseconds -ne 60000){throw 'Observation clock renewed'};$script:written=$true}
function Start-Service {$script:effects++;throw 'Unexpected service start'}
function Restart-Service {$script:effects++;throw 'Unexpected service restart'}
function Start-Sleep {throw 'EXPECTED_STILL_WAITING_FOR_NATIVE_RUNTIME'}
try{Wait-HyperWatchGatewayActivation -InstallPath 'C:\\fixture' -SelectionView ([pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40)}) -AfterRecordId 0 -SetupStateRoot 'C:\\fixture';throw 'Wait accepted absent evidence'}
catch{if($_.Exception.Message -cne 'GW_SELECTION_CORE_ADMISSION_UNCONFIRMED'){throw}}
if($script:effects -ne 0 -or -not $script:written){throw 'Effects or missing retained observations'}
# A Core that is still checking a large database has not failed its admission.
$script:starting=$true;$script:written=$false
try{Wait-HyperWatchGatewayActivation -InstallPath 'C:\\fixture' -SelectionView ([pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40)}) -AfterRecordId 0 -SetupStateRoot 'C:\\fixture';throw 'Wait accepted absent native start'}
catch{if($_.Exception.Message -cne 'EXPECTED_STILL_WAITING_FOR_NATIVE_RUNTIME'){throw}}
if($script:effects -ne 0 -or -not $script:written){throw 'Effects or missing observation of a starting Core'}
$script:starting=$false
$script:authenticated=$true;$script:written=$false
try{Wait-HyperWatchGatewayActivation -InstallPath 'C:\\fixture' -SelectionView ([pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40)}) -AfterRecordId 0 -SetupStateRoot 'C:\\fixture';throw 'Incomplete native stages accepted'}
catch{if($_.Exception.Message -cne 'EXPECTED_STILL_WAITING_FOR_NATIVE_RUNTIME'){throw}}
if($script:effects -ne 0 -or -not $script:written){throw 'Effects or missing authenticated observation'}
# A gateway that failed names its first recorded reason and the way out.
function New-FailureEvent([long]$Id,[int]$Process,[string]$Text) {[pscustomobject]@{RecordId=$Id;Properties=@([pscustomobject]@{Value=('HW_GATEWAY_FAILURE|1.3.9|9|'+('a'*40)+'|'+('b'*40)+'|'+$Process+'|11111111-1111-1111-1111-111111111111|'+$Text)})}}
$script:coreState='Stopped';$advice='GW_SELECTION_NATIVE_STARTUP_FAILED: The local gateway could not be started. This can happen when the server is very busy. Run Setup again and choose Repair. It builds the gateway again and keeps your data.'
foreach($case in @(@{Events=@();Reason=''},@{Reason=' Reason: GW_EXCHANGE_EXIT_00000002_STARTUP_DEADLINE.';Events=@((New-FailureEvent 9 43 'cleanup|GW_LATER'),(New-FailureEvent 4 43 'exchange-collect|GW_EXCHANGE_EXIT_00000002_STARTUP_DEADLINE'),(New-FailureEvent 3 99 'exchange|GW_OTHER_PROCESS'),(New-FailureEvent 0 43 'exchange|GW_EARLIER'))})){
 $script:failures=$case.Events;$script:written=$false;$message=''
 try{Wait-HyperWatchGatewayActivation -InstallPath 'C:\\fixture' -SelectionView ([pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40)}) -AfterRecordId 0 -SetupStateRoot 'C:\\fixture'}catch{$message=$_.Exception.Message}
 if($message -cne ($advice+$case.Reason) -or -not $script:written){throw ('Unclear startup failure: '+$message)}
}
'PASS_ADMISSION_OBSERVATION_ONLY'
`);
    const result=await execute('powershell.exe',['-NoProfile','-NonInteractive','-File',script],{windowsHide:true,timeout:10000});
    assert.equal(result.stdout.trim(),'PASS_ADMISSION_OBSERVATION_ONLY');
  }finally{await fs.rm(root,{recursive:true,force:true});}
});

test('Core counts as starting until it opens its listener', {skip:process.platform!=='win32',timeout:60000},async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-core-starting-'));
  const listener=net.createServer();
  try{
    await new Promise((resolve,reject)=>listener.once('error',reject).listen(0,'127.0.0.1',resolve));
    const port=listener.address().port;
    const source=(await fs.readFile('scripts/HyperWatch.GatewaySelection.psm1','utf8')).replaceAll('\r\n','\n');
    const shipped=name=>{
      const start=source.indexOf('function '+name),end=source.indexOf('\n}\n',start);
      assert.ok(start>=0&&end>start,name);return source.slice(start,end+3);
    };
    const script=path.join(root,'starting.ps1');
    await fs.mkdir(path.join(root,'config'));
    await fs.writeFile(script,`param([int]$Port,[string]$Install)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
${shipped('Test-GatewayCoreStarting')}${shipped('Wait-HyperWatchGatewaySettled').replace('$clock=[Diagnostics.Stopwatch]::StartNew()','$clock=[pscustomobject]@{Elapsed=[TimeSpan]::FromSeconds(60)}')}
$script:state='Running'
function Get-CimInstance {param($ClassName,$Filter,$ErrorAction) if($script:state){[pscustomobject]@{State=$script:state}}}
function Get-WinEvent {param($FilterHashtable,$MaxEvents,$ErrorAction)}
function Start-Sleep {param($Seconds) throw 'STILL_WAITING'}
$config=Join-Path $Install 'config\\hyperwatch.env.ps1'
function Expect([string]$Case,[bool]$Starting){
 if((Test-GatewayCoreStarting $Install) -ne $Starting){throw ($Case+': expected starting='+$Starting)}
 $waits=$false;try{Wait-HyperWatchGatewaySettled -AfterRecordId 0 -InstallPath $Install}catch{if($_.Exception.Message -cne 'STILL_WAITING'){throw};$waits=$true}
 if($waits -ne $Starting){throw ($Case+': the wait for a settled gateway decided otherwise')}
}
[IO.File]::WriteAllText($config,"\`$env:HYPERWATCH_BIND = '127.0.0.1'\`r\`n\`$env:PORT = '$Port'\`r\`n")
Expect 'listening' $false
$free=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0);$free.Start();$unused=$free.LocalEndpoint.Port;$free.Stop()
[IO.File]::WriteAllText($config,"\`$env:PORT = '$unused'\`r\`n")
Expect 'not listening yet' $true
foreach($state in 'Stopped','Start Pending',''){$script:state=$state;Expect ('service '+$state) $false}
'PASS_CORE_STARTING'
`);
    const result=await execute('powershell.exe',['-NoProfile','-NonInteractive','-File',script,'-Port',String(port),'-Install',root],{windowsHide:true,timeout:45000});
    assert.equal(result.stdout.trim(),'PASS_CORE_STARTING');
  }finally{await new Promise(resolve=>listener.close(resolve));await fs.rm(root,{recursive:true,force:true});}
});
