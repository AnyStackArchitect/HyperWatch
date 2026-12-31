// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Runs the shipped Host Helper request loop and its operations in Windows
// PowerShell 5.1 and calls them with the shipped Core client over a real pipe.
// Only Windows itself is replaced: accounts, services, WinRM and the gateway.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {spawn} from 'node:child_process';
import {callHyperWatchService} from '../src/service-ipc.mjs';
import {callHostHelperOperation} from '../src/host-helper-operations.mjs';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';

const uncertain=error=>error.code==='HYPERWATCH_IPC_OUTCOME_INDETERMINATE';
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const replaceOnce=(text,from,to)=>{assert.equal(text.split(from).length,2,'Production text changed: '+from);return text.replace(from,()=>to);};

const identityFixture=`
function Get-HyperWatchCollectorIdentityStatus{param($InstallPath) [pscustomobject]@{configuredSid='S-1-5-19';running=$true;restartRequired=$false}}
function Wait-Fixture([string]$Name){
    $folder=Split-Path -Parent $PSScriptRoot
    [IO.File]::WriteAllText((Join-Path $folder ($Name+'.started')),'')
    while(Test-Path -LiteralPath (Join-Path $folder ($Name+'.hold'))){Start-Sleep -Milliseconds 50}
}
function Test-HyperWatchCollectorIdentity{param($InstallPath,$Kind,$Account,$Password)
    Wait-Fixture 'validate'
    if($Password -cne 'right'){throw "Credential probe rejected service logon.\`r\`nWindows error 1069."}
    [pscustomobject]@{ok=$true;account=$Account}
}
function Set-HyperWatchCollectorIdentity{param($InstallPath,$Kind,$Account,$Password,$PreviousPassword)
    Wait-Fixture 'apply'
    if($Password -ceq 'right' -and $PreviousPassword -ceq 'before'){return [pscustomobject]@{ok=$true;applied=$true}}
    $failure=[InvalidOperationException]::new('fixture refusal')
    if($Password -cne 'lost'){$failure.Data['HyperWatch.CollectorOutcome']=$Password}
    throw $failure
}
function Restart-HyperWatchCollectorService{param($InstallPath,[switch]$KeepRunning)
    Wait-Fixture 'restart'
    [pscustomobject]@{ok=$true;collectorRestarted=$true;kept=[bool]$KeepRunning;status=Get-HyperWatchCollectorIdentityStatus}
}
Export-ModuleMember -Function *-HyperWatch*
`;
const trustFixture=`
function Get-HyperWatchTrustedHostStatus([string]$HostName){[pscustomobject]@{host=$HostName;present=$false}}
function Add-HyperWatchTrustedHost([string]$HostName){
    while(Test-Path -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'trust.hold')){Start-Sleep -Milliseconds 50}
    [pscustomobject]@{ok=$true;host=$HostName;present=$true}
}
function Remove-HyperWatchTrustedHost([string]$HostName){[pscustomobject]@{ok=$true;host=$HostName;present=$false}}
Export-ModuleMember -Function *
`;
const gatewayFixture=`
function Initialize-HyperWatchGatewayRequests{}
function Resume-HyperWatchGatewayRequestCleanup{}
function Invoke-HyperWatchGatewayHostRequest{param($Operation,$Payload,$Deadline,[ref]$Context,$Pipe)
    $call=[pscustomobject]@{pipe=$Pipe}
    $call|Add-Member ScriptMethod WriteResponse {param($bytes) $this.pipe.Write($bytes,0,$bytes.Length);$this.pipe.WaitForPipeDrain()}
    $call|Add-Member ScriptMethod FailResponse {}
    $Context.Value=$call
    [pscustomobject]@{valid=$true}
}
function Complete-HyperWatchGatewayHostRequest{param($Context,$Writer,$Reader,$Pipe) $Pipe.Dispose()}
Export-ModuleMember -Function *
`;
const stateFixture=`
function Initialize-HyperWatchStateFileLinks{}
function Initialize-HyperWatchStateDirectory($Path){}
function Assert-HyperWatchStateObject($Path){}
function Write-HyperWatchStateJson([string]$Path,$Value){[IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Compress))}
function New-LocalGroup{}
function Add-LocalGroupMember{}
function Get-LocalGroup{[CmdletBinding()]param($SID,$Name) [pscustomobject]@{Name=[string]$SID.Value;SID=$SID}}
function Get-LocalGroupMember{[CmdletBinding()]param($Group)
    if($Group -clike '*-1003' -and (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'access.refused'))){throw 'Fixture refusal for FIRMA\\Müller.'}
    [pscustomobject]@{SID=[Security.Principal.SecurityIdentifier]'S-1-5-21-1-2-3-1105';Name='FIRMA\\Müller Łukasz';ObjectClass='User';PrincipalSource='ActiveDirectory'}
}
Export-ModuleMember -Function *
`;
const backupFixture=`param($InstallPath,$Reason,[switch]$Online)
while(Test-Path -LiteralPath (Join-Path $InstallPath 'backup.hold')){Start-Sleep -Milliseconds 50}
switch([IO.File]::ReadAllText((Join-Path $InstallPath 'backup.txt'))){
 'ok'{'progress line';(@{backupDir='D';reason=$Reason;online=[bool]$Online}|ConvertTo-Json -Compress)}
 'fail'{[Console]::Error.WriteLine('fixture disk full');exit 3}
 'large'{'x'*250001}
 'hang'{[IO.File]::WriteAllText((Join-Path $InstallPath 'backup.pid'),[string]$PID);Start-Sleep -Seconds 60}
}
`;
const accessFixture=`param($Mode,$StatePath)
$folder=Split-Path -Parent $PSScriptRoot
while(Test-Path -LiteralPath (Join-Path $folder 'access.hold')){Start-Sleep -Milliseconds 50}
$groups=Join-Path $folder 'access-groups.json'
if(Test-Path -LiteralPath $groups){& (Join-Path $PSScriptRoot 'Shipped-AccessGroups.ps1') -Mode $Mode -StatePath $groups;exit 0}
$request=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($env:HYPERWATCH_ACCESS_REQUEST_B64))|ConvertFrom-Json
if($Mode -eq 'Resolve'){[Console]::Error.WriteLine('could not be resolved to one Windows SID');exit 1}
(@{ok=$true;mode=$Mode;request=$request}|ConvertTo-Json -Compress)
`;

async function startHelper(){
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw helper loop Überwachung '));
  const scripts=path.join(root,'scripts'),key=crypto.randomBytes(32),pipeName='HyperWatchLoopFixture-'+crypto.randomUUID();
  await fs.mkdir(scripts);
  const production=name=>fs.readFile(new URL('../scripts/'+name,import.meta.url),'utf8');
  const write=(name,text)=>fs.writeFile(path.join(scripts,name),'\ufeff'+text);
  await fs.copyFile(new URL('../package.json',import.meta.url),path.join(root,'package.json'));
  await fs.writeFile(path.join(root,'helper.key'),key);await fs.writeFile(path.join(root,'backup.txt'),'ok');
  // The loop refuses to run as anything but LocalSystem, which a test is not.
  await write('Start-HyperWatchHostHelper.ps1',replaceOnce(await production('Start-HyperWatchHostHelper.ps1'),"-ne 'S-1-5-18'){throw","-eq 'S-1-5-18'){throw"));
  await write('HyperWatch.HelperOperations.psm1',replaceOnce(replaceOnce(await production('HyperWatch.HelperOperations.psm1'),
    "Join-Path (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-HostHelper') 'identity-operation.json'","Join-Path $Root 'identity-operation.json'"),
  '$BackupLimitMs=3600000',"$BackupLimitMs=$(if([IO.File]::ReadAllText((Join-Path $Root 'backup.txt')) -ceq 'hang'){4000}else{3600000})"));
  await write('HyperWatch.ServiceIpc.psm1',replaceOnce(await production('HyperWatch.ServiceIpc.psm1'),'Export-ModuleMember -Function New-HyperWatchServicePipe,',`
function Get-HyperWatchIpcTrustRoot{Split-Path -Parent $PSScriptRoot}
function New-HyperWatchServicePipe{param($Name) [IO.Pipes.NamedPipeServerStream]::new('${pipeName}',[IO.Pipes.PipeDirection]::InOut,1,[IO.Pipes.PipeTransmissionMode]::Byte,[IO.Pipes.PipeOptions]::Asynchronous)}
Export-ModuleMember -Function New-HyperWatchServicePipe,`));
  await write('Shipped-AccessGroups.ps1',await production('Manage-HyperWatchAccessGroups.ps1'));
  await write('HyperWatch.ChildLaunch.psm1','function Initialize-HyperWatchChildLaunch{}\nfunction Enter-HyperWatchChildLaunch{$null}\nExport-ModuleMember -Function *\n');
  for(const [name,text] of [['HyperWatch.CollectorIdentity.psm1',identityFixture],['HyperWatch.TrustedHosts.psm1',trustFixture],['HyperWatch.GatewayHost.psm1',gatewayFixture],
    ['HyperWatch.ProtectedState.psm1',stateFixture],['Backup-HyperWatch.ps1',backupFixture],['Manage-HyperWatchAccessGroups.ps1',accessFixture]])await write(name,text);
  const powershell=process.env.SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
  const child=spawn(powershell,['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.join(scripts,'Start-HyperWatchHostHelper.ps1')],
    {windowsHide:true,stdio:['ignore','ignore','pipe'],env:windowsPowerShellEnvironment(process.env,powershell)});
  let errors='';child.stderr.on('data',bytes=>{errors+=bytes;});
  const exited=new Promise(resolve=>child.once('exit',resolve));
  const call=(service,operation,payload,options)=>callHyperWatchService(service,operation,payload,
    {...options,authenticationKey:key,connect:()=>net.createConnection('\\\\.\\pipe\\'+pipeName)});
  const run=async(operation,payload={},options={})=>(await callHostHelperOperation(operation,payload,{timeoutMs:60000,...options,call})).result;
  await call('helper','Status',{}, {timeoutMs:60000}).catch(error=>{throw new Error(error.message+'\n'+errors);});
  return {root,call,run,pid:child.pid,
    hold:name=>fs.writeFile(path.join(root,name+'.hold'),''),
    release:name=>fs.rm(path.join(root,name+'.hold'),{force:true}),
    started:async name=>{for(let i=0;i<600;i++){if(await fs.stat(path.join(root,name+'.started')).catch(()=>null))return;await pause(50);}throw new Error('Not started: '+name+'\n'+errors);},
    journal:async()=>JSON.parse(await fs.readFile(path.join(root,'identity-operation.json'),'utf8')),
    setJournal:value=>fs.writeFile(path.join(root,'identity-operation.json'),JSON.stringify({version:1,installPath:root,...value})),
    async stop(){child.kill();await exited;await fs.rm(root,{recursive:true,force:true,maxRetries:20,retryDelay:100});}
  };
}

const identity=(password,previousPassword='before')=>({kind:'service-account',account:'NT AUTHORITY\\SYSTEM',password,previousPassword});
const settle=promise=>promise.then(value=>({value}),error=>({error}));

test('the Host Helper request loop',{skip:process.platform!=='win32'?'Requires native Windows PowerShell 5.1':false,timeout:600000},async t=>{
  const helper=await startHelper();
  try{
    assert.equal(os.getPriority(helper.pid),os.constants.priority.PRIORITY_ABOVE_NORMAL);
    // Each operation is held until the checks are answered, so a loop that waited for
  // it would answer none. Core itself ends a session after five seconds.
    const sessionCheck=async()=>assert.equal((await helper.call('helper','GatewayTransportValidate',{}, {timeoutMs:20000})).result.valid,true);
    for(const [hold,operation,payload] of [
      ['validate','ValidateCollectorIdentity',identity('right')],['apply','ApplyCollectorIdentity',identity('right')],['restart','RestartCollector',{}],
      ['access','AddAccessMember',{role:'Reader',principal:'HOST\\user'}],['access','AccessGroupStatus',{}],['trust','AddTrustedHost',{host:'hv01'}],['backup','CreateBackup',{}]
    ])await t.test(operation+' leaves browser session checks answered',async()=>{
      await helper.hold(hold);
      let finished=false;
      const work=settle(helper.run(operation,payload)).then(outcome=>{finished=true;return outcome;});
      try{for(let i=0;i<8;i++){await sessionCheck();await pause(100);}assert.equal(finished,false);}
      finally{await helper.release(hold);}
      const {value,error}=await work;assert.ifError(error);assert.ok(value);
    });

    await t.test('a second request waits for the first of its kind, and nothing else waits',async()=>{
      await helper.hold('apply');await fs.rm(path.join(helper.root,'apply.started'),{force:true});
      const change=helper.run('ApplyCollectorIdentity',identity('right'));
      try{
        await helper.started('apply');
        const busy=await helper.call('helper','CollectorIdentityStatus',{}, {timeoutMs:20000});
        assert.deepEqual(busy.result,{state:'busy',operation:'ApplyCollectorIdentity'});
        await assert.rejects(helper.run('RestartCollector',{}, {timeoutMs:4000}),error=>/still busy/.test(error.message)&&!uncertain(error));
        assert.deepEqual(await helper.run('TrustedHostStatus',{host:'hv01'}),{host:'hv01',present:false});
        assert.equal((await helper.run('AccessGroupStatus')).mode,'StatusMembers');
      }finally{await helper.release('apply');}
      assert.equal((await change).applied,true);
      assert.equal((await helper.run('CollectorIdentityStatus')).restartRequired,false);
    });

    await t.test('a refused account change closes the journal, and an unproven one stays pending',async()=>{
      for(const [password,earlier,state,indeterminate] of [
        ['unchanged',null,'completed',false],['restored',null,'completed',false],['lost',null,'pending',true],
        ['unchanged','pending','pending',true],['restored','pending','completed',false],['right','pending','completed',null]
      ]){
        await helper.setJournal({state:earlier||'completed',requestId:'earlier'});
        const {error}=await settle(helper.run('ApplyCollectorIdentity',identity(password)));
        const label=password+' after '+earlier;
        if(indeterminate===null)assert.ifError(error);
        else{assert.equal(error?.message,'fixture refusal',label);assert.equal(uncertain(error),indeterminate,label);}
        const journal=await helper.journal();
        assert.equal(journal.state,state,label);
        assert.equal(journal.requestId==='earlier',password==='unchanged'&&earlier==='pending',label);
        assert.doesNotMatch(JSON.stringify(journal),/before|password/i);
      }
      await assert.rejects(helper.run('ValidateCollectorIdentity',identity('wrong')),error=>error.message==='Credential probe rejected service logon. Windows error 1069.'&&!uncertain(error));
    });

    await t.test('a Collector restart finishes an interrupted account change',async()=>{
      await helper.setJournal({state:'pending',requestId:'earlier',priorRunning:true,priorSid:'S-1-5-19',requestedSid:'S-1-5-20'});
      assert.equal((await helper.run('CollectorIdentityStatus')).restartRequired,true);
      assert.equal((await helper.run('RestartCollector')).kept,true);
      assert.equal((await helper.journal()).state,'completed');
      await helper.setJournal({state:'pending',requestId:'earlier',priorRunning:false,priorSid:'S-1-5-21',requestedSid:'S-1-5-20'});
      await assert.rejects(helper.run('RestartCollector'),uncertain);
      assert.equal((await helper.journal()).state,'pending');
    });

    await t.test('access requests keep their payload, checks and error detail',async()=>{
      const removed=await helper.run('RemoveAccessMember',{role:'Admin',memberSid:'S-1-5-20',actorSid:''});
      assert.deepEqual(removed,{ok:true,mode:'RemoveMember',request:{role:'Admin',memberSid:'S-1-5-20',actorSid:''}});
      await assert.rejects(helper.run('ResolveAccessPrincipal',{principal:'nobody'}),error=>/could not be resolved to one Windows SID/.test(error.message)&&!uncertain(error));
      await assert.rejects(helper.run('AddAccessMember',{role:'Admin',principal:'x',path:'C:\\'}),/unsupported property: path/);
      await assert.rejects(helper.run('TrustedHostStatus',{host:'a',other:'b'}),/must contain only host/);
      assert.equal((await helper.call('helper','OperationStatus',{operationId:'unknown'},{timeoutMs:20000})).result.state,'unknown');
    });

    await t.test('account names keep letters outside the console code page',async()=>{
      const groups=path.join(helper.root,'access-groups.json'),refused=path.join(helper.root,'access.refused');
      await fs.writeFile(groups,JSON.stringify({formatVersion:1,bootstrapPrincipal:null,groups:['Administrators','Operators','Readers'].map((name,index)=>
        ({role:['Admin','Operator','Reader'][index],name:'HyperWatch '+name,sid:'S-1-5-21-1-2-3-'+(1001+index)}))}));
      try{
        const status=await helper.run('AccessGroupStatus');
        assert.deepEqual(status.groups.map(group=>group.members.map(member=>member.account)),Array(3).fill(['FIRMA\\Müller Łukasz']));
        await fs.writeFile(refused,'');
        await assert.rejects(helper.run('AccessGroupStatus'),/Fixture refusal for FIRMA\\Müller/);
      }finally{await fs.rm(groups,{force:true});await fs.rm(refused,{force:true});}
    });

    await t.test('a backup excludes Collector changes and reports each kind of failure',async()=>{
      await helper.hold('backup');
      const backup=helper.run('CreateBackup');
      try{
        for(let i=0;i<100;i++){
          const {error}=await settle(helper.run('RestartCollector'));
          if(error){assert.match(error.message,/backup is running/);break;}
          assert.notEqual(i,99,'The backup never excluded a restart.');
        }
        await assert.rejects(helper.run('CreateBackup'),error=>/already running/.test(error.message)&&!uncertain(error));
        await assert.rejects(helper.run('ApplyCollectorIdentity',identity('right')),error=>/backup is running/.test(error.message)&&!uncertain(error));
      }finally{await helper.release('backup');}
      assert.deepEqual(await backup,{backupDir:'D',reason:'operator-ui',online:true});
      for(const [mode,pattern,indeterminate] of [['fail',/capture failed: fixture disk full/,false],['large',/too large/,false],['empty',/no result/,false],['hang',/indeterminate after timeout/,true]]){
        await fs.writeFile(path.join(helper.root,'backup.txt'),mode);
        const {error}=await settle(helper.run('CreateBackup'));
        assert.match(error?.message||'',pattern);assert.equal(uncertain(error),indeterminate,mode);
      }
      const pid=await fs.readFile(path.join(helper.root,'backup.pid'),'utf8').catch(()=>'');
      if(pid)assert.throws(()=>process.kill(Number(pid),0),{code:'ESRCH'},'The timed-out capture was left running.');
    });
  }finally{await helper.stop();}
});
