// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,copyFileSync,readFileSync,writeFileSync,rmSync,rmdirSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';

test('actual entry points distinguish blocked local intent from admitted external failures before mutation',{skip:process.platform!=='win32'},()=>{
  const root=mkdtempSync(join(tmpdir(),'hw-gateway-diagnostics-'));
  const packageRoot=join(root,'package');mkdirSync(packageRoot);
  const scripts=join(packageRoot,'scripts');mkdirSync(scripts);
  const files=[];
  const mutationMarker=join(root,'mutation-reached');files.push(mutationMarker);
  const certificateMarker=join(root,'certificate-reached');files.push(certificateMarker);
  const refusalMarker=join(root,'setup-refuses');files.push(refusalMarker);
  const residueMarker=join(root,'managed-residue');files.push(residueMarker);
  const roleMarker=join(root,'refused-role');files.push(roleMarker);
  const restartMarker=join(root,'pending-restart');files.push(restartMarker);
  const put=(name,text)=>{const path=join(packageRoot,name);writeFileSync(path,text);files.push(path);};
  try{
    for(const name of ['Setup-HyperWatch.ps1','Invoke-HyperWatchUnattended.ps1','HyperWatch.GatewaySetup.psm1','HyperWatch.Publication.psm1']){
      const path=join(scripts,name);copyFileSync(join('scripts',name),path);files.push(path);
    }
    // Ownership/lifecycle denial and mutation-capable dependencies are fixture
    // substitutes. Actual entrypoint and gateway-policy bytes execute unchanged.
    // Denial is deterministic under both ordinary users and elevated CI; this
    // diagnostic fixture must not acquire the host's production lifecycle mutex.
    put('scripts/HyperWatch.Lifecycle.psm1',`function Enter-HyperWatchLifecycle {
    param($ScriptPath,$Action,[switch]$IntentOnly)
    if($Action -in 'SetupRepair','SetupModify'){return [IO.MemoryStream]::new()}
    if(Test-Path -LiteralPath '${refusalMarker.replaceAll("'","''")}'){
        $refusal=[InvalidOperationException]::new('CLEAN_INSTALL_REFUSED: fixture');$refusal.Data['HyperWatchCleanInstallRefused']=$true;throw $refusal
    }
    throw 'HW_LIFECYCLE_UNAVAILABLE'
}
Export-ModuleMember -Function Enter-HyperWatchLifecycle
`);
    put('scripts/HyperWatch.GatewaySetupSafety.psm1',`function Assert-HyperWatchNoGatewayResidue {}
function Test-HyperWatchGatewayResidue {Test-Path -LiteralPath '${residueMarker.replaceAll("'","''")}'}
Export-ModuleMember -Function Assert-HyperWatchNoGatewayResidue,Test-HyperWatchGatewayResidue
`);
    put('scripts/HyperWatch.GatewaySelection.psm1',"throw 'MANAGED_OWNER_SELECTION_REACHED'");
    put('scripts/HyperWatch.ProtectedState.psm1',`function Assert-HyperWatchStateObject {param($Path)}
function Assert-HyperWatchInstalledExecutionTrust {param($Path)}
function Initialize-HyperWatchStateDirectory {param($Path) [IO.File]::WriteAllText('${mutationMarker.replaceAll("'","''")}','unexpected');throw 'FIXTURE_MUTATION_REACHED_LEAK_ME'}
Export-ModuleMember -Function Assert-HyperWatchStateObject,Assert-HyperWatchInstalledExecutionTrust,Initialize-HyperWatchStateDirectory
`);
    const prerequisites=readFileSync('scripts/HyperWatch.SetupPrerequisites.psm1','utf8');
    const rootCheck=prerequisites.slice(prerequisites.indexOf('function Assert-HyperWatchCleanInstallRoots'),prerequisites.indexOf('function Get-HyperWatchSetupRequiredWindowsFeatures'));
    put('scripts/HyperWatch.SetupPrerequisites.psm1',rootCheck+`function Get-HyperWatchSetupActionState {param($SetupStateRoot,$InstallPath,$ExpectedVersion) [pscustomobject]@{state='clean';validActions=@('Install')}}
function Assert-HyperWatchDedicatedServer {
    if(Test-Path -LiteralPath '${roleMarker.replaceAll("'","''")}'){
        $refusal=[InvalidOperationException]::new('fixture');$refusal.Data['HyperWatchRefusedServerRoles']='AD-Domain-Services';throw $refusal
    }
}
function Test-HyperWatchSetupPendingReboot {Test-Path -LiteralPath '${restartMarker.replaceAll("'","''")}'}
Export-ModuleMember -Function Assert-HyperWatchDedicatedServer,Test-HyperWatchSetupPendingReboot,Get-HyperWatchSetupActionState,Assert-HyperWatchCleanInstallRoots,Assert-HyperWatchCleanSetupState
`);
    put('scripts/New-HyperWatchLocalCertificate.ps1',`param($HostName,$SetupStateRoot)
[IO.File]::WriteAllText('${certificateMarker.replaceAll("'","''")}','observed')
if(Test-Path -LiteralPath '${refusalMarker.replaceAll("'","''")}'){[pscustomobject]@{ok=$true;thumbprint='${'ab'.repeat(20)}'}|ConvertTo-Json -Compress;return}
throw 'FIXTURE_CERTIFICATE_REACHED_LEAK_ME'
`);
    put('package.json',JSON.stringify({name:'hyperwatch',version:'1.3.9'}));
    put('PACKAGE-MANIFEST.json',JSON.stringify({sourceCommit:'f'.repeat(40)}));
    const planPath=join(root,'plan.json');files.push(planPath);
    const base={Action:'Install',MonitoringProfile:'Standalone',BootstrapAdministrator:'FIXTURE\\admin',HostName:'fixture.invalid',InstallPath:join(root,'app'),DataPath:join(root,'data'),IisSitePath:join(root,'web'),SetupStateRoot:join(root,'state')};
    const runPlan=plan=>{
      writeFileSync(planPath,typeof plan==='string'?plan:JSON.stringify(plan));
      return spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',join(scripts,'Invoke-HyperWatchUnattended.ps1'),'-PlanPath',planPath],{encoding:'utf8',timeout:15000});
    };
    const readFailure=run=>{
      assert.equal(run.status,1,run.stdout+run.stderr);
      assert.doesNotMatch(run.stdout+run.stderr,/LEAK_ME/);
      assert.ok(run.stdout.trim(),run.stderr);
      const lines=run.stdout.trim().split(/\r?\n/);
      assert.equal(lines.length,1,'Exactly one machine-readable diagnostic expected');
      const report=JSON.parse(lines[0]);
      assert.equal(report.ok,false);assert.equal(report.gatewayReady,false);
      return report;
    };
    for(const mode of ['LocalManagedWsl','External']){
      const plan={...base,GatewayMode:mode,CreateLocalCertificate:true,AllowUntrustedSelfSignedCertificate:true};
      if(mode==='External')plan.ExternalGatewayUrl='https://guac.invalid/';
      const report=readFailure(runPlan(plan));
      assert.equal(report.result,mode==='External'?'FAILED':'BLOCKED');
      assert.equal(report.phase,mode==='External'?'Certificate':'GatewayAdmission');
      assert.equal(report.coreStatus,'NotStarted');assert.equal(report.installationChangesStarted,mode==='External'?null:false);
      assert.equal(report.restartRequired,false);assert.equal(report.resumeAvailable,false);
      assert.doesNotMatch(report.message,/WSL_E_|SID|sha256|manifest/);
      assert.equal(existsSync(certificateMarker),mode==='External','Only admitted External intent reaches the controlled certificate hook');
      rmSync(certificateMarker,{force:true});
      const args=['-NoProfile','-NonInteractive','-File',join(scripts,'Setup-HyperWatch.ps1'),'-Action','Install','-SourcePath',packageRoot,'-InstallPath',base.InstallPath,'-DataPath',base.DataPath,'-SetupStateRoot',base.SetupStateRoot,'-GatewayMode',mode];
      if(mode==='External')args.push('-ExternalGatewayUrl',plan.ExternalGatewayUrl);
      const direct=spawnSync('powershell.exe',args,{encoding:'utf8',timeout:15000});
      if(mode==='External'){
        // The direct PowerShell entry emits JSON for gateway-admission errors.
        // Once admitted, its later lifecycle denial remains a nonzero throw.
        assert.equal(direct.status,1,direct.stdout+direct.stderr);
        assert.equal(direct.stdout.trim(),'');
        assert.match(direct.stderr,/HW_LIFECYCLE_UNAVAILABLE/);
        assert.doesNotMatch(direct.stderr,/LEAK_ME/);
      }else{
        const directReport=readFailure(direct);
        assert.equal(directReport.result,'BLOCKED');assert.equal(directReport.phase,'GatewayAdmission');
        assert.equal(directReport.coreStatus,'NotStarted');assert.equal(directReport.installationChangesStarted,false);
        assert.equal(directReport.restartRequired,false);assert.equal(directReport.resumeAvailable,false);
      }
      assert.equal(existsSync(certificateMarker),false,'Direct lifecycle denial precedes certificate work');
      assert.equal(existsSync(mutationMarker),false,'No state mutation hook may run');
      for(const path of [base.InstallPath,base.DataPath,base.IisSitePath,base.SetupStateRoot])assert.equal(existsSync(path),false);
    }
    const invalid=readFailure(runPlan({...base,GatewayMode:'External',ExternalGatewayUrl:'https://user:LEAK_ME@bad.invalid/'}));
    assert.equal(invalid.result,'FAILED');assert.equal(invalid.phase,'PlanValidation');assert.equal(invalid.installationChangesStarted,false);
    const unknown=readFailure(runPlan({...base,LEAK_ME:'secret'}));
    assert.equal(unknown.phase,'PlanValidation');
    // PowerShell reads square brackets in a path as part of a search pattern.
    for(const name of ['InstallPath','DataPath','IisSitePath','SetupStateRoot']){
      const bracketed={...base,[name]:join(root,'apps [prod]',name)};
      const refused=readFailure(runPlan({...bracketed,GatewayMode:'CoreOnly',CreateLocalCertificate:true,AllowUntrustedSelfSignedCertificate:true}));
      assert.equal(refused.phase,'PlanValidation',name);assert.equal(refused.installationChangesStarted,false);
      assert.equal(existsSync(certificateMarker),false,'A refused folder must not leave a certificate');
      const direct=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',join(scripts,'Setup-HyperWatch.ps1'),'-Action','Install','-SourcePath',packageRoot,
        '-InstallPath',bracketed.InstallPath,'-DataPath',bracketed.DataPath,'-IisSitePath',bracketed.IisSitePath,'-SetupStateRoot',bracketed.SetupStateRoot],{encoding:'utf8',timeout:15000});
      assert.equal(direct.status,1,direct.stdout+direct.stderr);
      assert.match(direct.stderr.replace(/\s+/g,' '),/cannot be installed in a folder with square brackets or a backtick/,name);
      assert.equal(existsSync(mutationMarker),false);
    }
    const validCore=JSON.stringify({...base,GatewayMode:'CoreOnly'});
    const escapedCore=readFailure(runPlan(validCore.replace('"GatewayMode"','"Gate\\u0077ayMode"')));
    assert.equal(escapedCore.phase,'Lifecycle','A unique escaped key must preserve the valid plan');
    for(const raw of [
      validCore.replace('"GatewayMode":"CoreOnly"','"GatewayMode":"LocalManagedWsl","GatewayMode":"CoreOnly"'),
      validCore.replace('"GatewayMode":"CoreOnly"','"GatewayMode":"LocalManagedWsl","Gate\\u0077ayMode":"CoreOnly"'),
      validCore.replace('"GatewayMode":"CoreOnly"','"gatewaymode":"LocalManagedWsl","GatewayMode":"CoreOnly"'),
      validCore.replace('"Action":"Install"','"Action":"Uninstall","Action":"Install"'),
      validCore.slice(0,-1)+',"CreateLocalCertificate":true,"CreateLocalCertificate":false}',
    ]){
      const ambiguous=readFailure(runPlan(raw));
      assert.equal(ambiguous.phase,'PlanValidation','Ambiguous settings must fail before certificate/lifecycle');
      assert.equal(ambiguous.installationChangesStarted,false);
      assert.equal(ambiguous.coreStatus,'NotStarted');
    }
    const core=readFailure(runPlan({...base,GatewayMode:'CoreOnly'}));
    assert.equal(core.phase,'Lifecycle');assert.equal(core.coreStatus,'Unknown');assert.equal(core.installationChangesStarted,null);
    assert.equal(core.restartRequired,null);assert.equal(core.resumeAvailable,null);
    const certificate=readFailure(runPlan({...base,GatewayMode:'CoreOnly',CreateLocalCertificate:true,AllowUntrustedSelfSignedCertificate:true}));
    assert.equal(certificate.phase,'Certificate');assert.equal(certificate.coreStatus,'NotStarted');assert.equal(certificate.installationChangesStarted,null);
    // Leftover content refuses the Install before a certificate is created.
    rmSync(certificateMarker,{force:true});
    for(const occupied of [base.InstallPath,base.DataPath]){
      const leftover=join(occupied,'leftover.txt');mkdirSync(occupied);writeFileSync(leftover,'keep');
      const refused=readFailure(runPlan({...base,GatewayMode:'CoreOnly',CreateLocalCertificate:true,AllowUntrustedSelfSignedCertificate:true}));
      assert.equal(refused.result,'BLOCKED');assert.equal(refused.phase,'CleanInstall');assert.equal(refused.installationChangesStarted,false);
      assert.equal(existsSync(certificateMarker),false,'A refused Install must not create a certificate');
      assert.equal(existsSync(leftover),true);
      rmSync(leftover);rmdirSync(occupied);
    }
    // So does a server role that HyperWatch does not support.
    writeFileSync(roleMarker,'');
    const role=readFailure(runPlan({...base,GatewayMode:'CoreOnly',CreateLocalCertificate:true,AllowUntrustedSelfSignedCertificate:true}));
    assert.equal(role.result,'BLOCKED');assert.equal(role.phase,'ServerRole');assert.equal(role.serverRoles,'AD-Domain-Services');
    assert.equal(role.installationChangesStarted,false);
    assert.equal(existsSync(certificateMarker),false,'A refused server must not get a certificate');
    rmSync(roleMarker);
    // And a pending Windows restart, which the result names.
    writeFileSync(restartMarker,'');
    const restart=readFailure(runPlan({...base,GatewayMode:'CoreOnly',CreateLocalCertificate:true,AllowUntrustedSelfSignedCertificate:true}));
    assert.equal(restart.result,'BLOCKED');assert.equal(restart.phase,'PendingRestart');
    assert.equal(restart.installationChangesStarted,false);assert.equal(restart.restartRequired,true);assert.equal(restart.resumeAvailable,false);
    assert.equal(existsSync(certificateMarker),false,'A server that waits for a restart must not get a certificate');
    rmSync(restartMarker);
    // Setup repeats the check. A refusal then must name the certificate it leaves.
    writeFileSync(refusalMarker,'');
    for(const created of [true,false]){
      const late=readFailure(runPlan({...base,GatewayMode:'CoreOnly',...(created?{CreateLocalCertificate:true,AllowUntrustedSelfSignedCertificate:true}:{})}));
      assert.equal(late.result,'BLOCKED');assert.equal(late.phase,'CleanInstall');
      assert.equal(late.createdCertificateThumbprint,created?'AB'.repeat(20):undefined);
      assert.match(late.message,created?/a local certificate was created\.$/:/Nothing was changed\.$/);
    }
    rmSync(refusalMarker);
    mkdirSync(base.InstallPath);
    const installedPackage=join(base.InstallPath,'package.json');
    files.push(installedPackage);
    mkdirSync(base.SetupStateRoot);
    const installedLedger=join(base.SetupStateRoot,'setup-state.json');
    files.push(installedLedger);
    const currentMaintenance={Action:'Repair',InstallPath:base.InstallPath,DataPath:base.DataPath,SetupStateRoot:base.SetupStateRoot};
    const ledger={packageVersion:'1.3.5',installPath:base.InstallPath,dataPath:base.DataPath};
    const older={name:'hyperwatch',version:'1.3.5'};
    const cases=[
      [{...older,name:'unrelated'},JSON.stringify(ledger)],
      [{...older,version:42},JSON.stringify(ledger)],
      [{...older,version:'unknown'},JSON.stringify(ledger)],
      [older,'unreadable JSON'],
      [older,JSON.stringify({...ledger,packageVersion:'1.3.4'})],
    ];
    for(const [identity,state] of cases){
      writeFileSync(installedPackage,JSON.stringify(identity));
      writeFileSync(installedLedger,state);
      const failure=readFailure(runPlan(currentMaintenance));
      assert.equal(failure.result,'FAILED');assert.equal(failure.phase,'Lifecycle');
      assert.equal(existsSync(mutationMarker),false);
    }
    writeFileSync(installedPackage,JSON.stringify(older));
    writeFileSync(installedLedger,JSON.stringify(ledger));
    writeFileSync(residueMarker,'managed');
    for(const Action of ['Repair','Modify']){
      const maintenance={Action,InstallPath:base.InstallPath,DataPath:base.DataPath,SetupStateRoot:base.SetupStateRoot};
      const report=readFailure(runPlan(maintenance));
      assert.equal(report.result,'BLOCKED');assert.equal(report.phase,'InstalledVersion');
      assert.equal(report.coreStatus,'NotStarted');assert.equal(report.installationChangesStarted,false);
      assert.equal(report.restartRequired,false);assert.equal(report.resumeAvailable,false);
      const direct=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',join(scripts,'Setup-HyperWatch.ps1'),
        '-Action',Action,'-InstallPath',base.InstallPath,'-DataPath',base.DataPath,'-SetupStateRoot',base.SetupStateRoot],
        {encoding:'utf8',timeout:15000});
      assert.equal(direct.status,1,direct.stdout+direct.stderr);
      assert.match(direct.stderr,/SETUP_UNSUPPORTED_INSTALLED_VERSION/);
      assert.equal(existsSync(mutationMarker),false,'Older-version refusal must precede state hardening');
      assert.doesNotMatch(direct.stderr,/MANAGED_OWNER_SELECTION_REACHED/);
    }
    rmSync(residueMarker);
    writeFileSync(installedPackage,JSON.stringify({name:'hyperwatch',version:'1.3.9'}));
    // After an Uninstall that stopped, only another Uninstall can go on.
    writeFileSync(installedLedger,JSON.stringify({...ledger,packageVersion:'1.3.9',uninstall:{iisRemoved:false}}));
    for(const Action of ['Repair','Modify']){
      const stopped=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File',join(scripts,'Setup-HyperWatch.ps1'),
        '-Action',Action,'-InstallPath',base.InstallPath,'-DataPath',base.DataPath,'-SetupStateRoot',base.SetupStateRoot],
        {encoding:'utf8',timeout:15000});
      assert.equal(stopped.status,1,stopped.stdout+stopped.stderr);
      assert.match(stopped.stderr.replace(/\s+/g,' '),new RegExp(`An earlier Uninstall stopped before it finished, so ${Action} is no longer possible\\. Choose Uninstall`));
      assert.equal(existsSync(mutationMarker),false,'A half removed HyperWatch must not be changed');
    }
    writeFileSync(installedLedger,JSON.stringify(ledger));
    writeFileSync(roleMarker,'');
    for(const Action of ['Repair','Modify']){
      const refused=readFailure(runPlan({...currentMaintenance,Action}));
      assert.equal(refused.result,'BLOCKED');assert.equal(refused.phase,'ServerRole');
      assert.equal(existsSync(mutationMarker),false,'A refused server must not be changed');
    }
    rmSync(roleMarker);
    const matching=readFailure(runPlan(currentMaintenance));
    assert.equal(matching.phase,'Lifecycle');
    assert.equal(existsSync(mutationMarker),true,'A same-version Repair must still reach its normal lifecycle');
  }finally{
    // Only exact files in this test-created package; no recursive deletion.
    for(const file of files)rmSync(file,{force:true});
    const installation=join(root,'app');
    if(existsSync(installation))rmdirSync(installation);
    const state=join(root,'state');
    if(existsSync(state))rmdirSync(state);
    rmdirSync(scripts);rmdirSync(packageRoot);rmdirSync(root);
  }
});
