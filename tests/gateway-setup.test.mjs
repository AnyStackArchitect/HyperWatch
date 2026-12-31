// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,rmSync,rmdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';

test('native offline gateway admission blocks before lifecycle/certificate mutation and preserves core behavior', {skip:process.platform!=='win32'},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File','tests/gateway-setup-policy.ps1'],{encoding:'utf8',timeout:30000});
  assert.equal(result.status,0,result.stdout+result.stderr);
  const report=JSON.parse(result.stdout.trim());
  assert.equal(report.verdict,'PASS_OFFLINE_GATEWAY_ADMISSION');
  assert.ok(report.cases>=80);
  assert.equal(report.actualHostMutations,0);
  assert.equal(report.realGatewayQualified,false);
});

test('a gateway removal that failed or was cut off does not leave its request for the next Core start', {skip:process.platform!=='win32'},()=>{
  const fixture=mkdtempSync(join(tmpdir(),'hyperwatch-removal-request-Überwachung-'));
  try{
    const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File','tests/gateway-removal-request.ps1','-Repository',process.cwd(),'-Fixture',fixture],{encoding:'utf8',timeout:60000});
    assert.equal(result.status,0,result.stdout+result.stderr);
    assert.deepEqual(JSON.parse(result.stdout.trim()),{verdict:'PASS_GATEWAY_REMOVAL_REQUEST',cases:36});
  }finally{rmSync(fixture,{recursive:true,force:true});}
});

test('shipped gateway-plan endpoint serializes blocked and independent core plans without host assessment', {skip:process.platform!=='win32'},()=>{
  for(const [mode,url,allowed] of [['CoreOnly','',true],['External','https://guac.invalid',true],['LocalManagedWsl','',false]]){
    const args=['-NoProfile','-NonInteractive','-File','scripts/Test-HyperWatchSetupPrerequisites.ps1','-GatewayPlanOnly','-GatewayMode',mode];
    if(url) args.push('-ExternalGatewayUrl',url);
    const result=spawnSync('powershell.exe',args,{encoding:'utf8',timeout:15000});
    assert.equal(result.status,0,result.stdout+result.stderr);
    const report=JSON.parse(result.stdout.trim());
    assert.equal(report.ok,allowed);
    assert.equal(report.gatewayPlan.requestedMode,mode);
    assert.equal(report.gatewayPlan.gatewayReady,false);
    assert.equal(report.gatewayPlan.execution,'AdmissionOnly');
  }
});

test('native installer wires mode/endpoint invalidation, review and both admission/execution boundaries',()=>{
  const source=readFileSync('installer/HyperWatch.Setup.cs','utf8');
  assert.match(source,/gatewayMode\.SelectedIndexChanged \+= delegate/);
  assert.match(source,/externalGatewayUrl\.TextChanged \+= invalidate/);
  const setup=source.slice(source.indexOf('private List<string> BuildSetupArguments'),source.indexOf('private static string PackageSourceCommit'));
  const assessment=source.slice(source.indexOf('private async Task<Dictionary<string, object>> RunAssessmentProcessAsync'),source.indexOf('private string GatewayModeForCurrentPlan'));
  for(const body of [setup,assessment]){
    assert.match(body,/args.Add\("-GatewayMode"\); args.Add\(GatewayModeForCurrentPlan\(\)\)/);
    assert.match(body,/args.Add\("-ExternalGatewayUrl"\); args.Add\(ExternalGatewayEndpointForCurrentPlan\(\)\)/);
  }
  const certificate=source.slice(source.indexOf('private async Task CreateLocalCertificateAsync'),source.indexOf('private void LoadCertificates'));
  const snapshot=certificate.indexOf('CreateVerifiedPackageSnapshot(SourceRoot())');
  const selection=certificate.indexOf('VerifyCertificatePackageSelection(snapshot, mode, PackageGatewayBundleSha256)');
  const consent=certificate.indexOf('MessageBoxButtons.OKCancel');
  assert.ok(snapshot >= 0 && snapshot < selection && selection < consent && consent < certificate.indexOf('New-HyperWatchLocalCertificate.ps1'));
  assert.equal(certificate.match(/CreateVerifiedPackageSnapshot/g).length,1);
  assert.ok(assessment.indexOf('CreateVerifiedPackageSnapshot(SourceRoot())') < assessment.indexOf('BindSnapshotGatewayAssessment(args, snapshot'));
  assert.ok(assessment.indexOf('BindSnapshotGatewayAssessment(args, snapshot') < assessment.indexOf('await RunAssessmentPowerShellAsync(args, snapshot)'));
  assert.match(assessment,/args\.Add\("-SnapshotGatewayBundleSha256"\);\s*args\.Add\(PackageGatewayBundleSha256\)/);
  assert.match(assessment,/ReadBoundGatewayBundleManifest\(verifiedSnapshot, PackageGatewayBundleSha256\)/);
  assert.match(certificate,/revision != planRevision \|\| SelectedAction\(\) != "Install"/);
  assert.doesNotMatch(certificate,/GatewayPlanOnly|RunGatewayPlanProcessAsync|node\.exe/);
  assert.match(source,/Runtime policy unchanged. No gateway installation or readiness is claimed/);
  assert.match(source,/selected == "Repair" \|\| selected == "Uninstall"\) return "Preserve"/);
  assert.match(source,/selected == "Resume"\) return pendingGatewayMode/);
});

test('gateway admission ships inside both package payload and integrity requirements',()=>{
  for(const path of ['scripts/Build-HyperWatchPackage.ps1','scripts/Test-HyperWatchPackage.ps1']){
    assert.match(readFileSync(path,'utf8'),/'scripts\/HyperWatch.GatewaySetup.psm1'/);
  }
  const builder=readFileSync('scripts/Build-HyperWatchPackage.ps1','utf8');
  assert.match(builder,/\$verified=& \$NodeDestination \$bundleVerifier --bundle \$bundleStage[\s\S]*?\$verifiedGatewayBundleDigest=\$bundleDigest/);
  assert.match(builder,/\.Replace\(\$bundlePlaceholder,\$verifiedGatewayBundleDigest\)/);
});

test('compiled native controls invalidate stale plans and reject credential endpoints before process arguments', {skip:process.platform!=='win32'},()=>{
  const fixture=mkdtempSync(join(tmpdir(),'hw-gateway-controls-'));
  try{
    const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-File','tests/gateway-installer-ui.ps1','-AssemblyPath',join(fixture,'SetupFixture.exe')],{encoding:'utf8',timeout:30000});
    assert.equal(result.status,0,result.stdout+result.stderr);
    const report=JSON.parse(result.stdout.trim().split(/\r?\n/).at(-1));
    assert.equal(report.verdict,'PASS_OFFLINE_NATIVE_GATEWAY_CONTROLS');
    assert.ok(report.cases>=50);
    assert.equal(report.formShown,false);
    assert.equal(report.installationExecuted,false);
    assert.equal(report.nativeVisualQualified,false);
  }finally{
    // Exact file in a directory created by this test; no recursive deletion.
    rmSync(join(fixture,'SetupFixture.exe'),{force:true});
    rmdirSync(fixture);
  }
});
