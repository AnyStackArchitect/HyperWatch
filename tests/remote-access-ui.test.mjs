// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {remoteAccessVmCells} from '../public/remote-access-ui.js';

const app = await readFile('public/app.js','utf8');
const remoteUi = await readFile('public/remote-access-ui.js','utf8');
const esc = value => String(value ?? '');

const vm = overrides => ({
  id:'vm-1',
  name:'APP01',
  state:'Running',
  ipAddresses:['10.20.30.40'],
  rdp:{available:true,state:'ready',target:'10.20.30.40',source:'override',reason:null,roleAllowed:true},
  ...overrides
});

test('cluster VM operations UI exposes browser RDP without expanding Reader permissions',()=>{
  const reader = remoteAccessVmCells(vm(), {
    clusterId:'cluster-1',
    user:{capabilities:{read:true,operate:false,admin:false}},
    esc
  });
  assert.match(reader,/Ready/);
  assert.match(reader,/No launch access/);
  assert.doesNotMatch(reader,/data-rdp-connect/);
  assert.doesNotMatch(reader,/data-rdp-target/);

  const operator = remoteAccessVmCells(vm(), {
    clusterId:'cluster-1',
    user:{capabilities:{read:true,operate:true,admin:false}},
    esc
  });
  assert.match(operator,/data-rdp-connect/);
  assert.doesNotMatch(operator,/data-rdp-target/);

  const admin = remoteAccessVmCells(vm(), {
    clusterId:'cluster-1',
    user:{capabilities:{read:true,operate:true,admin:true}},
    esc
  });
  assert.match(admin,/data-rdp-connect/);
  assert.match(admin,/data-rdp-target/);
});

test('Operator Connect is disabled when remote access policy disallows the role',()=>{
  const html = remoteAccessVmCells(vm({
    rdp:{available:true,state:'ready',target:'10.20.30.40',source:'discovered',reason:null,roleAllowed:false}
  }), {
    clusterId:'cluster-1',
    user:{capabilities:{read:true,operate:true,admin:false}},
    esc
  });
  assert.match(html,/data-rdp-connect[^>]*disabled/);
  assert.match(html,/Role not allowed by RDP policy/);
});

test('unready VM state stays visible and the Connect action is disabled',()=>{
  const html = remoteAccessVmCells(vm({
    rdp:{available:false,state:'ambiguous-address',target:null,source:null,reason:'Multiple addresses'}
  }), {
    clusterId:'cluster-1',
    user:{capabilities:{read:true,operate:true,admin:false}},
    esc
  });
  assert.match(html,/Address selection required/);
  assert.match(html,/data-rdp-connect[^>]*disabled/);
});

test('HyperWatch VM table and Admin navigation integrate the isolated remote-access UI',()=>{
  assert.match(app,/remote-access-ui\.js/);
  assert.match(app,/data-action="remote-access"/);
  assert.match(app,/vmsTable\(s, c\)/);
  assert.match(app,/remoteAccessVmCells\(v, \{clusterId:cluster\.id,user:state\.user,esc\}\)/);
  assert.match(app,/bindRemoteAccessActions\(\{api,state,load,showModal,esc,openDialogSafely\}\)/);
  assert.match(app,/policy-controlled browser RDP readiness/);
});

test('remote access UI launches only through the short-lived broker API and records window close',()=>{
  assert.match(remoteUi,/window\.open\('about:blank', '_blank'\)/);
  assert.match(remoteUi,/\/rdp\/sessions/);
  assert.match(remoteUi,/result\.launch\.launchUrl/);
  assert.match(remoteUi,/popup\.closed/);
  assert.match(remoteUi,/\/api\/remote-access\/sessions\/\$\{encodeURIComponent\(sessionId\)\}\/end/);
  assert.match(remoteUi,/Session close evidence is best-effort/);
});

test('remote access administration is UI-first while the broker secret stays host-only',()=>{
  assert.match(remoteUi,/api\('\/api\/settings\/remote-access'\)/);
  assert.match(remoteUi,/api\('\/api\/remote-access\/sessions\?limit=50'\)/);
  assert.match(remoteUi,/Save remote access policy/);
  assert.match(remoteUi,/Allow Operator role to connect/);
  assert.match(remoteUi,/Session redirection/);
  assert.match(remoteUi,/secretConfigured/);
  assert.match(remoteUi,/Configured on host/);
  assert.match(remoteUi,/settings\.policyError/);
  assert.match(remoteUi,/Saved remote access policy is invalid/);
  assert.match(remoteUi,/Setup selected an existing external gateway/);
  assert.match(remoteUi,/Use selected endpoint/);
  assert.match(remoteUi,/selection\?\.pending === true/);
  assert.match(remoteUi,/setupSelectionId:selection\.id/);
  assert.doesNotMatch(remoteUi,/id=["'][^"']*(?:password|credential|secret)/i);
  assert.doesNotMatch(remoteUi,/guest password|guest credential input/i);
});

test('Admin approves the RDP target explicitly and can clear it',()=>{
  assert.match(remoteUi,/Preferred RDP target/);
  assert.match(remoteUi,/\/api\/clusters\/\$\{encodeURIComponent\(clusterId\)\}\/vms\/\$\{encodeURIComponent\(vmId\)\}\/rdp/);
  assert.match(remoteUi,/preferredTarget:value/);
  assert.match(remoteUi,/Clear approved target/);assert.match(remoteUi,/Approve target/);
  assert.match(remoteUi,/Discovered addresses are suggestions only/);assert.doesNotMatch(remoteUi,/Use automatic discovery|Automatic guest discovery/);
  assert.match(remoteUi,/submit\(''\)/);
});

test('HW-21 unapproved RDP certificate is labeled, keeps Connect disabled and the Admin dialog reads and approves it',()=>{
  const html=remoteAccessVmCells(vm({rdp:{available:false,state:'certificate-unapproved',target:'192.0.2.10',source:'discovered',reason:'approve',roleAllowed:true}}),{clusterId:'cluster-1',user:{capabilities:{read:true,operate:true,admin:true}},esc});
  assert.ok(html.includes('RDP certificate not approved'));assert.match(html,/data-rdp-connect[^>]*disabled/);assert.match(html,/rdp-state warn/);
  assert.match(remoteUi,/\/rdp\/certificate`/);assert.match(remoteUi,/Read certificate/);assert.match(remoteUi,/if \(current\) readCertificate\(\)/);assert.match(remoteUi,/Approve this certificate/);assert.match(remoteUi,/Remove approval/);
  assert.match(remoteUi,/method:'POST', body:'\{\}'/);assert.match(remoteUi,/JSON\.stringify\(\{fingerprint:presented\.fingerprint, target:presented\.target\}\)/);
});

test('HW-20 browser RDP can be enabled in the same save that selects the installed local gateway',()=>{
  assert.match(remoteUi,/settings\.localGatewayRuntimeAvailable===true/);
  assert.match(remoteUi,/data-ra-enabled-hint/);
  assert.match(remoteUi,/Choose a gateway deployment to enable browser RDP\./);
  assert.match(remoteUi,/The local managed gateway is not installed or not running/);
});

test('RDP table labels actual current-evidence failure states and keeps launch disabled',()=>{
  for(const [state,label] of [['cluster-disabled','Collection disabled'],['collection-failed','Collection failed'],['connection-unverified','Current connection unverified'],['inventory-stale','Collection evidence is stale'],['inventory-unverified','VM identity or inventory unverified'],['guest-network-unknown','Guest network evidence unavailable']]){
    const html=remoteAccessVmCells(vm({rdp:{available:false,state,target:null,source:null,reason:'No current proof',roleAllowed:true}}),{clusterId:'cluster-1',user:{capabilities:{read:true,operate:true,admin:true}},esc});
    assert.ok(html.includes(label));assert.match(html,/data-rdp-connect[^>]*disabled/);
    assert.match(html,/Configure RDP target/);
  }
});

test('the RDP certificate dialog tells the Admin to read the certificate before approving it',()=>{
  const steps=remoteUi.slice(remoteUi.indexOf('data-rdp-certificate-steps'),remoteUi.indexOf('id="rdp-certificate-message"'));
  assert.match(steps,/Read the certificate before you approve it/);
  assert.match(steps,/Choose <b>Read certificate<\/b>/);
  assert.match(steps,/\$\{esc\(guestFingerprintCommand\)\}/);
  assert.match(steps,/Approve only if that value matches the <b>SHA-256 fingerprint<\/b> shown here exactly/);
  // The steps sit above the buttons that read and approve the certificate.
  assert.ok(remoteUi.indexOf('data-rdp-certificate-steps')<remoteUi.indexOf('id="rdp-certificate-approve"'));
});

test('the guest fingerprint command prints the same value the dialog shows',{skip:process.platform!=='win32'},async t=>{
  const {guestFingerprintCommand}=await import('../public/remote-access-ui.js');
  const {rdpCertificateFingerprintOf,isRdpCertificateFingerprint}=await import('../src/rdp-certificate.mjs');
  const {execFileSync}=await import('node:child_process');
  const shell=process.env.SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
  const output=execFileSync(shell,['-NoLogo','-NoProfile','-NonInteractive','-Command',
    `${guestFingerprintCommand}; if($c){[Convert]::ToBase64String($c.RawData)}`],{encoding:'utf8',windowsHide:true,timeout:60000,
    // Windows PowerShell 5.1 must not load PowerShell 7's modules (Cert: drive).
    env:{...process.env,PSModulePath:process.env.SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\Modules'}}).trim().split(/\r?\n/);
  if(output.length<2 || !output[1]){t.skip('This machine has no Remote Desktop certificate.');return;}
  assert.ok(isRdpCertificateFingerprint(output[0]),output[0]);
  assert.equal(output[0],rdpCertificateFingerprintOf(Buffer.from(output[1],'base64')));
});
