// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  buildGuacamoleJsonAuth,
  buildRemoteAccessLaunch,
  defaultRemoteAccessPolicy,
  normalizeDiscoveredRdpAddresses,
  normalizeRdpOverride,
  normalizeRemoteAccessPolicy,
  remoteAccessPolicyForRole,
  remoteAccessRoleAllowed,
  remoteAccessSecretFromEnv,
  resolveRdpReadiness
} from '../src/remote-access.mjs';

const secret='00112233445566778899aabbccddeeff';
const certificateFingerprint='sha256:'+'ab:'.repeat(31)+'ab';
const approved=target=>({target,fingerprint:certificateFingerprint});
test('managed policy intent cannot enter the external JSON launch path',()=>{
  const policy=normalizeRemoteAccessPolicy({enabled:true,gatewayMode:'local-wsl'});
  assert.equal(policy.enabled,true);assert.equal(policy.baseUrl,'');
  for(const build of [buildGuacamoleJsonAuth,buildRemoteAccessLaunch])assert.throws(()=>build({humanUser:'test',target:'192.0.2.10',policy,secretHex:secret}),/private native session boundary/);
});
// The wire vectors below pin an all-off redirection policy explicitly; the
// shipped default (clipboard on, HW-33) is asserted separately.
const enabled=()=>normalizeRemoteAccessPolicy({
  enabled:true,
  baseUrl:'https://guac.example.test/guacamole/',
  allowOperator:true,
  redirection:{clipboardCopy:false,clipboardPaste:false}
});

function decrypt(data){
  const key=Buffer.from(secret,'hex');
  const decipher=crypto.createDecipheriv('aes-128-cbc',key,Buffer.alloc(16));
  const raw=Buffer.concat([decipher.update(Buffer.from(data,'base64')),decipher.final()]);
  const signature=raw.subarray(0,32);
  const plaintext=raw.subarray(32);
  assert.deepEqual(signature,crypto.createHmac('sha256',key).update(plaintext).digest());
  return JSON.parse(plaintext.toString('utf8'));
}

test('remote access policy is disabled by default, with only the clipboard on once enabled (HW-33)',()=>{
  const policy=defaultRemoteAccessPolicy();
  assert.equal(policy.enabled,false);
  assert.equal(policy.provider,'guacamole');
  assert.deepEqual(normalizeRemoteAccessPolicy({enabled:true,gatewayMode:'local-wsl'}).redirection,policy.redirection);
  assert.deepEqual(policy.redirection,{
    clipboardCopy:true,
    clipboardPaste:true,
    printing:false,
    drive:false,
    audio:false,
    microphone:false
  });
});

test('remote access policy requires a secure broker and bounded TTL',()=>{
  assert.throws(()=>normalizeRemoteAccessPolicy({enabled:true,baseUrl:''}),/broker URL/);
  assert.throws(()=>normalizeRemoteAccessPolicy({enabled:true,baseUrl:'http://guac.example.test'}),/HTTPS/);
  assert.doesNotThrow(()=>normalizeRemoteAccessPolicy({enabled:true,baseUrl:'http://127.0.0.1:8080/guacamole'}));
  assert.doesNotThrow(()=>normalizeRemoteAccessPolicy({enabled:true,baseUrl:'http://[::1]:8080/guacamole'}));
  assert.throws(()=>normalizeRemoteAccessPolicy({tokenTtlSeconds:9}),/between 10 and 120/);
  assert.throws(()=>normalizeRemoteAccessPolicy({provider:'future'}),/guacamole/);
});

test('Reader cannot start remote access while Operator policy is explicit',()=>{
  const policy=enabled();
  assert.equal(remoteAccessRoleAllowed('Reader',policy),false);
  assert.equal(remoteAccessRoleAllowed('Operator',policy),true);
  assert.equal(remoteAccessRoleAllowed('Admin',policy),true);
  assert.equal(remoteAccessRoleAllowed('Operator',{...policy,allowOperator:false}),false);
});

test('Operator tokens retain ordinary redirection but never grant persistent transfer producers',()=>{
  const policy=normalizeRemoteAccessPolicy({
    enabled:true,baseUrl:'https://guac.example.test/guacamole',allowOperator:true,
    redirection:{clipboardCopy:true,clipboardPaste:true,printing:true,drive:true,audio:true,microphone:true}
  });
  const operator=remoteAccessPolicyForRole('Operator',policy),admin=remoteAccessPolicyForRole('Admin',policy);
  assert.deepEqual(operator.redirection,{clipboardCopy:true,clipboardPaste:true,printing:false,drive:false,audio:true,microphone:true});
  assert.deepEqual(admin.redirection,policy.redirection);
  assert.throws(()=>remoteAccessPolicyForRole('Reader',policy),/does not allow/);
  const token=buildGuacamoleJsonAuth({humanUser:'CONTOSO\\operator',clusterName:'Cluster',vmName:'VM',target:'10.20.30.40',
    certificateFingerprint,policy:operator,secretHex:secret,now:1000});
  const parameters=Object.values(token.payload.connections)[0].parameters;
  assert.equal(parameters['enable-printing'],'false');assert.equal(parameters['enable-drive'],'false');
  const adminToken=buildGuacamoleJsonAuth({humanUser:'CONTOSO\\admin',clusterName:'Cluster',vmName:'VM',target:'10.20.30.40',
    certificateFingerprint,policy:admin,secretHex:secret,now:1000});
  const adminParameters=Object.values(adminToken.payload.connections)[0].parameters;
  assert.equal(adminParameters['enable-printing'],'true');assert.equal(adminParameters['enable-drive'],'true');
});

test('discovered RDP addresses remove unsafe and duplicate values',()=>{
  assert.deepEqual(
    normalizeDiscoveredRdpAddresses([
      '10.20.30.40',
      '::ffff:10.20.30.40',
      '127.0.0.1',
      '::ffff:127.0.0.1',
      '0:0:0:0:0:ffff:7f00:1',
      '169.254.1.5',
      '::ffff:169.254.1.5',
      '0:0:0:0:0:0:0:0',
      '0:0:0:0:0:0:0:1',
      '0:0:0:0:0:0:7f00:1',
      'fe80::1',
      '2001:0db8:0:0:0:0:0:10'
    ]),
    ['10.20.30.40','2001:db8::10']
  );
});

test('RDP target resolution fails closed for stopped guests and never takes a target from guest telemetry',()=>{
  const policy=enabled();
  assert.equal(resolveRdpReadiness({state:'Off',ipAddresses:['10.0.0.5']},{policy}).state,'vm-not-running');
  // Discovered addresses are suggestions only, however many the guest reports.
  for(const ipAddresses of [[],['10.0.0.5'],['10.0.0.5','10.0.0.6']]){
    const blocked=resolveRdpReadiness({state:'Running',ipAddresses},{policy});
    assert.equal(blocked.available,false);assert.equal(blocked.state,'target-approval-required');assert.equal(blocked.target,null);
  }
  const {launchPolicyFingerprint,...ready}=resolveRdpReadiness({state:'Running',ipAddresses:['10.0.0.5']},{policy,certificate:approved('10.0.0.5')});
  assert.match(launchPolicyFingerprint,/^[0-9a-f]{64}$/);
  assert.deepEqual(ready,{
    available:true,state:'ready',target:'10.0.0.5',source:'approved-certificate',reason:null,gatewayMode:'external-linux',certificateFingerprint
  });
  // The Admin-approved target wins even when the guest now reports another address.
  const pinned=resolveRdpReadiness({state:'Running',ipAddresses:['10.0.0.9']},{policy,certificate:approved('10.0.0.6')});
  assert.equal(pinned.available,true);assert.equal(pinned.target,'10.0.0.6');
  // HW-21: an approval for another target than the saved one, or a malformed fingerprint, is never ready.
  for(const [override,certificate] of [['10.0.0.5',approved('10.0.0.6')],['',{target:'10.0.0.5',fingerprint:'SHA256:AB'}]]){
    const blocked=resolveRdpReadiness({state:'Running',ipAddresses:['10.0.0.5']},{policy,override,certificate});
    assert.equal(blocked.available,false);assert.equal(blocked.state,'certificate-unapproved');assert.equal(blocked.launchPolicyFingerprint,undefined);
  }
});

test('the ready launch fingerprint follows normalized policy inputs and ignores alternate spelling of the same policy',()=>{
  const vm={state:'Running',ipAddresses:['192.0.2.10']};
  const policy={enabled:true,baseUrl:'https://gateway.example.test/guacamole'};
  const fingerprint=(value,certificate=approved('192.0.2.10'))=>resolveRdpReadiness(vm,{policy:value,certificate}).launchPolicyFingerprint;
  const original=fingerprint(policy);
  assert.match(original,/^[0-9a-f]{64}$/);
  assert.equal(fingerprint({...policy,gatewayMode:'external-linux',baseUrl:'https://GATEWAY.example.test/guacamole/'}),original);
  assert.notEqual(fingerprint({...policy,baseUrl:'https://other-gateway.example.test/guacamole'}),original);
  assert.notEqual(fingerprint({...policy,redirection:{clipboardPaste:false}}),original);
  assert.notEqual(fingerprint(policy,{target:'192.0.2.10',fingerprint:'sha256:'+'cd:'.repeat(31)+'cd'}),original);
});

test('ready VM projection carries canonical gateway mode while invalid or disabled policy stays unavailable',()=>{
  const vm={state:'Running',ipAddresses:['192.0.2.10']};
  for(const [policy,mode] of [
    [{enabled:true,gatewayMode:'local-wsl'},'local-wsl'],
    [{enabled:true,gatewayMode:'external-linux',baseUrl:'https://gateway.example.test/guacamole'},'external-linux'],
    [{enabled:true,baseUrl:'https://legacy.example.test/guacamole'},'external-linux']
  ])for(const override of ['', '192.0.2.11']){
    const ready=resolveRdpReadiness(vm,{policy,override,certificate:approved(override||'192.0.2.10')});assert.equal(ready.available,true);assert.equal(ready.gatewayMode,mode);
  }
  for(const policy of [
    {enabled:true,gatewayMode:'unknown'},
    {enabled:true,gatewayMode:'local-wsl',baseUrl:'https://foreign.example.test'},
    {enabled:true,baseUrl:'http://127.0.0.1/guacamole'},
    {enabled:false,gatewayMode:'local-wsl'}
  ])assert.equal(resolveRdpReadiness(vm,{policy,certificate:approved('192.0.2.10')}).available,false);
});

test('Admin preferred target resolves ambiguity without accepting unsafe target syntax',()=>{
  const policy=enabled();
  const ready=resolveRdpReadiness(
    {state:'Running',ipAddresses:['10.0.0.5','10.0.0.6']},
    {policy,override:'vm01.contoso.local',certificate:approved('vm01.contoso.local')}
  );
  assert.equal(ready.available,true);
  assert.equal(ready.target,'vm01.contoso.local');
  assert.equal(ready.source,'override');
  assert.throws(()=>normalizeRdpOverride('https://evil.example/path'),/DNS name or IP/);
  assert.throws(()=>normalizeRdpOverride('vm01 contoso'),/invalid/);
  assert.throws(()=>normalizeRdpOverride('::ffff:127.0.0.1'),/not a usable address/);
  assert.throws(()=>normalizeRdpOverride('0:0:0:0:0:0:0:1'),/not a usable address/);
  assert.throws(()=>normalizeRdpOverride('0:0:0:0:0:0:7f00:1'),/not a usable address/);
  assert.equal(normalizeRdpOverride('::ffff:10.20.30.40'),'10.20.30.40');
  assert.equal(normalizeRdpOverride('2001:0db8:0:0:0:0:0:10'),'2001:db8::10');
});

test('Guacamole JSON launch is short-lived, signed, encrypted, single-target, and credential-free',()=>{
  const policy=enabled();
  const {data,payload}=buildGuacamoleJsonAuth({
    humanUser:'CONTOSO\\alice',
    clusterName:'HV-PROD',
    vmName:'APP01',
    target:'10.20.30.40',
    certificateFingerprint,
    policy,
    secretHex:secret,
    now:1000
  });
  const decoded=decrypt(data);
  assert.deepEqual(decoded,payload);
  assert.equal(decoded.username,'CONTOSO\\alice');
  assert.equal(decoded.expires,31000);
  assert.equal(Object.keys(decoded.connections).length,1);
  const connection=Object.values(decoded.connections)[0];
  assert.equal(connection.protocol,'rdp');
  assert.equal(connection.parameters.hostname,'10.20.30.40');
  assert.equal(connection.parameters.security,'nla');
  assert.equal(connection.parameters['ignore-cert'],'false');
  assert.equal(connection.parameters['resize-method'],'display-update');
  assert.equal(connection.parameters['cert-fingerprints'],certificateFingerprint);
  for(const bad of [undefined,'',certificateFingerprint.toUpperCase(),certificateFingerprint+','+certificateFingerprint])
    assert.throws(()=>buildGuacamoleJsonAuth({humanUser:'CONTOSO\\alice',target:'10.20.30.40',certificateFingerprint:bad,policy,secretHex:secret,now:1000}),/approved RDP certificate/);
  assert.equal(connection.parameters['disable-copy'],'true');
  assert.equal(connection.parameters['disable-paste'],'true');
  assert.equal(connection.parameters['enable-printing'],'false');
  assert.equal(connection.parameters['enable-drive'],'false');
  assert.equal(connection.parameters['disable-audio'],'true');
  assert.equal(connection.parameters['enable-audio-input'],'false');
  assert.equal(connection.parameters['create-drive-path'],'true');
  assert.match(connection.parameters['drive-path'],/^\/var\/lib\/hyperwatch-gateway\/transfer\/[0-9a-f]{32}$/);
  assert.equal(connection.parameters['printer-name'],'HyperWatch PDF');
  assert.equal(Object.prototype.hasOwnProperty.call(connection.parameters,'username'),false);
  assert.equal(Object.prototype.hasOwnProperty.call(connection.parameters,'password'),false);
  assert.doesNotMatch(JSON.stringify(decoded),/guest-password/i);
});

test('launch URL contains only encrypted signed broker data and no guest credentials',()=>{
  const launch=buildRemoteAccessLaunch({
    humanUser:'CONTOSO\\alice',
    clusterName:'HV-PROD',
    vmName:'APP01',
    target:'10.20.30.40',
    certificateFingerprint,
    policy:enabled(),
    secretHex:secret,
    now:1000
  });
  const url=new URL(launch.launchUrl);
  assert.equal(url.origin,'https://guac.example.test');
  assert.ok(url.searchParams.get('data'));
  assert.doesNotMatch(launch.launchUrl,/CONTOSO|APP01|10\.20\.30\.40/);
});

test('Guacamole shared secret is env-only and strictly 128-bit hex',()=>{
  assert.equal(remoteAccessSecretFromEnv({HYPERWATCH_GUACAMOLE_JSON_SECRET:secret}),secret);
  assert.equal(remoteAccessSecretFromEnv({}), '');
  assert.throws(()=>remoteAccessSecretFromEnv({HYPERWATCH_GUACAMOLE_JSON_SECRET:'short'}),/32 hexadecimal/);
});


test('Guacamole encrypted JSON wire format matches an independent known-answer vector',()=>{
  const {data}=buildGuacamoleJsonAuth({
    humanUser:'CONTOSO\\alice',
    clusterName:'HV-PROD',
    vmName:'APP01',
    target:'10.20.30.40',
    certificateFingerprint,
    policy:enabled(),
    secretHex:secret,
    now:1000
  });
  assert.equal(
    data,
    '5eKgVw6gP2oq3DeYHQod+j0LEcLcRdvjWTQCeR41q4RC5Ry7BlL4SGhA0VKztXEOAIVx5gVkKXzHAzGld33LQGQ25mHqEHoo4TVTEXys05ltUuSxOI5LCgyvcA6n+0IPA5/DHyw35yJi14nykpKU6qKGQkXDX8qRtz5peYbMWDqsJWAYPc4UeEaWhxJUS2OM3guw96YmYhJvBb5hPeZHhOXqdUQzMemqWOtNFh5cd+j5duAagGWGVy34KDIHxjsHgtwrqTLfJ/7k1vigMk4b/KZ1FVsbRMga4UyH1bcJP1BgINmsom0exurmTACuy4OAhMmq/RhWxQTIPldEml2wV07u8CD6BALJUfMfPe4iWNQx2Lt4DO1bHakk+0obrRHHT/RZOgKqsc1PkZukyc/+2jJzkwK3UINCuPIPQiQrE2/eVxjI4XZHpvQF7AlbRA24kqCh0O56EJ1RLjRkNFViiHe1yZsChjBBx41Kv+tNqRabzDfEHjSJEMvErg79suR4m/WqPBEn1d3t1+6XedNy+rKUWpkh0xT6ZbGh7Ix5WPiVSOHIshRHVGRq8eZX5e8J452YB0dT/3fgEtlqQshyDukZOwtehBYx0kn7CPadH7DmNMF4Au//KuUsBoyEBgMG9vG0hmROyqAM6X1tQmnBPxh26tyGWWZq4/K66oxTqvoHKchYmIvGpdzy9jJF1R9j+LidmcRdqLsbMWtDUxdg5a92dKyakWVX8wmETsxUjmfGmONCBvwZuouqhY1MNAS1cReIvnSzQYqDxG8HFbt19N0HNjQrgO1zPsxbykPee9ImNsm5Xrc2THgEBIMcEB0TSR1rGDRPxJFvWsfRvtDPBcjlTZMVgmfOpfsJlvinxTXE2vZtB3HDw1dU6aru4FW9Ky52/WdQ3ysNjv9M0XleBfoMzz4CtZvzh/lko/GOCqq1TTpHH3ndeAhA9IWNaxrL'
  );
});
