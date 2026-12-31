// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import tls from 'node:tls';
import {
  isRdpCertificateFingerprint,
  normalizeRdpCertificateFingerprint,
  probeRdpCertificate,
  rdpCertificateApprovalFor,
  rdpCertificateFingerprintOf
} from '../src/rdp-certificate.mjs';
import {accessPolicy} from '../src/auth.mjs';
import {tlsFixture} from './tls-fixture.mjs';

const fingerprint='sha256:'+'ab:'.repeat(31)+'ab';

test('RDP certificate fingerprints normalize to the FreeRDP sha256 form and reject anything else',()=>{
  const hex='AB'.repeat(32);
  for(const value of [fingerprint,fingerprint.toUpperCase(),'SHA256:'+hex,hex,hex.toLowerCase(),'  '+fingerprint+'  ',hex.match(/../g).join(':')])
    assert.equal(normalizeRdpCertificateFingerprint(value),fingerprint);
  assert.equal(normalizeRdpCertificateFingerprint(''),'');assert.equal(normalizeRdpCertificateFingerprint(null),'');
  for(const bad of ['sha1:'+'ab:'.repeat(19)+'ab','ab'.repeat(31),'ab'.repeat(33),'sha256:'+'abab:'.repeat(15)+'abab','zz'.repeat(32),
    fingerprint+','+fingerprint,fingerprint+'"','sha256:'+'ab:'.repeat(31)+'a'])
    assert.throws(()=>normalizeRdpCertificateFingerprint(bad),/SHA-256/);
  assert.equal(isRdpCertificateFingerprint(fingerprint),true);
  for(const bad of [fingerprint.toUpperCase(),'ab'.repeat(32),fingerprint+' ',null,42])assert.equal(isRdpCertificateFingerprint(bad),false);
});

test('an approval applies only to the exact target it was approved for',()=>{
  const approval={target:'192.0.2.10',fingerprint,approvedBy:'TEST\\admin',approvedAt:'2026-12-18T00:00:00Z'};
  assert.equal(rdpCertificateApprovalFor(approval,'192.0.2.10'),fingerprint);
  for(const [value,target] of [[approval,'192.0.2.11'],[approval,'VM01'],[null,'192.0.2.10'],[[],'192.0.2.10'],
    [{...approval,fingerprint:fingerprint.toUpperCase()},'192.0.2.10'],[{...approval,target:undefined},'192.0.2.10']])
    assert.equal(rdpCertificateApprovalFor(value,target),null);
});

// A minimal RDP listener: answers the X.224 connection request, then runs TLS
// with a disposable certificate, as a Windows RDP listener does.
async function fakeRdpServer({response='tls',options}){
  const server=net.createServer(socket=>{
    socket.once('data',()=>{
      if(response==='legacy')return socket.write(Buffer.from([0x03,0x00,0x00,0x0b,0x06,0xd0,0x00,0x00,0x12,0x34,0x00]));
      if(response==='failure')return socket.write(Buffer.from([0x03,0x00,0x00,0x13,0x0e,0xd0,0x00,0x00,0x12,0x34,0x00,0x03,0x00,0x08,0x00,0x02,0x00,0x00,0x00]));
      if(response==='garbage')return socket.end(Buffer.from('HTTP/1.1 400 Bad Request\r\n\r\n'));
      socket.write(Buffer.from([0x03,0x00,0x00,0x13,0x0e,0xd0,0x00,0x00,0x12,0x34,0x00,0x02,0x00,0x08,0x00,0x02,0x00,0x00,0x00]));
      const secure=new tls.TLSSocket(socket,{isServer:true,secureContext:tls.createSecureContext(options)});
      secure.on('error',()=>{});
    });
    socket.on('error',()=>{});
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  return {port:server.address().port,close:()=>new Promise(resolve=>server.close(resolve))};
}

test('the probe reports the exact certificate an RDP listener presents and fails closed otherwise',async()=>{
  const fixture=tlsFixture();
  try{
    const expected=rdpCertificateFingerprintOf(new crypto.X509Certificate(fixture.options.cert).raw);
    const server=await fakeRdpServer({options:fixture.options});
    try{
      const result=await probeRdpCertificate('127.0.0.1',{port:server.port,timeoutMilliseconds:5000});
      assert.equal(result.fingerprint,expected);assert.equal(isRdpCertificateFingerprint(result.fingerprint),true);
      assert.equal(result.target,'127.0.0.1');assert.equal(result.subject,'localhost');assert.equal(result.selfSigned,true);
      assert.ok(Object.isFrozen(result));assert.ok(Date.parse(result.validTo)>Date.parse(result.validFrom));
    }finally{await server.close();}
    for(const [response,pattern] of [['legacy',/legacy RDP security/],['failure',/refused TLS/],['garbage',/did not answer as an RDP server|closed the connection/]]){
      const bad=await fakeRdpServer({response,options:fixture.options});
      try{await assert.rejects(probeRdpCertificate('127.0.0.1',{port:bad.port,timeoutMilliseconds:3000}),pattern);}
      finally{await bad.close();}
    }
  }finally{fixture.close();}
});

const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-rdp-certificate-'));
process.env.HYPERWATCH_DATA_DIR=dir;process.env.HYPERWATCH_COLLECTOR_MODE='mock';
const {createApi}=await import('../src/routes.mjs');
const {db,getSetting,saveSetting}=await import('../src/db.mjs');
let presented=fingerprint,probes=[],duringProbe=null;
const api=createApi('1.3.9',{probeRdpCertificate:async target=>{probes.push(target);await duringProbe?.();return Object.freeze({target,fingerprint:presented,subject:'VM',issuer:'VM',selfSigned:true,validFrom:null,validTo:null});}});
const server=http.createServer((req,res)=>{
  req.hyperwatchUser={name:'TEST\\admin',role:'Admin'};
  api(req,res,new URL(req.url,'http://localhost')).then(handled=>{if(handled===false){res.writeHead(404);res.end();}},()=>{});
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const base='http://127.0.0.1:'+server.address().port;
const request=(url,method='GET',body={})=>fetch(base+url,{method,headers:{'content-type':'application/json'},...(method==='GET'?{}:{body:JSON.stringify(body)})});
after(async()=>{await new Promise(resolve=>server.close(resolve));db.close();fs.rmSync(dir,{recursive:true,force:true});});

test('certificate read and approval are Admin operations bound to the server-derived target',async()=>{
  assert.equal(accessPolicy('POST','/api/clusters/c/vms/v/rdp/certificate').requiredRole,'Admin');
  assert.equal(accessPolicy('PUT','/api/clusters/c/vms/v/rdp/certificate').requiredRole,'Admin');
  const created=await request('/api/clusters','POST',{name:'CERT-CLUSTER',endpoint:'cert.local',pollIntervalSeconds:3600,enabled:true});
  assert.equal(created.status,201);const cluster=await created.json();
  const vm=cluster.snapshot.vms.find(item=>item.state==='Running');assert.ok(vm);
  const certificatePath=`/api/clusters/${cluster.id}/vms/${vm.id}/rdp/certificate`;
  const target=(await request(`/api/clusters/${cluster.id}/vms/${vm.id}/rdp`,'PUT',{preferredTarget:'192.0.2.10'}));
  assert.equal(target.status,200);
  // The request body can never choose the probed target.
  const read=await request(certificatePath,'POST',{target:'198.51.100.7'});assert.equal(read.status,200);
  assert.equal((await read.json()).certificate.fingerprint,fingerprint);assert.deepEqual(probes,['192.0.2.10']);
  assert.equal((await request(certificatePath,'PUT',{fingerprint:'not-a-fingerprint'})).status,400);
  // The VM must present the approved certificate at approval time.
  presented='sha256:'+'cd:'.repeat(31)+'cd';
  assert.equal((await request(certificatePath,'PUT',{fingerprint,target:'192.0.2.10'})).status,409);
  assert.equal(getSetting('remote-access-certificates',{})?.[cluster.id]?.[vm.id],undefined);
  presented=fingerprint;
  // The body must confirm the target the Admin saw; it can never choose another.
  for(const confirm of [undefined,'198.51.100.7'])assert.equal((await request(certificatePath,'PUT',{fingerprint,target:confirm})).status,409);
  assert.equal(getSetting('remote-access-certificates',{})?.[cluster.id]?.[vm.id],undefined);
  // A target changed while the certificate is being read is never overwritten.
  duringProbe=async()=>{duringProbe=null;assert.equal((await request(`/api/clusters/${cluster.id}/vms/${vm.id}/rdp`,'PUT',{preferredTarget:'192.0.2.12'})).status,200);};
  assert.equal((await request(certificatePath,'PUT',{fingerprint,target:'192.0.2.10'})).status,409);
  assert.equal(getSetting('remote-access-overrides',{})?.[cluster.id]?.[vm.id],'192.0.2.12');
  assert.equal(getSetting('remote-access-certificates',{})?.[cluster.id]?.[vm.id],undefined);
  assert.equal((await request(`/api/clusters/${cluster.id}/vms/${vm.id}/rdp`,'PUT',{preferredTarget:'192.0.2.10'})).status,200);
  const approved=await request(certificatePath,'PUT',{fingerprint:fingerprint.toUpperCase(),target:'192.0.2.10'});assert.equal(approved.status,200);
  const body=await approved.json();
  assert.equal(body.approvedCertificate.fingerprint,fingerprint);assert.equal(body.approvedCertificate.target,'192.0.2.10');
  assert.equal(body.approvedCertificate.approvedBy,'TEST\\admin');
  const shown=(await(await request('/api/clusters')).json()).find(item=>item.id===cluster.id).snapshot.vms.find(item=>item.id===vm.id);
  assert.equal(shown.rdp.approvedCertificate.fingerprint,fingerprint);
  // Changing the target makes the approval inapplicable.
  assert.equal((await request(`/api/clusters/${cluster.id}/vms/${vm.id}/rdp`,'PUT',{preferredTarget:'192.0.2.11'})).status,200);
  saveSetting('remote-access-policy',{enabled:true,provider:'guacamole',baseUrl:'',gatewayMode:'local-wsl',allowOperator:true,tokenTtlSeconds:30,redirection:{}});
  const moved=(await(await request('/api/clusters')).json()).find(item=>item.id===cluster.id).snapshot.vms.find(item=>item.id===vm.id);
  assert.notEqual(moved.rdp.state,'ready');
  const cleared=await request(certificatePath,'PUT',{fingerprint:''});assert.equal(cleared.status,200);
  assert.equal((await cleared.json()).approvedCertificate,null);
  assert.equal(getSetting('remote-access-certificates',{})?.[cluster.id]?.[vm.id],undefined);
  // With no approved target, the single discovered address is only a suggestion:
  // the Admin reads it, then approving the certificate approves that target.
  assert.equal((await request(`/api/clusters/${cluster.id}/vms/${vm.id}/rdp`,'PUT',{preferredTarget:''})).status,200);
  assert.equal(vm.ipAddresses.length,1);const suggested=vm.ipAddresses[0];
  const unapproved=(await(await request('/api/clusters')).json()).find(item=>item.id===cluster.id).snapshot.vms.find(item=>item.id===vm.id);
  assert.equal(unapproved.rdp.available,false);assert.equal(unapproved.rdp.target,null);
  probes=[];const readSuggested=await request(certificatePath,'POST',{});assert.equal(readSuggested.status,200);assert.deepEqual(probes,[suggested]);
  const adopted=await request(certificatePath,'PUT',{fingerprint,target:suggested});assert.equal(adopted.status,200);
  assert.equal((await adopted.json()).approvedCertificate.target,suggested);
  assert.equal(getSetting('remote-access-overrides',{})?.[cluster.id]?.[vm.id],suggested);
  // Clearing the approved target also withdraws its certificate approval.
  assert.equal((await request(`/api/clusters/${cluster.id}/vms/${vm.id}/rdp`,'PUT',{preferredTarget:''})).status,200);
  assert.equal(getSetting('remote-access-certificates',{})?.[cluster.id]?.[vm.id],undefined);
});

test('the settings response reports the local runtime independently of the saved mode (HW-20)',async()=>{
  saveSetting('remote-access-policy',{enabled:false,provider:'guacamole',baseUrl:'',gatewayMode:'core-only',allowOperator:true,tokenTtlSeconds:30,redirection:{}});
  const settings=await(await request('/api/settings/remote-access')).json();
  assert.equal(typeof settings.localGatewayRuntimeAvailable,'boolean');
  assert.equal(settings.localGatewayRuntimeAvailable,false);
});
