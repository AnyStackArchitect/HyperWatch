// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {accessPolicy} from '../src/auth.mjs';
import {gatewayConfigurationIdentity} from '../src/managed-gateway.mjs';

const dir = fs.mkdtempSync(path.join(os.tmpdir(),'hw-gateway-routes-'));
process.env.HYPERWATCH_DATA_DIR = dir;
process.env.HYPERWATCH_COLLECTOR_MODE = 'mock';
process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET = '00112233445566778899aabbccddeeff';
const {createApi} = await import('../src/routes.mjs');
const {db,getSetting} = await import('../src/db.mjs');
let probe = async ({configuration,secretHex}) => ({status:'paired-authentication-verified',
  checkedAt:new Date().toISOString(), configurationIdentity:gatewayConfigurationIdentity(configuration,secretHex), guestSessionVerified:false});
const api = createApi('1.3.9',{testGatewayPairing:args=>probe(args)});
test('API policy admission rejects serialized and injected running gateway claims',()=>{
  for(const gatewayBinding of [{state:'RUNNING',installedRuntimeAvailable:true},{nativeQualified:true},{}])assert.throws(()=>createApi('1.3.9',{gatewayBinding}),/GW_API_INSTALLED_BINDING_REQUIRED/);
});
const server = http.createServer((req,res)=>{
  req.hyperwatchUser={name:'TEST\\admin',role:'Admin'};
  api(req,res,new URL(req.url,'http://localhost')).then(handled=>{if(handled===false){res.writeHead(404);res.end();}});
});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const base = 'http://127.0.0.1:'+server.address().port;
const request = (url,method='GET',body={}) => fetch(base+url,{method,headers:{'content-type':'application/json'},...(method==='GET'?{}:{body:JSON.stringify(body)})});
const settings = '/api/settings/remote-access';
const check = settings+'/check-gateway';
const external = {gatewayMode:'external-linux',baseUrl:'https://gateway.example.test/guacamole',enabled:false};
after(async()=>{await new Promise(resolve=>server.close(resolve));db.close();fs.rmSync(dir,{recursive:true,force:true});});

test('gateway settings/check remain Admin operations and saved configuration is not readiness', async()=>{
  assert.equal(accessPolicy('POST',check).requiredRole,'Admin');
  assert.equal(accessPolicy('PUT',settings).requiredRole,'Admin');
  assert.equal((await (await request(settings)).json()).gateway.state,'not-selected');
  assert.equal((await request(settings,'PUT',{policy:external})).status,200);
  assert.equal((await request(settings,'PUT',{policy:{...external,enabled:true},receipt:{status:'paired-authentication-verified'}})).status,409,'client supplied proof cannot enable external RDP');
  assert.equal((await request(check,'POST',{})).status,200);
  let saved = await (await request(settings)).json();
  assert.equal(saved.gateway.state,'disabled','a successful deployment check cannot activate RDP');
  assert.equal((await request(settings,'PUT',{policy:{...external,enabled:true}})).status,200);
  saved = await (await request(settings)).json();
  assert.equal(saved.gateway.available,true);
  assert.equal(saved.gateway.guestSessionVerified,false);
  assert.doesNotMatch(JSON.stringify(saved),/00112233445566778899aabbccddeeff|configurationIdentity|authToken/);
});

test('failed recheck removes previous success and releases the in-flight guard', async()=>{
  const original = probe;
  probe = async()=>{throw new Error('Gateway HTTPS check failed.');};
  try {
    assert.equal((await request(check,'POST',{receipt:{status:'paired-authentication-verified'}})).status,502);
    assert.equal((await (await request(settings)).json()).gateway.available,false);
  } finally { probe=original; }
  assert.equal((await request(check,'POST',{})).status,200);
});

test('malformed key recheck revokes old evidence even if the old key is restored', async()=>{
  const key = process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET;
  assert.equal((await request(check,'POST',{})).status,200);
  assert.equal((await (await request(settings)).json()).gateway.available,true);
  try {
    process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET = 'malformed';
    assert.equal((await request(check,'POST',{})).status,409);
  } finally { process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET=key; }
  assert.equal((await (await request(settings)).json()).gateway.state,'unverified');
});

test('concurrent checks are bounded and endpoint changes cannot inherit a successful proof', async()=>{
  const original = probe;
  let started, release;
  const entered = new Promise(resolve=>{started=resolve;});
  const wait = new Promise(resolve=>{release=resolve;});
  probe = async args=>{started();await wait;return original(args);};
  const pending = request(check,'POST',{});
  try {
    await entered;
    assert.equal((await request(check,'POST',{})).status,409);
    assert.equal((await request(settings,'PUT',{policy:{...external,baseUrl:'https://changed.example.test',enabled:true}})).status,409);
    assert.equal((await request(settings,'PUT',{policy:{...external,baseUrl:'https://changed.example.test',enabled:false}})).status,200);
    release();
    assert.equal((await pending).status,409);
    assert.equal((await (await request(settings)).json()).gateway.available,false);
  } finally { release();probe=original; }
});

test('core-only saves without a key and uninstalled managed WSL cannot be activated', async()=>{
  delete process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET;
  assert.equal((await request(settings,'PUT',{policy:{gatewayMode:'core-only',enabled:false}})).status,200);
  assert.equal((await (await request(settings)).json()).gateway.state,'not-selected');
  assert.equal((await request(settings,'PUT',{policy:{gatewayMode:'local-wsl',enabled:false}})).status,200);
  assert.equal((await (await request(settings)).json()).gateway.state,'not-installed');
  assert.equal((await request(settings,'PUT',{policy:{gatewayMode:'local-wsl',enabled:true,baseUrl:external.baseUrl}})).status,400);
  assert.equal((await request(settings,'PUT',{policy:{gatewayMode:'local-wsl',enabled:true,nativeQualified:true,installedRuntimeAvailable:true}})).status,409);
  assert.equal((await (await request(settings)).json()).policy.enabled,false);
});

test('configured local WSL checks reject before an injected pairing transport can mint evidence',async()=>{
  const original=probe,previousKey=process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET;
  probe=()=>assert.fail('uninstalled local mode must not call the pairing adapter');
  process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET='00112233445566778899aabbccddeeff';
  try {
    assert.equal((await request(settings,'PUT',{policy:{gatewayMode:'local-wsl',enabled:false,baseUrl:external.baseUrl}})).status,400);
    assert.equal((await request(settings,'PUT',{policy:{gatewayMode:'local-wsl',enabled:false}})).status,200);
    assert.equal((await request(check,'POST',{})).status,409);
    const saved=await (await request(settings)).json();
    assert.equal(saved.gateway.state,'not-installed');
    assert.equal(saved.gateway.available,false);
    assert.equal(saved.gateway.guestSessionVerified,false);
  } finally {
    probe=original;
    if(previousKey===undefined) delete process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET;
    else process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET=previousKey;
  }
});

test('explicit Setup Modify intent remains visible with existing DB policy, and cannot reuse its receipt',async()=>{
  const key=process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET;
  process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET='00112233445566778899aabbccddeeff';
  try {
    assert.equal((await request(settings,'PUT',{policy:{...external,allowOperator:false,tokenTtlSeconds:60}})).status,200);
    assert.equal((await request(check,'POST',{})).status,200);
    assert.equal((await request(settings,'PUT',{policy:{...external,enabled:true,allowOperator:false,tokenTtlSeconds:60}})).status,200);
    const prior=getSetting('remote-access-policy');
    process.env.HYPERWATCH_EXTERNAL_GATEWAY_URL='https://selected.example.test/guacamole';
    process.env.HYPERWATCH_EXTERNAL_GATEWAY_SELECTION='a'.repeat(32);
    let saved=await (await request(settings)).json();
    assert.equal(saved.policy.baseUrl,external.baseUrl,'Setup must not silently overwrite authoritative saved endpoint');
    assert.equal(saved.policy.enabled,false,'new selection must block launches through the old enabled policy');
    assert.equal(saved.policy.allowOperator,false);assert.equal(saved.policy.tokenTtlSeconds,60);
    assert.deepEqual(getSetting('remote-access-policy'),prior,'GET must preserve DB policy bytes');
    assert.equal(saved.setupSelection.pending,true);
    assert.equal(saved.setupSelection.baseUrl,process.env.HYPERWATCH_EXTERNAL_GATEWAY_URL);
    assert.equal((await request(check,'POST',{})).status,409);
    const chosen={...prior,baseUrl:saved.setupSelection.baseUrl,enabled:false};
    assert.equal((await request(settings,'PUT',{policy:{...chosen,enabled:true},setupSelectionId:'a'.repeat(32)})).status,409);
    assert.equal((await request(settings,'PUT',{policy:chosen,setupSelectionId:'b'.repeat(32)})).status,409);
    assert.equal((await request(settings,'PUT',{policy:{...chosen,baseUrl:external.baseUrl},setupSelectionId:'a'.repeat(32)})).status,409);
    assert.equal((await request(settings,'PUT',{policy:chosen,setupSelectionId:'a'.repeat(32)})).status,200);
    saved=await (await request(settings)).json();
    assert.equal(saved.setupSelection.pending,false);assert.equal(saved.policy.enabled,false);
    assert.equal(getSetting('remote-access-gateway-receipt',null),null);
    assert.equal((await request(settings,'PUT',{policy:{...chosen,enabled:true}})).status,409);
    assert.equal((await request(check,'POST',{})).status,200);
    assert.equal((await request(settings,'PUT',{policy:{...chosen,enabled:true}})).status,200,'disabled saved policy must not deadlock proposed-enabled pairing check');
    process.env.HYPERWATCH_EXTERNAL_GATEWAY_SELECTION='c'.repeat(32);
    assert.equal((await (await request(settings)).json()).policy.enabled,false,'same endpoint with new explicit intent requires review again');
  } finally {
    delete process.env.HYPERWATCH_EXTERNAL_GATEWAY_URL;delete process.env.HYPERWATCH_EXTERNAL_GATEWAY_SELECTION;
    if(key===undefined)delete process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET;else process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET=key;
  }
});

test('inferred external mode cannot bypass pairing, HTTPS admission or key-rotation invalidation',async()=>{
  const key=process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET;
  process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET='00112233445566778899aabbccddeeff';
  try {
    const legacy={baseUrl:'https://legacy.example.test/guacamole',enabled:false};
    assert.equal((await request(settings,'PUT',{policy:{...legacy,baseUrl:'http://127.0.0.1/guacamole'}})).status,400);
    assert.equal((await request(settings,'PUT',{policy:legacy})).status,200);
    assert.equal((await request(settings,'PUT',{policy:{...legacy,enabled:true}})).status,409);
    assert.equal((await request(check,'POST',{})).status,200);
    assert.equal((await request(settings,'PUT',{policy:{...legacy,enabled:true}})).status,200);
    assert.equal((await request(settings,'PUT',{policy:{...legacy,baseUrl:'https://other-legacy.example.test/guacamole'}})).status,200);
    assert.equal((await request(settings,'PUT',{policy:{...legacy,enabled:true}})).status,409,'changing back must not resurrect a receipt revoked by disabled save');
    assert.equal((await request(settings,'PUT',{policy:legacy})).status,200);
    assert.equal((await request(check,'POST',{})).status,200);
    assert.equal((await request(settings,'PUT',{policy:{...legacy,enabled:true}})).status,200);
    process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET='ffeeddccbbaa99887766554433221100';
    assert.equal((await (await request(settings)).json()).gateway.available,false,'key rotation invalidates the receipt');
  } finally { if(key===undefined)delete process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET;else process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET=key; }
});
