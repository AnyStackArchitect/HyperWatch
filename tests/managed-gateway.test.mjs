// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import https from 'node:https';
import {pathToFileURL} from 'node:url';
import path from 'node:path';
import {tlsFixture} from './tls-fixture.mjs';
import {externalGatewaySetupSelection, gatewayConfigurationIdentity, gatewayStatus, normalizeGatewayConfiguration, testGatewayPairing} from '../src/managed-gateway.mjs';
import {normalizeRemoteAccessPolicy} from '../src/remote-access.mjs';

const secretHex = '00112233445566778899aabbccddeeff';
const configuration = {mode:'external-linux', baseUrl:'https://gateway.example.test/guacamole'};
const now = Date.parse('2026-10-18T12:00:00Z');
test('protected Setup selection is finite, nonsecret intent and requires the exact accepted revision', () => {
  const env={HYPERWATCH_EXTERNAL_GATEWAY_URL:'https://GATEWAY.example.test:443/guacamole/',HYPERWATCH_EXTERNAL_GATEWAY_SELECTION:'a'.repeat(32)};
  assert.equal(externalGatewaySetupSelection({}),null);
  const selected=externalGatewaySetupSelection(env);
  assert.deepEqual(selected,{id:'a'.repeat(32),mode:'external-linux',baseUrl:'https://gateway.example.test/guacamole',pending:true});
  assert.equal(externalGatewaySetupSelection(env,'a'.repeat(32)).pending,false);
  assert.equal(externalGatewaySetupSelection(env,'b'.repeat(32)).pending,true);
  assert.equal(selected.available,undefined);
  assert.equal(selected.gatewayReady,undefined);
  for(const patch of [
    {HYPERWATCH_EXTERNAL_GATEWAY_SELECTION:''},{HYPERWATCH_EXTERNAL_GATEWAY_SELECTION:'A'.repeat(32)},
    {HYPERWATCH_EXTERNAL_GATEWAY_URL:''},{HYPERWATCH_EXTERNAL_GATEWAY_URL:'http://127.0.0.1/guacamole'},
    {HYPERWATCH_EXTERNAL_GATEWAY_URL:'https://user:LEAK_ME@gateway.invalid/'},
    {HYPERWATCH_EXTERNAL_GATEWAY_URL:'https://gateway.invalid/%0aLEAK_ME'}
  ]) assert.throws(()=>externalGatewaySetupSelection({...env,...patch}),error=>/protected external gateway selection is invalid/.test(error.message)&&!error.message.includes('LEAK_ME'));
});
function decrypt(body) {
  const data = new URLSearchParams(body).get('data');
  const key = Buffer.from(secretHex, 'hex');
  const decipher = crypto.createDecipheriv('aes-128-cbc', key, Buffer.alloc(16));
  const bytes = Buffer.concat([decipher.update(Buffer.from(data, 'base64')), decipher.final()]);
  const payload = bytes.subarray(32);
  assert.deepEqual(bytes.subarray(0,32), crypto.createHmac('sha256', key).update(payload).digest());
  return JSON.parse(payload);
}
function broker({post, remove} = {}) {
  const calls = [];
  const exchange = async (url, request) => {
    calls.push({url:String(url), ...request});
    if (request.method === 'DELETE') return remove ? remove() : {status:204, body:''};
    const challenge = decrypt(request.body);
    return post ? post(challenge) : {status:200, body:JSON.stringify({username:challenge.username, dataSource:'json', authToken:'a'.repeat(64)})};
  };
  return {calls, exchange};
}

test('three gateway modes fail closed and validate HTTPS endpoints', () => {
  assert.deepEqual(normalizeGatewayConfiguration(), {mode:'core-only', baseUrl:''});
  assert.deepEqual(normalizeGatewayConfiguration({mode:'local-wsl'}), {mode:'local-wsl', baseUrl:''});
  for (const value of [[], null, {mode:'other'}, {mode:'core-only',baseUrl:configuration.baseUrl}, {...configuration,secret:secretHex}]) {
    assert.throws(() => normalizeGatewayConfiguration(value));
  }
  for (const baseUrl of ['', 'http://127.0.0.1', 'https://user:pass@example.test', 'https://example.test/?x=1', 'https://example.test/#x', 'https://example.test/\\evil']) {
    assert.throws(() => normalizeGatewayConfiguration({...configuration,baseUrl}));
  }
  assert.deepEqual(normalizeGatewayConfiguration({...configuration,baseUrl:configuration.baseUrl+'/'}), configuration);
  assert.throws(() => normalizeRemoteAccessPolicy({enabled:true,gatewayMode:'local-wsl',baseUrl:configuration.baseUrl}), /external broker/);
  assert.equal(normalizeRemoteAccessPolicy({enabled:true,gatewayMode:'local-wsl'}).baseUrl,'');
  assert.throws(() => normalizeRemoteAccessPolicy({enabled:true,gatewayMode:'core-only'}), /Monitoring-only/);
});

test('health check proves paired key using a random identity with zero guest connections and revokes token', async () => {
  const server = broker();
  const receipt = await testGatewayPairing({configuration,secretHex,now,exchange:server.exchange});
  assert.equal(server.calls.length, 2);
  assert.equal(server.calls[0].url, configuration.baseUrl+'/api/tokens');
  const challenge = decrypt(server.calls[0].body);
  assert.match(challenge.username, /^hyperwatch-health-[0-9a-f]{32}$/);
  assert.equal(challenge.expires, now+20000);
  assert.deepEqual(challenge.connections, {});
  assert.equal(server.calls[1].method, 'DELETE');
  assert.equal(server.calls[1].url, configuration.baseUrl+'/api/tokens/'+'a'.repeat(64));
  assert.equal(receipt.configurationIdentity, gatewayConfigurationIdentity(configuration,secretHex));
  assert.equal(receipt.guestSessionVerified, false);
  assert.doesNotMatch(JSON.stringify(receipt), new RegExp(secretHex+'|'+'a'.repeat(64)+'|'+challenge.username));
  const second = broker();
  await testGatewayPairing({configuration,secretHex,now,exchange:second.exchange});
  assert.notEqual(decrypt(second.calls[0].body).username, challenge.username);
});

test('saved URL, missing key, stale proof, changed key or endpoint never qualify a gateway', async () => {
  const server = broker();
  const receipt = await testGatewayPairing({configuration,secretHex,now,exchange:server.exchange});
  const state = overrides => gatewayStatus({configuration,secretHex,enabled:true,now,receipt,...overrides});
  assert.equal(state({}).available,true);
  assert.equal(state({}).guestSessionVerified,false);
  for (const overrides of [{receipt:null},{secretHex:''},{enabled:false},{secretHex:'f'.repeat(32)},
    {configuration:{...configuration,baseUrl:'https://other.test'}}, {now:now+300001}, {now:now-1},
    {receipt:{...receipt,status:'PASS'}}, {receipt:{...receipt,checkedAt:'invalid'}}]) {
    assert.equal(state(overrides).available,false);
  }
  assert.equal(state({configuration:{mode:'core-only'}}).state,'not-selected');
  assert.equal(state({configuration:{mode:'local-wsl'}}).state,'not-installed');
});

test('monitoring-only and uninstalled WSL checks perform no transport or platform operation', async () => {
  for (const mode of ['core-only','local-wsl']) {
    await assert.rejects(testGatewayPairing({configuration:{mode},secretHex,exchange:()=>assert.fail('must not call transport')}), /Select and install/);
  }
});

test('a configured local WSL URL and paired HTTPS receipt cannot substitute for native installation proof', async()=>{
  const local={...configuration,mode:'local-wsl'};
  const receipt={status:'paired-authentication-verified',checkedAt:new Date(now).toISOString(),
    configurationIdentity:gatewayConfigurationIdentity(local,secretHex),guestSessionVerified:false};
  for(const enabled of [false,true]) {
    const result=gatewayStatus({configuration:local,secretHex,enabled,now,receipt});
    assert.equal(result.available,false);
    assert.equal(result.guestSessionVerified,false);
    assert.equal(result.state,'not-installed');
  }
  await assert.rejects(testGatewayPairing({configuration:local,secretHex,exchange:()=>assert.fail('uninstalled local mode must not invoke transport')}), /installation and native qualification/);
});

test('bad authentication and unconfirmed cleanup cannot produce a passing receipt', async () => {
  const variants = [
    broker({post:()=>({status:302,body:''})}),
    broker({post:()=>({status:401,body:''})}),
    broker({post:()=>({status:200,body:'not JSON'})}),
    broker({post:()=>({status:200,body:'x'.repeat(16385)})}),
    broker({post:c=>({status:200,body:JSON.stringify({username:c.username,dataSource:'mysql',authToken:'a'.repeat(64)})})}),
    broker({post:()=>({status:200,body:JSON.stringify({username:'wrong',dataSource:'json',authToken:'a'.repeat(64)})})}),
    broker({post:c=>({status:200,body:JSON.stringify({username:c.username,dataSource:'json',authToken:'../escape'})})}),
    broker({remove:()=>({status:500,body:''})}),
    broker({remove:()=>{throw new Error(secretHex);}}),
    {exchange:()=>{throw new Error(secretHex);}}
  ];
  for (const server of variants) {
    await assert.rejects(testGatewayPairing({configuration,secretHex,now,exchange:server.exchange}), error => {
      assert.doesNotMatch(error.message,new RegExp(secretHex));
      return true;
    });
  }
  await assert.rejects(testGatewayPairing({configuration,secretHex:'invalid',exchange:()=>assert.fail('must reject before network')}), /key is unavailable/);
});

test('real HTTPS transport pairs and revokes locally, and rejects redirects and oversized responses', async () => {
  const fixture = tlsFixture();
  let scenario = 'success', posts = 0, deletes = 0;
  const server = https.createServer(fixture.options, (req,res) => {
    if (req.method === 'DELETE') { deletes++; res.writeHead(204);res.end();return; }
    posts++;
    if (scenario === 'redirect') {res.writeHead(302,{location:'https://elsewhere.invalid'});res.end();return;}
    if (scenario === 'oversized') {res.writeHead(200);res.end('x'.repeat(17000));return;}
    let body = '';
    req.on('data',chunk=>body+=chunk);
    req.on('end',()=>{
      const challenge = decrypt(body);
      res.writeHead(200,{'content-type':'application/json'});
      res.end(JSON.stringify({username:challenge.username,dataSource:'json',authToken:'b'.repeat(64)}));
    });
  });
  server.on('tlsClientError',()=>{});
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const local = {...configuration,baseUrl:'https://127.0.0.1:'+server.address().port+'/guacamole'};
  const module = pathToFileURL(path.resolve('src/managed-gateway.mjs')).href;
  const code = `import {testGatewayPairing} from ${JSON.stringify(module)};try {console.log(JSON.stringify(await testGatewayPairing(${JSON.stringify({configuration:local,secretHex})})));}catch(e){console.log(JSON.stringify({error:e.message}));}`;
  try {
    const result = await fixture.run(code);
    assert.equal(JSON.parse(result.stdout).status,'paired-authentication-verified');
    assert.equal(posts,1);assert.equal(deletes,1);
    for (const value of ['redirect','oversized']) {
      scenario = value;
      assert.ok(JSON.parse((await fixture.run(code)).stdout).error);
    }
    // Current process has not trusted the disposable CA. No process/global TLS
    // verification override is applied to make the certificate check pass.
    await assert.rejects(testGatewayPairing({configuration:local,secretHex}),/HTTPS check failed/);
    assert.equal(posts,3);assert.equal(deletes,1);
  } finally {
    server.closeAllConnections();
    await new Promise(resolve=>server.close(resolve));
    fixture.close();
  }
});
