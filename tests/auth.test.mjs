// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  accessPolicy,
  capabilitiesForRole,
  createAuthConfig,
  createAuthenticator,
  createBridgeAssertionSignature,
  normalizeRoleGroups,
  roleAtLeast,
  roleForGroups,
  sameWindowsIdentity
} from '../src/auth.mjs';

const proxySecret = '7a6f8d671bdb4b74a87151fb6cb876a9';

const windowsEnv = (overrides = {}) => ({
  NODE_ENV: 'test',
  HYPERWATCH_LEGACY_AUTH_TEST_MODE: 'true',
  HYPERWATCH_AUTH_MODE: 'windows-proxy',
  HYPERWATCH_PROXY_SECRET: proxySecret,
  HYPERWATCH_GROUP_SOURCE: 'ad',
  HYPERWATCH_AD_READER_GROUPS: 'HyperWatch Readers',
  HYPERWATCH_AD_OPERATOR_GROUPS: 'HyperWatch Operators',
  HYPERWATCH_AD_ADMIN_GROUPS: 'HyperWatch Admins',
  ...overrides
});

const productionBridgeEnv = (overrides = {}) => ({
  HYPERWATCH_AUTH_MODE: 'windows-proxy',
  HYPERWATCH_PROXY_SECRET: proxySecret,
  HYPERWATCH_GROUP_SOURCE: 'bridge-role',
  ...overrides
});

const bridgeClock = 1_700_000_000_000;
let bridgeNonceCounter = 0;
const bridgeRequest = ({
  username = 'CONTOSO\\alice',
  userSid = 'S-1-5-21-100-200-300-1101',
  role = 'Operator',
  timestamp = String(bridgeClock / 1000),
  nonce = (++bridgeNonceCounter).toString(16).padStart(32, '0')
} = {}) => {
  const signature=createBridgeAssertionSignature(proxySecret,{timestamp,nonce,username,userSid,role});
  return {
    headers:{
      host:'127.0.0.1:8787',
      'x-hyperwatch-user':username,
      'x-hyperwatch-user-sid':userSid,
      'x-hyperwatch-role':role,
      'x-hyperwatch-proxy-secret':`v1.${timestamp}.${nonce}.${signature}`
    },
    socket:{remoteAddress:'127.0.0.1'}
  };
};

const request = ({
  user = 'CONTOSO\\alice',
  secret = proxySecret,
  groups = '',
  remoteAddress = '127.0.0.1',
  host = '127.0.0.1:8787',
  forwardedFor = '',
  proxyRequest = '',
  authorization = ''
} = {}) => ({
  headers: {
    host,
    ...(user == null ? {} : {'x-hyperwatch-user': user}),
    ...(secret == null ? {} : {'x-hyperwatch-proxy-secret': secret}),
    ...(groups ? {'x-hyperwatch-groups': groups} : {}),
    ...(forwardedFor ? {'x-forwarded-for': forwardedFor} : {}),
    ...(proxyRequest ? {'x-hyperwatch-proxy-request': proxyRequest} : {}),
    ...(authorization ? {authorization} : {})
  },
  socket: {remoteAddress}
});

test('role hierarchy and capabilities are explicit', () => {
  assert.equal(roleAtLeast('Reader', 'Reader'), true);
  assert.equal(roleAtLeast('Reader', 'Operator'), false);
  assert.equal(roleAtLeast('Operator', 'Reader'), true);
  assert.equal(roleAtLeast('Admin', 'Operator'), true);
  assert.deepEqual(capabilitiesForRole('Reader'), {read:true, operate:false, admin:false});
  assert.deepEqual(capabilitiesForRole('Operator'), {read:true, operate:true, admin:false});
  assert.deepEqual(capabilitiesForRole('Admin'), {read:true, operate:true, admin:true});
});

test('AD group mapping selects the highest matching HyperWatch role', () => {
  const mappings = normalizeRoleGroups({
    Reader: ['HyperWatch Readers'],
    Operator: ['HyperWatch Operators'],
    Admin: ['HyperWatch Admins']
  });
  assert.equal(roleForGroups([{samAccountName:'HyperWatch Readers'}], mappings), 'Reader');
  assert.equal(roleForGroups([
    {samAccountName:'HyperWatch Readers'},
    {samAccountName:'HyperWatch Operators'}
  ], mappings), 'Operator');
  assert.equal(roleForGroups([
    {samAccountName:'HyperWatch Operators'},
    {sid:'S-1-5-21-100'}
  ], {...mappings, Admin:['S-1-5-21-100']}), 'Admin');
  assert.equal(roleForGroups([{samAccountName:'Other'}], mappings), null);
});

test('domain-qualified mappings match the actual translated group identity', () => {
  const mappings = normalizeRoleGroups({
    Reader: [],
    Operator: [],
    Admin: ['CONTOSO\\HyperWatch Admins']
  });
  assert.equal(
    roleForGroups([{samAccountName:'HyperWatch Admins',qualifiedName:'CONTOSO\\HyperWatch Admins'}], mappings),
    'Admin'
  );
  assert.equal(
    roleForGroups([{samAccountName:'HyperWatch Admins',qualifiedName:'FABRIKAM\\HyperWatch Admins'}], mappings),
    null
  );
});


test('display names cannot grant a role when the unique sAMAccountName does not match', () => {
  const mappings = normalizeRoleGroups({
    Reader: [],
    Operator: [],
    Admin: ['HyperWatch Admins']
  });
  assert.equal(
    roleForGroups([{name:'HyperWatch Admins',samAccountName:'Different-Admins'}], mappings, 'CONTOSO\\alice'),
    null
  );
});

test('role mappings reject empty admin ownership and unsafe group names', () => {
  assert.throws(() => normalizeRoleGroups({Reader:['Readers'], Operator:[], Admin:[]}), /Admin role/);
  assert.throws(() => normalizeRoleGroups({Reader:['bad\ngroup'], Operator:[], Admin:['Admins']}), /invalid group name/);
});

test('production auth config fails closed on unsafe listener, legacy auth modes, and missing trust material', () => {
  assert.throws(() => createAuthConfig(productionBridgeEnv(), '0.0.0.0'), /loopback/);
  assert.throws(() => createAuthConfig(productionBridgeEnv({HYPERWATCH_PROXY_SECRET:'short'})), /HYPERWATCH_PROXY_SECRET/);
  assert.throws(() => createAuthConfig(productionBridgeEnv({HYPERWATCH_GROUP_SOURCE:'ad'})), /requires HYPERWATCH_GROUP_SOURCE=bridge-role/);
  assert.throws(() => createAuthConfig({HYPERWATCH_AUTH_MODE:'disabled'}), /HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK/);
  assert.throws(() => createAuthConfig({NODE_ENV:'production',HYPERWATCH_AUTH_MODE:'disabled',HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true'}), /NODE_ENV=development\|test/);
  assert.doesNotThrow(() => createAuthConfig({NODE_ENV:'test',HYPERWATCH_AUTH_MODE:'disabled',HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true'}));
  assert.throws(() => createAuthConfig(productionBridgeEnv({HYPERWATCH_GROUP_SOURCE:'proxy'})), /requires HYPERWATCH_GROUP_SOURCE=bridge-role/);
  assert.doesNotThrow(() => createAuthConfig(windowsEnv({HYPERWATCH_GROUP_SOURCE:'proxy',HYPERWATCH_AUTH_TEST_MODE:'true'})));
  assert.throws(() => createAuthConfig(productionBridgeEnv({HYPERWATCH_AUTH_QUERY_TIMEOUT_MS:'not-a-number'})), /HYPERWATCH_AUTH_QUERY_TIMEOUT_MS/);
  assert.throws(() => createAuthConfig(productionBridgeEnv({HYPERWATCH_AUTH_CACHE_MAX_USERS:'0'})), /HYPERWATCH_AUTH_CACHE_MAX_USERS/);
  assert.throws(() => createAuthConfig(productionBridgeEnv({HYPERWATCH_AUTH_MAX_CONCURRENT_QUERIES:'0'})), /HYPERWATCH_AUTH_MAX_CONCURRENT_QUERIES/);
  assert.throws(() => createAuthConfig(productionBridgeEnv({HYPERWATCH_AUTH_MAX_QUEUED_QUERIES:'-1'})), /HYPERWATCH_AUTH_MAX_QUEUED_QUERIES/);
});

test('persisted role mappings can replace bootstrap mappings without changing proxy trust', () => {
  const config = createAuthConfig({
    NODE_ENV:'test',
    HYPERWATCH_LEGACY_AUTH_TEST_MODE:'true',
    HYPERWATCH_AUTH_MODE:'windows-proxy',
    HYPERWATCH_PROXY_SECRET:proxySecret,
    HYPERWATCH_GROUP_SOURCE:'ad'
  }, '127.0.0.1', {
    Reader:['Readers'],
    Operator:['Operators'],
    Admin:['Admins']
  });
  assert.deepEqual(config.roleGroups.Admin, ['Admins']);
});

test('production bridge-role authorization accepts signed role and SID metadata', async () => {
  const config=createAuthConfig({
    HYPERWATCH_AUTH_MODE:'windows-proxy',
    HYPERWATCH_PROXY_SECRET:proxySecret,
    HYPERWATCH_GROUP_SOURCE:'bridge-role'
  });
  assert.equal(config.groupSource,'bridge-role');
  assert.deepEqual(config.roleGroups,{Reader:[],Operator:[],Admin:[]});

  let resolverCalls=0;
  const auth=createAuthenticator({config,groupResolver:async()=>{resolverCalls++;return [];},clock:()=>bridgeClock});
  const result=await auth.authenticate(bridgeRequest());
  assert.equal(result.ok,true);
  assert.equal(result.user.role,'Operator');
  assert.equal(result.user.sid,'S-1-5-21-100-200-300-1101');
  assert.equal(resolverCalls,0);
});

test('account names outside ASCII sign in through the bridge encoded word', async () => {
  const config=createAuthConfig(productionBridgeEnv(),'127.0.0.1');
  const auth=createAuthenticator({config,clock:()=>bridgeClock});
  const encoded=name=>'=?utf-8?B?'+Buffer.from(name,'utf8').toString('base64')+'?=';
  for(const username of ['CONTOSO\\Zo\u00eb','CONTOSO\\\u0141ukasz','CONTOSO\\\u7530\u4e2d']){
    const signed=bridgeRequest({username});
    signed.headers['x-hyperwatch-user']=encoded(username);
    const result=await auth.authenticate(signed);
    assert.equal(result.ok,true);assert.equal(result.user.name,username);
  }
  // The signature covers the real name, so an encoded word cannot rename a user.
  const renamed=bridgeRequest({username:'CONTOSO\\alice'});
  renamed.headers['x-hyperwatch-user']=encoded('CONTOSO\\Zo\u00eb');
  assert.equal((await auth.authenticate(renamed)).status,401);
  for(const malformed of ['=?utf-8?B?%%%%?=','=?utf-8?B?/w==?=','=?utf-8?Q?a?=','=?utf-8?B?YWJj']){
    const bad=bridgeRequest({username:malformed});
    assert.equal((await auth.authenticate(bad)).status,401);
  }
  const bridge=fs.readFileSync('iis/HyperWatch.WindowsAuthBridge.cs','utf8');
  assert.match(bridge,/Set\("HTTP_X_HYPERWATCH_USER", HeaderSafeName\(username\)\);/);
  assert.match(bridge,/"=\?utf-8\?B\?" \+ Convert\.ToBase64String\(Encoding\.UTF8\.GetBytes\(value\)\) \+ "\?="/);
});

test('captured bridge assertions cannot forge Admin identity or be replayed', async () => {
  const config=createAuthConfig(productionBridgeEnv());
  const auth=createAuthenticator({config,clock:()=>bridgeClock});

  const capturedRole=bridgeRequest({role:'Reader'});
  const forgedRole={...capturedRole,headers:{...capturedRole.headers,'x-hyperwatch-role':'Admin'}};
  assert.equal((await auth.authenticate(forgedRole)).status,401);
  assert.equal((await auth.authenticate(capturedRole)).user.role,'Reader');
  assert.equal((await auth.authenticate(capturedRole)).status,401);

  const capturedSid=bridgeRequest({role:'Reader'});
  const forgedSid={...capturedSid,headers:{...capturedSid.headers,'x-hyperwatch-user-sid':'S-1-5-21-9-9-9-500'}};
  assert.equal((await auth.authenticate(forgedSid)).status,401);

  const stale=bridgeRequest({role:'Reader',timestamp:'1699999900'});
  assert.equal((await auth.authenticate(stale)).status,401);
  const bearerOnly=bridgeRequest({role:'Admin'});
  bearerOnly.headers['x-hyperwatch-proxy-secret']=proxySecret;
  assert.equal((await auth.authenticate(bearerOnly)).status,401);
});

test('bridge-role authorization fails closed on missing or malformed trusted metadata', async () => {
  const config=createAuthConfig({
    HYPERWATCH_AUTH_MODE:'windows-proxy',
    HYPERWATCH_PROXY_SECRET:proxySecret,
    HYPERWATCH_GROUP_SOURCE:'bridge-role'
  });
  const auth=createAuthenticator({config,clock:()=>bridgeClock});
  for(const metadata of [
    {userSid:'',role:'Admin'},
    {userSid:'not-a-sid',role:'Admin'},
    {userSid:'S-1-5-21-1-2-3-1001',role:'Owner'}
  ]){
    const result=await auth.authenticate(bridgeRequest(metadata));
    assert.equal(result.status,503);
  }
  assert.throws(()=>createAuthConfig({
    HYPERWATCH_AUTH_MODE:'windows-proxy',
    HYPERWATCH_PROXY_SECRET:proxySecret,
    HYPERWATCH_GROUP_SOURCE:'bridge-role',
    HYPERWATCH_BREAKGLASS_ENABLED:'true',
    HYPERWATCH_BREAKGLASS_USER:'breakglass',
    HYPERWATCH_BREAKGLASS_PASSWORD:'Sample-For-Tests-001'
  }),/not supported.*bridge-role/);
});


test('anonymous, spoofed, unmapped, and dependency-failure access all fail closed', async () => {
  const config = createAuthConfig(windowsEnv());
  const resolver = async () => [{samAccountName:'HyperWatch Readers'}];
  const auth = createAuthenticator({config, groupResolver:resolver});

  assert.equal((await auth.authenticate(request({user:null, secret:null}))).status, 401);
  assert.equal((await auth.authenticate(request({secret:'wrong-secret-that-is-long-enough-000'}))).status, 401);
  assert.equal((await auth.authenticate(request({remoteAddress:'10.20.30.40'}))).status, 401);

  const unmapped = createAuthenticator({config, groupResolver:async()=>[{samAccountName:'CONTOSO\\Other'}]});
  assert.equal((await unmapped.authenticate(request())).status, 403);

  const failed = createAuthenticator({config, groupResolver:async()=>{throw new Error('domain unavailable')}});
  const result = await failed.authenticate(request());
  assert.equal(result.status, 503);
  assert.doesNotMatch(result.reason, /domain unavailable/);
});

test('Windows authentication maps Reader, Operator, and Admin from authorization groups', async () => {
  const config = createAuthConfig(windowsEnv());
  for (const [group, expected] of [
    ['HyperWatch Readers','Reader'],
    ['HyperWatch Operators','Operator'],
    ['HyperWatch Admins','Admin']
  ]) {
    const auth = createAuthenticator({config, groupResolver:async()=>[{samAccountName:group}]});
    const result = await auth.authenticate(request());
    assert.equal(result.ok, true);
    assert.equal(result.user.role, expected);
    assert.equal(result.user.authType, 'windows');
  }
});

test('cached AD memberships are re-evaluated against current role mappings', async () => {
  const config = createAuthConfig(windowsEnv());
  let mappings = config.roleGroups;
  let calls = 0;
  const auth = createAuthenticator({
    config,
    groupResolver:async()=>{calls++; return [{samAccountName:'HyperWatch Operators'}]},
    roleGroupProvider:()=>mappings,
    clock:()=>1000
  });

  assert.equal((await auth.authenticate(request())).user.role, 'Operator');
  mappings = normalizeRoleGroups({
    Reader:['HyperWatch Operators'],
    Operator:['CONTOSO\\Other Operators'],
    Admin:['HyperWatch Admins']
  });
  assert.equal((await auth.authenticate(request())).user.role, 'Reader');
  assert.equal(calls, 1);
});


test('authorization-group cache is bounded and evicts least-recently-used users', async () => {
  const config = createAuthConfig(windowsEnv({
    HYPERWATCH_AUTH_CACHE_MAX_USERS:'2'
  }));
  let calls = 0;
  const auth = createAuthenticator({
    config,
    groupResolver:async()=>{calls++; return [{samAccountName:'HyperWatch Readers'}]},
    clock:()=>1000
  });

  await auth.authenticate(request({user:'CONTOSO\\one'}));
  await auth.authenticate(request({user:'CONTOSO\\two'}));
  await auth.authenticate(request({user:'CONTOSO\\three'}));
  await auth.authenticate(request({user:'CONTOSO\\one'}));
  assert.equal(calls,4);
});

test('authorization-group lookups enforce concurrency and queue bounds', async () => {
  const config = createAuthConfig(windowsEnv({
    HYPERWATCH_AUTH_MAX_CONCURRENT_QUERIES:'2',
    HYPERWATCH_AUTH_MAX_QUEUED_QUERIES:'1'
  }));
  let active = 0;
  let maxActive = 0;
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const auth = createAuthenticator({
    config,
    groupResolver:async()=>{
      active++;
      maxActive=Math.max(maxActive,active);
      await gate;
      active--;
      return [{samAccountName:'HyperWatch Readers'}];
    }
  });

  const first=auth.authenticate(request({user:'CONTOSO\\one'}));
  const second=auth.authenticate(request({user:'CONTOSO\\two'}));
  const third=auth.authenticate(request({user:'CONTOSO\\three'}));
  await new Promise(resolve=>setImmediate(resolve));
  const overflow=await auth.authenticate(request({user:'CONTOSO\\four'}));
  assert.equal(overflow.status,503);
  assert.equal(maxActive,2);
  release();
  const results=await Promise.all([first,second,third]);
  assert.ok(results.every(result=>result.ok));
  assert.equal(maxActive,2);
});

test('simultaneous cache misses share one AD group query', async () => {
  const config = createAuthConfig(windowsEnv());
  let calls = 0;
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const auth = createAuthenticator({
    config,
    groupResolver:async()=>{
      calls++;
      await gate;
      return [{samAccountName:'HyperWatch Readers'}];
    }
  });

  const first = auth.authenticate(request());
  const second = auth.authenticate(request());
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(calls,1);
  release();
  const results=await Promise.all([first,second]);
  assert.ok(results.every(result=>result.ok&&result.user.role==='Reader'));
});

test('break-glass access is explicit, local-only, and Admin-scoped', async () => {
  const env = windowsEnv({
    HYPERWATCH_BREAKGLASS_ENABLED:'true',
    HYPERWATCH_BREAKGLASS_USER:'hyperwatch-breakglass',
    HYPERWATCH_BREAKGLASS_PASSWORD:'Sample-For-Tests-001'
  });
  const config = createAuthConfig(env);
  const auth = createAuthenticator({config, groupResolver:async()=>[]});
  const token = Buffer.from('hyperwatch-breakglass:Sample-For-Tests-001').toString('base64');

  const local = await auth.authenticate(request({user:null, secret:null, authorization:'Basic '+token}));
  assert.equal(local.ok, true);
  assert.equal(local.user.role, 'Admin');
  assert.equal(local.user.authType, 'breakglass');

  const remote = await auth.authenticate(request({user:null, secret:null, remoteAddress:'10.0.0.5', authorization:'Basic '+token}));
  assert.equal(remote.status, 401);

  const proxied = await auth.authenticate(request({user:null, secret:proxySecret, proxyRequest:'1', authorization:'Basic '+token}));
  assert.equal(proxied.status, 401);

  const failedBridgeProxy = await auth.authenticate(request({user:null, secret:null, proxyRequest:'1', authorization:'Basic '+token}));
  assert.equal(failedBridgeProxy.status, 401);
});

test('API access policy protects role boundaries server-side', () => {
  assert.deepEqual(accessPolicy('GET','/api/clusters'), {requiredRole:'Reader', action:null});
  assert.deepEqual(accessPolicy('POST','/api/clusters/c1/refresh'), {requiredRole:'Operator', action:'cluster.refresh'});
  assert.deepEqual(accessPolicy('POST','/api/clusters'), {requiredRole:'Admin', action:'cluster.create'});
  assert.deepEqual(accessPolicy('PUT','/api/clusters/c1'), {requiredRole:'Admin', action:'cluster.update'});
  assert.deepEqual(accessPolicy('DELETE','/api/clusters/c1'), {requiredRole:'Admin', action:'cluster.delete'});
  assert.deepEqual(accessPolicy('POST','/api/clusters/c1/test'), {requiredRole:'Admin', action:'cluster.test'});
  assert.deepEqual(accessPolicy('POST','/api/clusters/c1/rediscover'), {requiredRole:'Admin', action:'cluster.rediscover'});
  assert.deepEqual(accessPolicy('GET','/api/settings/collection-identity'), {requiredRole:'Admin', action:null});
  assert.deepEqual(accessPolicy('POST','/api/settings/collection-identity/validate'), {requiredRole:'Admin', action:'collection-identity.validate'});
  assert.deepEqual(accessPolicy('PUT','/api/settings/collection-identity'), {requiredRole:'Admin', action:'collection-identity.update'});
  assert.deepEqual(accessPolicy('PUT','/api/settings/access'), {requiredRole:'Admin', action:'access.legacy-rejected'});
  assert.deepEqual(accessPolicy('POST','/api/settings/access/resolve'), {requiredRole:'Admin', action:'access.resolve'});
  assert.deepEqual(accessPolicy('POST','/api/settings/access/members'), {requiredRole:'Admin', action:'access.member.add'});
  assert.deepEqual(accessPolicy('DELETE','/api/settings/access/members'), {requiredRole:'Admin', action:'access.member.remove'});
  assert.deepEqual(accessPolicy('GET','/api/settings/notifications'), {requiredRole:'Admin', action:null});
  assert.deepEqual(accessPolicy('PUT','/api/settings/notifications'), {requiredRole:'Admin', action:'notifications.update'});
  assert.deepEqual(accessPolicy('POST','/api/settings/smtp/connection-test'), {requiredRole:'Admin', action:'smtp.connection-test'});
  assert.deepEqual(accessPolicy('GET','/api/audit'), {requiredRole:'Admin', action:null});
  assert.equal(accessPolicy('GET','/api/future-read').requiredRole, 'Admin');
  assert.equal(accessPolicy('POST','/api/future-action').requiredRole, 'Admin');
});


test('maintenance access keeps visibility read-only and lifecycle actions Operator-capable',()=>{
  assert.deepEqual(accessPolicy('GET','/api/maintenance'),{requiredRole:'Reader',action:null});
  assert.deepEqual(accessPolicy('POST','/api/maintenance'),{requiredRole:'Operator',action:'maintenance.create'});
  assert.deepEqual(accessPolicy('PUT','/api/maintenance/window-1'),{requiredRole:'Operator',action:'maintenance.update'});
  assert.deepEqual(accessPolicy('POST','/api/maintenance/window-1/end'),{requiredRole:'Operator',action:'maintenance.end'});
});


test('remote access authorization is explicit and server-enforced',()=>{
  assert.deepEqual(
    accessPolicy('POST','/api/clusters/c1/vms/vm1/rdp/sessions'),
    {requiredRole:'Operator',action:'remote-access.start'}
  );
  assert.deepEqual(
    accessPolicy('POST','/api/remote-access/sessions/session-1/end'),
    {requiredRole:'Operator',action:'remote-access.end'}
  );
  assert.deepEqual(
    accessPolicy('PUT','/api/clusters/c1/vms/vm1/rdp'),
    {requiredRole:'Admin',action:'remote-access.target.update'}
  );
  assert.deepEqual(
    accessPolicy('GET','/api/settings/remote-access'),
    {requiredRole:'Admin',action:null}
  );
  assert.deepEqual(
    accessPolicy('PUT','/api/settings/remote-access'),
    {requiredRole:'Admin',action:'remote-access.settings.update'}
  );
  assert.deepEqual(
    accessPolicy('GET','/api/remote-access/sessions'),
    {requiredRole:'Admin',action:null}
  );
});


test('0.6 historical operations authorization is explicit and server-enforced',()=>{
  assert.deepEqual(accessPolicy('GET','/api/history'),{requiredRole:'Reader',action:null});
  assert.deepEqual(accessPolicy('GET','/api/timeline'),{requiredRole:'Reader',action:null});
  assert.deepEqual(accessPolicy('GET','/api/alerts/history'),{requiredRole:'Reader',action:null});
  assert.deepEqual(
    accessPolicy('POST','/api/alerts/fingerprint-1/acknowledge'),
    {requiredRole:'Operator',action:'alert.acknowledge'}
  );
  assert.deepEqual(
    accessPolicy('POST','/api/alerts/fingerprint-1/notes'),
    {requiredRole:'Operator',action:'alert.note'}
  );
});


test('Windows identity ownership comparison is case-insensitive and non-empty', () => {
  assert.equal(sameWindowsIdentity('CONTOSO\\Operator','contoso\\operator'), true);
  assert.equal(sameWindowsIdentity('CONTOSO\\Operator','CONTOSO\\Other'), false);
  assert.equal(sameWindowsIdentity('', ''), false);
  assert.equal(sameWindowsIdentity(null, 'CONTOSO\\Operator'), false);
});
