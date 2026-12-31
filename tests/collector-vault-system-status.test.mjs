// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {getSystemStatus,runSystemSelfTest,systemStatusForRole} from '../src/system-status.mjs';
import {readFile} from 'node:fs/promises';

const routes=await readFile('src/routes.mjs','utf8');

const base={
  version:'1.3.0',
  runtimeStatus:{pollingStarted:true,collector:{},lastBackgroundJob:{}},
  smtpStatus:{},
  authConfig:{mode:'windows-proxy',groupSource:'bridge-role'},
  collectionIdentity:{status:{configuredAccount:'CONTOSO\\gmsa$',configuredKind:'gmsa'}},
  serviceIpc:{mode:'services',core:{ok:true},collector:{ok:true,state:'ready'},helper:{ok:true,state:'ready'}},
  vaultStatus:{ok:true,formatVersion:1,secretCount:2,error:null},
  vaultCleanup:{ok:true,pendingCount:0,updatedAt:null}
};

test('system dependency collection sanitizes vault status before application status projection',()=>{
  assert.match(routes,/formatVersion:Number\.isInteger/);
  assert.match(routes,/secretCount:Number\.isInteger/);
  assert.doesNotMatch(routes,/vaultStatus=.*secrets/s);
});

test('system status exposes vault readiness without refs usernames endpoints paths or key material',()=>{
  const value=getSystemStatus(base);
  assert.deepEqual(value.vault,{
    state:'ready',formatVersion:1,secretCount:2,cleanupPending:0,cleanupUpdatedAt:null,error:null
  });
  const serialized=JSON.stringify(value.vault);
  assert.doesNotMatch(serialized,/secretRef|username|endpoint|keyPath|vaultPath/i);
});

test('pending credential cleanup degrades vault health and system self-test',()=>{
  const degraded={...base,vaultCleanup:{ok:false,pendingCount:1,updatedAt:'2026-10-07T00:00:00.000Z'}};
  const value=getSystemStatus(degraded);
  assert.equal(value.vault.state,'degraded');
  const self=runSystemSelfTest({
    authConfig:base.authConfig,runtimeStatus:base.runtimeStatus,collectionIdentity:base.collectionIdentity,
    serviceIpc:base.serviceIpc,vaultStatus:base.vaultStatus,vaultCleanup:degraded.vaultCleanup
  });
  const check=self.checks.find(item=>item.id==='collector-vault');
  assert.equal(check.ok,false);
});

test('non-Admin status hides detailed vault errors but keeps operational state',()=>{
  const value=getSystemStatus({...base,vaultStatus:{ok:false,formatVersion:null,secretCount:null,error:'sensitive internal failure'}});
  const reader=systemStatusForRole(value,'Reader');
  assert.equal(reader.vault.state,'degraded');
  assert.equal(reader.vault.error,'Collector credential vault is unavailable or invalid.');
  assert.doesNotMatch(JSON.stringify(reader),/sensitive internal failure/);
});
