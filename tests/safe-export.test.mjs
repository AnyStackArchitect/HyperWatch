// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {prepareLifecycle} from '../src/lifecycle.mjs';

const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-safe-export-'));
process.env.HYPERWATCH_DATA_DIR=temp;
prepareLifecycle({dataDir:temp,configPath:path.join(temp,'missing.ps1'),appVersion:'0.7.0'});

const db=await import('../src/db.mjs');
const {safeConfigurationExport}=await import('../src/routes.mjs');

after(async()=>{
  db.db.close();
  await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
});

test('safe configuration export allowlists SMTP fields without decrypting or emitting stored secret-shaped properties',async()=>{
  db.saveSetting('smtp',{
    enabled:true,
    host:'smtp.example.local',
    port:587,
    security:'starttls',
    auth:'login',
    username:'svc-hyperwatch',
    password:'legacy-plaintext-that-must-not-export',
    passwordEnc:'deliberately-invalid-ciphertext-that-must-not-be-decrypted-by-export',
    apiKey:'unexpected-secret-shaped-field',
    from:'hyperwatch@example.local',
    to:'ops@example.local',
    subjectPrefix:'[HW]',
    dashboardUrl:'https://hyperwatch.example.local'
  });

  const exported=await safeConfigurationExport('0.7.0',{
    mode:'windows-proxy',
    groupSource:'bridge-role',
    roleGroups:{Reader:[],Operator:[],Admin:[]}
  });

  const smtp=exported.configuration.smtp;
  assert.equal(smtp.host,'smtp.example.local');
  assert.equal(smtp.username,'svc-hyperwatch');
  assert.equal(smtp.passwordProtected,true);
  assert.equal(Object.hasOwn(smtp,'password'),false);
  assert.equal(Object.hasOwn(smtp,'passwordEnc'),false);
  assert.equal(Object.hasOwn(smtp,'apiKey'),false);
  assert.doesNotMatch(JSON.stringify(exported),/legacy-plaintext-that-must-not-export|deliberately-invalid-ciphertext-that-must-not-be-decrypted-by-export|unexpected-secret-shaped-field/);
});


test('Step 2 safe configuration export includes standalone environments without breaking legacy cluster consumers',async()=>{
  const previousCapabilities=process.env.HYPERWATCH_MONITORING_CAPABILITIES;
  process.env.HYPERWATCH_MONITORING_CAPABILITIES='cluster,standalone';
  try{
    db.insertTarget({
      id:'export-cluster',
      name:'HV-EXPORT-CLUSTER',
      endpoint:'hv-export-cluster.local',
      targetType:'cluster',
      stableIdentity:'cluster-export-id',
      pollIntervalSeconds:60,
      enabled:true,
      collectionProfileId:'primary',
      createdAt:new Date().toISOString(),
      lastError:null
    });
    db.insertTarget({
      id:'export-standalone',
      name:'HV-EXPORT-STANDALONE',
      endpoint:'hv-export-standalone.local',
      targetType:'standalone',
      stableIdentity:'11111111-aaaa-bbbb-cccc-222222222222',
      pollIntervalSeconds:60,
      enabled:true,
      collectionProfileId:'primary',
      createdAt:new Date().toISOString(),
      lastError:null
    });

    const exported=await safeConfigurationExport('1.2.0',{
      mode:'windows-proxy',
      groupSource:'bridge-role',
      roleGroups:{Reader:[],Operator:[],Admin:[]}
    });
    assert.deepEqual(exported.configuration.monitoringCapabilities,['cluster','standalone']);
    assert.equal(exported.configuration.environments.length,2);
    assert.deepEqual(
      exported.configuration.environments.map(item=>[item.id,item.targetType]).sort(),
      [['export-cluster','cluster'],['export-standalone','standalone']]
    );
    assert.deepEqual(exported.configuration.clusters.map(item=>item.id),['export-cluster']);
    assert.equal(Object.hasOwn(exported.configuration.clusters[0],'targetType'),false);
  }finally{
    db.deleteCluster('export-cluster');
    db.deleteCluster('export-standalone');
    if(previousCapabilities===undefined) delete process.env.HYPERWATCH_MONITORING_CAPABILITIES;
    else process.env.HYPERWATCH_MONITORING_CAPABILITIES=previousCapabilities;
  }
});