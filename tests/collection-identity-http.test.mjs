// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {createCollectionControl} from './helpers/collection-control.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const proxySecret='1b8e41e0582e4e668eb4d8db8d99fa54';
const adminHeaders={
  'x-hyperwatch-proxy-secret':proxySecret,
  'x-hyperwatch-user':'CONTOSO\\identity-http-admin',
  'x-hyperwatch-groups':'HyperWatch Admins'
};

async function withServer({port,identityTestMode,pipeName,mockDelayMs,managedRuntime=false,waitForHealthy=true},fn){
  const dataDir=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-identity-http-'));
  const env={
    ...process.env,
    PORT:String(port),
    HYPERWATCH_DATA_DIR:dataDir,
    HYPERWATCH_COLLECTOR_MODE:'mock',
    NODE_ENV:'test',
    HYPERWATCH_AUTH_MODE:'windows-proxy',
    HYPERWATCH_GROUP_SOURCE:'proxy',
    HYPERWATCH_AUTH_TEST_MODE:'true',
    HYPERWATCH_LEGACY_AUTH_TEST_MODE:'true',
    HYPERWATCH_PROXY_SECRET:proxySecret,
    HYPERWATCH_AD_ADMIN_GROUPS:'HyperWatch Admins',
    HYPERWATCH_AD_OPERATOR_GROUPS:'HyperWatch Operators',
    HYPERWATCH_AD_READER_GROUPS:'HyperWatch Readers',
    HYPERWATCH_MONITORING_CAPABILITIES:'cluster,standalone',
    HYPERWATCH_MANAGED_RUNTIME:managedRuntime ? 'true' : 'false'
  };
  if(identityTestMode) env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE=identityTestMode;
  if(pipeName) env.HYPERWATCH_IDENTITY_PIPE_NAME=pipeName;
  if(mockDelayMs != null) env.HYPERWATCH_MOCK_DELAY_MS=String(mockDelayMs);

  const child=spawn(process.execPath,['tests/helpers/controlled-smoke-server.mjs'],{
    cwd:process.cwd(),
    env,
    stdio:['ignore','pipe','pipe','ipc']
  });
  let logs='';
  child.stdout.on('data',d=>logs+=d);
  child.stderr.on('data',d=>logs+=d);
  const base=`http://127.0.0.1:${port}`;
  try{
    let ready=false;
    for(let i=0;i<60;i++){
      await sleep(100);
      try{
        const r=await fetch(base+'/api/health',{headers:adminHeaders});
        if(waitForHealthy ? r.ok : true){ready=true;break;}
      }catch{}
    }
    if(!ready) throw new Error('identity HTTP test server did not start: '+logs);
    await fn(base,createCollectionControl(child,()=>logs));
  } finally {
    child.kill();
    await Promise.race([
      new Promise(resolve=>child.once('exit',resolve)),
      sleep(2000)
    ]);
    await rm(dataDir,{recursive:true,force:true});
  }
}

test('collection identity HTTP API distinguishes invalid input from dependency work', async()=>{
  await withServer({port:18941,identityTestMode:'true'},async base=>{
    const malformed=await fetch(base+'/api/settings/collection-identity/validate',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'gmsa',account:'bad account'})
    });
    assert.equal(malformed.status,400);

    const missingPassword=await fetch(base+'/api/settings/collection-identity',{
      method:'PUT',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'service-account',account:'CONTOSO\\svc-hyperwatch'})
    });
    assert.equal(missingPassword.status,400);

    const valid=await fetch(base+'/api/settings/collection-identity/validate',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'gmsa',account:'CONTOSO\\svc-hyperwatch$'})
    });
    assert.equal(valid.status,200);
  });
});

test('Windows collection identity helper outage is a dependency failure', {skip:process.platform!=='win32'}, async()=>{
  await withServer({port:18942,pipeName:`HyperWatchMissingIdentityHelper_${process.pid}`},async base=>{
    const status=await fetch(base+'/api/settings/collection-identity',{headers:adminHeaders});
    assert.equal(status.status,502);

    const validate=await fetch(base+'/api/settings/collection-identity/validate',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'gmsa',account:'CONTOSO\\svc-hyperwatch$'})
    });
    assert.equal(validate.status,502);
  });
});

test('managed runtime health stays unready until collection identity startup proof succeeds', {skip:process.platform!=='win32'}, async()=>{
  await withServer({
    port:18948,
    pipeName:`HyperWatchMissingStartupIdentityHelper_${process.pid}`,
    managedRuntime:true,
    waitForHealthy:false
  },async base=>{
    const response=await fetch(base+'/api/health',{headers:adminHeaders});
    assert.equal(response.status,503);
    const health=await response.json();
    assert.equal(health.ok,false);
    assert.equal(health.database.ok,true);
    assert.equal(health.collectionIdentityReady,false);
  });
});


test('staged collection identity handoff pauses collection until restart while still allowing restart', async()=>{
  await withServer({port:18946,identityTestMode:'true'},async base=>{
    const apply=await fetch(base+'/api/settings/collection-identity',{
      method:'PUT',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'service-account',account:'CONTOSO\\svc-hyperwatch-staged',password:'one-time-test-password'})
    });
    assert.equal(apply.status,200);
    const applied=await apply.json();
    assert.equal(applied.restartRequired,true);

    const stagedStatusResponse=await fetch(base+'/api/settings/collection-identity',{headers:adminHeaders});
    assert.equal(stagedStatusResponse.status,200);
    const stagedStatus=await stagedStatusResponse.json();
    assert.equal(stagedStatus.restartRequired,true);
    assert.equal(stagedStatus.status.restartRequired,true);

    const create=await fetch(base+'/api/clusters',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({name:'BLOCKED-DURING-HANDOFF',endpoint:'blocked-during-handoff.local',pollIntervalSeconds:60})
    });
    assert.equal(create.status,409);

    const testTarget=await fetch(base+'/api/targets/test',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({targetType:'cluster',endpoint:'blocked-test.local'})
    });
    assert.equal(testTarget.status,409);

    const secondApply=await fetch(base+'/api/settings/collection-identity',{
      method:'PUT',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'service-account',account:'CONTOSO\\svc-second',password:'one-time-test-password'})
    });
    assert.equal(secondApply.status,409);

    const restart=await fetch(base+'/api/settings/collection-identity/restart',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({})
    });
    assert.equal(restart.status,200);
  });
});

test('scheduled collection identity restart keeps the old runtime mutation-locked until replacement', async()=>{
  await withServer({port:18944,identityTestMode:'true'},async base=>{
    const restart=await fetch(base+'/api/settings/collection-identity/restart',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({})
    });
    assert.equal(restart.status,200);

    const probe=await fetch(base+'/api/clusters/test',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({endpoint:'restart-window.local'})
    });
    assert.equal(probe.status,409);

    const apply=await fetch(base+'/api/settings/collection-identity',{
      method:'PUT',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'service-account',account:'CONTOSO\\svc-after-restart',password:'one-time-test-password'})
    });
    assert.equal(apply.status,409);
  });
});

test('identity-bound transition diagnostics block identity Apply while proof is in flight', async()=>{
  await withServer({port:18947,identityTestMode:'true',mockDelayMs:700},async (base,holdCollection)=>{
    const create=await fetch(base+'/api/targets',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({name:'IDENTITY-TRANSITION-RACE',targetType:'standalone',endpoint:'identity-transition-race.local',pollIntervalSeconds:60})
    });
    assert.equal(create.status,201);
    const target=await create.json();

    const transition=await holdCollection(()=>fetch(base+`/api/targets/${target.id}/transition`,{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({targetType:'cluster',endpoint:'identity-transition-cluster.local'})
    }),async()=>{

    const apply=await fetch(base+'/api/settings/collection-identity',{
      method:'PUT',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'service-account',account:'CONTOSO\\svc-hyperwatch',password:'one-time-test-password'})
    });
    assert.equal(apply.status,409);

    });
    assert.ok([200,409].includes(transition.status));
    await transition.arrayBuffer();
  });
});

test('active collection polling blocks collection identity mutation and restart until the poll finishes', async()=>{
  await withServer({port:18945,identityTestMode:'true',mockDelayMs:700},async (base,holdCollection)=>{
    const created=await holdCollection(()=>fetch(base+'/api/clusters',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({name:'IDENTITY-POLL-RACE',endpoint:'identity-poll-race.local',pollIntervalSeconds:60})
    }),async()=>{

    const apply=await fetch(base+'/api/settings/collection-identity',{
      method:'PUT',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'service-account',account:'CONTOSO\\svc-hyperwatch',password:'one-time-test-password'})
    });
    assert.equal(apply.status,409);

    const restart=await fetch(base+'/api/settings/collection-identity/restart',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({})
    });
    assert.equal(restart.status,409);

    });
    assert.equal(created.status,201);
  });
});

test('standalone permission tests block collection identity mutation and restart until they finish', async()=>{
  await withServer({port:18943,identityTestMode:'true',mockDelayMs:600},async (base,holdCollection)=>{
    const completed=await holdCollection(()=>fetch(base+'/api/clusters/test',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({endpoint:'race-probe.local'})
    }),async()=>{

    const apply=await fetch(base+'/api/settings/collection-identity',{
      method:'PUT',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'service-account',account:'CONTOSO\\svc-hyperwatch',password:'one-time-test-password'})
    });
    assert.equal(apply.status,409);

    const restart=await fetch(base+'/api/settings/collection-identity/restart',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({})
    });
    assert.equal(restart.status,409);

    });
    assert.equal(completed.status,200);

    const applyAfter=await fetch(base+'/api/settings/collection-identity',{
      method:'PUT',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({kind:'service-account',account:'CONTOSO\\svc-hyperwatch',password:'one-time-test-password'})
    });
    assert.equal(applyAfter.status,200);
  });
});
