// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {createCollectionControl} from './helpers/collection-control.mjs';

const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));

test('HW-10 mutable PUT routes re-read state after a slow request body',async()=>{
  const dir=await mkdtemp(path.join(os.tmpdir(),'hw-route-race-'));
  const probe=net.createServer();
  probe.listen(0,'127.0.0.1');
  await once(probe,'listening');
  const port=probe.address().port;
  await new Promise(resolve=>probe.close(resolve));

  const child=spawn(process.execPath,['tests/helpers/controlled-smoke-server.mjs'],{
    env:{
      ...process.env,
      NODE_ENV:'test',
      PORT:String(port),
      HYPERWATCH_DATA_DIR:dir,
      HYPERWATCH_COLLECTOR_MODE:'mock',
      HYPERWATCH_MOCK_DELAY_MS:'700',
      // This regression changes endpoint aliases for one logical cluster. Pin a
      // durable mock cluster identity so endpoint-proof hardening remains active
      // without turning the alias change into a different-cluster fixture.
      HYPERWATCH_MOCK_CLUSTER_IDENTITY:'22222222-2222-4222-8222-222222222222',
      HYPERWATCH_AUTH_MODE:'disabled',
      HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true'
    },
    stdio:['ignore','pipe','pipe','ipc']
  });
  let logs='';
  child.stdout.on('data',chunk=>logs+=chunk);
  child.stderr.on('data',chunk=>logs+=chunk);
  const holdCollection=createCollectionControl(child,()=>logs);
  const base='http://127.0.0.1:'+port;
  const api=(url,method='GET',data)=>fetch(base+url,{
    method,
    headers:{'content-type':'application/json'},
    ...(data===undefined?{}:{body:JSON.stringify(data)})
  });
  const startSlowJson=(url,body)=>{
    const bytes=Buffer.from(JSON.stringify(body));
    let request;
    const response=new Promise((resolve,reject)=>{
      request=http.request({
        host:'127.0.0.1',
        port,
        method:'PUT',
        path:url,
        headers:{'content-type':'application/json','content-length':bytes.length}
      },res=>{
        let data='';
        res.setEncoding('utf8');
        res.on('data',chunk=>data+=chunk);
        res.on('end',()=>resolve({status:res.statusCode,data}));
      });
      request.on('error',reject);
      request.write(bytes.subarray(0,1));
    });
    return{response,finish:()=>request.end(bytes.subarray(1))};
  };

  try{
    let ready=false;
    for(let i=0;i<100;i++){
      await sleep(30);
      try{if((await api('/api/health')).ok){ready=true;break;}}catch{}
    }
    assert.ok(ready,logs);

    const createdResponse=await api('/api/clusters','POST',{
      name:'RACE-CLUSTER',
      endpoint:'race-cluster.local',
      pollIntervalSeconds:3600,
      enabled:true
    });
    assert.equal(createdResponse.status,201);
    const created=await createdResponse.json();

    const slowCluster=startSlowJson('/api/clusters/'+created.id,{name:'RACE-SLOW-NAME'});
    await sleep(100);
    const fastCluster=await api('/api/clusters/'+created.id,'PUT',{endpoint:'race-winner.local'});
    assert.equal(fastCluster.status,200);
    slowCluster.finish();
    assert.equal((await slowCluster.response).status,200);
    const finalCluster=await(await api('/api/clusters/'+created.id)).json();
    assert.equal(finalCluster.name,'RACE-SLOW-NAME');
    assert.equal(finalCluster.endpoint,'race-winner.local','slow partial PUT revived the pre-body endpoint');

    const beforeNameOnlyRevision=finalCluster.configurationRevision;
    const nameOnlyResponse=await api('/api/clusters/'+created.id,'PUT',{name:'RACE-NAME-ONLY'});
    assert.equal(nameOnlyResponse.status,200);
    const afterNameOnly=await(await api('/api/clusters/'+created.id)).json();
    assert.equal(afterNameOnly.name,'RACE-NAME-ONLY');
    assert.notEqual(afterNameOnly.configurationRevision,beforeNameOnlyRevision,'name-only target edits must invalidate in-flight poll revisions');

    const refreshLegacy=await holdCollection(()=>api('/api/clusters/'+created.id+'/refresh','POST'),async()=>{
    const deleteLegacyDuringPoll=await api('/api/clusters/'+created.id,'DELETE');
    assert.equal(deleteLegacyDuringPoll.status,409,'legacy cluster DELETE must not race an in-flight poll');
    });
    assert.equal(refreshLegacy.status,200);

    const refreshTarget=await holdCollection(()=>api('/api/targets/'+created.id+'/refresh','POST'),async()=>{
    const deleteTargetDuringPoll=await api('/api/targets/'+created.id,'DELETE');
    assert.equal(deleteTargetDuringPoll.status,409,'target DELETE must not race an in-flight poll');
    });
    assert.equal(refreshTarget.status,200);

    const endsAtMs=Date.now()+1200;
    const maintenanceResponse=await api('/api/maintenance','POST',{
      scopeType:'global',
      clusterId:'',
      resources:[],
      startsAt:new Date(Date.now()-1000).toISOString(),
      endsAt:new Date(endsAtMs).toISOString(),
      reason:'Original maintenance reason',
      description:''
    });
    assert.equal(maintenanceResponse.status,201);
    const maintenance=await maintenanceResponse.json();

    const slowMaintenance=startSlowJson('/api/maintenance/'+maintenance.id,{reason:'Late stale edit'});
    await sleep(150);
    await sleep(Math.max(0,endsAtMs-Date.now()+150));
    slowMaintenance.finish();
    assert.equal((await slowMaintenance.response).status,409,'maintenance PUT crossed its scheduled end while the body was in flight');

    const maintenanceList=await(await api('/api/maintenance')).json();
    const retained=maintenanceList.windows.find(item=>item.id===maintenance.id);
    assert.ok(retained);
    assert.equal(retained.reason,'Original maintenance reason','expired window was mutated by a stale in-flight edit');
  }finally{
    child.kill('SIGTERM');
    await Promise.race([once(child,'exit'),sleep(3000)]);
    if(child.exitCode===null)child.kill('SIGKILL');
    await rm(dir,{recursive:true,force:true,maxRetries:10,retryDelay:100});
  }
});
