// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {mkdtemp,rm} from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

async function freePort(){
  const server=net.createServer();
  await new Promise((resolve,reject)=>{
    server.once('error',reject);
    server.listen(0,'127.0.0.1',resolve);
  });
  const port=server.address().port;
  await new Promise(resolve=>server.close(resolve));
  return port;
}

async function start(temp,port){
  const child=spawn(process.execPath,['src/bootstrap.mjs'],{
    cwd:process.cwd(),
    env:{
      ...process.env,
      NODE_ENV:'test',
      PORT:String(port),
      HYPERWATCH_DATA_DIR:temp,
      HYPERWATCH_COLLECTOR_MODE:'mock',
      HYPERWATCH_SEED_DEMO:'true',
      HYPERWATCH_AUTH_MODE:'disabled',
      HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true'
    },
    stdio:['ignore','pipe','pipe']
  });
  let logs='';
  child.stdout.on('data',chunk=>logs+=chunk);
  child.stderr.on('data',chunk=>logs+=chunk);
  const base='http://127.0.0.1:'+port;
  for(let i=0;i<80;i++){
    await new Promise(resolve=>setTimeout(resolve,50));
    try{
      const response=await fetch(base+'/api/health');
      if(response.ok)return {child,base,logs:()=>logs};
    }catch{}
  }
  child.kill('SIGTERM');
  throw new Error('server did not start: '+logs);
}

async function stop(child){
  child.kill('SIGTERM');
  await new Promise(resolve=>setTimeout(resolve,150));
}

test('corrupt persisted remote-access policy cannot take monitoring APIs down',async()=>{
  const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-rdp-isolation-'));
  const port=await freePort();
  let first;
  let second;
  try{
    first=await start(temp,port);
    const initial=await fetch(first.base+'/api/clusters');
    assert.equal(initial.status,200);
    const initialClusters=await initial.json();
    assert.ok(initialClusters.length>0);
    await stop(first.child);
    first=null;

    const db=new DatabaseSync(path.join(temp,'hyperwatch.db'));
    try{
      db.prepare(`
        INSERT INTO settings(key,value_json) VALUES(?,?)
        ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json
      `).run('remote-access-policy',JSON.stringify({
        enabled:true,
        provider:'guacamole',
        baseUrl:'http://not-loopback.example.test/guacamole',
        allowOperator:true,
        tokenTtlSeconds:30,
        redirection:{}
      }));
    }finally{
      db.close();
    }

    second=await start(temp,port);
    const clustersResponse=await fetch(second.base+'/api/clusters');
    assert.equal(clustersResponse.status,200);
    const clusters=await clustersResponse.json();
    assert.ok(clusters.length>0);
    const vms=clusters.flatMap(cluster=>cluster.snapshot?.vms||[]);
    assert.ok(vms.length>0);
    assert.ok(vms.every(vm=>vm.rdp?.available===false));
    assert.ok(vms.every(vm=>vm.rdp?.state==='broker-not-ready'));
    assert.ok(vms.every(vm=>/policy is invalid/i.test(vm.rdp?.reason||'')));

    const settingsResponse=await fetch(second.base+'/api/settings/remote-access');
    assert.equal(settingsResponse.status,200);
    const settings=await settingsResponse.json();
    assert.equal(settings.policy?.enabled,false);
    assert.match(settings.policyError||'',/HTTPS/i);

    const firstVm=clusters.flatMap(cluster=>(cluster.snapshot?.vms||[]).map(vm=>({cluster,vm})))[0];
    assert.ok(firstVm);
    const launchResponse=await fetch(
      second.base+`/api/clusters/${firstVm.cluster.id}/vms/${firstVm.vm.id}/rdp/sessions`,
      {method:'POST',headers:{'content-type':'application/json'},body:'{}'}
    );
    assert.equal(launchResponse.status,503);
    assert.match((await launchResponse.json()).error||'',/policy is invalid/i);

    const sessionsResponse=await fetch(second.base+'/api/remote-access/sessions?limit=20');
    assert.equal(sessionsResponse.status,200);
    const sessions=(await sessionsResponse.json()).sessions||[];
    const failed=sessions.find(session=>session.vmId===String(firstVm.vm.id)&&session.state==='failed');
    assert.ok(failed);
    assert.match(failed.failure||'',/policy is invalid/i);
  }finally{
    if(first?.child)await stop(first.child);
    if(second?.child)await stop(second.child);
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});


test('corrupt persisted RDP target overrides remain repairable from the Admin API',async()=>{
  const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-rdp-override-repair-'));
  const port=await freePort();
  let first;
  let second;
  try{
    first=await start(temp,port);
    const initialClusters=await (await fetch(first.base+'/api/clusters')).json();
    const firstPair=initialClusters.flatMap(cluster=>(cluster.snapshot?.vms||[]).map(vm=>({cluster,vm})))[0];
    assert.ok(firstPair);
    await stop(first.child);
    first=null;

    const db=new DatabaseSync(path.join(temp,'hyperwatch.db'));
    try{
      db.prepare(`
        INSERT INTO settings(key,value_json) VALUES(?,?)
        ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json
      `).run('remote-access-overrides','{not-valid-json');
    }finally{
      db.close();
    }

    second=await start(temp,port);
    const clustersResponse=await fetch(second.base+'/api/clusters');
    assert.equal(clustersResponse.status,200);
    const clusters=await clustersResponse.json();
    const pair=clusters.flatMap(cluster=>(cluster.snapshot?.vms||[]).map(vm=>({cluster,vm})))
      .find(item=>item.cluster.id===firstPair.cluster.id&&String(item.vm.id)===String(firstPair.vm.id));
    assert.ok(pair);
    assert.equal(pair.vm.rdp?.available,false);
    assert.equal(pair.vm.rdp?.state,'invalid-target');

    const repairResponse=await fetch(
      second.base+`/api/clusters/${pair.cluster.id}/vms/${pair.vm.id}/rdp`,
      {
        method:'PUT',
        headers:{'content-type':'application/json'},
        body:JSON.stringify({preferredTarget:'10.20.30.40'})
      }
    );
    assert.equal(repairResponse.status,200);
    const repaired=await repairResponse.json();
    assert.notEqual(repaired.rdp?.state,'invalid-target');

    const dbCheck=new DatabaseSync(path.join(temp,'hyperwatch.db'));
    try{
      const stored=dbCheck.prepare('SELECT value_json FROM settings WHERE key=?').get('remote-access-overrides');
      assert.doesNotThrow(()=>JSON.parse(stored.value_json));
      const parsed=JSON.parse(stored.value_json);
      assert.equal(parsed[pair.cluster.id][String(pair.vm.id)],'10.20.30.40');
    }finally{
      dbCheck.close();
    }
  }finally{
    if(first?.child)await stop(first.child);
    if(second?.child)await stop(second.child);
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});
