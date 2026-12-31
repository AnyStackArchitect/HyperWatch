// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import {pairingGateway} from './helpers/pairing-gateway.mjs';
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

async function start(temp,port,gatewayCa){
  const child=spawn(process.execPath,['src/bootstrap.mjs'],{
    cwd:process.cwd(),
    env:{
      ...process.env,
      NODE_EXTRA_CA_CERTS:gatewayCa,
      NODE_TLS_REJECT_UNAUTHORIZED:undefined,
      NODE_ENV:'test',
      PORT:String(port),
      HYPERWATCH_DATA_DIR:temp,
      HYPERWATCH_COLLECTOR_MODE:'mock',
      HYPERWATCH_SEED_DEMO:'false',
      HYPERWATCH_MONITORING_CAPABILITIES:'cluster,standalone',
      HYPERWATCH_AUTH_MODE:'disabled',
      HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK:'true',
      HYPERWATCH_GUACAMOLE_JSON_SECRET:'0123456789abcdef0123456789abcdef'
    },
    stdio:['ignore','pipe','pipe']
  });
  let logs='';
  child.stdout.on('data',chunk=>logs+=chunk);
  child.stderr.on('data',chunk=>logs+=chunk);
  const base='http://127.0.0.1:'+port;
  for(let i=0;i<100;i++){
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

async function assertStatus(response,expected){
  if(response.status===expected)return;
  const body=await response.text();
  assert.equal(response.status,expected,body);
}

test('standalone Hyper-V VMs support policy-controlled browser RDP with retained environment identity',async()=>{
  const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-standalone-rdp-'));
  const port=await freePort();
  const gateway=await pairingGateway('0123456789abcdef0123456789abcdef');
  const gatewayCa=path.join(temp,'gateway-ca.pem');
  await writeFile(gatewayCa,gateway.ca);
  let server;
  try{
    server=await start(temp,port,gatewayCa);

    const create=await fetch(server.base+'/api/targets',{
      method:'POST',
      headers:{'content-type':'application/json'},
      body:JSON.stringify({
        name:'Standalone RDP',
        endpoint:'hv-rdp.contoso.local',
        targetType:'standalone',
        pollIntervalSeconds:60,
        collectionProfileId:'primary'
      })
    });
    await assertStatus(create,201);
    const target=await create.json();
    assert.equal(target.targetType,'standalone');
    assert.ok(target.stableIdentity);

    const vm=(target.snapshot?.vms||[]).find(item=>String(item.state).toLowerCase()==='running');
    assert.ok(vm,'mock standalone target must expose a running VM for RDP acceptance');

    for(const probe of [
      {method:'GET',path:`/api/clusters/${encodeURIComponent(target.id)}`},
      {method:'PUT',path:`/api/clusters/${encodeURIComponent(target.id)}`,body:{name:'must-not-bypass'}},
      {method:'DELETE',path:`/api/clusters/${encodeURIComponent(target.id)}`},
      {method:'POST',path:`/api/clusters/${encodeURIComponent(target.id)}/refresh`,body:{}},
      {method:'POST',path:`/api/clusters/${encodeURIComponent(target.id)}/test`,body:{}},
      {method:'POST',path:`/api/clusters/${encodeURIComponent(target.id)}/rediscover`,body:{}}
    ]){
      const response=await fetch(server.base+probe.path,{
        method:probe.method,
        headers:{'content-type':'application/json'},
        ...(probe.body===undefined?{}:{body:JSON.stringify(probe.body)})
      });
      await assertStatus(response,404);
    }

    const stillStandalone=await fetch(server.base+`/api/targets/${encodeURIComponent(target.id)}`);
    await assertStatus(stillStandalone,200);
    assert.equal((await stillStandalone.json()).targetType,'standalone');

    const policyResponse=await fetch(server.base+'/api/settings/remote-access',{
      method:'PUT',
      headers:{'content-type':'application/json'},
      body:JSON.stringify({
        enabled:false,
        gatewayMode:'external-linux',
        provider:'guacamole',
        baseUrl:gateway.baseUrl,
        allowOperator:true,
        tokenTtlSeconds:30,
        redirection:{}
      })
    });
    await assertStatus(policyResponse,200);
    const policy=(await policyResponse.json()).policy;
    await assertStatus(await fetch(server.base+'/api/settings/remote-access/check-gateway',{method:'POST',headers:{'content-type':'application/json'},body:'{}'}),200);
    assert.deepEqual(gateway.counts(),{posts:1,revocations:1});
    await assertStatus(await fetch(server.base+'/api/settings/remote-access',{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify({policy:{...policy,enabled:true}})}),200);

    // HW-21: the gateway connects only to an Admin-approved RDP certificate. The
    // approval route probes a live RDP listener, so seed the approval record here;
    // the approval route itself is covered by rdp-certificate.test.mjs.
    {
      const db=new DatabaseSync(path.join(temp,'hyperwatch.db'));
      try{
        db.exec('PRAGMA busy_timeout=5000');
        db.prepare("INSERT INTO settings(key,value_json) VALUES('remote-access-certificates',?) ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json")
          .run(JSON.stringify({[target.id]:{[String(vm.id)]:{target:'10.20.30.40',fingerprint:'sha256:'+'ab:'.repeat(31)+'ab',approvedBy:'TEST\\admin',approvedAt:new Date().toISOString()}}}));
      }finally{db.close();}
    }
    // The legacy route name is a compatibility surface; getCluster is an alias
    // for the neutral target lookup in schema 8, so standalone VMs must work here.
    const override=await fetch(
      server.base+`/api/clusters/${encodeURIComponent(target.id)}/vms/${encodeURIComponent(vm.id)}/rdp`,
      {
        method:'PUT',
        headers:{'content-type':'application/json'},
        body:JSON.stringify({preferredTarget:'10.20.30.40'})
      }
    );
    await assertStatus(override,200);
    const overrideBody=await override.json();
    assert.equal(overrideBody.preferredTarget,'10.20.30.40');
    assert.equal(overrideBody.rdp?.available,true);
    assert.equal(overrideBody.rdp?.source,'override');
    assert.equal(overrideBody.rdp?.gatewayMode,'external-linux','PUT readiness must preserve canonical gateway routing mode');
    const updatedTarget=await (await fetch(server.base+`/api/targets/${encodeURIComponent(target.id)}`)).json();
    const updatedVm=updatedTarget.snapshot?.vms?.find(item=>String(item.id)===String(vm.id));
    assert.equal(updatedVm?.rdp?.gatewayMode,'external-linux','GET snapshot must propagate the same mode through the production decorator');

    const launch=await fetch(
      server.base+`/api/clusters/${encodeURIComponent(target.id)}/vms/${encodeURIComponent(vm.id)}/rdp/sessions`,
      {method:'POST',headers:{'content-type':'application/json'},body:'{}'}
    );
    await assertStatus(launch,201);
    const launched=await launch.json();
    assert.equal(launched.session?.clusterId,target.id);
    assert.equal(launched.session?.vmId,String(vm.id));
    assert.equal(launched.session?.target,'10.20.30.40');
    assert.equal(launched.session?.provider,'guacamole');
    assert.equal(launched.launch?.provider,'guacamole');
    const launchUrl=new URL(launched.launch?.launchUrl||'');
    assert.equal(launchUrl.origin,new URL(gateway.baseUrl).origin);
    assert.equal(launchUrl.pathname,'/guacamole');
    assert.ok(launchUrl.searchParams.get('data'));

    const sessionsResponse=await fetch(server.base+'/api/remote-access/sessions?limit=20');
    assert.equal(sessionsResponse.status,200);
    const sessions=(await sessionsResponse.json()).sessions||[];
    const recorded=sessions.find(item=>item.id===launched.session.id);
    assert.ok(recorded);
    assert.equal(recorded.clusterId,target.id);
    assert.equal(recorded.vmId,String(vm.id));

    const end=await fetch(
      server.base+`/api/remote-access/sessions/${encodeURIComponent(launched.session.id)}/end`,
      {method:'POST',headers:{'content-type':'application/json'},body:'{}'}
    );
    await assertStatus(end,200);
  }finally{
    if(server?.child)await stop(server.child);
    await gateway.close();
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});
