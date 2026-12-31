// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {mkdtemp, rm} from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const proxySecret='9d8a52c1f6c74f1f94fbb65cab97f45a';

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

const headers=(user,group)=>({
  'x-hyperwatch-proxy-secret':proxySecret,
  'x-hyperwatch-user':user,
  'x-hyperwatch-groups':group
});

const administrativeTargetFields=[
  'collectionProfileId','stableIdentity','authenticationMode','credentialUsername',
  'credentialConfigured','configurationRevision','lastDiagnosticsAt','lastDiagnostics'
];

const assertMonitoringSnapshot=snapshot=>{
  assert.ok(snapshot && typeof snapshot==='object');
  for(const field of ['clusterIdentity','clusterCanonicalName','stableIdentity']){
    assert.equal(Object.hasOwn(snapshot,field),false,`monitoring snapshot exposed ${field}`);
  }
  assert.equal(Object.hasOwn(snapshot.collection || {},'configurationRevision'),false);
  for(const node of snapshot.nodes || []){
    assert.equal(Object.hasOwn(node,'stableIdentity'),false,'monitoring node exposed stableIdentity');
  }
};

const assertMonitoringTarget=target=>{
  assert.ok(target && typeof target==='object');
  for(const field of administrativeTargetFields){
    assert.equal(Object.hasOwn(target,field),false,`monitoring target exposed ${field}`);
  }
  assert.equal(Object.hasOwn(target,'credentialSecretRef'),false);
  assert.equal(typeof target.id,'string');
  assert.equal(typeof target.name,'string');
  assert.equal(typeof target.endpoint,'string');
  assert.ok(Object.hasOwn(target,'targetType'));
  assertMonitoringSnapshot(target.snapshot);
};

const assertAdministrativeTarget=target=>{
  assert.ok(target && typeof target==='object');
  for(const field of administrativeTargetFields){
    assert.equal(Object.hasOwn(target,field),true,`Admin target lost ${field}`);
  }
  assert.equal(Object.hasOwn(target,'credentialSecretRef'),false);
  assert.equal(Object.hasOwn(target.snapshot,'clusterIdentity'),true);
  assert.equal(Object.hasOwn(target.snapshot,'clusterCanonicalName'),true);
  assert.equal(Object.hasOwn(target.snapshot.collection,'configurationRevision'),true);
};

async function startServer({monitoringCapabilities='cluster',seedDemo=true}={}){
  const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-auth-int-'));
  const port=await freePort();
  const child=spawn(process.execPath,['src/bootstrap.mjs'],{
    cwd:process.cwd(),
    env:{
      ...process.env,
      NODE_ENV:'test',
      PORT:String(port),
      HYPERWATCH_DATA_DIR:temp,
      HYPERWATCH_COLLECTOR_MODE:'mock',
      HYPERWATCH_SEED_DEMO:seedDemo?'true':'false',
      HYPERWATCH_MONITORING_CAPABILITIES:monitoringCapabilities,
      HYPERWATCH_AUTH_MODE:'windows-proxy',
      HYPERWATCH_PROXY_SECRET:proxySecret,
      HYPERWATCH_GROUP_SOURCE:'proxy',
      HYPERWATCH_AUTH_TEST_MODE:'true',
      HYPERWATCH_LEGACY_AUTH_TEST_MODE:'true',
      HYPERWATCH_AD_READER_GROUPS:'HyperWatch Readers',
      HYPERWATCH_AD_OPERATOR_GROUPS:'HyperWatch Operators',
      HYPERWATCH_AD_ADMIN_GROUPS:'HyperWatch Admins'
    },
    stdio:['ignore','pipe','pipe']
  });

  let logs='';
  let startupError=null;
  child.once('error',error=>{startupError=error;});
  child.stdout.on('data',chunk=>logs+=chunk);
  child.stderr.on('data',chunk=>logs+=chunk);
  const base='http://127.0.0.1:'+port;

  // Cold Windows runners can take longer than 80 x 50 ms to start the
  // child Node process. Bound real elapsed startup time and each HTTP probe;
  // an exited child or a rejected authenticated health check still fails closed.
  const startupDeadline=performance.now()+20_000;
  let lastHealthStatus='unavailable';
  let ready=false;
  while(performance.now()<startupDeadline &&
        child.exitCode===null && child.signalCode===null && !startupError){
    try{
      const response=await fetch(base+'/api/health',{
        headers:headers('CONTOSO\\reader','HyperWatch Readers'),
        signal:AbortSignal.timeout(1_500)
      });
      lastHealthStatus=response.status;
      if(response.ok){ready=true;break}
      if(response.status===401 || response.status===403)break;
    }catch{}
    const remaining=startupDeadline-performance.now();
    if(remaining>0)await new Promise(resolve=>setTimeout(resolve,Math.min(100,remaining)));
  }
  if(!ready){
    child.kill('SIGTERM');
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
    throw new Error('authenticated test server did not start: exit='+
      (child.exitCode===null?'not-exited':child.exitCode)+
      ', signal='+(child.signalCode||'none')+
      ', spawnError='+(startupError?.code||'none')+
      ', lastHealthStatus='+lastHealthStatus+'; '+logs);
  }
  return {temp,child,base};
}

async function stopServer(server){
  server.child.kill('SIGTERM');
  await new Promise(resolve=>setTimeout(resolve,150));
  await rm(server.temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
}

test('server rejects anonymous and spoofed access before UI or API handling',async()=>{
  const server=await startServer();
  try{
    const anonymous=await fetch(server.base+'/api/clusters');
    assert.equal(anonymous.status,401);

    const root=await fetch(server.base+'/');
    assert.equal(root.status,401);

    const spoofed=await fetch(server.base+'/api/clusters',{
      headers:{
        'x-hyperwatch-user':'CONTOSO\\reader',
        'x-hyperwatch-groups':'HyperWatch Admins'
      }
    });
    assert.equal(spoofed.status,401);

    const unmapped=await fetch(server.base+'/api/clusters',{
      headers:headers('CONTOSO\\outsider','Other Group')
    });
    assert.equal(unmapped.status,403);
  }finally{
    await stopServer(server);
  }
});

test('browser navigation gets branded authorization failure while APIs remain JSON',async()=>{
  const server=await startServer();
  try{
    const outsider=headers('CONTOSO\\outsider','Other Group');
    const browser=await fetch(server.base+'/',{headers:{...outsider,accept:'text/html'}});
    assert.equal(browser.status,403);
    assert.match(browser.headers.get('content-type')||'',/text\/html/);
    assert.match(browser.headers.get('cache-control')||'',/no-store/);
    assert.match(await browser.text(),/Access denied/);

    const apiResponse=await fetch(server.base+'/api/clusters',{headers:{...outsider,accept:'text/html'}});
    assert.equal(apiResponse.status,403);
    assert.match(apiResponse.headers.get('content-type')||'',/application\/json/);
    assert.deepEqual(await apiResponse.json(),{error:'This account is not authorized for HyperWatch.'});
  }finally{
    await stopServer(server);
  }
});

test('Reader, Operator, and Admin boundaries are enforced by the API',async()=>{
  const server=await startServer();
  try{
    const readerHeaders=headers('CONTOSO\\reader','HyperWatch Readers');
    const operatorHeaders=headers('CONTOSO\\operator','HyperWatch Operators');
    const adminHeaders=headers('CONTOSO\\admin','HyperWatch Admins');

    const identity=await (await fetch(server.base+'/api/auth/me',{headers:readerHeaders})).json();
    assert.equal(identity.role,'Reader');
    assert.deepEqual(identity.capabilities,{read:true,operate:false,admin:false});

    const readerSystemResponse=await fetch(server.base+'/api/system',{headers:readerHeaders});
    assert.equal(readerSystemResponse.status,200);
    const readerSystem=await readerSystemResponse.json();
    assert.equal(Object.hasOwn(readerSystem.storage.dataDirectory,'path'),false);
    assert.equal(Object.hasOwn(readerSystem.storage.logDirectory,'path'),false);
    assert.equal(Object.hasOwn(readerSystem,'logFile'),false);
    assert.equal(Object.hasOwn(readerSystem.authentication,'groupSource'),false);

    const adminSystemResponse=await fetch(server.base+'/api/system',{headers:adminHeaders});
    assert.equal(adminSystemResponse.status,200);
    const adminSystem=await adminSystemResponse.json();
    assert.equal(typeof adminSystem.storage.dataDirectory.path,'string');
    assert.equal(typeof adminSystem.storage.logDirectory.path,'string');
    assert.equal(typeof adminSystem.logFile,'string');

    const clusterResponse=await fetch(server.base+'/api/clusters',{headers:readerHeaders});
    assert.equal(clusterResponse.status,200);
    const clusters=await clusterResponse.json();
    assert.ok(clusters.length>0);

    const readerRefresh=await fetch(server.base+`/api/clusters/${clusters[0].id}/refresh`,{
      method:'POST',
      headers:{...readerHeaders,'content-type':'application/json'}
    });
    assert.equal(readerRefresh.status,403);

    const readerSettings=await fetch(server.base+'/api/settings/thresholds',{headers:readerHeaders});
    assert.equal(readerSettings.status,403);

    const operatorRefresh=await fetch(server.base+`/api/clusters/${clusters[0].id}/refresh`,{
      method:'POST',
      headers:{...operatorHeaders,'content-type':'application/json'}
    });
    assert.equal(operatorRefresh.status,200);
    assertMonitoringSnapshot(await operatorRefresh.json());

    for(const roleHeaders of [readerHeaders,operatorHeaders]){
      const targetList=await (await fetch(server.base+'/api/targets',{headers:roleHeaders})).json();
      assertMonitoringTarget(targetList.find(target=>target.id===clusters[0].id));
      assertMonitoringTarget(await (await fetch(server.base+`/api/targets/${clusters[0].id}`,{headers:roleHeaders})).json());

      const legacyList=await (await fetch(server.base+'/api/clusters',{headers:roleHeaders})).json();
      assertMonitoringTarget(legacyList.find(target=>target.id===clusters[0].id));
      assertMonitoringTarget(await (await fetch(server.base+`/api/clusters/${clusters[0].id}`,{headers:roleHeaders})).json());
    }

    const adminTargets=await (await fetch(server.base+'/api/targets',{headers:adminHeaders})).json();
    assertAdministrativeTarget(adminTargets.find(target=>target.id===clusters[0].id));
    assertAdministrativeTarget(await (await fetch(server.base+`/api/targets/${clusters[0].id}`,{headers:adminHeaders})).json());
    const adminClusters=await (await fetch(server.base+'/api/clusters',{headers:adminHeaders})).json();
    assertAdministrativeTarget(adminClusters.find(target=>target.id===clusters[0].id));
    assertAdministrativeTarget(await (await fetch(server.base+`/api/clusters/${clusters[0].id}`,{headers:adminHeaders})).json());

    const operatorCreate=await fetch(server.base+'/api/clusters',{
      method:'POST',
      headers:{...operatorHeaders,'content-type':'application/json'},
      body:JSON.stringify({endpoint:'operator-denied.local'})
    });
    assert.equal(operatorCreate.status,403);

    const adminSettings=await fetch(server.base+'/api/settings/thresholds',{headers:adminHeaders});
    assert.equal(adminSettings.status,200);

    const adminTest=await fetch(server.base+'/api/clusters/test',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({endpoint:'hv-auth-test.contoso.local'})
    });
    assert.equal(adminTest.status,200);
  }finally{
    await stopServer(server);
  }
});


test('an Admin the domain can no longer confirm arrives as Reader and cannot change access',async()=>{
  const server=await startServer();
  try{
    // The IIS bridge signs Reader for a domain Admin while no domain controller answers.
    const admin=headers('CONTOSO\\admin','HyperWatch Admins'),unconfirmed=headers('CONTOSO\\admin','HyperWatch Readers');
    const change=(method,roleHeaders,body)=>fetch(server.base+'/api/settings/access/members',{
      method,headers:{...roleHeaders,'content-type':'application/json'},body:JSON.stringify(body)
    });
    assert.equal((await fetch(server.base+'/api/audit',{headers:admin})).status,200);
    for(const method of ['POST','DELETE']){
      assert.equal((await change(method,unconfirmed,{role:'Admin',sid:'S-1-5-21-1-2-3-1001'})).status,403,method);
      // An empty change reaches validation, and can never reach a real group.
      assert.notEqual((await change(method,admin,{})).status,403,method+' after recovery');
    }
    assert.equal((await fetch(server.base+'/api/settings/access',{headers:unconfirmed})).status,403);
    assert.equal((await fetch(server.base+'/api/clusters',{headers:unconfirmed})).status,200);
    const audit=JSON.stringify(await (await fetch(server.base+'/api/audit',{headers:admin})).json());
    assert.equal(audit.match(/"outcome":"denied"/g)?.length>=2,true,audit.slice(0,1500));
  }finally{
    await stopServer(server);
  }
});

test('standalone-only capability blocks every legacy cluster mutation server-side',async()=>{
  const server=await startServer({monitoringCapabilities:'standalone',seedDemo:true});
  try{
    const adminHeaders=headers('CONTOSO\\admin','HyperWatch Admins');
    const clusters=await (await fetch(server.base+'/api/clusters',{headers:adminHeaders})).json();
    assert.ok(clusters.length>0,'test fixture must expose a legacy cluster row');

    const requests=[
      ['/api/clusters/test','POST',{endpoint:'legacy-cluster-test.contoso.local'}],
      ['/api/clusters','POST',{name:'Legacy Cluster',endpoint:'legacy-cluster-create.contoso.local'}],
      ['/api/clusters/'+clusters[0].id,'PUT',{name:'Blocked Legacy Update'}],
      ['/api/clusters/'+clusters[0].id,'DELETE',{}],
      ['/api/clusters/'+clusters[0].id+'/refresh','POST',{}],
      ['/api/clusters/'+clusters[0].id+'/test','POST',{}],
      ['/api/clusters/'+clusters[0].id+'/rediscover','POST',{}]
    ];
    for (const [pathname,method,body] of requests) {
      const response=await fetch(server.base+pathname,{
        method,
        headers:{...adminHeaders,'content-type':'application/json'},
        body:JSON.stringify(body)
      });
      assert.equal(response.status,409,pathname);
      assert.match((await response.json()).error,/Failover Cluster monitoring is not installed/,pathname);
    }

    const standalone=await fetch(server.base+'/api/targets/test',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({targetType:'standalone',endpoint:'hv-standalone-capability.contoso.local'})
    });
    assert.equal(standalone.status,200);
  }finally{
    await stopServer(server);
  }
});

test('legacy AD role-mapping mutation is retired even in the proxy authorization integration harness',async()=>{
  const server=await startServer();
  try{
    const adminHeaders=headers('CONTOSO\\admin','HyperWatch Admins');
    const save=await fetch(server.base+'/api/settings/access',{
      method:'PUT',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({
        roleGroups:{
          Reader:['HyperWatch Readers'],
          Operator:['HyperWatch Operators'],
          Admin:['HyperWatch Admins v2']
        }
      })
    });
    assert.equal(save.status,410);
    const body=await save.json();
    assert.match(body.error,/Legacy AD role mappings are not supported by HyperWatch 1\.3/);

  }finally{
    await stopServer(server);
  }
});

test('authentication and privileged actions are recorded in the audit log',async()=>{
  const server=await startServer();
  try{
    const readerHeaders=headers('CONTOSO\\reader','HyperWatch Readers');
    const adminHeaders=headers('CONTOSO\\admin','HyperWatch Admins');

    const clusters=await (await fetch(server.base+'/api/clusters',{headers:readerHeaders})).json();
    await fetch(server.base+`/api/clusters/${clusters[0].id}/refresh`,{
      method:'POST',
      headers:{...readerHeaders,'content-type':'application/json'}
    });

    const adminTest=await fetch(server.base+'/api/clusters/test',{
      method:'POST',
      headers:{...adminHeaders,'content-type':'application/json'},
      body:JSON.stringify({endpoint:'hv-audit-test.contoso.local'})
    });
    assert.equal(adminTest.status,200);

    await new Promise(resolve=>setTimeout(resolve,25));
    const auditResponse=await fetch(server.base+'/api/audit?limit=100',{headers:adminHeaders});
    assert.equal(auditResponse.status,200);
    const audit=await auditResponse.json();

    assert.ok(audit.events.some(event=>event.eventType==='authentication.succeeded'&&event.actor==='CONTOSO\\admin'&&event.role==='Admin'));
    assert.ok(audit.events.some(event=>event.eventType==='authorization.denied'&&event.actor==='CONTOSO\\reader'));
    assert.ok(audit.events.some(event=>event.eventType==='privileged.action'&&event.action==='cluster.test'&&event.outcome==='success'));
  }finally{
    await stopServer(server);
  }
});


test('malformed alert workflow path segments return a controlled client error',async()=>{
  const server=await startServer();
  try{
    const operatorHeaders=headers('CONTOSO\\operator','HyperWatch Operators');
    const acknowledge=await fetch(server.base+'/api/alerts/%E0%A4%A/acknowledge',{
      method:'POST',
      headers:{...operatorHeaders,'content-type':'application/json'},
      body:JSON.stringify({note:'malformed path'})
    });
    assert.equal(acknowledge.status,400);
    assert.match((await acknowledge.json()).error,/Malformed URL path segment/);

    const note=await fetch(server.base+'/api/alerts/%E0%A4%A/notes',{
      method:'POST',
      headers:{...operatorHeaders,'content-type':'application/json'},
      body:JSON.stringify({note:'malformed path'})
    });
    assert.equal(note.status,400);
    assert.match((await note.json()).error,/Malformed URL path segment/);
  }finally{
    await stopServer(server);
  }
});
