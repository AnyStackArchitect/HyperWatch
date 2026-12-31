// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {createCollectionControl} from './helpers/collection-control.mjs';
import {pairingGateway} from './helpers/pairing-gateway.mjs';
import {spawn} from 'node:child_process';
import {readFile} from 'node:fs/promises';
import {mkdtemp,rm,writeFile} from 'node:fs/promises';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-'));
const gateway=await pairingGateway('00112233445566778899aabbccddeeff');
const gatewayCa=path.join(temp,'gateway-ca.pem');
await writeFile(gatewayCa,gateway.ca);
const packageVersion=JSON.parse(await readFile('package.json','utf8')).version;
const port=18787;
// A closed local port approved as a relay, so SMTP tests fail at the connection
// instead of at relay policy.
const closedServer=net.createServer();
await new Promise(resolve=>closedServer.listen(0,'127.0.0.1',resolve));
const closedPort=closedServer.address().port;
await new Promise(resolve=>closedServer.close(resolve));
const child=spawn(process.execPath,['tests/helpers/controlled-smoke-server.mjs'],{
  cwd:process.cwd(),
  env:{
    ...process.env,
    NODE_EXTRA_CA_CERTS:gatewayCa,
    NODE_TLS_REJECT_UNAUTHORIZED:undefined,
    PORT:String(port),
    HYPERWATCH_DATA_DIR:temp,
    HYPERWATCH_COLLECTOR_VAULT_DIR:path.join(temp,'collector-vault'),
    HYPERWATCH_COLLECTOR_MODE:'mock',
    HYPERWATCH_MOCK_DELAY_MS:'80',
    HYPERWATCH_MOCK_CLUSTER_IDENTITY:'44444444-4444-4444-8444-444444444444',
    HYPERWATCH_MOCK_CLUSTER_IDENTITY_ENDPOINTS:'hv-lab-01.contoso.local,hv-lab-01b.contoso.local',
    HYPERWATCH_SEED_DEMO:'true',
    NODE_ENV:'test',
    HYPERWATCH_AUTH_MODE:'windows-proxy',
    HYPERWATCH_GROUP_SOURCE:'proxy',
    HYPERWATCH_AUTH_TEST_MODE:'true',
    HYPERWATCH_LEGACY_AUTH_TEST_MODE:'true',
    HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE:'true',
    HYPERWATCH_PROXY_SECRET:'7fe2d9d3a40f4c78a1806fdb177c5221',
    HYPERWATCH_GUACAMOLE_JSON_SECRET:'00112233445566778899aabbccddeeff',
    HYPERWATCH_SMTP_ALLOWLIST:JSON.stringify([{host:'127.0.0.1',port:closedPort,addresses:['127.0.0.1'],tlsServername:'127.0.0.1'}]),
    HYPERWATCH_AD_READER_GROUPS:'HyperWatch Readers',
    HYPERWATCH_AD_OPERATOR_GROUPS:'HyperWatch Operators',
    HYPERWATCH_AD_ADMIN_GROUPS:'HyperWatch Admins'
  },
  stdio:['ignore','pipe','pipe','ipc']
});

let logs='';
child.stdout.on('data',d=>logs+=d);
child.stderr.on('data',d=>logs+=d);
const base=`http://127.0.0.1:${port}`;
const sleep=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const holdCollection=createCollectionControl(child,()=>logs);
const approveCertificate=approval=>new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(new Error('Certificate approval fixture timed out: '+logs)),15000);
  child.on('message',function onMessage(message){
    if(message?.type!=='certificate-approved')return;
    clearTimeout(timer);child.off('message',onMessage);resolve();
  });
  child.send({type:'approve-certificate',...approval});
});
const systemFetch=globalThis.fetch;
const proxySecret='7fe2d9d3a40f4c78a1806fdb177c5221';
const identityHeaders=(user,groups)=>({
  'x-hyperwatch-proxy-secret':proxySecret,
  'x-hyperwatch-user':user,
  'x-hyperwatch-groups':groups
});
const adminHeaders=identityHeaders('CONTOSO\\smoke-admin','HyperWatch Admins');
const authedFetch=(input,init={})=>{
  const headers=new Headers(init.headers||{});
  for(const [key,value] of Object.entries(adminHeaders)){
    if(!headers.has(key))headers.set(key,value);
  }
  return systemFetch(input,{...init,headers});
};
const roleFetch=(groups,pathValue,init={})=>{
  const headers=new Headers(init.headers||{});
  for(const [key,value] of Object.entries(identityHeaders('CONTOSO\\role-test',groups)))headers.set(key,value);
  return systemFetch(base+pathValue,{...init,headers});
};
const rawStatus=pathValue=>new Promise((resolve,reject)=>{
  const req=http.request({host:'127.0.0.1',port,path:pathValue,method:'GET',headers:adminHeaders},res=>{
    res.resume();
    res.on('end',()=>resolve(res.statusCode));
  });
  req.on('error',reject);
  req.end();
});

try{
  let ok=false;
  for(let i=0;i<50;i++){
    await sleep(100);
    try{
      const r=await authedFetch(base+'/api/health');
      if(r.ok){ok=true;break}
    }catch{}
  }
  if(!ok)throw new Error('server did not start: '+logs);

  const anonymous=await systemFetch(base+'/api/health');
  if(anonymous.status!==401)throw new Error(`anonymous API access returned ${anonymous.status}, expected 401`);

  const spoofed=await systemFetch(base+'/api/health',{
    headers:{
      'x-hyperwatch-user':'CONTOSO\\spoofed',
      'x-hyperwatch-groups':'HyperWatch Admins'
    }
  });
  if(spoofed.status!==401)throw new Error(`untrusted forwarded identity returned ${spoofed.status}, expected 401`);

  const readerMe=await(await roleFetch('HyperWatch Readers','/api/auth/me')).json();
  if(readerMe.role!=='Reader'||readerMe.capabilities?.operate!==false||readerMe.capabilities?.admin!==false)throw new Error('Reader identity contract failed');
  const readerClustersResponse=await roleFetch('HyperWatch Readers','/api/clusters');
  if(!readerClustersResponse.ok)throw new Error('Reader could not view clusters');
  const readerClusters=await readerClustersResponse.json();
  if(!readerClusters.length)throw new Error('Reader did not receive seeded clusters');
  const readerRefresh=await roleFetch('HyperWatch Readers',`/api/clusters/${readerClusters[0].id}/refresh`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  });
  if(readerRefresh.status!==403)throw new Error(`Reader refresh returned ${readerRefresh.status}, expected 403`);
  const readerSettings=await roleFetch('HyperWatch Readers','/api/settings/access');
  if(readerSettings.status!==403)throw new Error(`Reader settings access returned ${readerSettings.status}, expected 403`);

  const operatorMe=await(await roleFetch('HyperWatch Operators','/api/auth/me')).json();
  if(operatorMe.role!=='Operator'||operatorMe.capabilities?.operate!==true||operatorMe.capabilities?.admin!==false)throw new Error('Operator identity contract failed');
  const operatorRefresh=await roleFetch('HyperWatch Operators',`/api/clusters/${readerClusters[0].id}/refresh`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  });
  if(!operatorRefresh.ok)throw new Error('Operator refresh was denied');
  const operatorSettings=await roleFetch('HyperWatch Operators','/api/settings/access');
  if(operatorSettings.status!==403)throw new Error(`Operator settings access returned ${operatorSettings.status}, expected 403`);

  const adminMe=await(await authedFetch(base+'/api/auth/me')).json();
  if(adminMe.role!=='Admin'||adminMe.capabilities?.admin!==true)throw new Error('Admin identity contract failed');

  const historyAlerts=await(await roleFetch('HyperWatch Readers','/api/alerts')).json();
  const workflowAlert=historyAlerts.find(alert=>alert.clusterId&&alert.clusterId!=='__hyperwatch__');
  if(!workflowAlert)throw new Error('Seeded data did not expose an alert for 0.6 workflow smoke');

  const readerHistoryResponse=await roleFetch(
    'HyperWatch Readers',
    '/api/history?clusterId='+encodeURIComponent(workflowAlert.clusterId)+'&range=24h'
  );
  if(!readerHistoryResponse.ok)throw new Error('Reader could not view 0.6 historical telemetry');
  const readerHistory=await readerHistoryResponse.json();
  if(readerHistory.cluster?.id!==workflowAlert.clusterId||readerHistory.sampledPoints<1)throw new Error('Historical telemetry response was incomplete');

  const readerTimelineResponse=await roleFetch(
    'HyperWatch Readers',
    '/api/timeline?clusterId='+encodeURIComponent(workflowAlert.clusterId)+'&range=24h'
  );
  if(!readerTimelineResponse.ok)throw new Error('Reader could not view 0.6 operational timeline');

  const readerAlertHistoryResponse=await roleFetch(
    'HyperWatch Readers',
    '/api/alerts/history?clusterId='+encodeURIComponent(workflowAlert.clusterId)+'&range=30d'
  );
  if(!readerAlertHistoryResponse.ok)throw new Error('Reader could not view 0.6 alert history');

  const readerAcknowledge=await roleFetch(
    'HyperWatch Readers',
    '/api/alerts/'+encodeURIComponent(workflowAlert.fingerprint)+'/acknowledge',
    {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({note:'Reader must not mutate alerts'})}
  );
  if(readerAcknowledge.status!==403)throw new Error(`Reader alert acknowledgement returned ${readerAcknowledge.status}, expected 403`);

  const operatorAcknowledge=await roleFetch(
    'HyperWatch Operators',
    '/api/alerts/'+encodeURIComponent(workflowAlert.fingerprint)+'/acknowledge',
    {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({note:'Smoke acknowledgement'})}
  );
  if(!operatorAcknowledge.ok)throw new Error('Operator could not acknowledge an active alert');
  const acknowledgedAlert=await operatorAcknowledge.json();
  if(acknowledgedAlert.state!=='acknowledged'||acknowledgedAlert.active!==true)throw new Error('Acknowledgement hid or resolved the active health condition');

  const operatorNote=await roleFetch(
    'HyperWatch Operators',
    '/api/alerts/'+encodeURIComponent(workflowAlert.fingerprint)+'/notes',
    {method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({note:'Smoke operator note'})}
  );
  if(operatorNote.status!==201)throw new Error('Operator could not add an alert note');

  const activeAfterAck=await(await roleFetch('HyperWatch Readers','/api/alerts')).json();
  const stillActive=activeAfterAck.find(alert=>alert.fingerprint===workflowAlert.fingerprint);
  if(!stillActive||stillActive.active!==true||stillActive.state!=='acknowledged')throw new Error('Acknowledged alert disappeared from active monitoring truth');

  const workflowHistory=await(await roleFetch(
    'HyperWatch Readers',
    '/api/alerts/history?clusterId='+encodeURIComponent(workflowAlert.clusterId)+'&fingerprint='+encodeURIComponent(workflowAlert.fingerprint)+'&range=30d'
  )).json();
  if(!workflowHistory.events?.some(event=>event.eventType==='acknowledged'&&event.note==='Smoke acknowledgement'))throw new Error('Alert acknowledgement lifecycle evidence missing');
  if(!workflowHistory.events?.some(event=>event.eventType==='note'&&event.note==='Smoke operator note'))throw new Error('Alert note lifecycle evidence missing');

  const workflowTimeline=await(await roleFetch(
    'HyperWatch Readers',
    '/api/timeline?clusterId='+encodeURIComponent(workflowAlert.clusterId)+'&range=24h&limit=500'
  )).json();
  if(!workflowTimeline.events?.some(event=>event.kind==='alert-acknowledged'))throw new Error('Alert acknowledgement missing from operational timeline');
  if(!workflowTimeline.events?.some(event=>event.kind==='alert-note'))throw new Error('Alert note missing from operational timeline');
  if(workflowTimeline.events?.some(event=>event.correlation&&event.correlation.causal!==false))throw new Error('Timeline correlation incorrectly claimed causality');

  const remoteDefaultsResponse=await authedFetch(base+'/api/settings/remote-access');
  if(!remoteDefaultsResponse.ok)throw new Error('Admin could not read remote access settings');
  const remoteDefaults=await remoteDefaultsResponse.json();
  if(remoteDefaults.policy?.enabled!==false||remoteDefaults.secretConfigured!==true)throw new Error('Remote access defaults or host-secret readiness are incorrect');

  const remotePolicy={
    enabled:true,
    provider:'guacamole',
    gatewayMode:'external-linux',
    baseUrl:gateway.baseUrl,
    allowOperator:true,
    tokenTtlSeconds:30,
    redirection:{
      clipboardCopy:false,
      clipboardPaste:false,
      printing:false,
      drive:false,
      audio:false,
      microphone:false
    }
  };
  const prematureEnable=await authedFetch(base+'/api/settings/remote-access',{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify({policy:remotePolicy})});
  if(prematureEnable.status!==409)throw new Error('Unchecked external gateway could be enabled');
  const disabledSave=await authedFetch(base+'/api/settings/remote-access',{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify({policy:{...remotePolicy,enabled:false}})});
  if(!disabledSave.ok)throw new Error('Admin could not save disabled external policy');
  const gatewayCheck=await authedFetch(base+'/api/settings/remote-access/check-gateway',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});
  if(!gatewayCheck.ok||gateway.counts().posts!==1||gateway.counts().revocations!==1)throw new Error('Normal TLS gateway pairing/revocation did not complete');
  const remotePolicySave=await authedFetch(base+'/api/settings/remote-access',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({policy:remotePolicy})
  });
  if(!remotePolicySave.ok)throw new Error('Admin could not enable remote access policy');

  const remoteClustersResponse=await roleFetch('HyperWatch Operators','/api/clusters');
  if(!remoteClustersResponse.ok)throw new Error('Operator could not view RDP readiness');
  const remoteClusters=await remoteClustersResponse.json();
  const remotePair=remoteClusters
    .flatMap(cluster=>(cluster.snapshot?.vms||[]).map(vm=>({cluster,vm})))
    .find(item=>item.vm.rdp?.state==='target-approval-required');
  if(!remotePair)throw new Error('No seeded VM was waiting for an approved remote-access target');
  const remoteVmPath=`/api/clusters/${remotePair.cluster.id}/vms/${remotePair.vm.id}/rdp`;
  const launchAsOperator=()=>roleFetch('HyperWatch Operators',remoteVmPath+'/sessions',
    {method:'POST',headers:{'content-type':'application/json'},body:'{}'});
  if((await launchAsOperator()).status!==409)throw new Error('RDP launched without an Admin-approved target');
  const targetApproval=await authedFetch(base+remoteVmPath,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({preferredTarget:'rdp-smoke.contoso.local'})
  });
  if(!targetApproval.ok)throw new Error('Admin could not approve an RDP target');
  if((await targetApproval.json()).rdp?.state!=='certificate-unapproved')throw new Error('Approved RDP target did not require certificate approval');
  if((await launchAsOperator()).status!==409)throw new Error('RDP launched without an approved certificate');
  await approveCertificate({clusterId:remotePair.cluster.id,vmId:String(remotePair.vm.id),target:'rdp-smoke.contoso.local',fingerprint:'sha256:'+Array(32).fill('ab').join(':')});
  const approvedClusters=await(await roleFetch('HyperWatch Operators','/api/clusters')).json();
  remotePair.vm=approvedClusters.find(cluster=>cluster.id===remotePair.cluster.id)
    ?.snapshot?.vms?.find(vm=>String(vm.id)===String(remotePair.vm.id));
  if(remotePair.vm?.rdp?.available!==true)throw new Error('Approved VM did not expose a ready remote-access target');
  if(remotePair.vm.rdp?.roleAllowed!==true)throw new Error('Operator-ready VM did not expose roleAllowed=true');

  const readerRemoteLaunch=await roleFetch('HyperWatch Readers',
    `/api/clusters/${remotePair.cluster.id}/vms/${remotePair.vm.id}/rdp/sessions`,
    {method:'POST',headers:{'content-type':'application/json'},body:'{}'}
  );
  if(readerRemoteLaunch.status!==403)throw new Error(`Reader RDP launch returned ${readerRemoteLaunch.status}, expected 403`);

  const operatorLaunchResponse=await roleFetch('HyperWatch Operators',
    `/api/clusters/${remotePair.cluster.id}/vms/${remotePair.vm.id}/rdp/sessions`,
    {method:'POST',headers:{'content-type':'application/json'},body:'{}'}
  );
  if(operatorLaunchResponse.status!==201)throw new Error(`Operator RDP launch returned ${operatorLaunchResponse.status}, expected 201`);
  const operatorLaunch=await operatorLaunchResponse.json();
  if(operatorLaunch.session?.state!=='issued')throw new Error('RDP launch did not create issued session metadata');
  const launchUrl=new URL(operatorLaunch.launch?.launchUrl||'');
  if(launchUrl.origin!==new URL(gateway.baseUrl).origin||!launchUrl.searchParams.get('data'))throw new Error('RDP launch URL did not use the configured secure broker');
  const launchText=operatorLaunch.launch.launchUrl;
  if(launchText.includes(remotePair.vm.name)||launchText.includes(remotePair.vm.rdp.target)||launchText.includes('CONTOSO'))throw new Error('RDP launch URL exposed plaintext user, VM, or target data');

  const endRemoteResponse=await roleFetch('HyperWatch Operators',
    `/api/remote-access/sessions/${operatorLaunch.session.id}/end`,
    {method:'POST',headers:{'content-type':'application/json'},body:'{}'}
  );
  if(!endRemoteResponse.ok)throw new Error('Operator could not end own remote access session');
  const endedRemote=await endRemoteResponse.json();
  if(endedRemote.state!=='ended'||!endedRemote.endedAt)throw new Error('Remote access session end metadata was not persisted');

  const overrideResponse=await authedFetch(base+`/api/clusters/${remotePair.cluster.id}/vms/${remotePair.vm.id}/rdp`,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({preferredTarget:'vm01.contoso.local'})
  });
  if(!overrideResponse.ok)throw new Error('Admin could not set preferred RDP target');
  const overrideResult=await overrideResponse.json();
  if(overrideResult.rdp?.target!=='vm01.contoso.local'||overrideResult.rdp?.source!=='override')throw new Error('Preferred RDP target did not become authoritative');
  if(overrideResult.rdp?.state!=='certificate-unapproved')throw new Error('A new RDP target reused the previous certificate approval');

  const operatorDisabledPolicy={...remotePolicy,allowOperator:false};
  const operatorDisableResponse=await authedFetch(base+'/api/settings/remote-access',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({policy:operatorDisabledPolicy})
  });
  if(!operatorDisableResponse.ok)throw new Error('Admin could not restrict RDP launch to Admin');
  const operatorClustersAfterDisable=await (await roleFetch('HyperWatch Operators','/api/clusters')).json();
  const operatorVmAfterDisable=operatorClustersAfterDisable
    .flatMap(cluster=>(cluster.snapshot?.vms||[]).map(vm=>({cluster,vm})))
    .find(item=>item.cluster.id===remotePair.cluster.id&&String(item.vm.id)===String(remotePair.vm.id));
  if(!operatorVmAfterDisable||operatorVmAfterDisable.vm.rdp?.roleAllowed!==false)throw new Error('Operator UI eligibility did not reflect disabled RDP policy');

  const policyDeniedLaunch=await roleFetch('HyperWatch Operators',
    `/api/clusters/${remotePair.cluster.id}/vms/${remotePair.vm.id}/rdp/sessions`,
    {method:'POST',headers:{'content-type':'application/json'},body:'{}'}
  );
  if(policyDeniedLaunch.status!==403)throw new Error('Operator RDP policy denial did not return 403');

  const remoteSessionsResponse=await authedFetch(base+'/api/remote-access/sessions?limit=50');
  if(!remoteSessionsResponse.ok)throw new Error('Admin could not read remote access session history');
  const remoteSessions=(await remoteSessionsResponse.json()).sessions||[];
  if(!remoteSessions.some(session=>session.id===operatorLaunch.session.id&&session.state==='ended'))throw new Error('Ended remote access session was missing from history');
  const failedRemote=remoteSessions.find(session=>session.state==='failed'&&session.actor==='CONTOSO\\role-test');
  if(!failedRemote||!/does not allow/i.test(failedRemote.failure||''))throw new Error('Denied remote access attempt was not preserved as failed session evidence');
  if(remoteSessions.some(session=>Object.prototype.hasOwnProperty.call(session,'password')||Object.prototype.hasOwnProperty.call(session,'credential')))throw new Error('Remote access history exposed credential material');

  const operatorEnableResponse=await authedFetch(base+'/api/settings/remote-access',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({policy:remotePolicy})
  });
  if(!operatorEnableResponse.ok)throw new Error('Admin could not restore Operator RDP access');

  const clearOverrideResponse=await authedFetch(base+`/api/clusters/${remotePair.cluster.id}/vms/${remotePair.vm.id}/rdp`,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({preferredTarget:''})
  });
  if(!clearOverrideResponse.ok)throw new Error('Admin could not return RDP target selection to discovery');

  const readerMaintenance=await roleFetch('HyperWatch Readers','/api/maintenance');
  if(!readerMaintenance.ok)throw new Error('Reader could not view maintenance state');
  const readerMaintenanceCreate=await roleFetch('HyperWatch Readers','/api/maintenance',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({scopeType:'global',startsAt:new Date().toISOString(),endsAt:null,reason:'Reader request',description:''})});
  if(readerMaintenanceCreate.status!==403)throw new Error('Reader maintenance mutation was not denied');
  const operatorMaintenanceCreate=await roleFetch('HyperWatch Operators','/api/maintenance',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({scopeType:'global',startsAt:new Date(Date.now()-60000).toISOString(),endsAt:null,reason:'Smoke maintenance',description:'Operator lifecycle validation'})});
  if(operatorMaintenanceCreate.status!==201)throw new Error('Operator maintenance create failed');
  const operatorMaintenance=await operatorMaintenanceCreate.json();
  if(operatorMaintenance.status!=='active'||operatorMaintenance.createdBy!=='CONTOSO\\role-test')throw new Error('Maintenance create ownership failed');
  const backdatedMaintenanceEnd=await roleFetch('HyperWatch Operators','/api/maintenance/'+operatorMaintenance.id,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({endsAt:new Date(Date.now()-1000).toISOString()})
  });
  if(backdatedMaintenanceEnd.status!==409)throw new Error('Active maintenance accepted a backdated end instead of requiring End now');
  const readerMaintenanceDuringActive=await roleFetch('HyperWatch Readers','/api/maintenance');
  if(!readerMaintenanceDuringActive.ok)throw new Error('Reader could not view active maintenance');
  const readerMaintenanceBody=await readerMaintenanceDuringActive.json();
  const readerActive=readerMaintenanceBody.windows?.find(window=>window.id===operatorMaintenance.id);
  if(!readerActive||readerActive.reason!=='Smoke maintenance'||readerActive.status!=='active')throw new Error('Reader active-maintenance context was incomplete');
  if(Object.prototype.hasOwnProperty.call(readerActive,'createdBy')||Object.prototype.hasOwnProperty.call(readerActive,'description'))throw new Error('Reader maintenance response exposed lifecycle ownership or description');
  if(readerMaintenanceBody.suppressed?.length)throw new Error('Reader maintenance response exposed suppressed notification history');
  const operatorMaintenanceUpdate=await roleFetch('HyperWatch Operators','/api/maintenance/'+operatorMaintenance.id,{method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify({reason:'Smoke maintenance updated'})});
  if(!operatorMaintenanceUpdate.ok)throw new Error('Operator maintenance update failed');
  const operatorMaintenanceUpdated=await operatorMaintenanceUpdate.json();
  if(operatorMaintenanceUpdated.reason!=='Smoke maintenance updated'||operatorMaintenanceUpdated.updatedBy!=='CONTOSO\\role-test')throw new Error('Maintenance update truth failed');
  const operatorMaintenanceEnd=await roleFetch('HyperWatch Operators','/api/maintenance/'+operatorMaintenance.id+'/end',{method:'POST',headers:{'content-type':'application/json'}});
  if(!operatorMaintenanceEnd.ok){
    const failureBody=await operatorMaintenanceEnd.text();
    throw new Error(`Operator maintenance end failed: HTTP ${operatorMaintenanceEnd.status} ${failureBody}`);
  }
  const operatorMaintenanceEnded=await operatorMaintenanceEnd.json();
  if(operatorMaintenanceEnded.status!=='ended'||operatorMaintenanceEnded.endedBy!=='CONTOSO\\role-test')throw new Error('Maintenance end truth failed');

  const upcomingMaintenanceCreate=await roleFetch('HyperWatch Operators','/api/maintenance',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      scopeType:'global',
      startsAt:new Date(Date.now()+120000).toISOString(),
      endsAt:new Date(Date.now()+240000).toISOString(),
      reason:'Upcoming maintenance',
      description:'Cancel-path validation'
    })
  });
  if(upcomingMaintenanceCreate.status!==201)throw new Error('Upcoming maintenance create failed');
  const upcomingMaintenance=await upcomingMaintenanceCreate.json();
  if(upcomingMaintenance.status!=='upcoming')throw new Error('Upcoming maintenance did not remain upcoming');

  const backdatedUpcoming=await roleFetch('HyperWatch Operators','/api/maintenance/'+upcomingMaintenance.id,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      startsAt:new Date(Date.now()-120000).toISOString(),
      endsAt:new Date(Date.now()-60000).toISOString()
    })
  });
  if(backdatedUpcoming.status!==409)throw new Error('Upcoming maintenance could be cancelled by backdating an edit');

  const cancelUpcoming=await roleFetch('HyperWatch Operators','/api/maintenance/'+upcomingMaintenance.id+'/end',{method:'POST',headers:{'content-type':'application/json'}});
  if(!cancelUpcoming.ok)throw new Error('Upcoming maintenance cancel failed');
  const cancelledUpcoming=await cancelUpcoming.json();
  if(cancelledUpcoming.status!=='ended'||cancelledUpcoming.endedBy!=='CONTOSO\\role-test')throw new Error('Upcoming maintenance cancel did not preserve operator ownership');

  const scopeChangeCreate=await roleFetch('HyperWatch Operators','/api/maintenance',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      scopeType:'cluster',
      clusterId:readerClusters[0].id,
      startsAt:new Date(Date.now()+180000).toISOString(),
      endsAt:new Date(Date.now()+300000).toISOString(),
      reason:'Scope change validation',
      description:''
    })
  });
  if(scopeChangeCreate.status!==201)throw new Error('Cluster maintenance scope-change setup failed');
  const scopeChangeWindow=await scopeChangeCreate.json();
  if(!scopeChangeWindow.clusterName)throw new Error('Cluster maintenance did not snapshot cluster name');

  const scopeChangeUpdate=await roleFetch('HyperWatch Operators','/api/maintenance/'+scopeChangeWindow.id,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({scopeType:'global',clusterId:'',resources:[]})
  });
  if(!scopeChangeUpdate.ok)throw new Error('Upcoming cluster maintenance could not become global');
  const globalizedWindow=await scopeChangeUpdate.json();
  if(globalizedWindow.scopeType!=='global'||globalizedWindow.clusterId!==''||globalizedWindow.clusterName!=='')throw new Error('Global maintenance retained stale cluster identity');
  const scopeChangeCleanup=await roleFetch('HyperWatch Operators','/api/maintenance/'+scopeChangeWindow.id+'/end',{method:'POST',headers:{'content-type':'application/json'}});
  if(!scopeChangeCleanup.ok)throw new Error('Scope-change maintenance cleanup failed');

  const automaticMaintenanceCreate=await roleFetch('HyperWatch Operators','/api/maintenance',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      scopeType:'global',
      startsAt:new Date(Date.now()-120000).toISOString(),
      endsAt:new Date(Date.now()-60000).toISOString(),
      reason:'Completed scheduled maintenance',
      description:'Automatic end truth'
    })
  });
  if(automaticMaintenanceCreate.status!==201)throw new Error('Completed scheduled maintenance create failed');
  const automaticMaintenance=await automaticMaintenanceCreate.json();
  if(automaticMaintenance.status!=='ended'||automaticMaintenance.endedAt!==null||automaticMaintenance.endedBy!==null)throw new Error('Scheduled maintenance did not remain automatically ended');
  const automaticEndAgain=await roleFetch('HyperWatch Operators','/api/maintenance/'+automaticMaintenance.id+'/end',{method:'POST',headers:{'content-type':'application/json'}});
  if(!automaticEndAgain.ok)throw new Error('Completed scheduled maintenance end check failed');
  const automaticEndAgainBody=await automaticEndAgain.json();
  if(automaticEndAgainBody.endedAt!==null||automaticEndAgainBody.endedBy!==null)throw new Error('Completed schedule was rewritten as a manual end');

  const readerConnections=await roleFetch('HyperWatch Readers','/api/settings/collection-identity');
  if(readerConnections.status!==403)throw new Error(`Reader collection identity access returned ${readerConnections.status}, expected 403`);
  const operatorConnections=await roleFetch('HyperWatch Operators','/api/settings/collection-identity');
  if(operatorConnections.status!==403)throw new Error(`Operator collection identity access returned ${operatorConnections.status}, expected 403`);

  const collectionIdentity=await(await authedFetch(base+'/api/settings/collection-identity')).json();
  if(collectionIdentity.profile?.id!=='primary')throw new Error('primary collection identity profile missing');
  if(!collectionIdentity.status||typeof collectionIdentity.status.processAccount!=='string')throw new Error('collection identity status missing');

  const identityValidation=await(await authedFetch(base+'/api/settings/collection-identity/validate',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({kind:'gmsa',account:'CONTOSO\\svc-hyperwatch$'})
  })).json();
  if(identityValidation.kind!=='gmsa'||identityValidation.account!=='CONTOSO\\svc-hyperwatch$'||identityValidation.credentialRequired!==false){
    throw new Error('gMSA collection identity validation contract failed');
  }

  const serviceIdentityValidation=await(await authedFetch(base+'/api/settings/collection-identity/validate',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({kind:'service-account',account:'CONTOSO\\svc-hyperwatch'})
  })).json();
  if(serviceIdentityValidation.kind!=='service-account'||serviceIdentityValidation.credentialRequired!==true){
    throw new Error('service-account collection identity validation contract failed');
  }

  const h=await(await authedFetch(base+'/api/health')).json();
  if(!h.ok||h.database?.ok!==true)throw new Error('health/database readiness failed');
  const pkg=JSON.parse(await readFile('package.json','utf8'));
  if(h.version!==pkg.version)throw new Error(`health version ${h.version} does not match package ${pkg.version}`);

  const clusters=await(await authedFetch(base+'/api/clusters')).json();
  if(clusters.length!==3)throw new Error(`expected 3 seeded clusters, got ${clusters.length}`);

  const accessTest=await(await authedFetch(base+'/api/clusters/test',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({endpoint:'hv-access-test.contoso.local'})
  })).json();
  if(accessTest.ok!==true)throw new Error('mock cluster access test unexpectedly reported incomplete telemetry');
  if(accessTest.registeredVms!==accessTest.vms||accessTest.vmInventoryComplete!==true)throw new Error('cluster access test did not expose VM inventory completeness');

  const diagnosticIds=(accessTest.diagnostics?.checks||[]).map(check=>check.id);
  for(const required of ['cluster','hyperv','cim','performance','vmMetadata','quorum','cau']){
    if(!diagnosticIds.includes(required))throw new Error(`cluster access diagnostics missing ${required}`);
  }

  const createdResponse=await authedFetch(base+'/api/clusters',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({name:'HV-LAB-01',endpoint:'hv-lab-01.contoso.local',pollIntervalSeconds:60})
  });
  if(!createdResponse.ok)throw new Error('new cluster create failed');
  const created=await createdResponse.json();
  if(!created.snapshot||created.snapshot.nodes.length===0)throw new Error('new cluster did not poll');
  if(created.snapshot.vmInventory?.complete!==true)throw new Error('mock snapshot VM inventory was not marked complete');
  if(created.snapshot.vmInventory.expectedCount!==created.snapshot.vms.length)throw new Error('mock VM inventory count does not match detailed VMs');

  if(created.collectionProfileId!=='primary')throw new Error('new cluster did not use the primary collection identity profile');

  const resourceName=created.snapshot.vms?.[0]?.name;
  if(!resourceName)throw new Error('mock cluster did not expose a VM for resource maintenance');
  const resourceMaintenanceResponse=await roleFetch('HyperWatch Operators','/api/maintenance',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({scopeType:'resource',clusterId:created.id,resources:[{kind:'vm',name:resourceName}],startsAt:new Date(Date.now()-60000).toISOString(),endsAt:null,reason:'VM maintenance',description:'Resource scope smoke test'})});
  if(resourceMaintenanceResponse.status!==201)throw new Error('Resource maintenance create failed');
  const resourceMaintenance=await resourceMaintenanceResponse.json();
  if(resourceMaintenance.resources?.[0]?.name!==resourceName||resourceMaintenance.status!=='active')throw new Error('Resource maintenance selection failed');
  const badResourceMaintenance=await roleFetch('HyperWatch Operators','/api/maintenance',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({scopeType:'resource',clusterId:created.id,resources:[{kind:'vm',name:'MISSING-VM'}],startsAt:new Date().toISOString(),endsAt:null,reason:'Invalid resource',description:''})});
  if(badResourceMaintenance.status!==400)throw new Error('Unknown maintenance resource was not rejected');

  const uniqueHost=created.snapshot.nodes?.[0]?.name;
  if(!uniqueHost)throw new Error('mock cluster did not expose a host for maintenance move validation');
  const hostMaintenanceResponse=await roleFetch('HyperWatch Operators','/api/maintenance',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      scopeType:'resource',
      clusterId:created.id,
      resources:[{kind:'host',name:uniqueHost}],
      startsAt:new Date(Date.now()-60000).toISOString(),
      endsAt:null,
      reason:'Host maintenance',
      description:'Cross-cluster edit validation'
    })
  });
  if(hostMaintenanceResponse.status!==201)throw new Error('Host maintenance create failed');
  const hostMaintenance=await hostMaintenanceResponse.json();
  const crossClusterMove=await roleFetch('HyperWatch Operators','/api/maintenance/'+hostMaintenance.id,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({clusterId:readerClusters[0].id})
  });
  if(crossClusterMove.status!==400)throw new Error('Existing missing-resource allowance crossed cluster boundaries');
  const hostMaintenanceEnd=await roleFetch('HyperWatch Operators','/api/maintenance/'+hostMaintenance.id+'/end',{method:'POST',headers:{'content-type':'application/json'}});
  if(!hostMaintenanceEnd.ok)throw new Error('Host maintenance cleanup failed');

  const resourceMaintenanceEnd=await roleFetch('HyperWatch Operators','/api/maintenance/'+resourceMaintenance.id+'/end',{method:'POST',headers:{'content-type':'application/json'}});
  if(!resourceMaintenanceEnd.ok)throw new Error('Resource maintenance end failed');

  const readerConnectionUpdate=await roleFetch('HyperWatch Readers',`/api/clusters/${created.id}`,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({name:'SHOULD-NOT-SAVE'})
  });
  if(readerConnectionUpdate.status!==403)throw new Error(`Reader cluster connection update returned ${readerConnectionUpdate.status}, expected 403`);

  const operatorConnectionTest=await roleFetch('HyperWatch Operators',`/api/clusters/${created.id}/test`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  });
  if(operatorConnectionTest.status!==403)throw new Error(`Operator cluster connection test returned ${operatorConnectionTest.status}, expected 403`);

  const connectionUpdate=await authedFetch(base+`/api/clusters/${created.id}`,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      name:'HV-LAB-01 RENAMED',
      endpoint:'hv-lab-01.contoso.local',
      pollIntervalSeconds:90,
      enabled:false,
      collectionProfileId:'primary'
    })
  });
  if(!connectionUpdate.ok)throw new Error('cluster connection update failed');
  const connectionUpdated=await connectionUpdate.json();
  if(connectionUpdated.name!=='HV-LAB-01 RENAMED'||connectionUpdated.pollIntervalSeconds!==90||connectionUpdated.enabled!==false){
    throw new Error('cluster connection update did not persist requested values');
  }

  const inFlightPermissionResponse=await holdCollection(()=>authedFetch(base+`/api/clusters/${created.id}/test`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  }),async()=>{

  const duplicatePermissionTest=await authedFetch(base+`/api/clusters/${created.id}/test`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  });
  if(duplicatePermissionTest.status!==409)throw new Error(`duplicate permission test returned ${duplicatePermissionTest.status}, expected 409`);

  const updateDuringPermissionTest=await authedFetch(base+`/api/clusters/${created.id}`,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      name:'SHOULD-NOT-SAVE-DURING-TEST',
      endpoint:'hv-lab-01.contoso.local',
      pollIntervalSeconds:90,
      enabled:false,
      collectionProfileId:'primary'
    })
  });
  if(updateDuringPermissionTest.status!==409)throw new Error(`connection update during permission test returned ${updateDuringPermissionTest.status}, expected 409`);

  const identityDuringPermissionTest=await authedFetch(base+'/api/settings/collection-identity',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({kind:'gmsa',account:'CONTOSO\\svc-hyperwatch$'})
  });
  if(identityDuringPermissionTest.status!==409)throw new Error(`identity update during permission test returned ${identityDuringPermissionTest.status}, expected 409`);

  });
  if(!inFlightPermissionResponse.ok)throw new Error('initial in-flight permission test failed');

  const permissionTest=await(await authedFetch(base+`/api/clusters/${created.id}/test`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  })).json();
  if(!permissionTest.diagnostics?.checks?.length)throw new Error('cluster permission diagnostics were not returned');
  const afterPermissionTest=await(await authedFetch(base+`/api/clusters/${created.id}`)).json();
  if(!afterPermissionTest.lastDiagnosticsAt||afterPermissionTest.lastDiagnostics?.checks?.length!==permissionTest.diagnostics.checks.length){
    throw new Error('cluster permission diagnostics were not persisted');
  }

  const endpointChange=await authedFetch(base+`/api/clusters/${created.id}`,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      name:'HV-LAB-01 RENAMED',
      endpoint:'hv-lab-01b.contoso.local',
      pollIntervalSeconds:90,
      enabled:false,
      collectionProfileId:'primary'
    })
  });
  if(!endpointChange.ok)throw new Error('cluster endpoint change failed');
  const afterEndpointChange=await endpointChange.json();
  if(afterEndpointChange.lastDiagnostics!==null||afterEndpointChange.lastDiagnosticsAt!==null){
    throw new Error('endpoint change retained stale permission diagnostics');
  }

  const permissionTestAfterEndpoint=await(await authedFetch(base+`/api/clusters/${created.id}/test`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  })).json();
  if(!permissionTestAfterEndpoint.diagnostics?.checks?.length)throw new Error('permission test after endpoint change failed');
  const beforeIdentityChange=await(await authedFetch(base+`/api/clusters/${created.id}`)).json();
  if(!beforeIdentityChange.lastDiagnostics)throw new Error('permission diagnostics were not restored after endpoint retest');

  // Explicit rediscovery must work while scheduled collection is disabled before
  // entering an identity handoff. Once Restart is scheduled, this non-managed smoke
  // process deliberately remains the old runtime and must stay collection-locked.
  const rediscoverBeforeIdentity=await authedFetch(base+`/api/clusters/${created.id}/rediscover`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  });
  if(!rediscoverBeforeIdentity.ok)throw new Error('explicit cluster rediscovery failed while scheduled collection was disabled');
  const rediscoveredBeforeIdentity=await rediscoverBeforeIdentity.json();
  if(!rediscoveredBeforeIdentity.snapshot?.nodes?.length)throw new Error('rediscovery did not return a fresh snapshot');

  const duplicate=await authedFetch(base+'/api/clusters',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({name:'HV-LAB-DUP',endpoint:'HV-LAB-01B.CONTOSO.LOCAL',pollIntervalSeconds:60})
  });
  if(duplicate.status!==409)throw new Error(`case-insensitive duplicate endpoint returned ${duplicate.status}, expected 409`);

  const malformedObject=await authedFetch(base+'/api/clusters',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:'null'
  });
  if(malformedObject.status!==400)throw new Error(`null JSON body returned ${malformedObject.status}, expected 400`);

  const invalidEndpoint=await authedFetch(base+'/api/clusters',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({endpoint:'bad endpoint;whoami'})
  });
  if(invalidEndpoint.status!==400)throw new Error(`invalid endpoint returned ${invalidEndpoint.status}, expected 400`);

  const wrongContentType=await authedFetch(base+`/api/clusters/${created.id}/refresh`,{
    method:'POST',
    headers:{'content-type':'application/x-www-form-urlencoded'}
  });
  if(wrongContentType.status!==415)throw new Error(`non-JSON mutation returned ${wrongContentType.status}, expected 415`);

  const refreshes=await Promise.all([
    authedFetch(base+`/api/clusters/${created.id}/refresh`,{method:'POST',headers:{'content-type':'application/json'}}),
    authedFetch(base+`/api/clusters/${created.id}/refresh`,{method:'POST',headers:{'content-type':'application/json'}})
  ]);
  if(refreshes.some(r=>!r.ok))throw new Error('overlapping refresh failed');

  await holdCollection(()=>authedFetch(base+`/api/clusters/${created.id}/refresh`,{method:'POST',headers:{'content-type':'application/json'}}),async()=>{
  const updateDuringPoll=await authedFetch(base+`/api/clusters/${created.id}`,{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({name:'RACE-NAME',endpoint:'hv-lab-01b.contoso.local',pollIntervalSeconds:90,enabled:true,collectionProfileId:'primary'})
  });
  if(updateDuringPoll.status!==409)throw new Error(`cluster update during active poll returned ${updateDuringPoll.status}, expected 409`);
  });

  const slowBody=JSON.stringify({
    name:'SLOW-RACE-NAME',
    endpoint:'hv-lab-01b.contoso.local',
    pollIntervalSeconds:90,
    enabled:true,
    collectionProfileId:'primary'
  });
  let slowRequest;
  const slowUpdate=new Promise((resolve,reject)=>{
    slowRequest=http.request({
      host:'127.0.0.1',
      port,
      path:`/api/clusters/${created.id}`,
      method:'PUT',
      headers:{
        ...adminHeaders,
        'content-type':'application/json',
        'content-length':Buffer.byteLength(slowBody)
      }
    },res=>{
      res.resume();
      res.on('end',()=>resolve(res.statusCode));
    });
    slowRequest.on('error',reject);
  });
  const split=Math.max(1,Math.floor(slowBody.length/2));
  slowRequest.write(slowBody.slice(0,split));
  const slowRaceRefresh=await holdCollection(()=>authedFetch(base+`/api/clusters/${created.id}/refresh`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  }),async()=>{
  slowRequest.end(slowBody.slice(split));
  const slowUpdateStatus=await slowUpdate;
  if(slowUpdateStatus!==409)throw new Error(`slow-body cluster update racing a poll returned ${slowUpdateStatus}, expected 409`);
  });
  if(!slowRaceRefresh.ok)throw new Error('refresh during slow-body update race failed');

  const thresholdGet=await(await authedFetch(base+'/api/settings/thresholds')).json();
  if(thresholdGet.policy.global.csvCapacityWarningPercent!==80)throw new Error('default thresholds missing');
  const capacitySchema=thresholdGet.schema.find(item=>item.key==='csvCapacityWarningPercent');
  if(capacitySchema?.defaultValue!==80)throw new Error('threshold schema did not expose authoritative defaults');
  if(!thresholdGet.familySchema?.some(item=>item.key==='hostCpu'&&item.defaultEnabled===true))throw new Error('alert-family schema missing');
  if(!thresholdGet.schema.some(item=>item.key==='failureCapacityWarningFailures'&&item.defaultValue===2))throw new Error('failure-capacity threshold schema missing');
  thresholdGet.policy.global.hostCpuWarningPercent=1;
  thresholdGet.policy.global.hostCpuCriticalPercent=99;
  const thresholdPut=await authedFetch(base+'/api/settings/thresholds',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({policy:thresholdGet.policy})
  });
  if(!thresholdPut.ok)throw new Error('threshold settings did not save');

  const refreshed=await(await authedFetch(base+`/api/clusters/${created.id}/refresh`,{method:'POST',headers:{'content-type':'application/json'}})).json();
  if(!refreshed.alerts.some(a=>a.title==='Host CPU high'))throw new Error('saved thresholds were not applied to polling');

  thresholdGet.policy.families.clusters[created.id]={hostCpu:false};
  const familyPut=await authedFetch(base+'/api/settings/thresholds',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({policy:thresholdGet.policy})
  });
  if(!familyPut.ok)throw new Error('alert-family override did not save');
  const familySuppressed=await(await authedFetch(base+`/api/clusters/${created.id}/refresh`,{method:'POST',headers:{'content-type':'application/json'}})).json();
  if(familySuppressed.alerts.some(a=>a.title.startsWith('Host CPU')))throw new Error('disabled host CPU alert family still created alerts');
  delete thresholdGet.policy.families.clusters[created.id];
  const familyRestore=await authedFetch(base+'/api/settings/thresholds',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({policy:thresholdGet.policy})
  });
  if(!familyRestore.ok)throw new Error('alert-family inheritance reset did not save');

  const notificationGet=await(await authedFetch(base+'/api/settings/notifications')).json();
  if(notificationGet.policy?.events?.new!==true||!notificationGet.schema?.categories?.length)throw new Error('notification policy defaults or schema missing');
  notificationGet.policy.minSeverity='critical';
  notificationGet.policy.events.escalated=false;
  notificationGet.policy.events.resolved=false;
  notificationGet.policy.categories.storage=false;
  notificationGet.policy.recipients=['ops@test.local'];
  const notificationPut=await authedFetch(base+'/api/settings/notifications',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({policy:notificationGet.policy})
  });
  if(!notificationPut.ok)throw new Error('notification policy did not save');
  const notificationAfter=await(await authedFetch(base+'/api/settings/notifications')).json();
  if(notificationAfter.policy.minSeverity!=='critical'||notificationAfter.policy.events.escalated!==false||notificationAfter.policy.categories.storage!==false)throw new Error('notification routing policy did not persist');
  if(notificationAfter.policy.recipients?.[0]!=='ops@test.local')throw new Error('notification recipients did not persist');

  const smtpSet=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({port:2525})
  });
  if(!smtpSet.ok)throw new Error('SMTP custom port did not save');
  const smtpPartial=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({senderName:'HyperWatch Ops'})
  });
  if(!smtpPartial.ok)throw new Error('SMTP partial update failed');
  const smtpAfter=await(await authedFetch(base+'/api/settings/smtp')).json();
  if(smtpAfter.port!==2525)throw new Error(`SMTP partial update reset port to ${smtpAfter.port}`);
  if(Object.prototype.hasOwnProperty.call(smtpAfter,'passwordEnc'))throw new Error('SMTP ciphertext was exposed through the API');
  if(!smtpAfter.deliveryStatus||typeof smtpAfter.deliveryStatus.pending!=='number')throw new Error('SMTP delivery status missing');
  if(smtpAfter.auth!=='none')throw new Error('SMTP authentication mode default was not exposed');
  if(smtpAfter.to!=='ops@test.local'||smtpAfter.minSeverity!=='critical'||smtpAfter.sendResolved!==false)throw new Error('SMTP compatibility view did not reflect canonical notification routing');
  const insecureLogin=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',headers:{'content-type':'application/json'},
    body:JSON.stringify({security:'none',auth:'login',username:'svc-hyperwatch',password:'temporary-secret'})
  });
  if(insecureLogin.status!==400)throw new Error('Plaintext password authentication was not rejected');
  const smtpLogin=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({security:'tls',auth:'login',username:'svc-hyperwatch',password:'temporary-secret'})
  });
  if(!smtpLogin.ok)throw new Error('SMTP LOGIN settings did not save');
  const smtpLoginAfter=await(await authedFetch(base+'/api/settings/smtp')).json();
  if(smtpLoginAfter.auth!=='login'||smtpLoginAfter.username!=='svc-hyperwatch'||smtpLoginAfter.passwordConfigured!==true||Object.hasOwn(smtpLoginAfter,'password'))throw new Error('SMTP LOGIN settings were not masked correctly');
  for (const [route,method] of [['','PUT'],['/preview','POST'],['/test','POST'],['/connection-test','POST']]) {
    for (const change of [{host:'replacement.invalid'},{port:2465},{security:'starttls'},{username:'other-account'}]) {
      const response=await authedFetch(base+'/api/settings/smtp'+route,{
        method,headers:{'content-type':'application/json'},body:JSON.stringify(change)
      });
      if(response.status!==400 || !(await response.json()).error.includes('selected relay and LOGIN account')) {
        throw new Error('Changed SMTP credential scope accepted an omitted password: '+method+' '+route);
      }
    }
  }
  const sameLogin=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',headers:{'content-type':'application/json'},body:JSON.stringify({senderName:'Operations'})
  });
  if(!sameLogin.ok || !(await sameLogin.json()).passwordConfigured)throw new Error('Unchanged SMTP scope lost its saved credential');
  const smtpAnonymous=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({security:'none',auth:'none'})
  });
  if(!smtpAnonymous.ok)throw new Error('SMTP authentication could not be disabled');
  const smtpAnonymousAfter=await(await authedFetch(base+'/api/settings/smtp')).json();
  if(smtpAnonymousAfter.auth!=='none'||smtpAnonymousAfter.username!==''||smtpAnonymousAfter.passwordConfigured!==false||Object.hasOwn(smtpAnonymousAfter,'password'))throw new Error('disabling SMTP authentication retained unused credentials');
  const smtpUnknownField=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({operatorNote:'must-not-persist'})
  });
  if(!smtpUnknownField.ok)throw new Error('SMTP settings rejected an otherwise valid partial update');
  const smtpUnknownAfter=await(await authedFetch(base+'/api/settings/smtp')).json();
  if(Object.prototype.hasOwnProperty.call(smtpUnknownAfter,'operatorNote'))throw new Error('SMTP settings persisted an unknown request property');
  const smtpBadPort=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({port:0})
  });
  if(smtpBadPort.status!==400)throw new Error(`invalid SMTP port returned ${smtpBadPort.status}, expected 400`);
  const policyBeforeAtomicFailure=(await(await authedFetch(base+'/api/settings/notifications')).json()).policy;
  const smtpAtomicFailure=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      port:0,
      notificationPolicy:{...policyBeforeAtomicFailure,minSeverity:'warning',recipients:['changed@test.local']}
    })
  });
  if(smtpAtomicFailure.status!==400)throw new Error(`invalid atomic email update returned ${smtpAtomicFailure.status}, expected 400`);
  const policyAfterAtomicFailure=(await(await authedFetch(base+'/api/settings/notifications')).json()).policy;
  if(policyAfterAtomicFailure.minSeverity!==policyBeforeAtomicFailure.minSeverity)throw new Error('failed email save partially changed notification severity');
  if(JSON.stringify(policyAfterAtomicFailure.recipients)!==JSON.stringify(policyBeforeAtomicFailure.recipients))throw new Error('failed email save partially changed notification recipients');
  const smtpBadAuth=await authedFetch(base+'/api/settings/smtp',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({auth:'oauth-magic'})
  });
  if(smtpBadAuth.status!==400)throw new Error(`invalid SMTP auth mode returned ${smtpBadAuth.status}, expected 400`);

  const smtpConnectionFailure=await authedFetch(base+'/api/settings/smtp/connection-test',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      enabled:false,
      host:'127.0.0.1',
      port:closedPort,
      security:'none',
      auth:'none',
      timeoutMs:1000
    })
  });
  if(smtpConnectionFailure.status!==502)throw new Error(`SMTP connection dependency failure returned ${smtpConnectionFailure.status}, expected 502`);
  const smtpConnectionFailureBody=await smtpConnectionFailure.json();
  if(smtpConnectionFailureBody.error!=='SMTP connection test failed. The HyperWatch log on the server has the cause.')throw new Error('SMTP connection failure exposed dependency detail');

  const smtpFailure=await authedFetch(base+'/api/settings/smtp/test',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      enabled:false,
      host:'127.0.0.1',
      port:closedPort,
      security:'none',
      from:'hyperwatch@test.local',
      to:'ops@test.local',
      timeoutMs:1000
    })
  });
  if(smtpFailure.status!==502)throw new Error(`SMTP dependency failure returned ${smtpFailure.status}, expected 502`);
  const smtpFailureBody=await smtpFailure.json();
  if(smtpFailureBody.error!=='SMTP test failed. The HyperWatch log on the server has the cause.')throw new Error('SMTP delivery test exposed dependency detail');

  if(!logs.includes('ECONNREFUSED'))throw new Error('SMTP tests did not reach the approved relay');

  const oversized=await authedFetch(base+'/api/settings/thresholds',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({padding:'x'.repeat(1_050_000)})
  });
  if(oversized.status!==413)throw new Error(`oversized API request returned ${oversized.status}, expected 413`);

  const preview=await(await authedFetch(base+'/api/settings/smtp/preview',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({senderName:'HyperWatch',subjectPrefix:'[HW]',dashboardUrl:base,includeDashboardLink:true})
  })).json();
  if(!preview.html?.includes('Current context')||!preview.subject?.includes('[CRITICAL]'))throw new Error('email preview did not render');

  const raceCreate=await(await authedFetch(base+'/api/clusters',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({name:'HV-RACE',endpoint:'hv-race.contoso.local',pollIntervalSeconds:60})
  })).json();
  const raceMaintenanceResponse=await roleFetch('HyperWatch Operators','/api/maintenance',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({
      scopeType:'cluster',
      clusterId:raceCreate.id,
      startsAt:new Date(Date.now()-60000).toISOString(),
      endsAt:null,
      reason:'Race cluster maintenance',
      description:'Deletion evidence'
    })
  });
  if(raceMaintenanceResponse.status!==201)throw new Error('Race cluster maintenance create failed');
  const raceMaintenance=await raceMaintenanceResponse.json();
  const raceRefreshResponse=await holdCollection(()=>authedFetch(base+`/api/clusters/${raceCreate.id}/refresh`,{method:'POST',headers:{'content-type':'application/json'}}),async()=>{
  const blockedRaceDelete=await authedFetch(base+`/api/clusters/${raceCreate.id}`,{method:'DELETE'});
  if(blockedRaceDelete.status!==409)throw new Error(`cluster delete during active refresh returned ${blockedRaceDelete.status}, expected 409`);
  });
  if(!raceRefreshResponse.ok)throw new Error(`race refresh failed before delete retry: HTTP ${raceRefreshResponse.status}`);
  const raceDelete=await authedFetch(base+`/api/clusters/${raceCreate.id}`,{method:'DELETE'});
  if(raceDelete.status!==204)throw new Error(`cluster delete after refresh returned ${raceDelete.status}, expected 204`);
  const deletedLookup=await authedFetch(base+`/api/clusters/${raceCreate.id}`);
  if(deletedLookup.status!==404)throw new Error('deleted cluster reappeared after completed poll');
  const postRaceAlerts=await(await authedFetch(base+'/api/alerts')).json();
  if(postRaceAlerts.some(a=>a.clusterId===raceCreate.id))throw new Error('deleted cluster left active alerts after in-flight poll');

  const maintenanceAfterDelete=await(await authedFetch(base+'/api/maintenance')).json();
  const retainedRaceMaintenance=maintenanceAfterDelete.windows?.find(window=>window.id===raceMaintenance.id);
  if(!retainedRaceMaintenance||retainedRaceMaintenance.status!=='ended')throw new Error('cluster deletion removed or failed to end maintenance history');
  if(retainedRaceMaintenance.endedBy!=='CONTOSO\\smoke-admin'||retainedRaceMaintenance.clusterName!=='HV-RACE')throw new Error('cluster deletion did not preserve maintenance ownership or cluster identity');


  const staticPost=await authedFetch(base+'/',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:'{}'
  });
  if(staticPost.status!==405)throw new Error(`POST to static route returned ${staticPost.status}, expected 405`);

  const headAsset=await authedFetch(base+'/app.js',{method:'HEAD'});
  if(headAsset.status!==200)throw new Error('HEAD request for app.js failed');
  if(headAsset.headers.get('cache-control')!=='private, no-store')throw new Error('protected static JS is not private/no-store');
  if((await headAsset.text())!=='')throw new Error('HEAD request unexpectedly returned a response body');

  const traversal=await rawStatus('/%2e%2e/%2e%2e/package.json');
  if(traversal===200)throw new Error('static path traversal exposed package.json');

  const html=await(await authedFetch(base+'/')).text();
  if(!html.includes('HyperWatch'))throw new Error('UI did not serve');

  // This mock-only smoke does not install a privileged Windows Host Helper.
  // Prove real role-group status if available; otherwise require fail-closed
  // dependency handling. Never fake group ownership.
  const accessStatusResponse=await authedFetch(base+'/api/settings/access');
  const accessStatusBody=await accessStatusResponse.json();
  if(accessStatusResponse.status===200){
    const groups=accessStatusBody.groups;
    if(!Array.isArray(groups)||groups.length!==3||
       !['Admin','Operator','Reader'].every(role=>groups.some(group=>
         group.role===role&&typeof group.sid==='string'&&Array.isArray(group.members))))
      throw new Error('local Windows access role status had an invalid shape');
    if(accessStatusBody.authentication?.mode!=='windows-proxy')
      throw new Error('access role status omitted Windows authentication mode');
  }else if(accessStatusResponse.status===502){
    if(!String(accessStatusBody.error||'').startsWith('Access status failed:'))
      throw new Error('missing Host Helper did not produce an explicit dependency error');
  }else{
    throw new Error('Access status returned '+accessStatusResponse.status+', expected 200 or 502');
  }

  // HyperWatch 1.3 always rejects the removed AD-role-mapping API.
  const legacyAccessSave=await authedFetch(base+'/api/settings/access',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({roleGroups:{Admin:['HyperWatch Admins']}})
  });
  if(legacyAccessSave.status!==410)
    throw new Error('Legacy access mapping save returned '+legacyAccessSave.status+', expected 410');
  const rejectedAccess=await legacyAccessSave.json();
  if(!String(rejectedAccess.error||'').includes('Legacy AD role mappings are not supported'))
    throw new Error('Legacy access rejection lacked the supported-model guidance');

  const accessReader=await roleFetch('HyperWatch Readers','/api/settings/access');
  if(accessReader.status!==403)throw new Error('Reader accessed Admin-only local-role status');
  const accessOperator=await roleFetch('HyperWatch Operators','/api/settings/access/members',{
    method:'POST',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({role:'Admin',principal:'CONTOSO\\untrusted'})
  });
  if(accessOperator.status!==403)throw new Error('Operator accessed Admin-only local-role mutation');

  const readerSystem=await roleFetch('HyperWatch Readers','/api/system');
  if(readerSystem.status!==200)throw new Error(`Reader system status returned ${readerSystem.status}, expected 200`);
  const systemStatus=await readerSystem.json();
  if(systemStatus.version!==packageVersion)throw new Error(`System Administration reported version ${systemStatus.version}, expected ${packageVersion}`);
  if(systemStatus.schema?.current!==9||systemStatus.schema?.migrationRequired!==false)throw new Error('System Administration did not report ready schema 9');
  if(systemStatus.database?.ok!==true)throw new Error('System Administration did not report healthy database');
  if(systemStatus.runtime?.collector?.maxConcurrent==null)throw new Error('System Administration omitted collector concurrency');
  if(!systemStatus.authentication?.mode)throw new Error('System Administration omitted authentication state');
  if(!systemStatus.collectionIdentity?.state)throw new Error('System Administration omitted collection identity state');

  const readerSelfTest=await roleFetch('HyperWatch Readers','/api/system/self-test',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});
  if(readerSelfTest.status!==403)throw new Error(`Reader system self-test returned ${readerSelfTest.status}, expected 403`);
  const readerBackup=await roleFetch('HyperWatch Readers','/api/system/backup',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});
  if(readerBackup.status!==403)throw new Error(`Reader backup returned ${readerBackup.status}, expected 403`);
  const readerExport=await roleFetch('HyperWatch Readers','/api/system/export');
  if(readerExport.status!==403)throw new Error(`Reader configuration export returned ${readerExport.status}, expected 403`);

  const selfTestResponse=await authedFetch(base+'/api/system/self-test',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});
  if(selfTestResponse.status!==200)throw new Error(`Admin system self-test returned ${selfTestResponse.status}, expected 200`);
  const selfTest=await selfTestResponse.json();
  if(selfTest.ok!==true||!selfTest.checks?.every(check=>check.ok===true))throw new Error('System self-test did not prove all test-mode dependencies healthy');

  const configurationExport=await(await authedFetch(base+'/api/system/export')).json();
  const configurationExportText=JSON.stringify(configurationExport);
  if(configurationExport.applicationVersion!==packageVersion)throw new Error(`Configuration export application version ${configurationExport.applicationVersion} did not match package version ${packageVersion}`);
  if(configurationExportText.includes('passwordEnc')||configurationExportText.includes('temporary-secret'))throw new Error('Configuration export exposed protected SMTP secret material');
  if(!configurationExport.intentionallyExcluded?.some(item=>item.includes('SQLite')))throw new Error('Configuration export did not state that it is not a complete database backup');

  const backupResponse=await authedFetch(base+'/api/system/backup',{method:'POST',headers:{'content-type':'application/json'},body:'{}'});
  if(backupResponse.status!==201)throw new Error(`Admin backup returned ${backupResponse.status}, expected 201`);
  const backupResult=await backupResponse.json();
  if(backupResult.schemaVersion!==9||backupResult.validation!=='passed')throw new Error('Admin backup did not return validated schema-9 evidence');
  if(backupResult.completeForRestore!==false||!backupResult.requiredExternalMaterial?.length)throw new Error('Smoke backup without host config was incorrectly presented as a complete recovery set');

  const audit=await(await authedFetch(base+'/api/audit?limit=500')).json();
  if(!audit.events?.some(event=>event.eventType==='authorization.denied'&&event.outcome==='denied'&&event.actor==='CONTOSO\\role-test'))throw new Error('authorization denial was not audited');
  if(!audit.events?.some(event=>event.action==='access.legacy-rejected'&&event.outcome==='failed'&&event.actor==='CONTOSO\\smoke-admin'))throw new Error('rejected legacy access update was not audited');
  for(const action of ['maintenance.create','maintenance.update','maintenance.end']){
    if(!audit.events?.some(event=>event.action===action&&event.outcome==='success'&&event.actor==='CONTOSO\\role-test'))throw new Error('maintenance audit event missing for '+action);
  }
  for(const action of ['alert.acknowledge','alert.note']){
    if(!audit.events?.some(event=>event.action===action&&event.outcome==='success'&&event.actor==='CONTOSO\\role-test'))throw new Error('0.6 alert workflow audit event missing for '+action);
  }
  for(const action of ['system.self-test','system.backup']){
    if(!audit.events?.some(event=>event.action===action&&event.outcome==='success'&&event.actor==='CONTOSO\\smoke-admin'))throw new Error('0.7 system lifecycle audit event missing for '+action);
  }
  for(const action of ['remote-access.settings.update','remote-access.target.update']){
    if(!audit.events?.some(event=>event.action===action&&event.outcome==='success'&&event.actor==='CONTOSO\\smoke-admin'))throw new Error('remote access Admin audit event missing for '+action);
  }
  if(!audit.events?.some(event=>event.action==='remote-access.start'&&event.outcome==='success'&&event.actor==='CONTOSO\\role-test'))throw new Error('successful remote access launch was not audited');
  if(!audit.events?.some(event=>event.action==='remote-access.start'&&event.outcome==='failed'&&event.actor==='CONTOSO\\role-test'))throw new Error('failed remote access launch was not audited');
  if(!audit.events?.some(event=>event.action==='remote-access.end'&&event.outcome==='success'&&event.actor==='CONTOSO\\role-test'))throw new Error('remote access end was not audited');
  const maintenanceCreateAudit=audit.events?.find(event=>event.action==='maintenance.create'&&event.details?.maintenanceId===operatorMaintenance.id);
  if(!maintenanceCreateAudit||maintenanceCreateAudit.details?.scopeType!=='global'||maintenanceCreateAudit.details?.reason!=='Smoke maintenance')throw new Error('maintenance create audit details were incomplete');
  const maintenanceEndAudit=audit.events?.find(event=>event.action==='maintenance.end'&&event.details?.maintenanceId===operatorMaintenance.id);
  if(!maintenanceEndAudit||maintenanceEndAudit.details?.status!=='ended')throw new Error('maintenance end audit details were incomplete');

  const identityApply=await authedFetch(base+'/api/settings/collection-identity',{
    method:'PUT',
    headers:{'content-type':'application/json'},
    body:JSON.stringify({kind:'gmsa',account:'CONTOSO\\svc-hyperwatch$'})
  });
  if(!identityApply.ok)throw new Error('test-mode collection identity apply failed');
  const identityApplied=await identityApply.json();
  if(identityApplied.restartRequired!==true)throw new Error('identity change did not require runtime restart');
  if(Object.prototype.hasOwnProperty.call(identityApplied,'password'))throw new Error('identity apply response exposed a password field');

  const afterIdentityChange=await(await authedFetch(base+`/api/clusters/${created.id}`)).json();
  if(afterIdentityChange.lastDiagnostics!==null||afterIdentityChange.lastDiagnosticsAt!==null){
    throw new Error('identity change retained stale cluster permission diagnostics');
  }

  const identityRestart=await authedFetch(base+'/api/settings/collection-identity/restart',{
    method:'POST',
    headers:{'content-type':'application/json'}
  });
  if(!identityRestart.ok)throw new Error('test-mode collection identity restart failed');

  const rediscoverDuringPendingRestart=await authedFetch(base+`/api/clusters/${created.id}/rediscover`,{
    method:'POST',
    headers:{'content-type':'application/json'}
  });
  if(rediscoverDuringPendingRestart.status!==409){
    throw new Error(`old runtime rediscovery after scheduled identity restart returned ${rediscoverDuringPendingRestart.status}, expected 409`);
  }

  console.log('Smoke test passed: AD-proxy authentication boundary, Reader/Operator/Admin authorization, 0.7 system lifecycle/admin backup/export/self-test, 0.6 history/timeline/alert workflow, secure remote-access policy/launch/session audit, collection identity and cluster connection management, maintenance lifecycle and audit, permission diagnostics, audit trail, readiness, API validation, inventory truth, threshold policy, SMTP state/errors, request limits, polling/update and deletion races, static HTTP/cache behavior, email preview, path safety, and UI serving.');
}catch(error){
  throw new Error('Smoke fixture failed. Server diagnostics:\n'+logs,{cause:error});
}finally{
  child.kill('SIGTERM');
  await sleep(200);
  await gateway.close();
  await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
}
