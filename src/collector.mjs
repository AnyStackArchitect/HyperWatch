// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {execFile,spawn} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {promisify} from 'node:util';
import {asciiJson} from './ascii-json.mjs';
import {mockClusterIdentity, mockSnapshot, waitForMockCollection} from './mock.mjs';

function collectorMode(){
  const mode=process.env.HYPERWATCH_COLLECTOR_MODE || (process.platform === 'win32' ? 'powershell' : 'mock');
  if(mode === 'mock' && process.env.NODE_ENV === 'production'){
    throw new Error('Mock collector mode is unavailable in production.');
  }
  return mode;
}
import {capacityModel, placementModel, evaluate, evaluateStandalone} from './health.mjs';
import {enrichTrendsAsync} from './trends-async.mjs';
import {resolveThresholds} from './thresholds.mjs';

const exec = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const collectorScript = path.resolve(__dirname, '../collector/Get-HyperWatchSnapshot.ps1');
const diagnosticScript = path.resolve(__dirname, '../collector/Test-HyperWatchClusterAccess.ps1');
const standaloneCollectorScript = path.resolve(__dirname, '../collector/Get-HyperWatchStandaloneSnapshot.ps1');
const standaloneDiagnosticScript = path.resolve(__dirname, '../collector/Test-HyperWatchStandaloneAccess.ps1');
const collectorTimeoutMs = Math.max(30000, Math.min(600000, Number(process.env.HYPERWATCH_COLLECTOR_TIMEOUT_MS) || 90000));
export const execPowerShellWithInput=(script,args=[],credential=null,{maxBuffer=20*1024*1024,timeout=collectorTimeoutMs,spawnProcess=spawn}={})=>new Promise((resolve,reject)=>{
  const ps=process.env.HYPERWATCH_POWERSHELL || 'powershell.exe';
  const fullArgs=['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script,...args];
  if(credential)fullArgs.push('-CredentialFromStdin');
  const child=spawnProcess(ps,fullArgs,{windowsHide:true,stdio:['pipe','pipe','pipe']});
  let stdout=[],stderr=[],outBytes=0,errBytes=0,settled=false;
  const finish=(error,value)=>{
    if(settled)return;settled=true;clearTimeout(timer);
    if(error)reject(error);else resolve(value);
  };
  child.stdout.on('data',chunk=>{outBytes+=chunk.length;if(outBytes>maxBuffer){try{child.kill();}catch{};return finish(new Error('HyperWatch standalone collector output exceeded the allowed size.'));}stdout.push(chunk);});
  child.stderr.on('data',chunk=>{errBytes+=chunk.length;if(errBytes<=1024*1024)stderr.push(chunk);});
  child.once('error',error=>finish(error));
  child.once('close',code=>{
    if(settled)return;
    const out=Buffer.concat(stdout).toString('utf8');
    const err=Buffer.concat(stderr).toString('utf8').replace(/[\r\n\0]+/g,' ').trim().slice(0,4000);
    if(code!==0)return finish(new Error(err||`PowerShell collector exited with code ${code}`));
    finish(null,{stdout:out,stderr:err});
  });
  const timer=setTimeout(()=>{try{child.kill();}catch{};finish(new Error('HyperWatch standalone collector timed out.'));},timeout);
  timer.unref?.();
  const inputFailure=()=>{
    try{child.kill();}catch{}
    // Stream errors may contain input data from a dependency. Never echo it.
    finish(new Error('HyperWatch standalone collector input stream failed.'));
  };
  child.stdin.on('error',inputFailure);
  try{
  if(credential){
    const payload=asciiJson({username:String(credential.username||''),password:String(credential.password||'')});
    child.stdin.end(payload);
  }else child.stdin.end();
  }catch{inputFailure();}
});


export function normalizeVmInventoryMetadata(metadata, detailedCount, actualIds = null) {
  const count=value=>['number','string'].includes(typeof value) && String(value).trim() !== '' && Number.isInteger(Number(value)) && Number(value)>=0 ? Number(value) : null;
  const detailedCountValid=count(detailedCount) != null;
  const collectedCount = count(detailedCount) ?? 0;
  if (!metadata || typeof metadata !== 'object' || Array.isArray(metadata)) {
    return {complete:false, expectedCount:null, collectedCount};
  }

  const expectedRaw = metadata.expectedCount;
  const expectedCount = count(expectedRaw);
  const reportedCollectedRaw = metadata.collectedCount;
  const reportedCollectedCount = count(reportedCollectedRaw);
  const reportedCountAbsent = reportedCollectedRaw == null || reportedCollectedRaw === '';

  const countsAgree = detailedCountValid && expectedCount != null &&
    expectedCount === collectedCount &&
    (reportedCountAbsent || reportedCollectedCount === collectedCount);

  if(actualIds!==null){
    const ids=Array.isArray(actualIds)?actualIds.map(id=>String(id||'').toLowerCase()):[];
    const expected=Array.isArray(metadata.expectedIds)?metadata.expectedIds.map(id=>String(id||'').toLowerCase()):[];
    const observed=Array.isArray(metadata.observedIds)?metadata.observedIds.map(id=>String(id||'').toLowerCase()):[];
    const expectedSet=new Set(expected),actualSet=new Set(ids);
    const identityVerified=countsAgree&&metadata.identityVerified===true&&expected.length===expectedCount&&expectedSet.size===expected.length&&
      expected.every(Boolean)&&ids.length===collectedCount&&actualSet.size===ids.length&&ids.every(id=>id&&expectedSet.has(id))&&
      observed.length===ids.length&&new Set(observed).size===observed.length&&observed.every(id=>actualSet.has(id));
    return{complete:metadata.complete===true&&countsAgree&&identityVerified,expectedCount,collectedCount,identityVerified,expectedIds:expected,observedIds:ids};
  }
  return {
    complete: metadata.complete === true && countsAgree,
    expectedCount,
    collectedCount
  };
}


export function normalizeSignalResourceKinds(signals, {clusterName = '', nodes = [], csvs = [], vms = []} = {}) {
  const validKinds = new Set(['cluster','host','csv','vm']);
  const inventoryKinds = new Map();
  const addInventory = (kind, rows) => {
    for (const row of Array.isArray(rows) ? rows : []) {
      const name = String(row?.name || '').trim().toLowerCase();
      if (!name) continue;
      if (!inventoryKinds.has(name)) inventoryKinds.set(name, new Set());
      inventoryKinds.get(name).add(kind);
    }
  };
  addInventory('host', nodes);
  addInventory('csv', csvs);
  addInventory('vm', vms);

  const clusterKey = String(clusterName || '').trim().toLowerCase();
  return (Array.isArray(signals) ? signals : []).map(signal => {
    if (!signal || typeof signal !== 'object' || Array.isArray(signal)) return signal;

    const explicitKind = String(signal.resourceKind || '').trim().toLowerCase();
    if (validKinds.has(explicitKind)) return {...signal, resourceKind:explicitKind};

    if (String(signal.category || '').trim().toLowerCase() !== 'collection') {
      return {...signal, resourceKind:'cluster'};
    }

    const resourceKey = String(signal.resource || '').trim().toLowerCase();
    if (!resourceKey || resourceKey === clusterKey) return {...signal, resourceKind:'cluster'};

    const matches = inventoryKinds.get(resourceKey);
    if (!matches || matches.size !== 1) return {...signal, resourceKind:'cluster'};
    return {...signal, resourceKind:[...matches][0]};
  });
}

export async function collectCluster(cluster, thresholdPolicy, {includeHistory=true}={}) {
  const mode = collectorMode();
  if (mode === 'mock') {
    await waitForMockCollection(cluster);
    const delayMs = Math.max(0, Math.min(5000, Number(process.env.HYPERWATCH_MOCK_DELAY_MS) || 0));
    if (delayMs) await new Promise(resolve => setTimeout(resolve, delayMs));
    const snapshot=mockSnapshot(cluster,thresholdPolicy);
    snapshot.collection={configurationRevision:cluster.configurationRevision,endpoint:cluster.endpoint,mode};
    return snapshot;
  }
  if (mode !== 'powershell') throw new Error(`Unsupported collector mode: ${mode}`);
  const raw=await collectClusterTelemetry(cluster,thresholdPolicy);
  return await buildClusterSnapshot(cluster,thresholdPolicy,raw,{includeHistory});
}

export async function collectClusterTelemetry(cluster, thresholdPolicy) {
  const ps = process.env.HYPERWATCH_POWERSHELL || 'powershell.exe';
  const clusterThresholds = resolveThresholds(thresholdPolicy, cluster.id, 'cluster', cluster.name);
  const cauHistoryDays = Math.max(60, Math.min(4000, Math.ceil(Number(clusterThresholds.cauPatchAgeCriticalDays) || 45) + 1));
  const {stdout} = await exec(ps, [
    '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-File', collectorScript, '-Cluster', cluster.endpoint, '-CauHistoryDays', String(cauHistoryDays)
  ], {
    maxBuffer: 20 * 1024 * 1024,
    timeout: collectorTimeoutMs,
    windowsHide: true
  });

  const output = stdout.trim().replace(/^\uFEFF/, '');
  if (!output) throw new Error('HyperWatch collector returned no JSON output');
  let raw;
  try {
    raw = JSON.parse(output);
  } catch (error) {
    throw new Error(`HyperWatch collector returned invalid JSON: ${error.message}`);
  }
  return raw;
}

export async function buildClusterSnapshot(cluster, thresholdPolicy, raw, {includeHistory=true}={}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('HyperWatch collector returned an invalid snapshot object');
  }

  raw.nodes = Array.isArray(raw.nodes) ? raw.nodes : [];
  raw.csvs = Array.isArray(raw.csvs) ? raw.csvs : [];
  raw.vms = Array.isArray(raw.vms) ? raw.vms : [];
  raw.signals = Array.isArray(raw.signals) ? raw.signals : [];
  const vmInventory = normalizeVmInventoryMetadata(raw.vmInventory, raw.vms.length, raw.vms.map(vm=>vm.id));
  if (vmInventory.complete === false && !(raw.signals || []).some(signal => signal?.title === 'Clustered VM inventory incomplete')) {
    const expectation = vmInventory.expectedCount == null
      ? 'registered clustered VM count is unknown'
      : `expected ${vmInventory.expectedCount}, collected ${vmInventory.collectedCount}`;
    raw.signals.push({
      severity:'warning',
      category:'collection',
      resource:cluster.name,
      title:'Clustered VM inventory incomplete',
      message:`HyperWatch cannot prove clustered VM inventory completeness (${expectation}). Failure-capacity modeling is withheld.`
    });
  }

  const trendStatus = includeHistory ? await enrichTrendsAsync(cluster.id, raw.csvs, raw.vms) : null;
  if (trendStatus?.historyReadFailures) {
    raw.signals.push({
      severity:'warning',
      category:'collection',
      historyOnly:true,
      resource:cluster.name,
      title:'Historical trend data unavailable',
      message:'One or more historical snapshot reads failed. Current telemetry remains available, but growth and VM-move history may be incomplete until valid history accumulates.'
    });
  }
  raw.signals = normalizeSignalResourceKinds(raw.signals, {
    clusterName:cluster.name,
    nodes:raw.nodes,
    csvs:raw.csvs,
    vms:raw.vms
  });
  const capacity = capacityModel(raw.nodes, raw.vms, {
    vmInventoryComplete: vmInventory.complete,
    vmInventoryExpectedCount: vmInventory.expectedCount
  });
  const placement = placementModel(raw.nodes, raw.vms, {vmInventoryComplete:vmInventory.complete});
  const evaluated = evaluate({
    clusterId: cluster.id,
    clusterName: cluster.name,
    nodes: raw.nodes,
    csvs: raw.csvs,
    vms: raw.vms,
    capacity,
    signals: raw.signals,
    cau: raw.cau || null,
    quorum: raw.quorum || null,
    vmInventory,
    thresholdPolicy
  });

  return {
    clusterId: cluster.id,
    clusterName: cluster.name,
    targetType:'cluster',
    clusterIdentity:String(raw.clusterIdentity || '').trim().toLowerCase(),
    clusterCanonicalName:String(raw.clusterCanonicalName || '').trim(),
    collectedAt: new Date().toISOString(),
    collection:{configurationRevision:cluster.configurationRevision,endpoint:cluster.endpoint,mode:'powershell'},
    nodes: raw.nodes,
    csvs: raw.csvs,
    vms: raw.vms,
    vmInventory,
    nodeInventory:raw.nodeInventory,csvInventory:raw.csvInventory,clusterStateEvidence:raw.clusterStateEvidence,trendStatus,
    quorum: raw.quorum || null,
    cau: raw.cau || null,
    capacity,
    placement,
    health: evaluated.health,
    alerts: evaluated.alerts
  };
}


export async function diagnoseClusterAccess(endpoint) {
  const mode = collectorMode();
  if (mode === 'mock') {
    const now = new Date().toISOString();
    return {
      ok:true,
      cluster:endpoint,
      clusterIdentity:mockClusterIdentity(endpoint),
      clusterCanonicalName:String(process.env.HYPERWATCH_MOCK_CLUSTER_NAME || 'mock-cluster'),
      identity:String(process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_ACCOUNT || process.env.USERNAME || process.env.USER || 'hyperwatch-test'),
      checkedAt:now,
      checks:[
        ['cluster','Failover Cluster state'],
        ['nodeIdentity','Cluster node AD identities'],
        ['clusterIdentityContinuity','Failover Cluster identity continuity'],
        ['hyperv','Hyper-V inventory'],
        ['cim','CIM host telemetry'],
        ['remoteHostState','Remote host build / reboot state'],
        ['performance','Performance counters'],
        ['vmMetadata','VM / checkpoint / VHD metadata'],
        ['quorum','Cluster quorum'],
        ['cau','Cluster-Aware Updating']
      ].map(([id,label])=>({id,label,status:'ok',detail:'Mock diagnostic passed.'}))
    };
  }
  if (mode !== 'powershell') throw new Error(`Unsupported collector mode: ${mode}`);

  const ps = process.env.HYPERWATCH_POWERSHELL || 'powershell.exe';
  const {stdout} = await exec(ps, [
    '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
    '-File',diagnosticScript,'-Cluster',endpoint
  ], {
    maxBuffer: 1024 * 1024,
    timeout: Math.min(collectorTimeoutMs, 120000),
    windowsHide:true
  });
  const output = stdout.trim().replace(/^\uFEFF/,'');
  if (!output) throw new Error('HyperWatch cluster diagnostic returned no JSON output');
  let result;
  try {
    result = JSON.parse(output);
  } catch (error) {
    throw new Error(`HyperWatch cluster diagnostic returned invalid JSON: ${error.message}`);
  }
  if (!result || typeof result !== 'object' || Array.isArray(result) || !Array.isArray(result.checks)) {
    throw new Error('HyperWatch cluster diagnostic returned an invalid result object');
  }
  return result;
}

export function buildClusterTestResult({endpoint, snapshot = null, diagnostics, collectionError = null}) {
  const collectionErrorMessage = collectionError
    ? String(collectionError?.message || collectionError).replace(/[\r\n]+/g, ' ').trim().slice(0, 2000)
    : null;
  const hasSnapshot = Boolean(snapshot && typeof snapshot === 'object' && !Array.isArray(snapshot));
  const collectionAlerts = hasSnapshot
    ? (snapshot.alerts || [])
        .filter(alert => alert.category === 'collection')
        .map(alert => ({severity:alert.severity,title:alert.title,resource:alert.resource}))
    : [{
        severity:'critical',
        title:'Cluster discovery unavailable',
        resource:endpoint,
        message:collectionErrorMessage || 'HyperWatch could not collect a cluster snapshot.'
      }];
  const expectedVms = hasSnapshot
    ? (Number.isInteger(Number(snapshot.vmInventory?.expectedCount))
        ? Number(snapshot.vmInventory.expectedCount)
        : snapshot.vms.length)
    : null;
  const diagnosticClusterIdentity=String(diagnostics?.clusterIdentity || '').trim().toLowerCase();
  const snapshotClusterIdentity=String(snapshot?.clusterIdentity || '').trim().toLowerCase();
  const clusterIdentityConsistent=Boolean(
    diagnosticClusterIdentity &&
    snapshotClusterIdentity &&
    diagnosticClusterIdentity===snapshotClusterIdentity
  );
  return {
    ok:hasSnapshot && !collectionErrorMessage && collectionAlerts.length === 0 && diagnostics?.ok === true && clusterIdentityConsistent,
    nodes:hasSnapshot ? snapshot.nodes.length : null,
    csvs:hasSnapshot ? snapshot.csvs.length : null,
    vms:hasSnapshot ? snapshot.vms.length : null,
    registeredVms:expectedVms,
    vmInventoryComplete:hasSnapshot ? snapshot.vmInventory?.complete !== false : false,
    clusterIdentity:clusterIdentityConsistent ? diagnosticClusterIdentity : '',
    diagnosticClusterIdentity,
    snapshotClusterIdentity,
    clusterIdentityConsistent,
    clusterCanonicalName:String(diagnostics?.clusterCanonicalName || snapshot?.clusterCanonicalName || '').trim(),
    hostStableIdentities:hasSnapshot ? snapshot.nodes.map(node=>String(node?.stableIdentity || '').trim()).filter(Boolean) : [],
    collectionError:collectionErrorMessage,
    collectionAlerts,
    diagnostics
  };
}

export async function testCluster(endpoint) {
  const probe = {
    id:'probe',
    name:endpoint,
    endpoint,
    pollIntervalSeconds:60,
    enabled:true,
    collectionProfileId:'primary',
    createdAt:new Date().toISOString()
  };
  const [diagnostics, collection] = await Promise.all([
    diagnoseClusterAccess(endpoint),
    collectCluster(probe,undefined,{includeHistory:false}).then(
      snapshot => ({snapshot, collectionError:null}),
      collectionError => ({snapshot:null, collectionError})
    )
  ]);
  return buildClusterTestResult({
    endpoint,
    snapshot:collection.snapshot,
    diagnostics,
    collectionError:collection.collectionError
  });
}


// The host sends these numbers itself, so their type is not certain. One that
// cannot be right becomes unknown, like a value that could not be collected.
const amount=value=>Number.isFinite(value)&&value>=0;
const count=value=>Number.isSafeInteger(value)&&value>=0;
function dropInvalid(row,valid,fields){
  const invalid=fields.filter(field=>row?.[field]!=null&&!valid(row[field]));
  for(const field of invalid)row[field]=null;
  return invalid.length>0;
}
function dropInvalidStandaloneNumbers({nodes,vms,storage,signals}){
  for(const node of nodes){
    dropInvalid(node,amount,['cpuPercent','memoryTotalBytes','memoryFreeBytes','uptimeSeconds']);
    dropInvalid(node,count,['logicalProcessorCount','vmCount']);
    if(dropInvalid(node,amount,['networkBytesPerSec']))signals.push({severity:'warning',category:'collection',resourceKind:'host',
      resource:node.name,title:'Host network telemetry unavailable',message:'The host returned an invalid network value.'});
  }
  for(const vm of vms){
    dropInvalid(vm,amount,['cpuPercent','memoryAssignedBytes','memoryStartupBytes','memoryDemandBytes','uptimeSeconds']);
    // The health score needs these two. The age can be below zero after a change of the clock.
    const checkpoints=dropInvalid(vm,count,['checkpointCount']),age=dropInvalid(vm,Number.isFinite,['oldestCheckpointAgeDays']);
    if(checkpoints||age)vm.checkpointStatusKnown=false;
    if(dropInvalid(vm,amount,['vhdBytes']))vm.storageStatusKnown=false;
  }
  for(const disk of storage){
    if(dropInvalid(disk,amount,['fileSizeBytes','sizeBytes']))for(const vm of vms)if(vm?.id===disk.vmId)vm.storageStatusKnown=false;
  }
}

export function normalizeStandaloneRaw(raw, target, thresholdPolicy, mode) {
  raw.nodes=Array.isArray(raw.nodes)?raw.nodes:[];
  if(raw.nodes.length!==1){
    throw new Error(`Standalone collector must return exactly one host node; received ${raw.nodes.length}.`);
  }
  raw.vms=Array.isArray(raw.vms)?raw.vms:[];
  raw.storage=Array.isArray(raw.storage)?raw.storage:[];
  raw.signals=normalizeSignalResourceKinds(Array.isArray(raw.signals)?raw.signals:[],{
    clusterName:target.name,nodes:raw.nodes,csvs:[],vms:raw.vms
  }).map(signal=>signal?.resourceKind === 'cluster' ? {...signal,resourceKind:'standalone'} : signal);
  dropInvalidStandaloneNumbers(raw);
  const vmInventory=normalizeVmInventoryMetadata(raw.vmInventory,raw.vms.length,raw.vms.map(vm=>vm.id));
  if (vmInventory.complete === false && !raw.signals.some(signal=>signal?.title==='Standalone VM inventory incomplete')) {
    const expectation=vmInventory.expectedCount == null
      ? 'registered VM count is unknown'
      : `expected ${vmInventory.expectedCount}, collected ${vmInventory.collectedCount}`;
    raw.signals.push({
      severity:'warning',category:'collection',resourceKind:'standalone',resource:target.name,
      title:'Standalone VM inventory incomplete',
      message:`HyperWatch cannot prove standalone VM inventory completeness (${expectation}).`
    });
  }
  const evaluated=evaluateStandalone({
    targetId:target.id,targetName:target.name,nodes:raw.nodes,vms:raw.vms,signals:raw.signals,thresholdPolicy
  });
  return {
    clusterId:target.id,
    clusterName:target.name,
    targetId:target.id,
    targetName:target.name,
    targetType:'standalone',
    stableIdentity:raw.stableIdentity || null,
    collectedAt:new Date().toISOString(),
    collection:{configurationRevision:target.configurationRevision,endpoint:target.endpoint,mode,targetType:'standalone'},
    nodes:raw.nodes,
    csvs:[],
    vms:raw.vms,
    storage:raw.storage,
    vmInventory,
    health:evaluated.health,
    alerts:evaluated.alerts
  };
}

export async function collectStandalone(target, thresholdPolicy, {credential=null}={}) {
  const mode=collectorMode();
  if (mode === 'mock') {
    const raw=mockSnapshot(target,thresholdPolicy);
    raw.nodes=Array.isArray(raw.nodes) ? raw.nodes.slice(0,1).map(node=>({...node,state:'Up'})) : [];
    raw.csvs=[];
    raw.cau=null;
    raw.quorum=null;
    raw.storage=(raw.vms || []).map(vm=>({vmId:vm.id||null,vmName:vm.name||'',path:null,fileSizeBytes:vm.vhdBytes??null,sizeBytes:null,capacityKnown:false}));
    raw.stableIdentity=target.stableIdentity || `mock-host-${String(target.endpoint || target.id).toLowerCase()}`;
    raw.vmInventory={complete:true,expectedCount:(raw.vms||[]).length,collectedCount:(raw.vms||[]).length,identityVerified:true,expectedIds:(raw.vms||[]).map(vm=>String(vm.id||'')),observedIds:(raw.vms||[]).map(vm=>String(vm.id||''))};
    return normalizeStandaloneRaw(raw,target,thresholdPolicy,mode);
  }
  if (mode !== 'powershell') throw new Error(`Unsupported collector mode: ${mode}`);
  const {stdout}=await execPowerShellWithInput(
    standaloneCollectorScript,
    ['-ComputerName',target.endpoint],
    credential,
    {maxBuffer:20*1024*1024,timeout:collectorTimeoutMs}
  );
  const output=stdout.trim().replace(/^\uFEFF/,'');
  if (!output) throw new Error('HyperWatch standalone collector returned no JSON output');
  let raw;
  try { raw=JSON.parse(output); }
  catch(error){ throw new Error(`HyperWatch standalone collector returned invalid JSON: ${error.message}`); }
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw new Error('HyperWatch standalone collector returned an invalid snapshot object');
  return normalizeStandaloneRaw(raw,target,thresholdPolicy,mode);
}

export async function diagnoseStandaloneAccess(endpoint, {credential=null}={}) {
  const mode=collectorMode();
  if (mode === 'mock') {
    return {
      ok:true,targetType:'standalone',host:endpoint,stableIdentity:`mock-host-${endpoint.toLowerCase()}`,
      identity:String(process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_ACCOUNT || process.env.USERNAME || process.env.USER || 'hyperwatch-test'),
      checkedAt:new Date().toISOString(),
      checks:[
        ['identity','Host identity'],['token','Remote token context'],['hyperv','Hyper-V inventory'],['cim','CIM host telemetry'],
        ['remoteHostState','Remote host build / reboot state'],['performance','Performance counters'],['vmMetadata','VM / checkpoint / VHD metadata']
      ].map(([id,label])=>({id,label,status:'ok',detail:'Mock diagnostic passed.'}))
    };
  }
  if (mode !== 'powershell') throw new Error(`Unsupported collector mode: ${mode}`);
  const {stdout}=await execPowerShellWithInput(
    standaloneDiagnosticScript,
    ['-ComputerName',endpoint],
    credential,
    {maxBuffer:1024*1024,timeout:Math.min(collectorTimeoutMs,120000)}
  );
  const output=stdout.trim().replace(/^\uFEFF/,'');
  if (!output) throw new Error('HyperWatch standalone diagnostic returned no JSON output');
  let result;
  try { result=JSON.parse(output); }
  catch(error){ throw new Error(`HyperWatch standalone diagnostic returned invalid JSON: ${error.message}`); }
  if (!result || typeof result !== 'object' || Array.isArray(result) || !Array.isArray(result.checks)) {
    throw new Error('HyperWatch standalone diagnostic returned an invalid result object');
  }
  return result;
}

export function buildStandaloneTestResult({endpoint,snapshot=null,diagnostics,collectionError=null}) {
  const collectionErrorMessage=collectionError
    ? String(collectionError?.message || collectionError).replace(/[\r\n]+/g,' ').trim().slice(0,2000)
    : null;
  const hasSnapshot=Boolean(snapshot && typeof snapshot === 'object' && !Array.isArray(snapshot));
  const collectionAlerts=hasSnapshot
    ? (snapshot.alerts||[]).filter(alert=>alert.category==='collection').map(alert=>({severity:alert.severity,title:alert.title,resource:alert.resource}))
    : [{severity:'critical',title:'Standalone discovery unavailable',resource:endpoint,message:collectionErrorMessage||'HyperWatch could not collect a standalone host snapshot.'}];
  const diagnosticIdentity=String(diagnostics?.stableIdentity || '').trim().toLowerCase();
  const snapshotIdentity=String(snapshot?.stableIdentity || '').trim().toLowerCase();
  const stableIdentityConsistent=Boolean(diagnosticIdentity && snapshotIdentity && diagnosticIdentity===snapshotIdentity);
  return {
    ok:hasSnapshot && !collectionErrorMessage && collectionAlerts.length===0 && diagnostics?.ok===true && stableIdentityConsistent,
    targetType:'standalone',
    hosts:hasSnapshot?snapshot.nodes.length:null,
    vms:hasSnapshot?snapshot.vms.length:null,
    registeredVms:hasSnapshot?snapshot.vmInventory?.expectedCount??snapshot.vms.length:null,
    vmInventoryComplete:hasSnapshot?snapshot.vmInventory?.complete===true:false,
    stableIdentity:diagnostics?.stableIdentity || snapshot?.stableIdentity || null,
    collectionError:collectionErrorMessage,
    collectionAlerts,
    diagnostics
  };
}

export async function testStandalone(endpoint, {credential=null}={}) {
  const probe={
    id:'probe-standalone',name:endpoint,endpoint,targetType:'standalone',stableIdentity:null,
    pollIntervalSeconds:60,enabled:true,collectionProfileId:'primary',createdAt:new Date().toISOString(),
    configurationRevision:'probe'
  };
  const [diagnostics,collection]=await Promise.all([
    diagnoseStandaloneAccess(endpoint,{credential}),
    collectStandalone(probe,undefined,{credential}).then(snapshot=>({snapshot,collectionError:null}),collectionError=>({snapshot:null,collectionError}))
  ]);
  return buildStandaloneTestResult({endpoint,snapshot:collection.snapshot,diagnostics,collectionError:collection.collectionError});
}

export async function collectTarget(target, thresholdPolicy, options={}) {
  return target?.targetType === 'standalone'
    ? collectStandalone(target, thresholdPolicy, options)
    : collectCluster(target, thresholdPolicy);
}

export async function testTarget(targetType, endpoint, options={}) {
  return targetType === 'standalone' ? testStandalone(endpoint,options) : testCluster(endpoint);
}
