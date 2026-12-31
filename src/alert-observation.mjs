// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {resolveAlertFamilyEnabled,resolveThresholds} from './thresholds.mjs';
const finite=v=>['number','string'].includes(typeof v)&&String(v).trim()!==''&&Number.isFinite(Number(v));
const nonnegative=v=>finite(v)&&Number(v)>=0;
const percent=v=>nonnegative(v)&&Number(v)<=100;
const capacity=v=>finite(v?.sizeBytes)&&Number(v.sizeBytes)>0&&nonnegative(v?.freeBytes)&&Number(v.freeBytes)<=Number(v.sizeBytes);
const unique=(rows,name)=>{const matching=(Array.isArray(rows)?rows:[]).filter(row=>String(row?.name||'').toLowerCase()===String(name).toLowerCase());return matching.length===1?matching[0]:null;};
// Called only for an old condition absent from this poll's evaluated alerts.
// Absence is not recovery unless that condition's own required evidence was observed.
export function alertRecoveryEvidence(alert,snapshot,policy,previous=null,priorIdentity=null){
 const unknown=reason=>({close:false,state:'unverified',reason});
 const healthy=()=>({close:true,state:'resolved',reason:'observed-healthy'});
 const removed=()=>({close:true,state:'resource-removed',reason:'Authoritative inventory confirms the resource is absent; this is not observed recovery.'});
 const declaredObserved=snapshot?.observedConditions?.includes(alert.fingerprint)===true;
 const prefix=[alert.clusterId,alert.category,alert.resource].join('|')+'|';
 const key=alert.fingerprint?.startsWith(prefix)?alert.fingerprint.slice(prefix.length):alert.title;
 let kind=alert.resourceKind||'cluster',row=null,family=null,known=snapshot?.targetType==='standalone'?false:declaredObserved;
 const standalone=snapshot?.targetType==='standalone';
 const hostRow=()=>{
  const named=unique(snapshot.nodes,alert.resource);
  if(named || !standalone)return named;
  const identity=priorIdentity||previous?.stableIdentity;
  return identity && String(identity).toLowerCase()===String(snapshot.stableIdentity||'').toLowerCase() &&
    Array.isArray(snapshot.nodes)&&snapshot.nodes.length===1?snapshot.nodes[0]:null;
 };
 const vmRow=id=>{
  if(id){
   const matches=(snapshot.vms||[]).filter(vm=>String(vm.id).toLowerCase()===String(id).toLowerCase());
   if(matches.length===1)return matches[0];
  }
  return unique(snapshot.vms,alert.resource);
 };
 const standaloneHostKeys=['Host CPU telemetry','Host CPU telemetry unavailable','Host memory telemetry','Host memory telemetry unavailable',
  'Host network telemetry unavailable','Pending reboot telemetry','Standalone host availability','Standalone host telemetry',
  'Host stable identity unavailable','Host stable identity invalid'];
 const standaloneVmKeys=['VM checkpoint telemetry','VM checkpoint telemetry unavailable','VM storage telemetry','VM storage telemetry unavailable',
  'VM guest network telemetry unavailable','VM memory configuration telemetry unavailable'];
 if(standalone && standaloneHostKeys.includes(key)){
  kind='host';family=alert.category==='collection'?'collection':null;row=hostRow();
  if(key==='Standalone host telemetry'){
   // This condition is emitted against the target name when no node was returned.
   row=Array.isArray(snapshot.nodes)&&snapshot.nodes.length===1?snapshot.nodes[0]:null;
   known=String(row?.state).toLowerCase()==='up'&&percent(row?.cpuPercent)&&capacity({sizeBytes:row?.memoryTotalBytes,freeBytes:row?.memoryFreeBytes})&&typeof row?.pendingReboot==='boolean';
  }else if(key.includes('CPU'))known=percent(row?.cpuPercent);
  else if(key.includes('memory'))known=capacity({sizeBytes:row?.memoryTotalBytes,freeBytes:row?.memoryFreeBytes});
  else if(key.includes('network'))known=nonnegative(row?.networkBytesPerSec);
  else if(key==='Pending reboot telemetry')known=typeof row?.pendingReboot==='boolean';
  else if(key==='Standalone host availability')known=String(row?.state).toLowerCase()==='up';
  else known=!!row&&/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(snapshot.stableIdentity||'')&&snapshot.stableIdentity!=='00000000-0000-0000-0000-000000000000';
 }else if(standalone && standaloneVmKeys.includes(key)){
  kind='vm';family='collection';
  const priorId=priorIdentity||unique(previous?.vms,alert.resource)?.id;
  row=vmRow(priorId);
  if(priorId&&(!row||String(row.id).toLowerCase()!==String(priorId).toLowerCase())){
   if(snapshot.vmInventory?.complete===true&&snapshot.vmInventory.identityVerified===true&&Array.isArray(snapshot.vmInventory.expectedIds)&&
     !snapshot.vmInventory.expectedIds.some(id=>String(id).toLowerCase()===String(priorId).toLowerCase()))return removed();
   return unknown('The previously observed VM identity is not proven by this poll.');
  }
  if(key.includes('checkpoint'))known=row?.checkpointStatusKnown===true&&nonnegative(row.checkpointCount)&&(Number(row.checkpointCount)===0||nonnegative(row.oldestCheckpointAgeDays));
  else if(key.includes('storage'))known=row?.storageStatusKnown===true&&nonnegative(row.vhdBytes);
  else if(key.includes('network'))known=row?.guestNetworkStatusKnown===true&&Array.isArray(row.ipAddresses);
  else known=finite(row?.memoryStartupBytes)&&Number(row.memoryStartupBytes)>0;
 }else if(['CSV capacity','CSV latency','CSV redirected I/O','CSV projected exhaustion'].includes(key)){
  kind='csv';row=unique(snapshot.csvs,alert.resource);
  if(key==='CSV capacity'){family='csvCapacity';known=capacity(row)&&percent(row?.usedPercent);}
  if(key==='CSV latency'){family='csvLatency';known=nonnegative(row?.latencyMs)&&row?.performanceComplete!==false;}
  if(key==='CSV redirected I/O')known=typeof row?.redirected==='boolean';
  if(key==='CSV projected exhaustion'){
   family='csvProjectedExhaustion';known=capacity(row)&&nonnegative(row?.projectedFullDays)&&['medium','high'].includes(row?.forecastConfidence);
   // There is no projection once the volume stops growing steadily. That ends this alert too, unless the volume could still fill up in the warning time.
   if(!known&&capacity(row)&&row.forecastConfidence==='low'&&nonnegative(row.forecastGrowthBytesPerDay))
    known=Number(row.freeBytes)>Number(row.forecastGrowthBytesPerDay)*resolveThresholds(policy,alert.clusterId,kind,alert.resource).csvProjectedWarningDays;
  }
 }else if(['Host CPU','Host memory','Cluster node availability','Host pending reboot'].includes(key)){
  kind='host';row=hostRow();
  if(key==='Host CPU'){family='hostCpu';known=percent(row?.cpuPercent);}
  if(key==='Host memory'){family='hostMemory';known=capacity({sizeBytes:row?.memoryTotalBytes,freeBytes:row?.memoryFreeBytes});}
  if(key==='Host pending reboot')known=(standalone||row?.rebootStatusKnown===true)&&row?.pendingReboot===false;
  if(key==='Cluster node availability')known=String(row?.state).toLowerCase()==='up';
 }else if(['Stale VM checkpoint','Frequent VM host moves'].includes(key)){
  kind='vm';
  family=key==='Stale VM checkpoint'?'staleCheckpoints':'vmMovement';
  if(!resolveAlertFamilyEnabled(policy,alert.clusterId,kind,alert.resource,family))return{close:true,state:'policy-disabled',reason:'Policy disabled; recovery was not observed.'};
  const priorId=priorIdentity||unique(previous?.vms,alert.resource)?.id;
  row=vmRow(priorId);
  if(priorId&&(!row||String(row.id).toLowerCase()!==String(priorId).toLowerCase())){
   if(snapshot.vmInventory?.complete===true&&snapshot.vmInventory.identityVerified===true&&Array.isArray(snapshot.vmInventory.expectedIds)&&
     !snapshot.vmInventory.expectedIds.some(id=>String(id).toLowerCase()===String(priorId).toLowerCase()))return removed();
   return unknown('The previously observed VM identity is not proven by this poll.');
  }
  if(key==='Stale VM checkpoint'){family='staleCheckpoints';known=row?.checkpointStatusKnown===true&&nonnegative(row.checkpointCount)&&(Number(row.checkpointCount)===0||nonnegative(row.oldestCheckpointAgeDays));}
  if(key==='Frequent VM host moves'){
   family='vmMovement';known=finite(row?.hostMoveObservationHours)&&row.hostMoveObservationHours>=23.5&&row.hostMoveObservationGaps===false;
   // Of a large cluster's day only some polls are read, and the next poll reads others. Less than half the limit keeps the alert from coming and going.
   if(!known&&row?.hostMoveObservationSampled===true&&finite(row.hostMoveObservationHours)&&row.hostMoveObservationHours>=23.5&&nonnegative(row.recentHostMoves24h))
    known=Number(row.recentHostMoves24h)*2<resolveThresholds(policy,alert.clusterId,kind,alert.resource).vmMovesWarningCount24h;
  }
 }else if(key==='Quorum query failed'){
  known=!!snapshot.quorum?.type&&snapshot.quorum.type!=='Unknown'&&typeof snapshot.quorum.healthy==='boolean';
 }else if(key.startsWith('Cluster group ')||key.startsWith('Cluster resource ')){
  const inventory=key.startsWith('Cluster group ')?snapshot.clusterStateEvidence?.groups:snapshot.clusterStateEvidence?.resources;
  row=unique(inventory,alert.resource);known=!!row?.state&&String(row.state).toLowerCase()!=='unknown';
  if(!row&&Array.isArray(inventory)&&!inventory.some(item=>String(item?.name).toLowerCase()===String(alert.resource).toLowerCase()))return removed();
 }else if(key.startsWith('Failure capacity')){
  family='failureCapacity';row=snapshot.capacity;
  if(key==='Failure capacity model unavailable')known=row?.available===true;
  else if(resolveAlertFamilyEnabled(policy,alert.clusterId,kind,alert.resource,family)){
   // Recovery needs the scenario and the dimension this alert was raised for.
   const thresholds=resolveThresholds(policy,alert.clusterId,'cluster',alert.resource);
   const target=alert.severity==='critical'?thresholds.failureCapacityCriticalFailures:thresholds.failureCapacityWarningFailures;
   const [available,sufficient]=key==='Failure capacity memory'?['memoryAvailable','memorySufficient']
    :key==='Failure capacity CPU'?['cpuAvailable','cpuSufficient']:['available','sufficient'];
   const scenario=row?.[available]===true&&Array.isArray(row.scenarios)?row.scenarios.find(item=>item?.failures===target):null;
   known=scenario?.[sufficient]===true;
   if(scenario?.[sufficient]===false&&snapshot.alerts?.some(current=>current.fingerprint===prefix+'Failure capacity'))
    return{close:true,state:'condition-replaced',reason:'The shortfall continues under the combined CPU/memory capacity alert; recovery was not observed.'};
   // Evicted nodes leave a cluster too small for this failure count.
   if(!scenario&&snapshot.nodeInventory?.complete===true&&Array.isArray(snapshot.nodes)&&snapshot.nodes.length>0&&snapshot.nodes.length<=target)return removed();
  }
 }else if(alert.category==='patching'&&(key.startsWith('CAU ')||key==='Cluster node build mismatch')){
  family='cau';row=snapshot.cau;
  if(row?.available===true&&!row.collectionError){
   if(key==='Cluster node build mismatch')known=row.buildComparable===true;
   else if(key==='CAU configuration state'){if(row.configured===false)return removed();known=typeof row.enabled==='boolean';}
   else if(key==='CAU run age'||key==='CAU successful run history')known=Number.isFinite(Date.parse(row.lastSuccessfulRunAt));
   else if(key==='CAU last run outcome')known=!!row.lastRun?.endedAt&&row.lastRun.successful===true;
  }
 }else if(alert.category==='collection'){
  family='collection';
  if(key==='Cluster poll failed'||(standalone&&key==='Standalone host poll failed'))known=true;
  else if(key==='Clustered VM inventory incomplete'||key==='VM inventory collection failed'||(standalone&&key==='Standalone VM inventory incomplete'))known=snapshot.vmInventory?.complete===true;
  else if(key==='CAU status collection failed'||key==='CAU telemetry unavailable')known=snapshot.cau?.available===true&&!snapshot.cau.collectionError;
  else if(key==='Cluster state incomplete')known=['groups','resources'].every(part=>Array.isArray(snapshot.clusterStateEvidence?.[part])&&
   snapshot.clusterStateEvidence[part].every(item=>item?.state&&String(item.state).toLowerCase()!=='unknown'));
  else if(key==='Historical trend data unavailable')known=snapshot.trendStatus?.historyReadFailures===0;
  else if(key.startsWith('CSV performance '))known=Array.isArray(snapshot.csvs)&&snapshot.csvs.every(csv=>csv.performanceComplete===true);
  else if(key==='CSV state collection failed')known=Array.isArray(snapshot.csvs)&&snapshot.csvs.every(csv=>typeof csv.redirected==='boolean');
  else if(key==='CSV state unavailable')known=typeof unique(snapshot.csvs,alert.resource)?.redirected==='boolean';
  else if(key==='CSV capacity unavailable')known=capacity(unique(snapshot.csvs,alert.resource));
  else if(key==='Host telemetry incomplete'){
   row=unique(snapshot.nodes,alert.resource);
   known=percent(row?.cpuPercent)&&capacity({sizeBytes:row?.memoryTotalBytes,freeBytes:row?.memoryFreeBytes})&&
    finite(row?.logicalProcessorCount)&&Number.isInteger(Number(row.logicalProcessorCount))&&Number(row.logicalProcessorCount)>0&&
    nonnegative(row?.networkBytesPerSec)&&row?.rebootStatusKnown===true&&typeof row?.pendingReboot==='boolean';
  }else if(key.startsWith('VM ')&&key.endsWith('telemetry incomplete')){
   const hostVms=(snapshot.vms||[]).filter(vm=>String(vm.host).toLowerCase()===String(alert.resource).toLowerCase());
   known=snapshot.vmInventory?.complete===true&&hostVms.every(vm=>key.includes('checkpoint')?vm.checkpointStatusKnown===true:key.includes('storage')?vm.storageStatusKnown===true:key.includes('network')?vm.guestNetworkStatusKnown===true:finite(vm.memoryStartupBytes)&&vm.memoryStartupBytes>0);
  }
 }
 if(family&&!resolveAlertFamilyEnabled(policy,alert.clusterId,kind,alert.resource,family))return{close:true,state:'policy-disabled',reason:'Policy disabled; recovery was not observed.'};
 if(row && String(row.name).toLowerCase()!==String(alert.resource).toLowerCase() &&
   snapshot.alerts?.some(current=>current.fingerprint===[alert.clusterId,alert.category,row.name,key].join('|'))){
  return {close:true,state:'resource-renamed',reason:'The same stable resource still has this condition under its current name; recovery was not observed.'};
 }
 if(known)return healthy();
 if(!row&&kind==='vm'&&snapshot.vmInventory?.complete===true&&snapshot.vmInventory.identityVerified===true){
  const old=unique(previous?.vms,alert.resource);
  if(old?.id&&!snapshot.vmInventory.expectedIds?.some(id=>String(id).toLowerCase()===String(old.id).toLowerCase()))return removed();
 }
 if(!row&&kind==='csv'&&snapshot.csvInventory?.complete===true&&!(snapshot.csvs||[]).some(item=>String(item?.name).toLowerCase()===String(alert.resource).toLowerCase()))return removed();
 if(!row&&kind==='host'&&snapshot.nodeInventory?.complete===true&&!(snapshot.nodes||[]).some(item=>String(item?.name).toLowerCase()===String(alert.resource).toLowerCase()))return removed();
 return unknown('This poll did not prove the telemetry required to clear this condition.');
}
