// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {provenHealth} from './health.mjs';
import {MAX_ACTIVE_ALERTS,MAX_SNAPSHOT_BYTES} from './telemetry-budget.mjs';

// The dashboard trusts the shape of stored telemetry: it reads the lists and
// prints the numbers. A backup can hold anything, so a restore removes every
// sample HyperWatch itself could not have stored. It never refuses the backup:
// one bad sample must not block a recovery, and the next poll replaces it.
const MAX_DEPTH=32;
const MAX_VALUES=1000000;
const CLOCK_SKEW_MS=5*60*1000;
const LISTS=['nodes','csvs','vms','alerts'];
const NODE=['cpuPercent','memoryTotalBytes','memoryFreeBytes','uptimeSeconds','networkBytesPerSec','logicalProcessorCount','vmCount','osUbr','pendingReboot','rebootStatusKnown'];
const VM=['cpuPercent','memoryAssignedBytes','memoryStartupBytes','memoryDemandBytes','uptimeSeconds','checkpointCount','oldestCheckpointAgeDays','vhdBytes',
  'recentHostMoves24h','hostMoveObservationHours','dynamicMemoryEnabled','checkpointStatusKnown','storageStatusKnown','guestNetworkStatusKnown','hostMoveObservationGaps','hostMoveObservationSampled'];
const CSV=['sizeBytes','freeBytes','usedPercent','latencyMs','readIops','writeIops','growthBytesPerDay','forecastGrowthBytesPerDay','forecastSampleCount','forecastObservationDays',
  'forecastPositiveSlopeShare','projectedFullDays','performanceSampledNodeCount','performanceExpectedNodeCount','performanceCoveragePercent','redirected','performanceAvailable','performanceComplete'];
const STORAGE=['fileSizeBytes','sizeBytes','backingCapacityBytes','capacityKnown'];
const CAPACITY=['modelVersion','totalMemoryBytes','usedVmMemoryBytes','modeledVmMemoryBytes','totalLogicalProcessors','totalCpuCapacityProcessorPercent',
  'observedCpuDemandProcessorPercent','currentHeadroomPercent','currentMemoryHeadroomPercent','currentCpuHeadroomPercent','memorySurvivableNodeFailures',
  'cpuSurvivableNodeFailures','survivableNodeFailures','available','memoryAvailable','cpuAvailable'];
const SCENARIO=['failures','remainingCapacityBytes','headroomPercent','memoryHeadroomPercent','remainingLogicalProcessors','remainingCpuCapacityProcessorPercent',
  'observedCpuDemandProcessorPercent','cpuHeadroomPercent','memorySufficient','cpuSufficient','sufficient'];
const PLACEMENT=['runningVmCount','vmCountSpread','modeledMemoryUtilizationSpreadPercent','cpuUtilizationSpreadPercent','available'];
const PLACEMENT_HOST=['memoryTotalBytes','runningVmCount','modeledVmMemoryBytes','modeledMemoryUtilizationPercent','cpuPercent'];
const CAU=['historyLookbackDays','available','configured','enabled','reportHistoryKnown','buildMismatch','buildComparable'];
const CAU_RUN=['inProgress','successful','nodesSucceeded','nodesFailed','nodesTotal'];
const INVENTORY=['complete','identityVerified','expectedCount','collectedCount'];
const HEALTH=['score','storage','compute','resiliency','operations','evidenceComplete','observationComplete'];

const object=value=>Boolean(value)&&typeof value==='object'&&!Array.isArray(value);
// Printed without escaping, so text here may not carry markup.
const plain=value=>value==null||typeof value==='number'||typeof value==='boolean'||(typeof value==='string'&&!/[<>"'`&]/.test(value));
const record=(value,fields)=>value==null||(object(value)&&fields.every(field=>plain(value[field])));
const records=(value,fields=[],max=Infinity)=>value===undefined||(Array.isArray(value)&&value.length<=max&&value.every(item=>object(item)&&record(item,fields)));

function bounded(root){
  const pending=[[root,0]];let count=0;
  while(pending.length){
    const [value,depth]=pending.pop();
    if(++count>MAX_VALUES||depth>MAX_DEPTH)return false;
    if(value&&typeof value==='object')for(const child of Object.values(value))pending.push([child,depth+1]);
  }
  return true;
}

export function usableSnapshot(snapshot){
  if(!object(snapshot)||!bounded(snapshot))return false;
  const {health,capacity,placement,cau}=snapshot;
  return records(snapshot.nodes,NODE)&&records(snapshot.vms,VM)&&records(snapshot.csvs,CSV)&&records(snapshot.storage,STORAGE)&&
    records(snapshot.alerts,['active'],MAX_ACTIVE_ALERTS)&&
    (snapshot.targetType==null||['cluster','standalone'].includes(snapshot.targetType))&&
    ['vmInventory','nodeInventory','csvInventory'].every(key=>record(snapshot[key],INVENTORY))&&
    record(health,HEALTH)&&(health?.dimensions==null||(object(health.dimensions)&&Object.values(health.dimensions).every(part=>record(part,['score','max']))))&&
    record(capacity,CAPACITY)&&(capacity?.scenarios==null||records(capacity.scenarios,SCENARIO))&&
    record(placement,PLACEMENT)&&(placement?.hosts==null||records(placement.hosts,PLACEMENT_HOST))&&
    record(cau,CAU)&&record(cau?.currentRun,CAU_RUN)&&record(cau?.lastRun,CAU_RUN)&&(cau?.nodeBuilds==null||records(cau.nodeBuilds))&&
    record(snapshot.quorum,['healthy'])&&record(snapshot.trendStatus,[])&&record(snapshot.clusterStateEvidence,[]);
}

// A stored sample always has every list the dashboard reads, and a score only if
// it says its evidence was complete. Older versions did not record that.
export function parseStoredSnapshot(text){
  let snapshot;
  try{snapshot=JSON.parse(text);}catch{return undefined;}
  if(!object(snapshot))return undefined;
  for(const key of LISTS)if(!Array.isArray(snapshot[key]))snapshot[key]=[];
  snapshot.health=provenHealth(snapshot.health);
  return snapshot;
}

export function removeUnusableSnapshots(db,{now=Date.now()}={}){
  const bad=[];
  const rows=db.prepare(`SELECT id,collected_at,typeof(payload_json) AS type,length(CAST(payload_json AS BLOB)) AS bytes FROM snapshots ORDER BY id`).all();
  const payload=db.prepare('SELECT payload_json FROM snapshots WHERE id=?');
  for(const row of rows){
    // A sample dated in the future would stay the latest one and hide new polls.
    const time=Date.parse(row.collected_at);
    let keep=row.type==='text'&&Number(row.bytes)<=MAX_SNAPSHOT_BYTES&&Number.isFinite(time)&&time<=now+CLOCK_SKEW_MS;
    if(keep){try{keep=usableSnapshot(JSON.parse(payload.get(row.id).payload_json));}catch{keep=false;}}
    if(!keep)bad.push(row.id);
  }
  if(bad.length){
    const remove=db.prepare('DELETE FROM snapshots WHERE id=?');
    db.exec('BEGIN IMMEDIATE;');
    try{for(const id of bad)remove.run(id);db.exec('COMMIT;');}
    catch(error){try{db.exec('ROLLBACK;');}catch{}throw error;}
  }
  return bad.length;
}
