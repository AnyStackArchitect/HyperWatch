// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {provenHealth} from './health.mjs';

const RANGE_CONFIG = Object.freeze({
  '24h': {hours:24,bucketSeconds:300},
  '7d': {hours:24*7,bucketSeconds:1800},
  '30d': {hours:24*30,bucketSeconds:7200}
});

const finite = value => {
  if (!['number','string'].includes(typeof value) || String(value).trim() === '') return null;
  const number = Number(value);
  return !Number.isFinite(number) ? null : number;
};

const percent = (free,total) => {
  const f=finite(free);
  const t=finite(total);
  if (f==null||t==null||t<=0||f<0||f>t) return null;
  return Math.round((f/t)*1000)/10;
};

const point = (at,value) => ({at,value:value==null?null:value});

export function normalizeHistoryRange(value='24h'){
  const key=String(value||'24h').toLowerCase();
  if(!Object.prototype.hasOwnProperty.call(RANGE_CONFIG,key)) throw new Error('History range must be 24h, 7d, or 30d.');
  return {key,...RANGE_CONFIG[key]};
}

export function buildHistoryFromSnapshots(snapshots,{range='24h'}={}){
  const config=normalizeHistoryRange(range);
  const health=[];
  const headroom=[];
  const memoryHeadroom=[];
  const cpuHeadroom=[];
  const failureCapacity=[];
  const placementMemorySpread=[];
  const placementVmSpread=[];
  const hosts=new Map();
  const csvs=new Map();
  const cau=[];
  const targetTypes=new Set();
  const targetTypeTransitions=[];
  let previousTargetType=null;
  let firstAt=null;
  let lastAt=null;

  for(const snapshot of Array.isArray(snapshots)?snapshots:[]){
    const at=String(snapshot?.collectedAt||'');
    if(!at||!Number.isFinite(new Date(at).getTime())) continue;
    firstAt ||= at;
    lastAt=at;
    const targetType=String(snapshot?.targetType || 'cluster').trim().toLowerCase()==='standalone'
      ? 'standalone'
      : 'cluster';
    targetTypes.add(targetType);
    if(previousTargetType && previousTargetType!==targetType) {
      targetTypeTransitions.push({at,from:previousTargetType,to:targetType});
    }
    previousTargetType=targetType;

    health.push({...point(at,finite(provenHealth(snapshot?.health).score)),targetType});
    const capacity=snapshot?.capacity||{};
    const legacyHeadroom=capacity.available===false?null:finite(capacity.currentHeadroomPercent);
    const memoryValue=capacity.memoryAvailable===false?null:finite(capacity.currentMemoryHeadroomPercent ?? capacity.currentHeadroomPercent);
    const cpuValue=capacity.cpuAvailable===false?null:finite(capacity.currentCpuHeadroomPercent);
    headroom.push(point(at,legacyHeadroom));
    memoryHeadroom.push(point(at,memoryValue));
    cpuHeadroom.push(point(at,cpuValue));
    failureCapacity.push(point(at,capacity.available===false?null:finite(capacity.survivableNodeFailures)));
    const placement=snapshot?.placement||{};
    placementMemorySpread.push(point(at,placement.available===false?null:finite(placement.modeledMemoryUtilizationSpreadPercent)));
    placementVmSpread.push(point(at,placement.available===false?null:finite(placement.vmCountSpread)));

    for(const host of snapshot?.nodes||[]){
      const name=String(host?.name||'').trim();
      if(!name) continue;
      const key=name.toLowerCase();
      if(!hosts.has(key)) hosts.set(key,{name,points:[]});
      hosts.get(key).points.push({
        at,
        targetType,
        cpuPercent:finite(host.cpuPercent),
        freeMemoryPercent:percent(host.memoryFreeBytes,host.memoryTotalBytes)
      });
    }

    for(const csv of snapshot?.csvs||[]){
      const name=String(csv?.name||'').trim();
      if(!name) continue;
      const key=name.toLowerCase();
      if(!csvs.has(key)) csvs.set(key,{name,points:[]});
      const readIops=finite(csv.readIops);
      const writeIops=finite(csv.writeIops);
      csvs.get(key).points.push({
        at,
        usedPercent:finite(csv.usedPercent),
        latencyMs:finite(csv.latencyMs),
        readIops,
        writeIops,
        totalIops:readIops==null||writeIops==null?null:readIops+writeIops,
        projectedFullDays:finite(csv.projectedFullDays),
        forecastConfidence:csv.forecastConfidence || null,
        performanceCoveragePercent:finite(csv.performanceCoveragePercent)
      });
    }

    const cauState=snapshot?.cau;
    if(cauState&&typeof cauState==='object'){
      const lastRun=cauState.lastRun||{};
      cau.push({
        at,
        available:cauState.available!==false,
        configured:cauState.configured===true,
        result:lastRun.result||null,
        lastRunAt:lastRun.endedAt||lastRun.startedAt||null,
        lastSuccessfulRunAt:cauState.lastSuccessfulRunAt||null,
        lastPatchedAt:cauState.lastPatchedAt||null,
        buildMismatch:cauState.buildComparable===false?null:cauState.buildMismatch===true
      });
    }
  }

  return {
    range:config.key,
    sampledPoints:health.length,
    firstAt,
    lastAt,
    targetTypes:[...targetTypes],
    targetTypeTransitions,
    series:{
      healthScore:health,
      headroomPercent:headroom,
      memoryHeadroomPercent:memoryHeadroom,
      cpuHeadroomPercent:cpuHeadroom,
      survivableNodeFailures:failureCapacity,
      placementMemorySpreadPercent:placementMemorySpread,
      placementVmCountSpread:placementVmSpread
    },
    hosts:[...hosts.values()].sort((a,b)=>a.name.localeCompare(b.name)),
    csvs:[...csvs.values()].sort((a,b)=>a.name.localeCompare(b.name)),
    cau
  };
}
