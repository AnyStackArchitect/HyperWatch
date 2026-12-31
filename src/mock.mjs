// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import {capacityModel,placementModel,evaluate} from './health.mjs';
let collectionBarrier=null;
// An in-process fixture hook only; there is no HTTP or environment path that
// installs a callback. Production mock mode is separately refused by collector.
export function setMockCollectionBarrier(barrier){
  if(process.env.NODE_ENV!=='test' || process.env.HYPERWATCH_COLLECTOR_MODE!=='mock' || (barrier!==null && typeof barrier!=='function'))throw new Error('Mock collection control requires a test fixture.');
  collectionBarrier=barrier;
}
export async function waitForMockCollection(target){if(collectionBarrier)await collectionBarrier(target);}
const wobble=(seed,min,max)=>{const n=(Math.sin(Date.now()/180000+seed)+1)/2;return min+n*(max-min)};
export function mockClusterIdentity(value){
  const seed=String(value || 'hyperwatch-mock-cluster').trim().toLowerCase();
  const override=String(process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY || '').trim().toLowerCase();
  const overrideEndpoints=String(process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY_ENDPOINTS || '')
    .split(',')
    .map(item=>item.trim().toLowerCase())
    .filter(Boolean);
  if(override && (overrideEndpoints.length===0 || overrideEndpoints.includes(seed))) return override;
  const hex=crypto.createHash('sha256').update(seed).digest('hex');
  return `${hex.slice(0,8)}-${hex.slice(8,12)}-4${hex.slice(13,16)}-8${hex.slice(17,20)}-${hex.slice(20,32)}`;
}
export function mockSnapshot(cluster, thresholdPolicy){
  const clusterIdentity=mockClusterIdentity(cluster?.endpoint || cluster?.name || cluster?.id);
  const base=cluster.name.toLowerCase().includes('dr')?1:cluster.name.includes('02')?2:3;
  const nodeCount=base===3?6:base===2?8:4;
  const nodes=Array.from({length:nodeCount},(_,i)=>({name:`${cluster.name.replace(/[^A-Za-z0-9]/g,'').slice(0,8)}-N${String(i+1).padStart(2,'0')}`,state:base===3&&i===5?'Paused':'Up',cpuPercent:Math.round(wobble(i+base,18,base===3&&i===3?87:62)),logicalProcessorCount:32,memoryTotalBytes:512*1024**3,memoryFreeBytes:Math.round(wobble(i+20,base===3&&i===3?35:90,220)*1024**3),vmCount:Math.round(wobble(i+40,18,38)),uptimeSeconds:86400*(18+i),pendingReboot:i===1,rebootStatusKnown:true,osVersion:'Windows Server 2025 10.0.26100 build 26100.5074',osBuild:'26100',osUbr:5074,networkBytesPerSec:Math.round(wobble(i+50,20,750)*1024**2)}));
  const csvPercents=base===3?[68,77,94,49]:base===2?[63,84,72,51,46]:[54,61,49];
  const csvs=csvPercents.map((pct,i)=>{const size=(12+i*2)*1024**4;const usedPct=pct+Math.sin(Date.now()/900000+i)*.6;const growth=(18+i*7)*1024**3;const free=size*(1-usedPct/100);return{name:`CSV${String(i+1).padStart(2,'0')}`,path:`C:\\ClusterStorage\\Volume${i+1}`,ownerNode:nodes[i%nodes.length].name,sizeBytes:size,freeBytes:free,usedPercent:usedPct,redirected:base===2&&i===3,redirectedReason:base===2&&i===3?'BackupSnapshot':'NotRedirected',state:'Online',readIops:Math.round(wobble(i+60,500,4200)),writeIops:Math.round(wobble(i+70,300,2800)),latencyMs:+wobble(i+80,1.4,7.8).toFixed(1),performanceSampledNodes:nodes.map(node=>node.name),performanceSampledNodeCount:nodeCount,performanceExpectedNodeCount:nodeCount,performanceCoveragePercent:100,performanceComplete:true,growthBytesPerDay:growth,forecastGrowthBytesPerDay:growth,forecastConfidence:'high',forecastSampleCount:24,forecastObservationDays:7,forecastPositiveSlopeShare:.9,forecastReason:'mock sustained positive trend',projectedFullDays:growth>0?free/growth:null}});
  const vmCount=base===3?38:base===2?46:24;
  const vms=Array.from({length:vmCount},(_,i)=>{
    const assigned=(8+(i%5)*8)*1024**3;
    const dynamic=i%3===0;
    const startup=dynamic?Math.max(assigned,(16+(i%4)*8)*1024**3):assigned;
    return {id:`${cluster.id}-vm-${i+1}`,name:i===0?'SQL01':i===1?'FILE01':`APP${String(i+1).padStart(2,'0')}`,host:nodes[i%nodes.length].name,state:i===vmCount-1&&base===3?'Off':'Running',cpuPercent:Math.round(wobble(i+100,2,i===2?91:48)),memoryAssignedBytes:assigned,memoryStartupBytes:startup,dynamicMemoryEnabled:dynamic,memoryDemandBytes:(6+(i%5)*7)*1024**3,uptimeSeconds:86400*(2+(i%30)),checkpointCount:i===4?2:i===9?1:0,oldestCheckpointAgeDays:i===4?12:i===9?3:null,vhdBytes:(120+(i%7)*180)*1024**3,csv:csvs[i%csvs.length].name,recentHostMoves24h:i===7?4:0,ipAddresses:[`10.${base}.${Math.floor(i/200)+10}.${(i%200)+20}`],checkpointStatusKnown:true,storageStatusKnown:true,guestNetworkStatusKnown:true};
  });
  const cau={
    available:true,
    configured:true,
    mode:'Self-updating',
    enabled:true,
    schedule:'Second Tuesday | 02:00',
    nextRunAt:new Date(Date.now()+18*86400000).toISOString(),
    currentRun:{inProgress:false,startedAt:null,orchestrator:'',currentNode:'',status:'Idle'},
    lastRun:{
      startedAt:new Date(Date.now()-(base===2?11:7)*86400000-7200000).toISOString(),
      endedAt:new Date(Date.now()-(base===2?11:7)*86400000).toISOString(),
      result:base===2?'Partial':'Succeeded',
      successful:base!==2,
      nodesSucceeded:base===2?nodeCount-1:nodeCount,
      nodesFailed:base===2?1:0,
      nodesTotal:nodeCount
    },
    lastSuccessfulRunAt:base===2?new Date(Date.now()-39*86400000).toISOString():new Date(Date.now()-7*86400000).toISOString(),
    lastPatchedAt:base===2?new Date(Date.now()-39*86400000).toISOString():new Date(Date.now()-7*86400000).toISOString(),
    nodeBuilds:nodes.map((n,i)=>({node:n.name,build:base===2&&i===nodeCount-1?'26100.4946':'26100.5074',osVersion:`${n.osVersion} build ${base===2&&i===nodeCount-1?'26100.4946':'26100.5074'}`})),
    buildMismatch:base===2,
    buildComparable:true,
    reportHistoryKnown:true,
    collectionError:null
  };
  const vmInventory={complete:true,identityVerified:true,expectedIds:vms.map(vm=>vm.id),observedIds:vms.map(vm=>vm.id),expectedCount:vms.length,collectedCount:vms.length};
  const quorum={type:'NodeAndFileShareMajority',resource:'\\\\witness\\quorum',healthy:true};
  const capacity=capacityModel(nodes,vms);const placement=placementModel(nodes,vms);const ev=evaluate({clusterId:cluster.id,clusterName:cluster.name,nodes,csvs,vms,capacity,cau,quorum,vmInventory,thresholdPolicy});
  return{clusterId:cluster.id,clusterName:cluster.name,targetType:'cluster',clusterIdentity,clusterCanonicalName:cluster.name,collectedAt:new Date().toISOString(),nodes,csvs,vms,vmInventory,quorum,cau,capacity,placement,health:ev.health,alerts:ev.alerts};
}
