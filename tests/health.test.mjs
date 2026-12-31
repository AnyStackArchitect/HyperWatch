// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';import assert from 'node:assert/strict';import {capacityModel,placementModel,evaluate,evaluateStandalone} from '../src/health.mjs';import {normalizeThresholdPolicy} from '../src/thresholds.mjs';

test('malformed CPU and capacity telemetry remains unknown while numeric zero is measured',()=>{
 const node={name:'N1',state:'Up',logicalProcessorCount:8,cpuPercent:0,memoryTotalBytes:100,memoryFreeBytes:50,pendingReboot:false};
 for(const value of [false,true,[],[0],[1],{},' ']) {
  const invalid={...node,cpuPercent:value};
  const capacity=capacityModel([invalid],[]);
  assert.equal(capacity.cpuAvailable,false);
  assert.equal(capacity.currentCpuHeadroomPercent,null);
  assert.equal(placementModel([invalid],[]).hosts[0].cpuPercent,null);
  const standalone=evaluateStandalone({targetId:'test',targetName:'Test',nodes:[invalid],vms:[]});
  assert.ok(standalone.alerts.some(alert=>alert.title==='Host CPU telemetry unknown'));
  for(const field of ['logicalProcessorCount','memoryTotalBytes']) {
   const broken=capacityModel([{...node,[field]:value}],[]);
   assert.equal(field==='logicalProcessorCount'?broken.cpuAvailable:broken.memoryAvailable,false);
  }
  const memory=evaluateStandalone({targetId:'test',targetName:'Test',nodes:[{...node,memoryFreeBytes:value}],vms:[]});
  assert.ok(memory.alerts.some(alert=>alert.title==='Host memory telemetry unknown'));
 }
 for(const value of [0,'0']) {
  const measured={...node,cpuPercent:value};
  assert.equal(capacityModel([measured],[]).currentCpuHeadroomPercent,100);
  assert.equal(placementModel([measured],[]).hosts[0].cpuPercent,0);
  assert.equal(evaluateStandalone({targetId:'test',targetName:'Test',nodes:[measured],vms:[]}).alerts.some(alert=>alert.title==='Host CPU telemetry unknown'),false);
 }
 for(const value of [0,1.5,'1.5'])assert.equal(capacityModel([{...node,logicalProcessorCount:value}],[]).cpuAvailable,false,'processor slots require a positive integral count');
});
test('health engine flags storage and checkpoint risks',()=>{const nodes=[{name:'N1',state:'Up',cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:40,vmCount:1},{name:'N2',state:'Up',cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:40,vmCount:1}],vms=[{id:'1',name:'VM1',host:'N1',state:'Running',cpuPercent:10,memoryAssignedBytes:40,memoryStartupBytes:40,checkpointCount:1,oldestCheckpointAgeDays:10}],csvs=[{name:'CSV1',sizeBytes:100,freeBytes:5,usedPercent:95,redirected:false,latencyMs:2,projectedFullDays:9}];const capacity=capacityModel(nodes,vms),out=evaluate({clusterId:'c1',clusterName:'C1',nodes,csvs,vms,capacity});assert.ok(out.alerts.some(a=>a.title==='CSV capacity critical'));assert.ok(out.alerts.some(a=>a.title==='Stale VM checkpoint'));assert.ok(out.health.score<100)});

test('measured health comparisons reject malformed scalars in projected days, checkpoints, moves and CAU counts',()=>{
 const base={clusterId:'scalar-health',clusterName:'Scalar',nodes:[],capacity:{available:false,scenarios:[]}};
 for(const value of [false,true,[],[0],[1],[10],{},' ']) {
  const out=evaluate({...base,csvs:[{name:'CSV',projectedFullDays:value}],vms:[{name:'VM',checkpointCount:value,oldestCheckpointAgeDays:10,recentHostMoves24h:value}],cau:{available:true,lastRun:{result:'Failed',successful:false,nodesTotal:value}}});
  assert.equal(out.alerts.some(alert=>['CSV projected exhaustion','Stale VM checkpoint','Frequent VM host moves','CAU last run unsuccessful'].includes(alert.title)),false);
  for(const targetType of ['cluster','standalone']) {
   const input={...base,targetId:'scalar-host',targetName:'Scalar host',csvs:[],vms:[{name:'VM',checkpointCount:1,oldestCheckpointAgeDays:value}]};
   const result=targetType==='cluster'?evaluate(input):evaluateStandalone(input);
   assert.equal(result.alerts.some(alert=>alert.title==='Stale VM checkpoint'),false);
  }
 }
 for(const value of [0,'0'])assert.ok(evaluate({...base,csvs:[{name:'CSV',projectedFullDays:value}],vms:[]}).alerts.some(alert=>alert.title==='CSV projected exhaustion'));
 for(const value of [1,'1'])assert.ok(evaluate({...base,csvs:[],vms:[{name:'VM',checkpointCount:value,oldestCheckpointAgeDays:'10'}]}).alerts.some(alert=>alert.title==='Stale VM checkpoint'));
});
test('capacity model exposes N+ scenarios',()=>{const nodes=[1,2,3].map(i=>({name:`N${i}`,state:'Up',memoryTotalBytes:100,memoryFreeBytes:30})),vms=[{state:'Running',memoryAssignedBytes:120,memoryStartupBytes:120}];const c=capacityModel(nodes,vms);assert.equal(c.scenarios[0].sufficient,true);assert.equal(c.scenarios[1].sufficient,false);assert.equal(c.survivableNodeFailures,1)});


test('CAU failures and node build drift affect patching health',()=>{
  const nodes=[
    {name:'N1',state:'Up',cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:40,vmCount:1},
    {name:'N2',state:'Up',cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:40,vmCount:1}
  ];
  const vms=[{state:'Running',memoryAssignedBytes:40,memoryStartupBytes:40,checkpointCount:0}];
  const cau={
    available:true,
    configured:true,
    lastRun:{result:'Failed',successful:false,endedAt:new Date().toISOString(),nodesTotal:2},
    buildMismatch:true,
    nodeBuilds:[{node:'N1',build:'26100.5074'},{node:'N2',build:'26100.4946'}]
  };
  const capacity=capacityModel(nodes,vms);
  const out=evaluate({clusterId:'c1',clusterName:'C1',nodes,csvs:[],vms,capacity,cau});
  assert.ok(out.alerts.some(a=>a.title==='CAU last run unsuccessful'));
  assert.ok(out.alerts.some(a=>a.title==='Cluster node build mismatch'));
  assert.ok(out.health.operations<15);
});


test('capacity model does not invent impossible N+ scenarios for a two-node cluster',()=>{
  const nodes=[
    {name:'N1',state:'Up',memoryTotalBytes:100,memoryFreeBytes:50,cpuPercent:10},
    {name:'N2',state:'Up',memoryTotalBytes:100,memoryFreeBytes:50,cpuPercent:10}
  ];
  const vms=[{state:'Running',memoryAssignedBytes:50,memoryStartupBytes:50,checkpointCount:0}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.scenarios.length,1);
  assert.equal(capacity.scenarios[0].failures,1);
  const out=evaluate({clusterId:'c2',clusterName:'C2',nodes,csvs:[],vms,capacity});
  assert.equal(out.alerts.some(a=>a.title==='N+2 capacity unavailable'),false);
});

test('unknown CPU and memory values are not converted to false healthy measurements',()=>{
  const nodes=[{name:'N1',state:'Up',cpuPercent:null,memoryTotalBytes:null,memoryFreeBytes:null,pendingReboot:null}];
  const capacity=capacityModel(nodes,[]);
  const out=evaluate({clusterId:'c3',clusterName:'C3',nodes,csvs:[],vms:[],capacity});
  assert.equal(out.alerts.some(a=>a.title.startsWith('Host CPU')),false);
  assert.equal(out.alerts.some(a=>a.title.startsWith('Host memory')),false);
});


test('custom thresholds change health decisions without code changes',()=>{
  const nodes=[
    {name:'N1',state:'Up',cpuPercent:76,memoryTotalBytes:100,memoryFreeBytes:40,vmCount:1},
    {name:'N2',state:'Up',cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:40,vmCount:1}
  ];
  const vms=[{id:'1',name:'VM1',host:'N1',state:'Running',memoryAssignedBytes:40,memoryStartupBytes:40,checkpointCount:0}];
  const capacity=capacityModel(nodes,vms);
  const thresholdPolicy={
    global:{
      csvCapacityWarningPercent:80,csvCapacityCriticalPercent:90,csvProjectedWarningDays:30,csvProjectedCriticalDays:14,
      csvLatencyWarningMs:15,csvLatencyCriticalMs:25,hostCpuWarningPercent:75,hostCpuCriticalPercent:95,
      hostMemoryFreeWarningPercent:15,hostMemoryFreeCriticalPercent:8,staleCheckpointWarningDays:7,
      vmMovesWarningCount24h:4,cauPatchAgeWarningDays:30,cauPatchAgeCriticalDays:45
    },
    clusters:{},
    resources:{}
  };
  const out=evaluate({clusterId:'c4',clusterName:'C4',nodes,csvs:[],vms,capacity,thresholdPolicy});
  assert.ok(out.alerts.some(a=>a.title==='Host CPU high' && a.resource==='N1'));
  assert.match(out.alerts.find(a=>a.title==='Host CPU high').message,/threshold 75%/);
});


test('warning and critical forms of the same condition keep one alert identity',()=>{
  const baseNodes=[
    {name:'N1',state:'Up',cpuPercent:85,memoryTotalBytes:100,memoryFreeBytes:50,vmCount:0},
    {name:'N2',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50,vmCount:0}
  ];
  const capacity=capacityModel(baseNodes,[]);
  const warning=evaluate({clusterId:'esc',clusterName:'ESC',nodes:baseNodes,csvs:[],vms:[],capacity});
  const criticalNodes=baseNodes.map(node=>node.name==='N1'?{...node,cpuPercent:95}:node);
  const critical=evaluate({clusterId:'esc',clusterName:'ESC',nodes:criticalNodes,csvs:[],vms:[],capacity:capacityModel(criticalNodes,[])});
  const warningAlert=warning.alerts.find(a=>a.title==='Host CPU high');
  const criticalAlert=critical.alerts.find(a=>a.title==='Host CPU critical');
  assert.ok(warningAlert);
  assert.ok(criticalAlert);
  assert.equal(warningAlert.fingerprint,criticalAlert.fingerprint);
  assert.equal(warningAlert.id,criticalAlert.id);
});

test('capacity model refuses to claim resilience when memory telemetry is incomplete',()=>{
  const nodes=[
    {name:'N1',state:'Up',memoryTotalBytes:100,memoryFreeBytes:40},
    {name:'N2',state:'Up',memoryTotalBytes:null,memoryFreeBytes:null}
  ];
  const vms=[{name:'VM1',state:'Running',memoryAssignedBytes:20,memoryStartupBytes:20}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.available,false);
  assert.equal(capacity.currentHeadroomPercent,null);
  assert.equal(capacity.survivableNodeFailures,null);
  assert.deepEqual(capacity.scenarios,[]);
  const out=evaluate({clusterId:'incomplete',clusterName:'INCOMPLETE',nodes,csvs:[],vms,capacity});
  assert.ok(out.alerts.some(a=>a.title==='Failure capacity model unavailable'));
});


test('empty node inventory never produces a healthy capacity model',()=>{
  const capacity=capacityModel([],[]);
  assert.equal(capacity.available,false);
  assert.match(capacity.reason,/no cluster node inventory/);
  const out=evaluate({clusterId:'empty',clusterName:'EMPTY',nodes:[],csvs:[],vms:[],capacity});
  assert.ok(out.alerts.some(a=>a.title==='Failure capacity model unavailable'));
  assert.ok(out.health.resiliency<25);
});

test('paused node is a warning and escalates with the same identity if it goes down',()=>{
  const pausedNodes=[
    {name:'N1',state:'Paused',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50}
  ];
  const paused=evaluate({clusterId:'pause',clusterName:'PAUSE',nodes:pausedNodes,csvs:[],vms:[],capacity:capacityModel(pausedNodes,[])});
  const pausedAlert=paused.alerts.find(a=>a.resource==='N1'&&a.title==='Cluster node paused');
  assert.equal(pausedAlert?.severity,'warning');

  const downNodes=pausedNodes.map(n=>n.name==='N1'?{...n,state:'Down'}:n);
  const down=evaluate({clusterId:'pause',clusterName:'PAUSE',nodes:downNodes,csvs:[],vms:[],capacity:capacityModel(downNodes,[])});
  const downAlert=down.alerts.find(a=>a.resource==='N1'&&a.title==='Cluster node not up');
  assert.equal(downAlert?.severity,'critical');
  assert.equal(pausedAlert.fingerprint,downAlert.fingerprint);
});

test('duplicate identical signals are deduplicated before health penalties',()=>{
  const nodes=[{name:'N1',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50}];
  const signal={severity:'warning',category:'collection',resource:'N1',title:'Host telemetry incomplete',message:'missing CPU'};
  const out=evaluate({clusterId:'dupe',clusterName:'DUPE',nodes,csvs:[],vms:[],capacity:capacityModel(nodes,[]),signals:[signal,signal]});
  assert.equal(out.alerts.filter(a=>a.title==='Host telemetry incomplete').length,1);
  assert.equal(out.health.operations,13);
});

test('CAU age alerts use last successful run even when patch activity is older',()=>{
  const nodes=[{name:'N1',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50}];
  const now=Date.now();
  const cau={
    available:true,
    lastRun:{result:'Succeeded'},
    lastSuccessfulRunAt:new Date(now-10*86400000).toISOString(),
    lastPatchedAt:new Date(now-90*86400000).toISOString(),
    buildMismatch:false,
    nodeBuilds:[]
  };
  const out=evaluate({clusterId:'cau-age',clusterName:'CAU',nodes,csvs:[],vms:[],capacity:capacityModel(nodes,[]),cau});
  assert.equal(out.alerts.some(a=>a.title.startsWith('CAU run age')),false);
});


test('capacity model is unavailable when clustered VM inventory is incomplete',()=>{
  const nodes=[
    {name:'N1',state:'Up',memoryTotalBytes:256,cpuPercent:10,memoryFreeBytes:128},
    {name:'N2',state:'Up',memoryTotalBytes:256,cpuPercent:10,memoryFreeBytes:128}
  ];
  const vms=[{name:'VM1',state:'Running',memoryAssignedBytes:64,memoryStartupBytes:64}];
  const capacity=capacityModel(nodes,vms,{vmInventoryComplete:false,vmInventoryExpectedCount:3});
  assert.equal(capacity.available,false);
  assert.match(capacity.reason,/expected 3, collected 1/);
  const out=evaluate({clusterId:'partial-vm',clusterName:'PARTIAL',nodes,csvs:[],vms,capacity});
  assert.ok(out.alerts.some(a=>a.title==='Failure capacity model unavailable'));
});

test('CAU monitoring gaps are explicit health alerts',()=>{
  const nodes=[{name:'N1',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50}];
  const capacity=capacityModel(nodes,[]);

  const unavailable=evaluate({
    clusterId:'cau-none',clusterName:'CAU-NONE',nodes,csvs:[],vms:[],capacity,
    cau:{available:false,collectionError:null}
  });
  assert.ok(unavailable.alerts.some(a=>a.title==='CAU telemetry unavailable'));

  const neverSucceeded=evaluate({
    clusterId:'cau-never',clusterName:'CAU-NEVER',nodes,csvs:[],vms:[],capacity,
    cau:{available:true,configured:true,enabled:true,lastSuccessfulRunAt:null,historyLookbackDays:30,reportHistoryKnown:true,lastRun:{result:'Unknown',successful:false},nodeBuilds:[],buildMismatch:false}
  });
  assert.ok(neverSucceeded.alerts.some(a=>a.title==='CAU has no successful run history'));

  const overdue=evaluate({
    clusterId:'cau-overdue',clusterName:'CAU-OVERDUE',nodes,csvs:[],vms:[],capacity,
    cau:{available:true,configured:true,enabled:true,lastSuccessfulRunAt:null,historyLookbackDays:60,reportHistoryKnown:true,lastRun:{result:'Failed',successful:false,endedAt:new Date().toISOString(),nodesTotal:1},nodeBuilds:[],buildMismatch:false}
  });
  assert.ok(overdue.alerts.some(a=>a.title==='CAU successful run overdue or absent'&&a.severity==='critical'));
  assert.ok(overdue.alerts.some(a=>a.title==='CAU last run unsuccessful'&&a.severity==='critical'));

  const reportUnknown=evaluate({
    clusterId:'cau-report-unknown',clusterName:'CAU-REPORT-UNKNOWN',nodes,csvs:[],vms:[],capacity,
    cau:{available:true,configured:true,enabled:true,lastSuccessfulRunAt:null,historyLookbackDays:60,reportHistoryKnown:false,collectionError:'CAU report query failed',lastRun:{result:'Unknown',successful:false},nodeBuilds:[],buildMismatch:false}
  });
  assert.ok(reportUnknown.alerts.some(a=>a.title==='CAU status collection failed'));
  assert.equal(reportUnknown.alerts.some(a=>a.title==='CAU successful run overdue or absent'||a.title==='CAU has no successful run history'),false);

  const disabled=evaluate({
    clusterId:'cau-disabled',clusterName:'CAU-DISABLED',nodes,csvs:[],vms:[],capacity,
    cau:{available:true,configured:true,enabled:false,lastSuccessfulRunAt:new Date().toISOString(),lastRun:{result:'Succeeded'},nodeBuilds:[],buildMismatch:false}
  });
  assert.ok(disabled.alerts.some(a=>a.title==='CAU self-updating disabled'));
});

test('missing CSV utilization is not coerced to zero by health evaluation',()=>{
  const nodes=[{name:'N1',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50}];
  const capacity=capacityModel(nodes,[]);
  const out=evaluate({
    clusterId:'csv-unknown',clusterName:'CSV-UNKNOWN',nodes,
    csvs:[{name:'CSV01',usedPercent:null,redirected:null,projectedFullDays:null,latencyMs:null}],
    vms:[],capacity,
    signals:[{severity:'warning',category:'collection',resource:'CSV01',title:'CSV capacity unavailable',message:'Unknown'}]
  });
  assert.equal(out.alerts.some(a=>a.title.startsWith('CSV capacity ') && a.category==='storage'),false);
  assert.ok(out.alerts.some(a=>a.title==='CSV capacity unavailable'));
});


test('known total memory with unknown free memory never becomes a false critical alert',()=>{
  const nodes=[{name:'N1',state:'Up',cpuPercent:'',memoryTotalBytes:256,memoryFreeBytes:null,pendingReboot:null}];
  const capacity=capacityModel(nodes,[]);
  const out=evaluate({clusterId:'partial-memory',clusterName:'PARTIAL-MEM',nodes,csvs:[{name:'CSV01',usedPercent:'',latencyMs:'',redirected:null}],vms:[],capacity});
  assert.equal(out.alerts.some(a=>a.title.startsWith('Host memory')),false);
  assert.equal(out.alerts.some(a=>a.title.startsWith('Host CPU')),false);
  assert.equal(out.alerts.some(a=>a.title.startsWith('CSV latency')),false);
  assert.equal(out.alerts.some(a=>a.title.startsWith('CSV capacity ') && a.category==='storage'),false);
});


test('failure capacity uses the larger of assigned and startup RAM',()=>{
  const GiB=1024**3;
  const nodes=[
    {name:'N1',state:'Up',memoryTotalBytes:16*GiB,memoryFreeBytes:8*GiB},
    {name:'N2',state:'Up',memoryTotalBytes:8*GiB,memoryFreeBytes:4*GiB}
  ];
  const vms=[{
    name:'DYN01',
    state:'Running',
    memoryAssignedBytes:4*GiB,
    memoryStartupBytes:12*GiB,
    dynamicMemoryEnabled:true
  }];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.available,true);
  assert.equal(capacity.modeledVmMemoryBytes,12*GiB);
  assert.equal(capacity.scenarios[0].remainingCapacityBytes,8*GiB);
  assert.equal(capacity.scenarios[0].sufficient,false);
});

test('failure capacity is withheld when startup RAM is unknown for a running VM',()=>{
  const nodes=[
    {name:'N1',state:'Up',memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Up',memoryTotalBytes:100,memoryFreeBytes:50}
  ];
  const vms=[{name:'VM1',state:'Running',memoryAssignedBytes:40,memoryStartupBytes:null}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.available,false);
  assert.match(capacity.reason,/assigned\/startup memory/);
});


test('alert-family policy can suppress a condition without suppressing unrelated health',()=>{
  const nodes=[
    {name:'N1',state:'Up',cpuPercent:95,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50}
  ];
  const policy=normalizeThresholdPolicy({
    families:{clusters:{c1:{hostCpu:false}}}
  });
  const out=evaluate({
    clusterId:'c1',clusterName:'C1',nodes,csvs:[],vms:[],
    capacity:capacityModel(nodes,[]),thresholdPolicy:policy,
    signals:[{severity:'warning',category:'collection',resource:'C1',title:'Collector signal',message:'still visible'}]
  });
  assert.equal(out.alerts.some(a=>a.title.startsWith('Host CPU')),false);
  assert.ok(out.alerts.some(a=>a.title==='Collector signal'));
});

test('resource alert-family override takes precedence over a disabled cluster family',()=>{
  const nodes=[
    {name:'N1',state:'Up',cpuPercent:95,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Up',cpuPercent:95,memoryTotalBytes:100,memoryFreeBytes:50}
  ];
  const policy=normalizeThresholdPolicy({
    families:{
      clusters:{c1:{hostCpu:false}},
      resources:{c1:{host:{N1:{hostCpu:true}}}}
    }
  });
  const out=evaluate({clusterId:'c1',clusterName:'C1',nodes,csvs:[],vms:[],capacity:capacityModel(nodes,[]),thresholdPolicy:policy});
  assert.ok(out.alerts.some(a=>a.title==='Host CPU critical'&&a.resource==='N1'));
  assert.equal(out.alerts.some(a=>a.title==='Host CPU critical'&&a.resource==='N2'),false);
});

test('failure-capacity targets remain configurable only for modeled scenarios',()=>{
  const nodes=[1,2,3,4].map(i=>({name:`N${i}`,state:'Up',memoryTotalBytes:100,memoryFreeBytes:50}));
  const vms=[{name:'VM1',state:'Running',memoryAssignedBytes:150,memoryStartupBytes:150}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.survivableNodeFailures,2);

  const stricter=normalizeThresholdPolicy({
    global:{failureCapacityCriticalFailures:2,failureCapacityWarningFailures:3}
  });
  const out=evaluate({clusterId:'fc',clusterName:'FC',nodes,csvs:[],vms,capacity,thresholdPolicy:stricter});
  assert.ok(out.alerts.some(a=>a.title==='N+3 capacity unavailable'&&a.severity==='warning'));

  const twoNodes=nodes.slice(0,2);
  const twoCapacity=capacityModel(twoNodes,[{name:'VM2',state:'Running',memoryAssignedBytes:50,memoryStartupBytes:50}]);
  const two=evaluate({clusterId:'fc2',clusterName:'FC2',nodes:twoNodes,csvs:[],vms:[],capacity:twoCapacity,thresholdPolicy:stricter});
  assert.equal(two.alerts.some(a=>a.title==='N+3 capacity unavailable'),false);
});

test('collection and CAU alert families are independently controllable',()=>{
  const nodes=[{name:'N1',state:'Up',cpuPercent:10,memoryTotalBytes:100,memoryFreeBytes:50}];
  const policy=normalizeThresholdPolicy({
    families:{clusters:{c1:{collection:false,cau:true}}}
  });
  const out=evaluate({
    clusterId:'c1',clusterName:'C1',nodes,csvs:[],vms:[],capacity:capacityModel(nodes,[]),thresholdPolicy:policy,
    signals:[{severity:'warning',category:'collection',resource:'C1',title:'Collection incomplete',message:'x'}],
    cau:{available:true,configured:true,enabled:false,lastSuccessfulRunAt:new Date().toISOString(),lastRun:{result:'Succeeded'},nodeBuilds:[],buildMismatch:false}
  });
  assert.equal(out.alerts.some(a=>a.title==='Collection incomplete'),false);
  assert.ok(out.alerts.some(a=>a.title==='CAU self-updating disabled'));
});


test('resource-scoped alerts keep explicit resource kinds for maintenance matching',()=>{
  const nodes=[{
    name:'NODE01',
    state:'Up',
    cpuPercent:95,
    memoryTotalBytes:100,
    memoryFreeBytes:50,
    pendingReboot:false
  }];
  const csvs=[{
    name:'CSV01',
    usedPercent:95,
    redirected:false,
    latencyMs:2,
    projectedFullDays:null
  }];
  const vms=[{
    id:'vm1',
    name:'APP01',
    host:'NODE01',
    state:'Running',
    checkpointCount:1,
    oldestCheckpointAgeDays:10,
    recentHostMoves24h:0
  }];
  const out=evaluate({
    clusterId:'c-resource-kind',
    clusterName:'HV-RESOURCE-KIND',
    nodes,
    csvs,
    vms,
    capacity:{available:false,reason:'test telemetry gap',scenarios:[]}
  });

  assert.equal(out.alerts.find(alert=>alert.title==='CSV capacity critical')?.resourceKind,'csv');
  assert.equal(out.alerts.find(alert=>alert.title==='Host CPU critical')?.resourceKind,'host');
  assert.equal(out.alerts.find(alert=>alert.title==='Stale VM checkpoint')?.resourceKind,'vm');
  assert.equal(out.alerts.find(alert=>alert.title==='Failure capacity model unavailable')?.resourceKind,'cluster');
});


test('0.8 CPU-aware failure capacity uses observed load and logical-processor capacity transparently',()=>{
  const nodes=[
    {name:'N1',state:'Up',logicalProcessorCount:8,cpuPercent:25,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Up',logicalProcessorCount:4,cpuPercent:50,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N3',state:'Up',logicalProcessorCount:4,cpuPercent:25,memoryTotalBytes:100,memoryFreeBytes:50}
  ];
  const vms=[{name:'VM1',host:'N1',state:'Running',memoryAssignedBytes:120,memoryStartupBytes:120}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.modelVersion,2);
  assert.equal(capacity.available,true);
  assert.equal(capacity.totalLogicalProcessors,16);
  assert.equal(capacity.observedCpuDemandProcessorPercent,500);
  assert.equal(capacity.currentCpuHeadroomPercent,68.8);
  assert.equal(capacity.currentMemoryHeadroomPercent,60);
  assert.equal(capacity.scenarios[0].memoryHeadroomPercent,40);
  assert.equal(capacity.scenarios[0].cpuHeadroomPercent,37.5);
  assert.equal(capacity.scenarios[0].sufficient,true);
  assert.equal(capacity.scenarios[1].cpuHeadroomPercent,-25);
  assert.equal(capacity.scenarios[1].sufficient,false);
  assert.equal(capacity.survivableNodeFailures,1);
  assert.match(capacity.modelBasis,/not a scheduler guarantee/);
});

test('0.8 combined failure capacity fails closed when CPU capacity is unknown',()=>{
  const nodes=[
    {name:'N1',state:'Up',logicalProcessorCount:8,cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Up',logicalProcessorCount:null,cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:50}
  ];
  const vms=[{name:'VM1',state:'Running',memoryAssignedBytes:40,memoryStartupBytes:40}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.memoryAvailable,true);
  assert.equal(capacity.cpuAvailable,false);
  assert.equal(capacity.available,false);
  assert.equal(capacity.survivableNodeFailures,null);
  assert.match(capacity.reason,/logical-processor capacity/);
  const out=evaluate({clusterId:'cpu-unknown',clusterName:'CPU-UNKNOWN',nodes,csvs:[],vms,capacity});
  assert.ok(out.alerts.some(alert=>alert.title==='Failure capacity model unavailable'));
});

test('0.8 placement model reports raw VM-count and modeled-memory spread without a synthetic score',()=>{
  const nodes=[
    {name:'N1',state:'Up',cpuPercent:70,memoryTotalBytes:100,memoryFreeBytes:20},
    {name:'N2',state:'Up',cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:70}
  ];
  const vms=[
    {name:'A',host:'N1',state:'Running',memoryAssignedBytes:40,memoryStartupBytes:40},
    {name:'B',host:'N1',state:'Running',memoryAssignedBytes:30,memoryStartupBytes:40},
    {name:'C',host:'N2',state:'Running',memoryAssignedBytes:20,memoryStartupBytes:20}
  ];
  const placement=placementModel(nodes,vms);
  assert.equal(placement.available,true);
  assert.equal(placement.runningVmCount,3);
  assert.equal(placement.vmCountSpread,1);
  assert.equal(placement.modeledMemoryUtilizationSpreadPercent,60);
  assert.equal(placement.cpuUtilizationSpreadPercent,50);
  assert.equal(placement.mostLoadedHost,'N1');
  assert.equal(placement.leastLoadedHost,'N2');
  assert.equal(Object.hasOwn(placement,'score'),false);
});

test('0.8 placement model withholds claims when VM ownership or memory evidence is incomplete',()=>{
  const nodes=[{name:'N1',state:'Up',cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:50}];
  const vms=[{name:'A',host:'UNKNOWN',state:'Running',memoryAssignedBytes:20,memoryStartupBytes:20}];
  const placement=placementModel(nodes,vms,{vmInventoryComplete:false});
  assert.equal(placement.available,false);
  assert.equal(placement.vmCountSpread,null);
  assert.equal(placement.modeledMemoryUtilizationSpreadPercent,null);
  assert.match(placement.reason,/inventory is incomplete/);
  assert.match(placement.reason,/no eligible owner host/);
});


test('0.8 CPU failure model counts observed demand on Paused hosts while excluding their capacity',()=>{
  const nodes=[
    {name:'N1',state:'Up',logicalProcessorCount:8,cpuPercent:25,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Up',logicalProcessorCount:8,cpuPercent:25,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N3',state:'Paused',logicalProcessorCount:8,cpuPercent:50,memoryTotalBytes:100,memoryFreeBytes:50}
  ];
  const vms=[{name:'VM1',host:'N3',state:'Running',memoryAssignedBytes:50,memoryStartupBytes:50}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.available,true);
  assert.equal(capacity.totalLogicalProcessors,16);
  assert.equal(capacity.observedCpuDemandProcessorPercent,800);
  assert.equal(capacity.currentCpuHeadroomPercent,50);
  assert.equal(capacity.scenarios[0].cpuHeadroomPercent,0);
  assert.equal(capacity.scenarios[0].cpuSufficient,true);
});


test('0.8 CPU capacity fails closed when a running VM owner lacks Up/Paused host telemetry',()=>{
  const nodes=[
    {name:'N1',state:'Up',logicalProcessorCount:8,cpuPercent:25,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Down',logicalProcessorCount:null,cpuPercent:null,memoryTotalBytes:null,memoryFreeBytes:null}
  ];
  const vms=[{name:'VM-DOWN-OWNER',host:'N2',state:'Running',memoryAssignedBytes:20,memoryStartupBytes:20}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.memoryAvailable,true);
  assert.equal(capacity.cpuAvailable,false);
  assert.equal(capacity.available,false);
  assert.equal(capacity.currentCpuHeadroomPercent,null);
  assert.equal(capacity.survivableNodeFailures,null);
  assert.match(capacity.cpuReason,/running VM.*without usable Up\/Paused CPU telemetry/);
});


test('0.8 preserves proven memory-capacity alerts when combined CPU capacity is unknown',()=>{
  const nodes=[
    {name:'N1',state:'Up',logicalProcessorCount:8,cpuPercent:20,memoryTotalBytes:100,memoryFreeBytes:50},
    {name:'N2',state:'Up',logicalProcessorCount:null,cpuPercent:null,memoryTotalBytes:100,memoryFreeBytes:50}
  ];
  const vms=[{name:'BIG',host:'N1',state:'Running',memoryAssignedBytes:150,memoryStartupBytes:150}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.memoryAvailable,true);
  assert.equal(capacity.cpuAvailable,false);
  assert.equal(capacity.scenarios[0].memorySufficient,false);
  const out=evaluate({clusterId:'dimensional',clusterName:'DIMENSIONAL',nodes,csvs:[],vms,capacity});
  assert.ok(out.alerts.some(alert=>alert.title==='Failure capacity model unavailable'));
  const memoryAlert=out.alerts.find(alert=>alert.title==='N+1 memory capacity unavailable');
  assert.ok(memoryAlert);
  assert.equal(memoryAlert.severity,'critical');
  assert.match(memoryAlert.message,/combined CPU\/memory capacity remains Unknown/);
});

test('0.8 combined capacity alert names observed CPU headroom when CPU is the limiting dimension',()=>{
  const nodes=[
    {name:'N1',state:'Up',logicalProcessorCount:8,cpuPercent:55,memoryTotalBytes:200,memoryFreeBytes:100},
    {name:'N2',state:'Up',logicalProcessorCount:8,cpuPercent:55,memoryTotalBytes:200,memoryFreeBytes:100}
  ];
  const vms=[{name:'VM1',host:'N1',state:'Running',memoryAssignedBytes:50,memoryStartupBytes:50}];
  const capacity=capacityModel(nodes,vms);
  assert.equal(capacity.available,true);
  assert.equal(capacity.scenarios[0].memorySufficient,true);
  assert.equal(capacity.scenarios[0].cpuSufficient,false);
  const out=evaluate({clusterId:'cpu-limit',clusterName:'CPU-LIMIT',nodes,csvs:[],vms,capacity});
  const alert=out.alerts.find(item=>item.title==='N+1 capacity unavailable');
  assert.ok(alert);
  assert.match(alert.message,/observed CPU headroom/);
  assert.doesNotMatch(alert.message,/enough modeled memory capacity/);
});
