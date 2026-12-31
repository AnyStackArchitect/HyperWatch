// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {capacityModel, placementModel} from '../src/health.mjs';

const GiB=1024**3;

test('synthetic 64-host and 8192-VM inventory remains deterministic and balanced',()=>{
  const nodes=Array.from({length:64},(_,index)=>({
    name:`HV${String(index+1).padStart(2,'0')}`,
    state:'Up',
    memoryTotalBytes:512*GiB,
    memoryFreeBytes:384*GiB,
    logicalProcessorCount:64,
    cpuPercent:25
  }));
  const vms=Array.from({length:8192},(_,index)=>({
    id:`vm-${index+1}`,
    name:`VM-${String(index+1).padStart(5,'0')}`,
    state:'Running',
    host:nodes[index%nodes.length].name,
    memoryAssignedBytes:GiB,
    memoryStartupBytes:GiB
  }));

  const capacity=capacityModel(nodes,vms,{vmInventoryComplete:true,vmInventoryExpectedCount:vms.length});
  assert.equal(capacity.available,true);
  assert.equal(capacity.memoryAvailable,true);
  assert.equal(capacity.cpuAvailable,true);
  assert.equal(capacity.totalMemoryBytes,64*512*GiB);
  assert.equal(capacity.modeledVmMemoryBytes,8192*GiB);
  assert.equal(capacity.totalLogicalProcessors,4096);
  assert.equal(capacity.currentMemoryHeadroomPercent,75);
  assert.equal(capacity.currentCpuHeadroomPercent,75);
  assert.equal(capacity.scenarios.length,3);
  assert.equal(capacity.memorySurvivableNodeFailures,3);
  assert.equal(capacity.cpuSurvivableNodeFailures,3);
  assert.equal(capacity.survivableNodeFailures,3);
  assert.deepEqual(
    capacity.scenarios.map(s=>({
      failures:s.failures,
      remainingMemoryGiB:s.remainingCapacityBytes/GiB,
      memoryHeadroom:s.memoryHeadroomPercent,
      remainingLogicalProcessors:s.remainingLogicalProcessors,
      cpuHeadroom:s.cpuHeadroomPercent,
      sufficient:s.sufficient
    })),
    [
      {failures:1,remainingMemoryGiB:32256,memoryHeadroom:74.6,remainingLogicalProcessors:4032,cpuHeadroom:74.6,sufficient:true},
      {failures:2,remainingMemoryGiB:31744,memoryHeadroom:74.2,remainingLogicalProcessors:3968,cpuHeadroom:74.2,sufficient:true},
      {failures:3,remainingMemoryGiB:31232,memoryHeadroom:73.8,remainingLogicalProcessors:3904,cpuHeadroom:73.8,sufficient:true}
    ]
  );

  const placement=placementModel(nodes,vms,{vmInventoryComplete:true});
  assert.equal(placement.available,true);
  assert.equal(placement.runningVmCount,8192);
  assert.equal(placement.hosts.length,64);
  assert.equal(placement.vmCountSpread,0);
  assert.equal(placement.modeledMemoryUtilizationSpreadPercent,0);
  assert.equal(placement.cpuUtilizationSpreadPercent,0);
  for(const host of placement.hosts){
    assert.equal(host.runningVmCount,128);
    assert.equal(host.modeledVmMemoryBytes,128*GiB);
    assert.equal(host.modeledMemoryUtilizationPercent,25);
  }
});

test('large inventory still fails closed when one running VM owner is unobserved',()=>{
  const nodes=Array.from({length:64},(_,index)=>({
    name:`HV${index+1}`,
    state:'Up',
    memoryTotalBytes:512*GiB,
    logicalProcessorCount:64,
    cpuPercent:20
  }));
  const vms=Array.from({length:8192},(_,index)=>({
    name:`VM-${index+1}`,
    state:'Running',
    host:index===8191?'MISSING-HOST':nodes[index%nodes.length].name,
    memoryAssignedBytes:GiB,
    memoryStartupBytes:GiB
  }));
  const capacity=capacityModel(nodes,vms,{vmInventoryComplete:true});
  assert.equal(capacity.cpuAvailable,false);
  assert.equal(capacity.available,false);
  assert.match(capacity.cpuReason,/without usable Up\/Paused CPU telemetry/);

  const placement=placementModel(nodes,vms,{vmInventoryComplete:true});
  assert.equal(placement.available,false);
  assert.match(placement.reason,/no eligible owner host/);
});
