// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';import assert from 'node:assert/strict';
import {snapshotActionEligibility as eligible,effectiveCollectorMode} from '../src/snapshot-evidence.mjs';
const now=Date.now(),at=new Date(now).toISOString(),vm={id:'abc',state:'Running'};
const cluster={enabled:true,endpoint:'hv.local',configurationRevision:'rev1',lastSuccessfulPollAt:at,pollIntervalSeconds:60};
const snapshot={collectedAt:at,collection:{configurationRevision:'rev1',endpoint:'hv.local',mode:effectiveCollectorMode()},vmInventory:{complete:true,identityVerified:true,expectedIds:['abc'],observedIds:['abc'],expectedCount:1,collectedCount:1},vms:[vm]};
test('HW-05 fresh current-connection proof is required for every RDP action',()=>{
 assert.equal(eligible(cluster,snapshot,vm,now).available,true);
 for(const change of [{enabled:false},{lastError:'timeout'},{configurationRevision:'rev2'},{endpoint:'other.local'},{lastSuccessfulPollAt:'invalid'}])assert.equal(eligible({...cluster,...change},snapshot,vm,now).available,false);
 for(const change of [{collection:null},{collectedAt:new Date(now-600000).toISOString()},{collectedAt:new Date(now+600000).toISOString()},{vmInventory:{complete:true,identityVerified:false}}])assert.equal(eligible(cluster,{...snapshot,...change},vm,now).available,false);
 assert.equal(eligible(cluster,snapshot,{id:'wrong'},now).available,false);
 assert.equal(eligible(cluster,{...snapshot,vmInventory:{...snapshot.vmInventory,observedIds:['wrong']}},vm,now).available,false);
 assert.equal(eligible(cluster,{...snapshot,collection:{...snapshot.collection,mode:'not-current'}},vm,now).available,false);
});

test('Step 2 RDP evidence failures use environment-neutral operator messages',()=>{
 const disabled=eligible({...cluster,enabled:false},snapshot,vm,now);
 assert.equal(disabled.state,'cluster-disabled');
 assert.match(disabled.reason,/Hyper-V environment/);
 assert.doesNotMatch(disabled.reason,/this cluster/i);

 const inventory=eligible(cluster,{...snapshot,vmInventory:{...snapshot.vmInventory,identityVerified:false}},vm,now);
 assert.equal(inventory.state,'inventory-unverified');
 assert.match(inventory.reason,/current environment inventory/);
 assert.doesNotMatch(inventory.reason,/clustered VM/i);
});
