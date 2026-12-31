// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {collectStandalone, testStandalone} from '../src/collector.mjs';

const endpoint=process.argv[2];
if(!endpoint) throw new Error('Standalone endpoint is required.');
process.env.HYPERWATCH_COLLECTOR_MODE='powershell';
process.env.HYPERWATCH_POWERSHELL=process.env.HYPERWATCH_POWERSHELL || 'powershell.exe';

const probe={
  id:'live-standalone',
  name:endpoint,
  endpoint,
  targetType:'standalone',
  stableIdentity:null,
  pollIntervalSeconds:60,
  enabled:true,
  collectionProfileId:'primary',
  configurationRevision:'live'
};

const diagnostic=await testStandalone(endpoint);
assert.equal(diagnostic.targetType,'standalone');
assert.equal(diagnostic.ok,true,'standalone permission/collection test did not pass');
assert.ok(diagnostic.stableIdentity,'standalone stable host identity was not proven');
assert.equal(diagnostic.vmInventoryComplete,true,'standalone VM inventory completeness was not proven');

const snapshot=await collectStandalone(probe);
assert.equal(snapshot.targetType,'standalone');
assert.ok(snapshot.stableIdentity,'normalized standalone snapshot lost stable identity');
assert.equal(snapshot.csvs.length,0,'standalone snapshot exposed CSV rows');
assert.equal(Object.hasOwn(snapshot,'quorum'),false,'standalone snapshot exposed quorum');
assert.equal(Object.hasOwn(snapshot,'cau'),false,'standalone snapshot exposed CAU');
assert.equal(Object.hasOwn(snapshot,'capacity'),false,'standalone snapshot exposed cluster capacity');
assert.equal(Object.hasOwn(snapshot,'placement'),false,'standalone snapshot exposed cluster placement');
assert.equal(snapshot.health.resiliency,null,'standalone health assigned a cluster resiliency score');
assert.equal(snapshot.vmInventory.complete,true,'normalized standalone VM inventory is incomplete');
assert.equal(snapshot.vmInventory.identityVerified,true,'normalized standalone VM identity proof is incomplete');

console.log(JSON.stringify({
  ok:true,
  targetType:snapshot.targetType,
  stableIdentity:snapshot.stableIdentity,
  hosts:snapshot.nodes.length,
  vms:snapshot.vms.length,
  storageRows:snapshot.storage.length,
  csvs:snapshot.csvs.length,
  vmInventory:snapshot.vmInventory,
  health:snapshot.health,
  alerts:snapshot.alerts
}));
