// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';

const root=fs.mkdtempSync(path.join(os.tmpdir(),'hyperwatch-step2-targets-'));
process.env.HYPERWATCH_DATA_DIR=root;
process.env.NODE_ENV='test';
const state=await import('../src/db.mjs?step2-targets='+crypto.randomUUID());

test.after(()=>{
  try { state.db.close(); } catch {}
  fs.rmSync(root,{recursive:true,force:true});
});

test('cluster and standalone targets share one database without changing legacy cluster-id persistence',()=>{
  state.insertTarget({
    id:'cluster-1',name:'Cluster 1',endpoint:'cluster1.contoso.local',targetType:'cluster',
    stableIdentity:'cluster-guid-1',pollIntervalSeconds:60,enabled:true,collectionProfileId:'primary',
    createdAt:'2026-10-02T00:00:00.000Z'
  });
  state.insertTarget({
    id:'standalone-1',name:'Standalone 1',endpoint:'hv01.contoso.local',targetType:'standalone',
    stableIdentity:'host-guid-1',pollIntervalSeconds:60,enabled:true,collectionProfileId:'primary',
    createdAt:'2026-10-02T00:00:01.000Z'
  });
  assert.deepEqual(state.listTargets().map(target=>[target.id,target.targetType]),[
    ['cluster-1','cluster'],['standalone-1','standalone']
  ]);
  assert.equal(state.getTarget('standalone-1').stableIdentity,'host-guid-1');
  assert.equal(state.getCluster('standalone-1').targetType,'standalone');
  const columns=new Set(state.db.prepare('PRAGMA table_info(snapshots)').all().map(row=>row.name));
  assert.ok(columns.has('cluster_id'));
  assert.equal(columns.has('target_id'),false);
});

test('target endpoint and stable identity uniqueness fail closed case-insensitively',()=>{
  assert.throws(()=>state.insertTarget({
    id:'endpoint-dup',name:'Dup',endpoint:'HV01.CONTOSO.LOCAL',targetType:'standalone',
    stableIdentity:'host-guid-2',pollIntervalSeconds:60,enabled:true,collectionProfileId:'primary',
    createdAt:'2026-10-02T00:00:02.000Z'
  }),/UNIQUE constraint failed/);
  assert.throws(()=>state.insertTarget({
    id:'identity-dup',name:'Dup Identity',endpoint:'hv02.contoso.local',targetType:'standalone',
    stableIdentity:'HOST-GUID-1',pollIntervalSeconds:60,enabled:true,collectionProfileId:'primary',
    createdAt:'2026-10-02T00:00:03.000Z'
  }),/UNIQUE constraint failed/);
});
