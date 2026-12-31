// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {mockClusterIdentity} from '../src/mock.mjs';

test('scoped mock cluster identity override models endpoint aliases without collapsing unrelated clusters',()=>{
  const previousIdentity=process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY;
  const previousEndpoints=process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY_ENDPOINTS;
  try{
    process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY='44444444-4444-4444-8444-444444444444';
    process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY_ENDPOINTS='alias-a.local, alias-b.local';

    assert.equal(mockClusterIdentity('ALIAS-A.LOCAL'),'44444444-4444-4444-8444-444444444444');
    assert.equal(mockClusterIdentity('alias-b.local'),'44444444-4444-4444-8444-444444444444');
    assert.notEqual(mockClusterIdentity('unrelated.local'),'44444444-4444-4444-8444-444444444444');
  }finally{
    if(previousIdentity===undefined)delete process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY;
    else process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY=previousIdentity;
    if(previousEndpoints===undefined)delete process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY_ENDPOINTS;
    else process.env.HYPERWATCH_MOCK_CLUSTER_IDENTITY_ENDPOINTS=previousEndpoints;
  }
});
