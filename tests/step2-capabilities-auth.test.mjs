// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeMonitoringCapabilities} from '../src/capabilities.mjs';
import {accessPolicy} from '../src/auth.mjs';

test('monitoring capabilities are explicit, deduplicated, and fail closed',()=>{
  assert.deepEqual(normalizeMonitoringCapabilities('standalone,cluster,standalone'),['cluster','standalone']);
  assert.deepEqual(normalizeMonitoringCapabilities('standalone'),['standalone']);
  assert.throws(()=>normalizeMonitoringCapabilities(''),/At least one/);
  assert.throws(()=>normalizeMonitoringCapabilities('cluster,workgroup'),/Unsupported/);
});

test('neutral target API preserves Reader Operator Admin boundaries',()=>{
  assert.equal(accessPolicy('GET','/api/targets').requiredRole,'Reader');
  assert.equal(accessPolicy('GET','/api/targets/id').requiredRole,'Reader');
  assert.equal(accessPolicy('POST','/api/targets/id/refresh').requiredRole,'Operator');
  assert.equal(accessPolicy('POST','/api/targets').requiredRole,'Admin');
  assert.equal(accessPolicy('POST','/api/targets/test').requiredRole,'Admin');
  assert.equal(accessPolicy('PUT','/api/targets/id').requiredRole,'Admin');
  assert.equal(accessPolicy('DELETE','/api/targets/id').requiredRole,'Admin');
  assert.equal(accessPolicy('POST','/api/targets/id/test').requiredRole,'Admin');
  assert.equal(accessPolicy('POST','/api/targets/id/transition').requiredRole,'Admin');
});
