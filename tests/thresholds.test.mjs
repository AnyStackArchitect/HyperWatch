// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_THRESHOLDS,
  defaultThresholdPolicy,
  normalizeThresholdPolicy,
  resolveThresholds,
  resolveAlertFamilyEnabled,
  clearClusterThresholds,
  thresholdSchemaForClient,
  alertFamilySchemaForClient
} from '../src/thresholds.mjs';

test('default threshold policy matches established HyperWatch behavior',()=>{
  const policy=defaultThresholdPolicy();
  assert.equal(policy.global.csvCapacityWarningPercent,80);
  assert.equal(policy.global.csvCapacityCriticalPercent,90);
  assert.equal(policy.global.staleCheckpointWarningDays,7);
});

test('cluster thresholds override globals without changing unrelated values',()=>{
  const policy=normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,hostCpuWarningPercent:75,hostCpuCriticalPercent:95},
    clusters:{c1:{hostCpuWarningPercent:70}}
  });
  const effective=resolveThresholds(policy,'c1','host','NODE01');
  assert.equal(effective.hostCpuWarningPercent,70);
  assert.equal(effective.hostCpuCriticalPercent,95);
  assert.equal(effective.csvCapacityWarningPercent,80);
});

test('resource thresholds override cluster values only for the matching resource',()=>{
  const policy=normalizeThresholdPolicy({
    global:DEFAULT_THRESHOLDS,
    clusters:{c1:{csvCapacityWarningPercent:75,csvCapacityCriticalPercent:92}},
    resources:{c1:{csv:{CSV01:{csvCapacityWarningPercent:70,csvCapacityCriticalPercent:88}}}}
  });
  assert.equal(resolveThresholds(policy,'c1','csv','CSV01').csvCapacityWarningPercent,70);
  assert.equal(resolveThresholds(policy,'c1','csv','CSV02').csvCapacityWarningPercent,75);
});

test('invalid warning and critical relationships are rejected',()=>{
  assert.throws(()=>normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,csvCapacityWarningPercent:95,csvCapacityCriticalPercent:90}
  }),/must be lower/);
});


test('resource overrides match Windows resource names case-insensitively',()=>{
  const policy=normalizeThresholdPolicy({
    global:DEFAULT_THRESHOLDS,
    resources:{c1:{csv:{CSV01:{csvCapacityWarningPercent:70,csvCapacityCriticalPercent:88}}}}
  });
  assert.equal(resolveThresholds(policy,'c1','csv','csv01').csvCapacityWarningPercent,70);
});

test('irrelevant resource threshold keys are ignored before validation',()=>{
  const policy=normalizeThresholdPolicy({
    global:DEFAULT_THRESHOLDS,
    resources:{c1:{host:{NODE01:{csvCapacityWarningPercent:-500,hostCpuWarningPercent:70}}}}
  });
  assert.equal(resolveThresholds(policy,'c1','host','NODE01').hostCpuWarningPercent,70);
  assert.equal(resolveThresholds(policy,'c1','host','NODE01').csvCapacityWarningPercent,80);
});

test('unsafe threshold scope keys are rejected',()=>{
  const raw=JSON.parse('{"global":{},"resources":{"c1":{"csv":{"__proto__":{"csvCapacityWarningPercent":70}}}}}');
  assert.throws(()=>normalizeThresholdPolicy(raw),/unsafe key/);
});


test('threshold values reject boolean and blank-string coercion',()=>{
  assert.throws(()=>normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,hostMemoryFreeCriticalPercent:true}
  }),/numeric value/);
  assert.throws(()=>normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,hostMemoryFreeCriticalPercent:'   '}
  }),/numeric value/);
});


test('alert-family inheritance resolves global, cluster, and resource overrides',()=>{
  const policy=normalizeThresholdPolicy({
    families:{
      global:{hostCpu:true,csvLatency:true},
      clusters:{c1:{hostCpu:false}},
      resources:{c1:{host:{NODE01:{hostCpu:true}}}}
    }
  });
  assert.equal(resolveAlertFamilyEnabled(policy,'c1','host','NODE01','hostCpu'),true);
  assert.equal(resolveAlertFamilyEnabled(policy,'c1','host','NODE02','hostCpu'),false);
  assert.equal(resolveAlertFamilyEnabled(policy,'c2','host','NODE02','hostCpu'),true);
});

test('alert-family resource names match case-insensitively',()=>{
  const policy=normalizeThresholdPolicy({
    families:{resources:{c1:{vm:{APP01:{staleCheckpoints:false}}}}}
  });
  assert.equal(resolveAlertFamilyEnabled(policy,'c1','vm','app01','staleCheckpoints'),false);
});

test('failure-capacity critical and warning targets must remain ordered',()=>{
  assert.throws(()=>normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,failureCapacityCriticalFailures:2,failureCapacityWarningFailures:2}
  }),/must be lower/);
});

test('clearing cluster policy removes threshold and alert-family overrides together',()=>{
  const policy=normalizeThresholdPolicy({
    clusters:{c1:{hostCpuWarningPercent:70}},
    resources:{c1:{host:{NODE01:{hostCpuWarningPercent:65}}}},
    families:{
      clusters:{c1:{hostCpu:false}},
      resources:{c1:{host:{NODE01:{hostCpu:true}}}}
    }
  });
  const cleared=clearClusterThresholds(policy,'c1');
  assert.equal(cleared.clusters.c1,undefined);
  assert.equal(cleared.resources.c1,undefined);
  assert.equal(cleared.families.clusters.c1,undefined);
  assert.equal(cleared.families.resources.c1,undefined);
});


test('collection failure thresholds preserve immediate-critical legacy behavior by default',()=>{
  const policy=normalizeThresholdPolicy({});
  const values=resolveThresholds(policy,'c1','cluster','HV1');
  assert.equal(values.collectionFailureWarningCount,1);
  assert.equal(values.collectionFailureCriticalCount,1);
});

test('Step 2 schema exposes only alert controls that standalone evaluation actually consumes',()=>{
  const standaloneThresholds=thresholdSchemaForClient()
    .filter(item=>item.applies?.includes('standalone'))
    .map(item=>item.key)
    .sort();
  assert.deepEqual(standaloneThresholds,[
    'collectionFailureCriticalCount',
    'collectionFailureWarningCount',
    'hostCpuCriticalPercent',
    'hostCpuWarningPercent',
    'hostMemoryFreeCriticalPercent',
    'hostMemoryFreeWarningPercent',
    'staleCheckpointWarningDays'
  ]);

  const standaloneFamilies=alertFamilySchemaForClient()
    .filter(item=>item.applies?.includes('standalone'))
    .map(item=>item.key)
    .sort();
  assert.deepEqual(standaloneFamilies,[
    'collection',
    'hostCpu',
    'hostMemory',
    'staleCheckpoints'
  ]);
});

test('collection failure warning may equal critical but cannot exceed it',()=>{
  assert.doesNotThrow(()=>normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,collectionFailureWarningCount:1,collectionFailureCriticalCount:1}
  }));
  assert.doesNotThrow(()=>normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,collectionFailureWarningCount:2,collectionFailureCriticalCount:4}
  }));
  assert.throws(()=>normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,collectionFailureWarningCount:4,collectionFailureCriticalCount:2}
  }),/less than or equal/);
});

test('count-based thresholds reject fractional values',()=>{
  assert.throws(()=>normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,collectionFailureWarningCount:1.5}
  }),/whole number/);
  assert.throws(()=>normalizeThresholdPolicy({
    global:{...DEFAULT_THRESHOLDS,failureCapacityCriticalFailures:1.5}
  }),/whole number/);
});
