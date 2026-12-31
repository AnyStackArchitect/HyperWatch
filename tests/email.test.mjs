// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {renderAlertEmail, sampleAlert} from '../src/email.mjs';

test('alert email includes storage context and HyperWatch deep link', () => {
  const sample = sampleAlert();
  const rendered = renderAlertEmail({
    ...sample,
    settings: {
      senderName:'HyperWatch',
      subjectPrefix:'[HyperWatch]',
      dashboardUrl:'https://hyperwatch.example.local/',
      includeDashboardLink:true
    }
  });

  assert.match(rendered.subject, /\[CRITICAL\]/);
  assert.match(rendered.text, /Cluster: HV-PROD-01/);
  assert.match(rendered.text, /Utilization: 94\.2%/);
  assert.match(rendered.text, /Affected VMs: 18/);
  assert.match(rendered.html, /Current context/);
  assert.match(rendered.html, /94\.2%/);
  assert.equal(rendered.dashboardUrl, 'https://hyperwatch.example.local/?cluster=preview-cluster');
});

test('resolved alert email changes lifecycle styling and label', () => {
  const sample = sampleAlert();
  sample.transition.type = 'resolved';
  sample.transition.alert.active = false;
  sample.transition.alert.resolvedAt = new Date().toISOString();

  const rendered = renderAlertEmail({...sample, settings:{subjectPrefix:'[HW]'}});
  assert.match(rendered.subject, /^\[HW\] \[RESOLVED\]/);
  assert.match(rendered.text, /^HyperWatch\nRESOLVED/m);
  assert.match(rendered.html, /RESOLVED/);
});

test('alert email escapes monitored values before rendering HTML', () => {
  const sample = sampleAlert();
  sample.transition.alert.clusterName = '<script>alert(1)</script>';
  sample.transition.alert.message = '<img src=x onerror=alert(1)>';

  const rendered = renderAlertEmail({...sample, settings:{}});
  assert.doesNotMatch(rendered.html, /<script>/);
  assert.doesNotMatch(rendered.html, /<img src=x/);
  assert.match(rendered.html, /&lt;script&gt;/);
  assert.match(rendered.html, /&lt;img src=x onerror=alert\(1\)&gt;/);
});

test('invalid dashboard URL is not emitted as an email link', () => {
  const sample = sampleAlert();
  const rendered = renderAlertEmail({
    ...sample,
    settings:{dashboardUrl:'javascript:alert(1)',includeDashboardLink:true}
  });
  assert.equal(rendered.dashboardUrl, '');
  assert.doesNotMatch(rendered.html, /Open in HyperWatch/);
});


test('email does not call an unestablished CSV trend stable', () => {
  const sample=sampleAlert();
  sample.snapshot.csvs[0].growthBytesPerDay=null;
  sample.snapshot.csvs[0].projectedFullDays=null;
  const rendered=renderAlertEmail({...sample,settings:{}});
  assert.match(rendered.text,/Growth: Trend unavailable/);
  assert.match(rendered.text,/Projected full: Trend unavailable/);
});


test('email withholds partial-history and low-confidence CSV forecasts instead of calling them stable', () => {
  const partial=sampleAlert();
  Object.assign(partial.snapshot.csvs[0],{
    growthBytesPerDay:100,projectedFullDays:null,forecastConfidence:'insufficient',
    forecastSampling:{incompleteHistory:true}
  });
  const partialRendered=renderAlertEmail({...partial,settings:{}});
  assert.match(partialRendered.text,/Growth: Trend unavailable/);
  assert.match(partialRendered.text,/Projected full: Trend unavailable/);
  assert.doesNotMatch(partialRendered.text,/Projected full: Stable/);

  const low=sampleAlert();
  Object.assign(low.snapshot.csvs[0],{
    growthBytesPerDay:100,projectedFullDays:null,forecastConfidence:'low',
    forecastSampling:{incompleteHistory:false}
  });
  const lowRendered=renderAlertEmail({...low,settings:{}});
  assert.match(lowRendered.text,/Growth: 100 B\/day/);
  assert.match(lowRendered.text,/Projected full: Forecast withheld \(low confidence\)/);
  assert.doesNotMatch(lowRendered.text,/Projected full: Stable/);
});

test('patching email separates successful CAU run from proven patch activity', () => {
  const now=new Date().toISOString();
  const rendered=renderAlertEmail({
    transition:{type:'new',alert:{
      clusterId:'cau',clusterName:'HV-CAU',severity:'warning',category:'patching',
      resource:'HV-CAU',title:'CAU run age warning',message:'Old CAU run',
      firstSeenAt:now,lastSeenAt:now,active:true
    }},
    snapshot:{
      cau:{mode:'Self-updating',lastRun:{result:'Succeeded',endedAt:now,nodesTotal:2,nodesSucceeded:2,nodesFailed:0},lastSuccessfulRunAt:now,lastPatchedAt:null,nodeBuilds:[],buildComparable:false,currentRun:{inProgress:false}},
      nodes:[],vms:[],csvs:[],health:{score:90,evidenceComplete:true},quorum:{healthy:true},capacity:{survivableNodeFailures:1}
    },
    settings:{}
  });
  assert.match(rendered.text,/Last CAU success:/);
  assert.match(rendered.text,/Last patch activity: Unknown/);
});


test('CAU email keeps missing node result data unknown', () => {
  const now=new Date().toISOString();
  const rendered=renderAlertEmail({
    transition:{type:'new',alert:{
      clusterId:'cau-empty',clusterName:'HV-CAU',severity:'warning',category:'patching',
      resource:'HV-CAU',title:'CAU status collection failed',message:'No node detail',
      firstSeenAt:now,lastSeenAt:now,active:true
    }},
    snapshot:{
      cau:{mode:'Remote/manual',lastRun:{result:'Unknown',nodesTotal:0,nodesSucceeded:0,nodesFailed:0},lastSuccessfulRunAt:null,lastPatchedAt:null,nodeBuilds:[],buildComparable:false,currentRun:{inProgress:false}},
      nodes:[],vms:[],csvs:[],health:{score:90,evidenceComplete:true},quorum:{healthy:true},capacity:{survivableNodeFailures:null}
    },
    settings:{}
  });
  assert.match(rendered.text,/Nodes succeeded: Unknown/);
  assert.match(rendered.text,/Nodes failed: Unknown/);
});


test('email renders missing numeric telemetry as Unknown instead of zero', () => {
  const now=new Date().toISOString();
  const rendered=renderAlertEmail({
    transition:{type:'new',alert:{
      clusterId:'unknown-num',clusterName:'HV-UNK',severity:'warning',category:'compute',
      resource:'NODE01',title:'Host telemetry incomplete',message:'Unknown values',
      firstSeenAt:now,lastSeenAt:now,active:true
    }},
    snapshot:{
      nodes:[{name:'NODE01',cpuPercent:null,memoryFreeBytes:null,memoryTotalBytes:null,vmCount:2,networkBytesPerSec:null,uptimeSeconds:null,pendingReboot:null,osVersion:'Unknown'}],
      csvs:[],vms:[],health:{score:88,evidenceComplete:true},quorum:{healthy:true},capacity:{survivableNodeFailures:null}
    },
    settings:{}
  });
  assert.match(rendered.text,/CPU: Unknown/);
  assert.match(rendered.text,/Free memory: Unknown/);
  assert.match(rendered.text,/Total memory: Unknown/);
  assert.match(rendered.text,/Network: Unknown/);
  assert.match(rendered.text,/Uptime: Unknown/);
  assert.doesNotMatch(rendered.text,/CPU: 0\.0%/);
  assert.doesNotMatch(rendered.text,/Free memory: 0 B/);
});

test('Step 2 standalone alert email never invents cluster-only context', () => {
  const now=new Date().toISOString();
  const baseAlert={
    clusterId:'standalone-1',
    clusterName:'HV-STANDALONE-01',
    targetType:'standalone',
    severity:'warning',
    firstSeenAt:now,
    lastSeenAt:now,
    active:true
  };
  const snapshot={
    targetType:'standalone',
    collectedAt:now,
    nodes:[{name:'HV-STANDALONE-01',state:'Up',cpuPercent:85,memoryFreeBytes:8*1024**3,memoryTotalBytes:32*1024**3,vmCount:3,networkBytesPerSec:null,uptimeSeconds:3600,pendingReboot:false,osVersion:'2025'}],
    vms:[{id:'vm1',name:'APP01',host:'HV-STANDALONE-01',state:'Running',cpuPercent:10,memoryAssignedBytes:4*1024**3,checkpointCount:1,oldestCheckpointAgeDays:14,vhdBytes:20*1024**3}],
    csvs:[],
    health:{score:88,evidenceComplete:true}
  };

  const compute=renderAlertEmail({
    transition:{type:'new',alert:{...baseAlert,category:'compute',resource:'HV-STANDALONE-01',resourceKind:'host',title:'Host CPU high',message:'Host CPU is high.'}},
    snapshot,
    settings:{dashboardUrl:'https://hyperwatch.example.local/',includeDashboardLink:true}
  });
  assert.match(compute.text,/Environment: HV-STANDALONE-01/);
  assert.doesNotMatch(compute.text,/Cluster: HV-STANDALONE-01/);
  assert.match(compute.text,/VMs: 3/);
  assert.doesNotMatch(compute.text,/Clustered VMs:/);
  assert.equal(compute.dashboardUrl,'https://hyperwatch.example.local/?target=standalone-1');

  const operations=renderAlertEmail({
    transition:{type:'new',alert:{...baseAlert,category:'operations',resource:'APP01',resourceKind:'vm',title:'Stale VM checkpoint',message:'Checkpoint is stale.'}},
    snapshot,
    settings:{}
  });
  assert.match(operations.text,/Checkpoints: 1/);
  assert.doesNotMatch(operations.text,/\nCSV:/);

  const collection=renderAlertEmail({
    transition:{type:'new',alert:{...baseAlert,category:'collection',resource:'HV-STANDALONE-01',resourceKind:'standalone',title:'Collection failed',message:'Collection failed.'}},
    snapshot,
    settings:{}
  });
  assert.match(collection.text,/Host telemetry: 1\/1 Up/);
  assert.doesNotMatch(collection.text,/Quorum:/);
  assert.doesNotMatch(collection.text,/N\+ survivability:/);
});

test('Step 2 standalone-only email preview uses a standalone sample', () => {
  const sample=sampleAlert('standalone');
  assert.equal(sample.transition.alert.targetType,'standalone');
  assert.equal(sample.snapshot.targetType,'standalone');
  assert.equal(sample.transition.alert.category,'compute');
  assert.equal(sample.snapshot.csvs.length,0);
  const rendered=renderAlertEmail({...sample,settings:{}});
  assert.match(rendered.text,/Environment: HV-STANDALONE-01/);
  assert.match(rendered.text,/VMs: 2/);
  assert.doesNotMatch(rendered.text,/Clustered VMs:/);
  assert.doesNotMatch(rendered.text,/Quorum:/);
  assert.doesNotMatch(rendered.text,/N\+ survivability:/);
});

test('storage email qualifies affected VM count when clustered inventory is incomplete', () => {
  const sample=sampleAlert();
  sample.snapshot.vmInventory={complete:false,expectedCount:3,collectedCount:1};
  sample.snapshot.vms=[{name:'VM1',csv:'CSV03'}];
  const rendered=renderAlertEmail({...sample,settings:{}});
  assert.match(rendered.text,/Affected VMs: 1 detailed; clustered VM inventory incomplete/);
});


test('post-maintenance active alert email is labeled ACTIVE rather than a fresh warning', () => {
  const sample=sampleAlert();
  sample.transition.maintenanceRecovery=true;
  sample.transition.maintenanceEndedAt=new Date().toISOString();
  sample.transition.alert.message='Condition remains active after maintenance ended. CSV03 is still full.';

  const rendered=renderAlertEmail({...sample,settings:{subjectPrefix:'[HW]'}});
  assert.match(rendered.subject,/^\[HW\] \[ACTIVE\]/);
  assert.match(rendered.text,/Condition remained active after maintenance ended/);
  assert.match(rendered.text,/Condition remains active after maintenance ended/);
  assert.match(rendered.html,/ACTIVE/);
});
