// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  defaultNotificationPolicy,
  normalizeNotificationPolicy,
  notificationPolicyAllows,
  notificationPolicyFromLegacySmtp,
  notificationPolicySchemaForClient
} from '../src/notification-policy.mjs';

const transition=(type='new',severity='warning',category='storage')=>({
  type,
  alert:{severity,category}
});

test('notification policy defaults preserve established email routing behavior',()=>{
  const policy=defaultNotificationPolicy();
  assert.equal(policy.minSeverity,'warning');
  assert.equal(policy.events.new,true);
  assert.equal(policy.events.escalated,true);
  assert.equal(policy.events.resolved,true);
  assert.equal(policy.categories.storage,true);
});

test('legacy SMTP routing migrates into the default notification policy',()=>{
  const policy=notificationPolicyFromLegacySmtp({
    minSeverity:'critical',
    sendResolved:false,
    to:'Ops@contoso.com; second@contoso.com'
  });
  assert.equal(policy.minSeverity,'critical');
  assert.equal(policy.events.resolved,false);
  assert.deepEqual(policy.recipients,['Ops@contoso.com','second@contoso.com']);
});

test('notification policy filters severity, lifecycle, and category independently',()=>{
  const policy=normalizeNotificationPolicy({
    minSeverity:'critical',
    events:{new:true,escalated:false,resolved:true},
    categories:{storage:true,compute:false},
    recipients:['ops@contoso.com']
  });
  assert.equal(notificationPolicyAllows(policy,transition('new','critical','storage')),true);
  assert.equal(notificationPolicyAllows(policy,transition('new','warning','storage')),false);
  assert.equal(notificationPolicyAllows(policy,transition('escalated','critical','storage')),false);
  assert.equal(notificationPolicyAllows(policy,transition('resolved','critical','compute')),false);
});

test('notification policy validates recipients and boolean policy fields',()=>{
  assert.throws(()=>normalizeNotificationPolicy({recipients:['Display Name <ops@contoso.com>']}),/invalid email address/);
  assert.throws(()=>normalizeNotificationPolicy({events:{new:'yes'}}),/true or false/);
  assert.throws(()=>normalizeNotificationPolicy({categories:{madeUp:true}}),/unknown key/);
});

test('notification recipient normalization is case-insensitive and deduplicated',()=>{
  const policy=normalizeNotificationPolicy({recipients:'Ops@contoso.com, ops@contoso.com;alerts@contoso.com'});
  assert.deepEqual(policy.recipients,['Ops@contoso.com','alerts@contoso.com']);
});


test('unknown notification categories fail closed until explicitly modeled',()=>{
  const policy=normalizeNotificationPolicy({
    minSeverity:'warning',
    events:{new:true,escalated:true,resolved:true},
    categories:{storage:true},
    recipients:['ops@contoso.com']
  });
  assert.equal(notificationPolicyAllows(policy,transition('new','critical','future-category')),false);
});

test('Step 2 notification schema marks standalone-applicable categories explicitly',()=>{
  const categories=notificationPolicySchemaForClient().categories;
  const standalone=categories.filter(item=>item.applies?.includes('standalone')).map(item=>item.key).sort();
  assert.deepEqual(standalone,['collection','compute','maintenance','notification','operations']);
  for(const key of ['storage','capacity','cluster','patching','resiliency']){
    assert.deepEqual(categories.find(item=>item.key===key)?.applies,['cluster']);
  }
});
