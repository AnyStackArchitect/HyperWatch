// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  maintenanceMatchesAlert,
  maintenanceStatus,
  normalizeMaintenanceWindow,
  maintenanceSchemaForClient
} from '../src/maintenance.mjs';

const base = {
  scopeType:'cluster',
  clusterId:'c1',
  startsAt:'2026-09-26T20:00:00.000Z',
  endsAt:'2026-09-26T22:00:00.000Z',
  reason:'Planned storage work',
  description:'Moving paths during the approved change.'
};

test('maintenance window normalizes scheduled and manual-until-ended forms',()=>{
  const scheduled=normalizeMaintenanceWindow(base);
  assert.equal(scheduled.startsAt,'2026-09-26T20:00:00.000Z');
  assert.equal(scheduled.endsAt,'2026-09-26T22:00:00.000Z');

  const manual=normalizeMaintenanceWindow({...base,endsAt:null});
  assert.equal(manual.endsAt,null);
});

test('maintenance scope validation keeps global, environment, and resource forms explicit',()=>{
  assert.throws(()=>normalizeMaintenanceWindow({...base,scopeType:'global'}),/cannot include an environment/);
  assert.throws(()=>normalizeMaintenanceWindow({...base,scopeType:'cluster',clusterId:''}),/require an environment/);
  assert.throws(()=>normalizeMaintenanceWindow({...base,scopeType:'resource',resources:[]}),/at least one selected resource/);

  const resource=normalizeMaintenanceWindow({
    ...base,
    scopeType:'resource',
    resources:[
      {kind:'vm',name:'APP01'},
      {kind:'VM',name:'app01'},
      {kind:'host',name:'NODE01'}
    ]
  });
  assert.deepEqual(resource.resources,[{kind:'vm',name:'APP01'},{kind:'host',name:'NODE01'}]);
});

test('Step 2 maintenance client schema keeps the legacy cluster key but labels it as an environment',()=>{
  const schema=maintenanceSchemaForClient();
  assert.deepEqual(schema.scopeTypes.find(item=>item.key==='cluster'),{key:'cluster',label:'Environment'});
  assert.equal(schema.scopeTypes.some(item=>item.label==='Cluster'),false);
});

test('maintenance description accepts normalized multiline change context without weakening single-line fields',()=>{
  const normalized=normalizeMaintenanceWindow({
    ...base,
    description:'First line\r\nSecond line\rThird line'
  });
  assert.equal(normalized.description,'First line\nSecond line\nThird line');
  assert.throws(()=>normalizeMaintenanceWindow({...base,description:'bad\0description'}),/description is invalid/i);
  assert.throws(()=>normalizeMaintenanceWindow({...base,reason:'bad\nreason'}),/reason is invalid/i);
});

test('maintenance rejects invalid time ordering and unsafe text',()=>{
  assert.throws(()=>normalizeMaintenanceWindow({...base,endsAt:base.startsAt}),/after the start/);
  assert.throws(()=>normalizeMaintenanceWindow({...base,reason:'bad\nreason'}),/invalid/);
  assert.throws(()=>normalizeMaintenanceWindow({...base,scopeType:'resource',resources:[{kind:'cluster',name:'x'}]}),/kind is invalid/);
});

test('maintenance status honors upcoming, scheduled end, and manual end',()=>{
  const window={...normalizeMaintenanceWindow(base),endedAt:null};
  assert.equal(maintenanceStatus(window,'2026-09-26T19:59:59.000Z'),'upcoming');
  assert.equal(maintenanceStatus(window,'2026-09-26T21:00:00.000Z'),'active');
  assert.equal(maintenanceStatus(window,'2026-09-26T22:00:00.000Z'),'ended');
  assert.equal(maintenanceStatus({...window,endsAt:null,endedAt:'2026-09-26T21:30:00.000Z'},'2026-09-26T21:31:00.000Z'),'ended');
});

test('maintenance matching respects global, cluster, resource kind, and case-insensitive resource name',()=>{
  const now='2026-09-26T21:00:00.000Z';
  const alert={clusterId:'c1',resourceKind:'vm',resource:'App01'};
  const global={...normalizeMaintenanceWindow({...base,scopeType:'global',clusterId:''}),endedAt:null};
  const cluster={...normalizeMaintenanceWindow(base),endedAt:null};
  const resource={...normalizeMaintenanceWindow({...base,scopeType:'resource',resources:[{kind:'vm',name:'APP01'}]}),endedAt:null};

  assert.equal(maintenanceMatchesAlert(global,alert,now),true);
  assert.equal(maintenanceMatchesAlert(cluster,alert,now),true);
  assert.equal(maintenanceMatchesAlert(resource,alert,now),true);
  assert.equal(maintenanceMatchesAlert(resource,{...alert,resourceKind:'host'},now),false);
  assert.equal(maintenanceMatchesAlert(cluster,{...alert,clusterId:'c2'},now),false);
  assert.equal(maintenanceMatchesAlert({...resource,endedAt:'2026-09-26T20:30:00.000Z'},alert,now),false);
  assert.equal(maintenanceMatchesAlert({...resource,resources:{kind:'vm',name:'APP01'}},alert,now),false);
  assert.equal(maintenanceMatchesAlert({...resource,resources:[null]},alert,now),false);
});


test('maintenance enforces resource and operator text bounds',()=>{
  const hundred=Array.from({length:100},(_,i)=>({kind:'vm',name:'APP'+String(i).padStart(3,'0')}));
  const normalized=normalizeMaintenanceWindow({...base,scopeType:'resource',resources:hundred});
  assert.equal(normalized.resources.length,100);

  const hundredOne=[...hundred,{kind:'vm',name:'APP100'}];
  assert.throws(
    ()=>normalizeMaintenanceWindow({...base,scopeType:'resource',resources:hundredOne}),
    /more than 100 resources/
  );
  assert.throws(()=>normalizeMaintenanceWindow({...base,reason:'x'.repeat(121)}),/reason is invalid/i);
  assert.throws(()=>normalizeMaintenanceWindow({...base,description:'x'.repeat(1001)}),/description is invalid/i);
  assert.throws(
    ()=>normalizeMaintenanceWindow({...base,scopeType:'resource',resources:[null]}),
    /resource is invalid/i
  );
});


test('corrupt maintenance timestamps fail closed and never suppress indefinitely',()=>{
  const active={...normalizeMaintenanceWindow(base),endedAt:null};
  assert.equal(maintenanceStatus({...active,startsAt:'not-a-date'},'2026-09-26T21:00:00.000Z'),'ended');
  assert.equal(maintenanceStatus({...active,endsAt:'not-a-date'},'2026-09-26T21:00:00.000Z'),'ended');
  assert.equal(maintenanceStatus({...active,endsAt:null,endedAt:'not-a-date'},'2026-09-26T21:00:00.000Z'),'ended');
  assert.equal(maintenanceStatus(active,'not-a-date'),'ended');
  assert.equal(
    maintenanceMatchesAlert({...active,endsAt:'not-a-date'},{clusterId:'c1',resourceKind:'vm',resource:'APP01'},'2026-09-26T21:00:00.000Z'),
    false
  );
});
