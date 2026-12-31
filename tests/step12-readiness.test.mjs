// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const routes=await readFile('src/routes.mjs','utf8');
const auth=await readFile('src/auth.mjs','utf8');
const app=await readFile('public/app.js','utf8');

test('Step 12 first-run readiness is live state and Admin-only',()=>{
  assert.match(routes,/const firstRunReadiness=async\(\)=>/);
  assert.match(routes,/monitoringCapabilities\(\)/);
  assert.match(routes,/getCollectionIdentityStatusForRuntime\(\)/);
  assert.match(routes,/listTargets\(\)/);
  assert.match(auth,/verb === 'GET' && pathName === '\/api\/onboarding\/readiness'\) return \{requiredRole:'Admin'/);
  assert.match(app,/const dashboardRequest\s*=\s*path\s*=>\s*api\(path,\{timeoutMs:\d+\}\)/);
  assert.match(app,/user\?\.capabilities\?\.admin===true \? dashboardRequest\('\/api\/onboarding\/readiness'\) : Promise\.resolve\(null\)/);
});

test('Step 12 readiness uses current permission proof without treating later poll health as onboarding state',()=>{
  assert.match(routes,/permissionProofReady/);
  assert.match(routes,/target\.lastDiagnostics/);
  assert.doesNotMatch(routes,/lastSuccessfulPollAt[\s\S]{0,400}firstRunReadiness/);
  assert.match(routes,/target\.authenticationMode==='stored'[\s\S]*target\.credentialConfigured===true/);
});

test('Step 12 readiness UI has no permanent navigation destination and stays Admin-only',()=>{
  assert.match(app,/Finish configuring HyperWatch/);
  assert.match(app,/function firstRunReadinessPanel\(\)/);
  assert.match(app,/state\.user\?\.capabilities\?\.admin!==true/);
  assert.doesNotMatch(app,/nav-item[^\n]*onboarding|data-action="onboarding"/);
});


test('Step 12 standalone-only readiness does not require a Collector identity before a target chooses authentication',()=>{
  assert.match(routes,/capabilities\.includes\('cluster'\)[\s\S]*\? integratedReady[\s\S]*: targets\.length[\s\S]*\? targetAuthenticationReady[\s\S]*: true/);
  assert.match(routes,/target\.authenticationMode==='stored'[\s\S]*target\.credentialConfigured===true[\s\S]*: integratedReady/);
});
