// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const app=await readFile('public/app.js','utf8');
const routes=await readFile('src/routes.mjs','utf8');
const identity=await readFile('src/collection-identity.mjs','utf8');

test('Step 12 Collection Identity UI represents HyperWatchCollector and rollback secrets',()=>{
  assert.match(app,/Collector service<\/span><strong>HyperWatchCollector<\/strong>/);
  assert.match(app,/ci-current-password/);
  assert.match(app,/includePreviousPassword/);
  assert.match(app,/payload\.previousPassword/);
  assert.match(app,/collectorRestarted===true/);
  assert.match(app,/clearIdentityPasswords/);
  assert.doesNotMatch(app,/Scheduled task identity|Task configured|Task not found|local Windows scheduled task/);
  assert.match(identity,/previousPassword/);
});

test('Step 12 password fields use deliberate per-field reveal controls',()=>{
  assert.match(app,/const passwordInput=/);
  assert.match(app,/data-password-target/);
  assert.match(app,/aria-label="Show password"/);
  assert.match(app,/passwordEyeIcon/);
  assert.match(app,/class="password-eye-icon"/);
  assert.match(app,/Hide password/);
  assert.match(app,/clearPasswordFields/);
  for(const id of ['ci-current-password','ci-password','m-auth-password','s-pass']) assert.match(app,new RegExp(id));
});

test('Step 12 new standalone target can use integrated or proven stored authentication',()=>{
  assert.match(app,/Stored Windows credential for this host/);
  assert.match(app,/authenticationMode=\$\('\#m-auth'\)\.value/);
  assert.match(app,/credentialUsername=\$\('\#m-auth-user'\)\.value\.trim\(\)/);
  assert.match(app,/\/api\/targets\/test/);
  assert.match(app,/stable identity/);
});

test('Step 12 stored-auth UI consumes the target wrapper and reports pending vault cleanup',()=>{
  assert.match(app,/const result=await api\(/);
  assert.match(app,/\/api\/targets\/\$\{encodeURIComponent\(id\)\}\/auth/);
  assert.match(app,/const updated=result\?\.target\|\|result/);
  assert.match(app,/result\?\.cleanup\?\.pending/);
  assert.match(app,/retirement of the previous stored credential is still pending/);
});

test('Step 12 existing standalone target exposes dedicated authentication change workflow',()=>{
  assert.match(app,/data-auth-action="test"/);
  assert.match(app,/data-auth-action="apply"/);
  assert.match(app,/\/api\/targets\/\$\{encodeURIComponent\(id\)\}\/auth/);
  assert.match(app,/HyperWatch never returns the stored password/);
  assert.match(app,/credentialConfigured/);
});

test('Step 12 SMTP API never returns or accepts a mask sentinel as stored credential state',()=>{
  assert.match(routes,/const smtpForClient=/);
  assert.match(routes,/passwordConfigured:Boolean\(smtp\?\.password\)/);
  assert.match(routes,/const \{password,\.\.\.safe\}=routed/);
  assert.doesNotMatch(routes,/smtp\.password === '\*\*\*\*\*\*\*\*'/);
  assert.doesNotMatch(routes,/password: smtp\.password \? '\*\*\*\*\*\*\*\*'/);
});

test('Step 12 SMTP distinguishes absent password from explicit empty LOGIN password',()=>{
  assert.match(routes,/passwordProvided=Object\.prototype\.hasOwnProperty\.call\(body \|\| \{},'password'\)/);
  assert.match(routes,/Enter the SMTP password for the selected relay and LOGIN account/);
  assert.match(routes,/SMTP password cannot be empty when explicitly supplied for LOGIN authentication/);
  assert.match(app,/if\(payload\.auth==='login'&&password\)\s*\{\s*payload\.password=password/);
  assert.match(app,/Configured — leave blank to keep/);
  assert.match(app,/clearSmtpPassword/);
  assert.doesNotMatch(app,/value="\$\{esc\(f\.password\)\}"/);
});


test('Step 12 stored credential permission tests clear transient passwords after every attempt',()=>{
  assert.match(app,/clearPasswordFields\(\$\('\#m-stored-auth'\)\)/);
  assert.match(app,/clearPasswordFields\(card\.querySelector\('\.connection-auth-editor'\)\)/);
  assert.doesNotMatch(app,/finally\{\s*if\(authPasswordInput\)authPasswordInput\.type='password'/);
});


test('Step 12 SMTP clears transient passwords on success, failure, preview, and auth-mode changes',()=>{
  assert.match(app,/if\(!login\)\{[\s\S]*\$\('\#s-pass'\)\.value=''/);
  assert.ok((app.match(/finally \{\s*clearSmtpPassword\(\);/g)||[]).length>=4);
  assert.match(app,/\#s-preview-btn[\s\S]*finally \{\s*clearSmtpPassword\(\)/);
});


test('Step 12 target-auth server keeps stored passwords local and clears every request reference',()=>{
  assert.doesNotMatch(routes,/__hyperwatchStoredPassword|__hyperwatchStoredUsername/);
  assert.match(routes,/let transientPassword=''/);
  assert.match(routes,/transientPassword=credential\.password/);
  assert.match(routes,/password:transientPassword/);
  assert.match(routes,/finally\{\s*transientPassword='';\s*if\(Object\.hasOwn\(body,'password'\)\)body\.password=null;/);
});


test('Step 12 authentication mode switches reset the complete password reveal control state',()=>{
  assert.match(app,/if\(!stored\)\{\s*\$\('\#m-auth-user'\)\.value='';\s*clearPasswordFields\(\$\('\#m-stored-auth'\)\);\s*\}/);
  assert.match(app,/if \(!serviceAccount\) clearPasswordFields\(\$\('\#ci-password-wrap'\)\)/);
  assert.match(app,/if \(currentConfiguredKind !== 'service-account'\) clearPasswordFields\(\$\('\#ci-current-password-wrap'\)\)/);
  assert.match(app,/if\(!stored\)\{[\s\S]*if\(authPasswordWrap\)clearPasswordFields\(authPasswordWrap\)/);
  assert.match(app,/button\.setAttribute\('aria-label','Show password'\)/);
  assert.match(app,/button\.classList\.remove\('revealed'\)/);
});
