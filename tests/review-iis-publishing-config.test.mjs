// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=fileURLToPath(new URL('..',import.meta.url));
const config=fs.readFileSync(path.join(root,'config','iis-hyperwatch.web.config.example'),'utf8');
const deployment=fs.readFileSync(path.join(root,'docs','DEPLOYMENT-WINDOWS.md'),'utf8');

test('IIS application config leaves locked authentication and SSL sections at site/server level',()=>{
  assert.doesNotMatch(config,/<security\b/i);
  assert.doesNotMatch(config,/<windowsAuthentication\b/i);
  assert.doesNotMatch(config,/<anonymousAuthentication\b/i);
  assert.doesNotMatch(config,/<access\s+sslFlags=/i);
  assert.match(config,/HyperWatchWindowsAuthBridge/);
  assert.match(config,/HTTP_X_HYPERWATCH_USER/);
  assert.match(config,/http:\/\/127\.0\.0\.1:8787/);
  assert.match(deployment,/does not set IIS authentication or SSL sections/i);
  assert.match(deployment,/causes IIS 500\.19/i);
});


test('Step 1 public root is an explicit static allowlist and protected app remains loopback proxied',()=>{
  const publicConfig=fs.readFileSync(path.join(root,'config','iis-hyperwatch-public.web.config.example'),'utf8');
  const splash=fs.readFileSync(path.join(root,'iis','public','index.html'),'utf8');
  const signInScript=fs.readFileSync(path.join(root,'iis','public','signin.js'),'utf8');
  assert.match(publicConfig,/Deny all other anonymous HyperWatch paths/);
  assert.match(publicConfig,/hyperwatch-mark\\.svg/);
  assert.match(publicConfig,/hyperwatch-splash-background\\.svg/);
  assert.ok(publicConfig.includes('signin\\.(?:css|js)'));
  assert.match(publicConfig,/script-src 'self'/);
  assert.match(publicConfig,/HyperWatch protected application boundary/);
  assert.doesNotMatch(publicConfig,/127\.0\.0\.1:8787/);
  assert.doesNotMatch(publicConfig,/HyperWatchProxySecret/);
  assert.match(config,/127\.0\.0\.1:8787/);
  assert.match(config,/HyperWatchWindowsAuthBridge/);
  assert.match(splash,/href="\/app\/"/);
  assert.match(splash,/src="\/signin\.js"/);
  assert.match(signInScript,/URLSearchParams/);
  assert.match(signInScript,/source\.has\('target'\)/);
  assert.match(signInScript,/source\.has\('cluster'\)/);
  assert.match(signInScript,/source\.get\(key\)/);
  assert.doesNotMatch(signInScript,/location\.href|window\.open|fetch\(/);
  assert.doesNotMatch(splash,/<input/i);
  assert.doesNotMatch(splash,/https?:\/\//i);
});
