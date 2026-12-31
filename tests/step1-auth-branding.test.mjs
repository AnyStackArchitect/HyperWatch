// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'..');
const read=relative=>fs.readFileSync(path.join(root,relative),'utf8');

test('Sign-in splash uses Windows authentication without a domain example or credential fields',()=>{
  const html=read('iis/public/index.html');
  assert.match(html,/<h1 id="sign-in-title">Sign in<\/h1>/);
  assert.match(html,/Use your Windows account to continue\./);
  assert.doesNotMatch(html,/DOMAIN\\username|identity-example|Windows identity/);
  assert.match(html,/class="sign-in-icon"/);
  assert.match(html,/<span>Sign in<\/span>/);
  assert.match(html,/Access is restricted to authorized users\./);
  assert.match(html,/id="sign-in-link"/);
  assert.match(html,/href="\/app\/"/);
  assert.match(html,/src="\/signin\.js"/);
  assert.doesNotMatch(html,/<input|<form|password|logout|sign out/i);
  assert.doesNotMatch(html,/https?:\/\//i);
});

test('Step 1 uses one canonical HyperWatch mark across splash, favicon and protected shell',()=>{
  const splash=read('iis/public/index.html');
  const app=read('public/app.js');
  const protectedIndex=read('public/index.html');
  const mark=read('public/assets/hyperwatch-mark.svg');
  assert.match(splash,/hyperwatch-lockup\.svg/);
  assert.match(splash,/hyperwatch-mark\.svg/);
  assert.match(protectedIndex,/rel="icon"[^>]+assets\/hyperwatch-mark\.svg/);
  assert.match(app,/src="assets\/hyperwatch-mark\.svg"/);
  assert.match(mark,/#1479e8/);
  assert.match(mark,/#1769aa/);
  assert.match(mark,/#0b3a63/);
  assert.ok(fs.existsSync(path.join(root,'public/assets/hyperwatch-mark-64.png')));
});

test('Step 1 public IIS root has no Node proxy or trust secret and protected child remains loopback-only',()=>{
  const publicConfig=read('config/iis-hyperwatch-public.web.config.example');
  const protectedConfig=read('config/iis-hyperwatch.web.config.example');
  assert.match(publicConfig,/Deny all other anonymous HyperWatch paths/);
  assert.match(publicConfig,/hyperwatch-mark\\\.svg|hyperwatch-mark\\.svg/);
  assert.doesNotMatch(publicConfig,/127\.0\.0\.1:8787/);
  assert.doesNotMatch(publicConfig,/HyperWatchProxySecret|REPLACE_WITH_THE_HYPERWATCH_PROXY_SECRET/);
  assert.match(protectedConfig,/127\.0\.0\.1:8787/);
  assert.match(protectedConfig,/HyperWatchWindowsAuthBridge/);
  assert.match(protectedConfig,/REPLACE_WITH_THE_HYPERWATCH_PROXY_SECRET/);
});

test('Step 1 branded browser error states are self-contained and do not load protected dashboard code',()=>{
  for(const file of ['access-denied.html','authentication-unavailable.html']){
    const html=read('iis/public/'+file);
    assert.match(html,/hyperwatch-lockup\.svg/);
    assert.match(html,/signin\.css/);
    assert.doesNotMatch(html,/app\.js|styles\.css|https?:\/\//i);
  }
  assert.match(read('iis/public/access-denied.html'),/Access denied/);
  assert.match(read('iis/public/authentication-unavailable.html'),/Authentication unavailable/);
});


test('Step 2 splash forwards only supported environment deep links into the protected app',()=>{
  const script=read('iis/public/signin.js');
  const execute=search=>{
    let href='/app/';
    const context={
      window:{location:{search}},
      document:{getElementById:id=>id==='sign-in-link'?{
        setAttribute:(name,value)=>{ if(name==='href') href=value; }
      }:null},
      URLSearchParams
    };
    vm.runInNewContext(script,context,{filename:'signin.js'});
    return href;
  };

  assert.equal(execute('?target=environment%20123'),'/app/?target=environment+123');
  assert.equal(execute('?target=standalone-1&cluster=legacy-cluster'),'/app/?target=standalone-1');
  assert.equal(execute('?cluster=cluster%20123'),'/app/?cluster=cluster+123');
  assert.equal(execute('?cluster=abc&next=https%3A%2F%2Fevil.example'),'/app/?cluster=abc');
  assert.equal(execute('?next=%2Fadmin'),'/app/');
  assert.equal(execute(''),'/app/');
});

test('Sign-in splash keeps the approved sign-in card and renders background graphics without wording',()=>{
  const html=read('iis/public/index.html');
  const css=read('iis/public/signin.css');
  const card=html.match(/<section class="auth-card"[\s\S]*?<\/section>/)?.[0].replace(/\r\n/g,'\n');
  assert.equal(card,`<section class="auth-card" aria-labelledby="sign-in-title">
      <img class="auth-lockup" src="/assets/hyperwatch-lockup.svg" alt="HyperWatch">
      <h1 id="sign-in-title">Sign in</h1>
      <p class="auth-copy">Use your Windows account to continue.</p>
      <a id="sign-in-link" class="primary-action" href="/app/"><svg class="sign-in-icon" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M14 5h5v14h-5"/><path d="M10 8l4 4-4 4"/><path d="M14 12H4"/></svg><span>Sign in</span></a>
      <p class="auth-footer">Access is restricted to authorized users.</p>
    </section>`);
  const background=read('public/assets/hyperwatch-splash-background.svg');
  assert.match(css,/hyperwatch-splash-background\.svg/);
  assert.match(background,/id="grid"/);
  assert.match(background,/telemetry curves/);
  assert.match(background,/server racks/);
  assert.match(background,/bar chart/);
  assert.doesNotMatch(background,/<text\b/i);
});
