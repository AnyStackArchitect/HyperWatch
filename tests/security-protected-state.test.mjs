// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

test('direct Repair and Setup Modify/Repair reject unsafe installed execution before launching helpers',{
  skip:process.platform!=='win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./security-repair-execution.ps1',import.meta.url))],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/Repair execution trust and native path fixtures passed/);
});

test('protected ledger guards reject foreign owners, writable readers, hard links and redirected paths before adoption',{
  skip:process.platform!=='win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./security-protected-state.ps1',import.meta.url))],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/Protected state provenance fixtures passed/);
});

test('runtime mutable ACLs suppress shared-account implicit owner ACL control',{
  skip:process.platform!=='win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./security-runtime-owner.ps1',import.meta.url))],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/Runtime owner rights policy fixtures passed/);
});

test('privileged backup accepts empty payloads under Windows strict mode and rejects injected fields',{
  skip:process.platform!=='win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./security-helper-payload.ps1',import.meta.url))],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/Empty privileged helper payload validation passed/);
});

test('Collector credential probes and startup reject elevated or forbidden-privilege tokens',{
  skip:process.platform!=='win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./security-collector-token.ps1',import.meta.url))],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/Collector token policy native and adversarial fixtures passed/);
});

test('native helper dependency imports preserve protected writer commands across credential probes',{
  skip:process.platform!=='win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./security-module-composition.ps1',import.meta.url))],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/Native helper shared module composition passed/);
});

test('access ownership ledgers reject built-in privileged groups and reused role SIDs',{
  skip:process.platform!=='win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./security-access-ledger.ps1',import.meta.url))],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/Access ledger SID isolation fixtures passed/);
});

test('TrustedHosts interrupted mutations recover ownership without replacing unrelated host entries',{
  skip:process.platform!=='win32',timeout:30000
},()=>{
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',fileURLToPath(new URL('./security-trustedhosts-recovery.ps1',import.meta.url))],{encoding:'utf8',timeout:25000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.match(result.stdout,/TrustedHosts durable recovery fixtures passed/);
});
