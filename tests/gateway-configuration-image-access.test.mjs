// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
const execute=promisify(execFile);
const root=path.dirname(path.dirname(fileURLToPath(import.meta.url)));
test('ordinary configuration helper gets only fixed-image read access with immutable source custody',{skip:process.platform!=='win32'},async()=>{
  const powershell=path.join(process.env.SystemRoot,'System32','WindowsPowerShell','v1.0','powershell.exe');
  const result=await execute(powershell,['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',path.join(root,'tests','gateway-configuration-image-access.ps1')],{windowsHide:true,timeout:30000,maxBuffer:1024*1024});
  assert.match(result.stdout,/GATEWAY_CONFIGURATION_IMAGE_ACCESS_PASS/);
});
