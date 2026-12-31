// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';
test('the validation plan keeps every phase mandatory on both Node versions',{skip:process.platform!=='win32',timeout:30000},()=>{
 const executable=path.join(process.env.SystemRoot,'System32/WindowsPowerShell/v1.0/powershell.exe');
 const result=execFileSync(executable,['-NoProfile','-NonInteractive','-File','tests/local-validation-profile.ps1'],{encoding:'utf8',timeout:20000,windowsHide:true,env:windowsPowerShellEnvironment(process.env,executable)});
 assert.match(result,/PASS: the generated validation plan contains every mandatory phase/);
});
