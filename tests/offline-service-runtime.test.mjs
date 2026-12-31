// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const source=await readFile('scripts/HyperWatch.Offline.psm1','utf8');

test('offline lifecycle auto-detects complete service runtime and refuses partial registration',()=>{
  assert.match(source,/HyperWatchCore.*HyperWatchCollector.*HyperWatchHostHelper/s);
  assert.match(source,/service runtime is only partially registered/);
  assert.match(source,/Mode=\$mode/);
});

test('service offline mode proves package-owned service image and stable logon identity',()=>{
  assert.match(source,/HyperWatch\.ServiceHost\.exe/);
  assert.match(source,/ImagePath is not owned by this installation/);
  assert.match(source,/ServiceSidType/);
  assert.match(source,/logon identity changed during the offline lifecycle operation/);
});

test('service offline mode disables admission, stops Core first, and restores Helper then Collector then Core',()=>{
  assert.match(source,/Set-HyperWatchServiceStartupMode -Name \$before\.Name -Mode Disabled/);
  assert.match(source,/HyperWatchCore'\)\{0\}elseif\(\$_.Name -eq 'HyperWatchCollector'\)\{1\}else\{2\}/);
  assert.match(source,/HyperWatchHostHelper'\)\{0\}elseif\(\$_.Name -eq 'HyperWatchCollector'\)\{1\}else\{2\}/);
  assert.match(source,/managed services were disabled and stopped/);
});

test('managed process attribution includes only fixed service host roles and package-owned launchers',()=>{
  assert.match(source,/runtime\\service\\HyperWatch\.ServiceHost\.exe/);
  assert.match(source,/Start-HyperWatchCore\.ps1/);
  assert.match(source,/Start-HyperWatchCollector\.ps1/);
  assert.match(source,/Start-HyperWatchHostHelper\.ps1/);
  assert.match(source,/foreach\(\$role in @\('core','collector','helper'\)\)/);
});
