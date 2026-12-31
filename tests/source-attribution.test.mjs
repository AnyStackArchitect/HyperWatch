// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {existsSync} from 'node:fs';
import {execFileSync} from 'node:child_process';
import {checkSourceAttribution} from '../scripts/check-source-attribution.mjs';

test('attribution refuses missing headers, missing inventory coverage and vendor relabeling',async()=>{
  const root=await fs.mkdtemp(path.join(os.tmpdir(),'hw-attribution-'));
  const entries=[{path:'main.mjs',ownership:'first-party',placement:'inline',reason:'original source'}];
  const save=()=>fs.writeFile(path.join(root,'FIRST-PARTY-ATTRIBUTION.json'),JSON.stringify({schemaVersion:1,copyright:'Copyright (c) 2026 Eric Black',spdx:'AGPL-3.0-only',entries}));
  try {
    await save(); await fs.writeFile(path.join(root,'main.mjs'),'export const value=1;');
    await assert.rejects(()=>checkSourceAttribution(root,['main.mjs']),/Missing first-party/);
    await fs.writeFile(path.join(root,'main.mjs'),'#!/usr/bin/env node\n// Copyright (c) 2026 Eric Black\n// SPDX-License-Identifier: AGPL-3.0-only\nexport const value=1;');
    assert.equal((await checkSourceAttribution(root,['main.mjs'])).files,1);
    await assert.rejects(()=>checkSourceAttribution(root,['other.mjs']),/Missing attribution inventory/);
    entries.push({path:'src/vendor/third.js',ownership:'first-party',placement:'inline',reason:'incorrect vendor claim'});await save();
    await assert.rejects(()=>checkSourceAttribution(root,['src/vendor/third.js']),/Vendor file relabeled/);
  } finally {await fs.rm(root,{recursive:true,force:true});}
});

// The public export refuses a file without a row. This finds it before that.
test('every tracked file has its attribution row and header',{skip:existsSync('.git')?false:'Needs the Git checkout'},async()=>{
  const files=execFileSync('git',['ls-files','-z'],{encoding:'utf8',windowsHide:true}).split('\0').filter(Boolean);
  assert.equal((await checkSourceAttribution(path.resolve('.'),files)).files,files.length);
});
