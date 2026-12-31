// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('../public/vendor/guacamole/',import.meta.url)),fixture=fileURLToPath(new URL('./fixtures/gateway-guacamole-browser-offline.mjs',import.meta.url));
const run=directory=>spawnSync(process.execPath,[fixture,...(directory?[directory]:[])],{encoding:'utf8',timeout:5000,maxBuffer:65536});
test('the exact package-owned Guacamole library preserves upstream bytes notices and Unicode protocol semantics without DOM or network',()=>{
  const result=run();assert.equal(result.status,0,result.stderr);assert.deepEqual(JSON.parse(result.stdout),{status:'PASS_PINNED_BROWSER_BYTES_PARSER_ONLY',assets:3,instructions:2,network:false,dom:false,native:false});
});
test('missing altered extra and malformed browser dependency evidence rejects before execution',()=>{
  for(const mode of ['missing','altered','extra','manifest']){
    const temporary=fs.mkdtempSync(path.join(os.tmpdir(),'hyperwatch-guacamole-browser-'));
    try{
      for(const name of fs.readdirSync(root))fs.copyFileSync(path.join(root,name),path.join(temporary,name));
      if(mode==='missing')fs.unlinkSync(path.join(temporary,'UPSTREAM-WAR-NOTICE.txt'));
      else if(mode==='altered')fs.appendFileSync(path.join(temporary,'guacamole-common-1.6.0.min.js'),'ALTERED');
      else if(mode==='extra')fs.writeFileSync(path.join(temporary,'unexpected.js'),'EXTRA');
      else fs.writeFileSync(path.join(temporary,'SOURCE-MANIFEST.json'),'{}');
      const result=run(temporary);assert.notEqual(result.status,0);assert.equal(result.stdout,'');
    }finally{
      const resolved=path.resolve(temporary),parent=path.resolve(os.tmpdir());
      assert.equal(path.dirname(resolved),parent);assert.ok(path.basename(resolved).startsWith('hyperwatch-guacamole-browser-'));
      fs.rmSync(resolved,{recursive:true,force:true});
    }
  }
});
