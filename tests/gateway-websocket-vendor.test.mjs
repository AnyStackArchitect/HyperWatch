// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import {fileURLToPath} from 'node:url';
import {createHash} from 'node:crypto';
import os from 'node:os';
import path from 'node:path';

test('reviewed package-owned ws hashes and pure framing reject malformed messages without addons or sockets',()=>{
  const result=spawnSync(process.execPath,[fileURLToPath(new URL('./fixtures/gateway-websocket-vendor-offline.mjs',import.meta.url))],
    {encoding:'utf8',timeout:10000,windowsHide:true});
  assert.equal(result.error,undefined);assert.equal(result.status,0,result.stderr);
  const report=JSON.parse(result.stdout);assert.equal(report.status,'PASS');assert.equal(report.checks,9);assert.equal(report.files,18);
  assert.equal(report.optionalNativeAddonLoads,0);assert.equal(report.networkSockets,0);assert.equal(report.nativeEffects,false);
});
test('vendored metadata and license preserve pinned source with no installer or runtime dependencies',()=>{
  const root=new URL('../src/vendor/ws/',import.meta.url),manifest=JSON.parse(fs.readFileSync(new URL('SOURCE-MANIFEST.json',root)));
  assert.equal(manifest.upstreamCommit,'ad13b491cb21315e96a720087003322b59da0ccd');
  assert.equal(manifest.tarballSha256,'59990f8b4b3109a7ad3ce00796bf5bfc59a87e2897e9d104b799e0517339ac76');
  const metadata=JSON.parse(fs.readFileSync(new URL('package.json',root)));assert.equal(metadata.version,'8.23.4');assert.equal(metadata.type,'commonjs');
  for(const key of ['scripts','dependencies','optionalDependencies','peerDependencies','allowScripts'])assert.equal(metadata[key],undefined);
  assert.equal(createHash('sha256').update(fs.readFileSync(new URL('LICENSE',root))).digest('hex'),'2b29dcfe0d6471f7e8c92c5fb38c9f93edee10330937055440192f1832b1ecef');
  const patched=manifest.files.filter(entry=>entry.patch && entry.path!=='package.json').map(entry=>entry.path);
  assert.deepEqual(patched,['lib/buffer-util.js','lib/validation.js']);
});
test('missing modified extra or malformed dependency evidence is rejected before vendor execution',()=>{
  const tempBase=fs.realpathSync(os.tmpdir()),directory=fs.mkdtempSync(path.join(tempBase,'hw-ws-vendor-'));
  try{
    const mutations=[root=>fs.unlinkSync(path.join(root,'LICENSE')),root=>fs.appendFileSync(path.join(root,'lib/buffer-util.js'),'\n// changed'),
      root=>fs.writeFileSync(path.join(root,'UNEXPECTED.js'),'throw new Error("must not execute")'),root=>fs.writeFileSync(path.join(root,'SOURCE-MANIFEST.json'),'{"sha256":"malformed"}')];
    for(let i=0;i<mutations.length;i++){
      const root=path.join(directory,String(i));fs.cpSync(fileURLToPath(new URL('../src/vendor/ws/',import.meta.url)),root,{recursive:true});mutations[i](root);
      const result=spawnSync(process.execPath,[fileURLToPath(new URL('./fixtures/gateway-websocket-vendor-offline.mjs',import.meta.url)),root],{encoding:'utf8',timeout:10000,windowsHide:true});
      assert.equal(result.error,undefined);assert.notEqual(result.status,0);assert.ok(!result.stdout.includes('"status":"PASS"'));
    }
  }finally{
    const actual=fs.realpathSync(directory);assert.equal(path.dirname(actual),tempBase);assert.match(path.basename(actual),/^hw-ws-vendor-/);
    fs.rmSync(actual,{recursive:true,force:true});
  }
});
