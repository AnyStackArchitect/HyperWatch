// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readdirSync,readFileSync} from 'node:fs';

// A HYPERWATCH_TEST_FAIL_* variable must do nothing outside the gated test path.
// Previously a stray variable made a real install, Repair or restore fail with
// a refusal message, which let an environment setting break production runs.
test('failure-injection variables act only inside the gated test path',()=>{
  const dir=new URL('../scripts/',import.meta.url);
  let checked=0;
  for(const name of readdirSync(dir).filter(n=>/\.(ps1|psm1)$/.test(n))){
    const lines=readFileSync(new URL(name,dir),'utf8').split(/\r?\n/);
    lines.forEach((line,i)=>{
      if(!/\$env:HYPERWATCH_TEST_FAIL_[A-Z_]+ -eq 'true'/.test(line))return;
      checked++;
      assert.match(line,/-and \$(?:TestLocalSystem|TestMode|env:HYPERWATCH_INSTALL_TEST_MODE -eq 'true') -and \$env:NODE_ENV -ceq 'test'\) \{$/,`${name}:${i+1} is not gated on one line`);
      assert.match(lines[i+1],/^\s*throw 'Injected /,`${name}:${i+2} must only inject the failure`);
    });
  }
  assert.ok(checked>=7,`expected the known injection points, found ${checked}`);
});
