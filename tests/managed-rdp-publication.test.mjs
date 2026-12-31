// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {resolveManagedDesktopApplicationPath} from '../public/managed-rdp-publication.js';
test('managed desktop publication follows the fixed package module base for root and installed app layouts',()=>{
  for(const base of ['https://hyperwatch.test/','https://hyperwatch.test/app/']){
    for(const relative of ['api/managed-rdp/sessions','api/managed-rdp/signoff','api/managed-rdp/heartbeat','managed-rdp.html#session=33333333-3333-4333-8333-333333333333']){
      assert.equal(resolveManagedDesktopApplicationPath(base+'managed-rdp-control.js',relative),new URL(relative,base).pathname+new URL(relative,base).hash);
    }
    for(const bad of ['',null,'/api/managed-rdp/sessions','//foreign.test/path','https://foreign.test/path','../escape','%2e%2e/escape','api\\escape','api\npath']){
      assert.throws(()=>resolveManagedDesktopApplicationPath(base+'managed-rdp-control.js',bad));
    }
  }
});
