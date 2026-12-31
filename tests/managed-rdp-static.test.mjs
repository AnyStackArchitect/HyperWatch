// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {fileURLToPath} from 'node:url';
import {securityHeaders,serveStatic} from '../src/http-utils.mjs';
const root=fileURLToPath(new URL('../public/',import.meta.url));
test('only the managed viewer document permits browser-owned image blobs; other static responses retain the established policy',()=>{
  for(const path of ['/managed-rdp.html','/index.html','/','/managed-rdp-page.js','/managed-rdp-clipboard.js','/managed-rdp.css']){
    const response={writeHead(status,headers){this.status=status;this.headers=headers;},end(){this.finished=true;}};
    serveStatic(response,new URL(path,'https://hyperwatch.test'),root,{head:true});
    assert.equal(response.status,200);assert.equal(response.finished,true);
    const expected=path==='/managed-rdp.html'?securityHeaders['content-security-policy'].replace("img-src 'self' data:","img-src 'self' data: blob:"):securityHeaders['content-security-policy'];
    assert.equal(response.headers['content-security-policy'],expected);
    assert.match(expected,/script-src 'self';/);assert.match(expected,/frame-ancestors 'none'; base-uri 'none'; form-action 'self'/);
    assert.equal(response.headers['cache-control'],'private, no-store');
  }
});
