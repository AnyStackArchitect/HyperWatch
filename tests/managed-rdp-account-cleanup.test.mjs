// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {canonicalManagedPublicationPath,expectedManagedPublicationPath} from './fixtures/managed-publication.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import {createAccountSession} from '../public/account-menu.js';
import {launchManagedDesktop} from '../public/managed-rdp-launch.js';
import {signOffManagedDesktops} from '../public/managed-rdp-control.js';
const id='33333333-3333-4333-8333-333333333333';
const source=fs.readFileSync(new URL('../public/app.js',import.meta.url),'utf8');
const apiSource=source.slice(source.indexOf('const api = async '),source.indexOf('\nconst bytes ='));

function fixture(){
  const accountSession=createAccountSession(()=>null),requestOwner=accountSession.capture(),calls=[],options={};
  const fetch=async(url,settings)=>{
    const raw=new URL(url,'https://hyperwatch.test').pathname;const path=raw.startsWith('/api/')?raw:canonicalManagedPublicationPath(raw);calls.push({path,settings});
    const value=path.endsWith('/browser')?{ready:true}:path.endsWith('/sessions')?{id,clusterId:'cluster',vmId:'vm',state:'ACTIVE'}:{closed:true};
    const response=new Response(JSON.stringify(value));
    if(path.endsWith('/sessions') && options.signOffDuringRead){
      const original=response.body.getReader.bind(response.body);
      response.body.getReader=()=>{const reader=original();return {async read(){const result=await reader.read();accountSession.signOff();return result;},releaseLock:()=>reader.releaseLock(),cancel:()=>reader.cancel()};};
    }
    return response;
  };
  // Execute the EXACT current app API function. Its normal post-response stale
  // guards remain intact; managed receipt/cleanup ownership uses another path.
  const context=vm.createContext({accountSession,fetch,applicationUrl:value=>new URL(value,'https://hyperwatch.test'),AbortSignal});
  vm.runInContext(apiSource.replace('const api =','globalThis.api ='),context,{timeout:1000});
  const run=()=>launchManagedDesktop({api:context.api,fetchRequest:fetch,clusterId:'cluster',vmId:'vm',assertCurrent:()=>accountSession.assert(requestOwner)});
  return {accountSession,calls,options,run,api:context.api,fetch};
}

test('actual app API sign-off during accepted receipt decoding still roots and cleans the exact managed ID',async()=>{
  const f=fixture();f.options.signOffDuringRead=true;await assert.rejects(f.run());
  assert.equal(f.accountSession.signedOff(),true);assert.equal(f.calls.filter(x=>x.path===`/api/managed-rdp/sessions/${id}/end`).length,1);
  const before=f.calls.length;await assert.rejects(f.api('/api/clusters'));assert.equal(f.calls.length,before);
});
test('actual signed-off forward API stays denied while owned exact-ID and browser-wide cleanup still reach authenticated Core',async()=>{
  const f=fixture(),result=await f.run();f.accountSession.signOff();
  await assert.rejects(f.api(`/api/managed-rdp/sessions/${id}/end`,{method:'POST',body:'{}'}));
  assert.equal(f.calls.filter(x=>x.path.endsWith('/end')).length,0);await result.close();await signOffManagedDesktops({fetchRequest:f.fetch});
  assert.equal(f.calls.filter(x=>x.path.endsWith('/end')).length,1);assert.equal(f.calls.filter(x=>x.path.endsWith('/signoff')).length,1);
  assert.equal(f.calls.at(-1).settings.credentials,'same-origin');assert.equal(f.calls.at(-1).settings.redirect,'error');
});
