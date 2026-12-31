// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createAccountSession,accountMenuMarkup} from '../public/account-menu.js';

test('sign-off aborts all owned requests and rejects late responses after explicit sign-in',()=>{
  const values=new Map();const storage={getItem:key=>values.get(key),setItem:(key,value)=>values.set(key,value),removeItem:key=>values.delete(key)};
  const session=createAccountSession(()=>storage),first=session.capture(),second=session.capture();
  assert.equal(first,second);session.assert(first);
  session.signOff();assert.equal(first.signal.aborted,true);assert.equal(session.signedOff(),true);
  assert.throws(()=>session.capture(),{name:'AbortError'});assert.throws(()=>session.assert(first),{name:'AbortError'});
  assert.deepEqual([...values],[['hyperwatch.signedOff','1']]);
  assert.equal(createAccountSession(()=>storage).signedOff(),true);
  session.signIn();assert.equal(session.signedOff(),false);assert.equal(values.size,0);
  const next=session.capture();assert.notEqual(next,first);session.assert(next);
  assert.throws(()=>session.assert(first),{name:'AbortError'});
});

test('explicit sign-in works even if browser storage cannot be cleared',()=>{
  const storage={getItem:()=> '1',setItem(){throw Error('denied');},removeItem(){throw Error('denied');}};
  const session=createAccountSession(()=>storage);assert.equal(session.signedOff(),true);
  session.signIn();session.assert(session.capture());session.signOff();assert.equal(session.signedOff(),true);
  const blocked=createAccountSession(()=>{throw Error('denied');});blocked.assert(blocked.capture());
  blocked.signOff();assert.throws(()=>blocked.capture(),{name:'AbortError'});blocked.signIn();blocked.assert(blocked.capture());
});

test('only the exact nonsecret signed-off marker is restored',()=>{
  for(const value of [undefined,null,'0','true','<script>'])assert.equal(createAccountSession(()=>({getItem:()=>value})).signedOff(),false);
});

test('an older document observes sign-off performed by a later document in the same tab',()=>{
  const values=new Map();const storage={getItem:key=>values.get(key),setItem:(key,value)=>values.set(key,value),removeItem:key=>values.delete(key)};
  const older=createAccountSession(()=>storage),request=older.capture(),later=createAccountSession(()=>storage);
  later.signOff();assert.equal(older.signedOff(),true);assert.throws(()=>older.assert(request),{name:'AbortError'});
  assert.throws(()=>older.capture(),{name:'AbortError'});
  later.signIn();assert.equal(older.signedOff(),false);
});

test('account actions have one Appearance entry followed by Sign off and escape identity',()=>{
  const escape=value=>String(value).replaceAll('<','&lt;').replaceAll('"','&quot;');
  const markup=accountMenuMarkup({name:'<name>',role:'<role>',authentication:'"auth'},escape);
  assert.equal((markup.match(/data-account-appearance/g)||[]).length,1);
  assert.equal((markup.match(/data-account-signoff/g)||[]).length,1);
  assert.ok(markup.indexOf('data-account-appearance')<markup.indexOf('data-account-signoff'));
  assert.match(markup,/aria-haspopup="menu"/);assert.match(markup,/aria-label="Appearance" hidden/);
  assert.match(markup,/&lt;name>/);assert.match(markup,/&lt;role>/);assert.match(markup,/&quot;auth/);
  assert.doesNotMatch(markup,/<select/);
});
