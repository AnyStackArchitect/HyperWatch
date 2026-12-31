// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {readFile} from 'node:fs/promises';
const source=await readFile('public/assets/appearance.js','utf8');
const page=await readFile('public/index.html','utf8');
function boot(saved,{blocked=false}={}){
  const writes=[],events={},controls=[{value:''}];
  const root={dataset:{},style:{}};
  const context=vm.createContext({document:{documentElement:root,querySelector:()=>null,querySelectorAll:()=>controls},localStorage:{getItem(){if(blocked)throw Error('Storage denied');return saved;},setItem(key,value){if(blocked)throw Error('Storage denied');writes.push({key,value});}},addEventListener:(event,handler)=>events[event]=handler});
  vm.runInContext(source,context);
  return {context,root,writes,events,controls};
}
test('appearance defaults Light, restores only a valid theme, and does not require browser storage',()=>{
  for(const saved of [null,'light','unknown','<script>','credentials'])assert.equal(boot(saved).root.dataset.theme,'light');
  assert.equal(boot('dark').root.dataset.theme,'dark');
  assert.equal(boot('dark',{blocked:true}).root.dataset.theme,'light');
  const run=boot(null,{blocked:true});run.context.HyperWatchAppearance.set('dark');assert.equal(run.root.dataset.theme,'dark');
});
test('appearance switches without replacing the document and stores only a nonsecret enum',()=>{
  const run=boot('light'),identity=run.root;
  run.context.HyperWatchAppearance.set('dark');
  assert.equal(run.root,identity);assert.equal(run.controls[0].value,'dark');assert.equal(run.root.style.colorScheme,'dark');
  assert.deepEqual(run.writes,[{key:'hyperwatch.appearance',value:'dark'}]);
  run.events.storage({key:'hyperwatch.appearance',newValue:'light'});assert.equal(run.root.dataset.theme,'light');
  assert.equal(run.writes.length,1);
});
test('saved preference executes before the stylesheet and the dark palette does not invert the page',async()=>{
  assert.ok(page.indexOf('src="assets/appearance.js"')<page.indexOf('rel="stylesheet"'));
  const css=await readFile('public/styles.css','utf8');
  assert.match(css,/:root\[data-theme="dark"\]/);
  assert.doesNotMatch(css,/filter\s*:\s*invert/);
  for(const role of ['text','muted','surface','border','info-text','warning-text','success-text','danger-text'])assert.ok(css.includes('--theme-'+role+':'));
});
