// Independent functional regression. From the HyperWatch repository root run
// node /path/to/HyperWatch-139-Clipboard-Regression.mjs
// Uses the checkout's unmodified simulator and bundled Guacamole JS.
// No real clipboard, desktop, credentials or network session is used.
import assert from 'node:assert/strict';
import {resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
const {desk, pasteMark} = await import(pathToFileURL(resolve('tests/fixtures/managed-rdp-desk.mjs')));
const pc = 'PC-LATER', vm = 'VM-EARLIER';
const summaries = new Map();
let failed = 0;
async function run({name, how, action, allowed, delay, second, changeEvent, warm}) {
  const f = await desk({start:warm, bundled:true, copyDelay:delay, changeEvent, sharing:allowed, policy:allowed});
  try {
    if (!warm) f.enter();
    await f.run(4000);
    f.messages.length=0;
    const start=f.time;
    f[how](vm);
    await f.run(250); f.leave();
    await f.run(250); f.copy(pc);
    await f.run(250); f.enter();
    const quick=delay<2000;
    await f.run(quick ? 300 : 500);
    if (action==='click') f.click();
    if (action==='key') { f.press(97); f.release(97); }
    await f.run(quick ? 75 : 250);
    if (second) f.leave();
    await f.run(quick ? 100 : 400);
    if (second) f.enter();
    await f.run(3300);
    assert.equal(f.guest.clip, vm, 'The guest did not finish its copy');
    const overwrite=f.local.history.some(e=>e.at>start+500 && e.text===vm);
    const silent=overwrite && !f.messages.length;
    if (allowed) {
      f.paste(); await f.run(120); f.press(0xff0d); f.release(0xff0d); await f.run(5500);
    }
    f.released();
    const enters=f.guest.log.filter(x=>x==='+key65293').length;
    const wrong=allowed && f.pasted.some(x=>x!==pc);
    const dropped=allowed && !f.pasted.length;
    const bad=overwrite || wrong || (allowed && (dropped ?
      enters!==0 || !f.messages.some(m=>/nothing was pasted/i.test(m.text)) :
      f.pasted.length!==1 || enters!==1)) || (!allowed && f.offered.length>0);
    const key=name+' / '+(allowed?'enabled':'disabled');
    if(!summaries.has(key)) summaries.set(key,{runs:0,overwrite:0,silent:0,wrong:0,wrongWithEnter:0,fail:0});
    const s=summaries.get(key);
    s.runs++;s.overwrite+=+overwrite;s.silent+=+silent;s.wrong+=+wrong;s.wrongWithEnter+=+(wrong && enters>0);s.fail+=+bad;
    if(bad && (s.fail===1 || process.argv.includes('--all'))) console.log(JSON.stringify({name,how,action,allowed,delay,second,changeEvent,warm,history:f.local.history.filter(e=>e.at>=start).map(e=>[e.at-start,e.text]),pasted:f.pasted,enters,messages:f.messages.map(m=>m.text)}));
    failed+=+bad;
  } finally { await f.controller.close(); }
}
for (const allowed of [true,false]) for (const warm of [false,true]) {
  for (const how of ['commandThere','clickThere']) for(const action of ['click','key']) {
    const common={how,action,allowed,warm,second:true,changeEvent:true,delay:2500};
    for(const delay of [1250,1500,2000,2500,2900]) await run({...common,name:'two returns '+delay+'ms',delay});
    await run({...common,name:'one return',second:false});
    await run({...common,name:'no change event',changeEvent:false});
    if(action==='click') await run({...common,name:'no intervening input',action:'none'});
    if(how==='commandThere') await run({...common,name:'Ctrl+C',how:'copyThere'});
  }
}
console.table(Object.fromEntries(summaries));
// Positive controls. An ordinary guest menu copy must still arrive on the PC.
// A newer PC copy must leave guest menu paste alone until remote Ctrl+V.
for (const allowed of [true,false]) {
  const f=await desk({start:false,bundled:true,sharing:allowed,policy:allowed});
  try {
    f.enter(); await f.run(4000); f.clickThere('GUEST-MENU'); await f.run(3500);
    assert.equal(f.local.text,'GUEST-MENU');
    await f.again('PC-ONLY',1000); await f.clickAt(pasteMark); await f.run(1500);
    assert.deepEqual(f.pasted,['GUEST-MENU']);assert.equal(f.local.text,'PC-ONLY');
    f.released();
  } finally { await f.controller.close(); }
}
console.log('Guest menu controls passed. Failed ordering cases:',failed);
if (failed) process.exitCode=1;
