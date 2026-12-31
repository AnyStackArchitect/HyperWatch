// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {createClipboardOrder,sameText} from '../public/managed-rdp-clipboard.js';

// The part of the window that finds out which copy is the last one, without a browser or a guest. The rules are in docs/CLIPBOARD-RULES.md.
// The person presses Ctrl+V at the time of paste(). text is what the browser hands over then.
const start=({reports=true}={})=>{
  const f={time:0};f.order=createClipboardOrder({clock:()=>f.time,reports,busyMilliseconds:3000});
  f.at=time=>{f.time=time;return f;};
  f.paste=text=>{const pressedAt=f.time;return f.order.read(text,pressedAt);};
  f.key=(more={})=>f.order.pressed({at:f.time,...more});f.copyKey=()=>f.key({copy:true});f.click=()=>f.key({mouse:true});
  // Copies here with a look at another window, as most people do.
  f.copyHere=()=>{f.order.leave();if(reports)f.time+=1;f.time+=100;f.order.enter();if(reports)f.order.reported();};
  return f;
};

test('a text of this computer is newer than nothing, and older than a copy on the guest after it (R1, R2)',()=>{
  const f=start();let paste=f.paste('A');assert.equal(f.order.newest(paste),'here');f.order.sent(paste);assert.equal(f.order.newest(f.paste('A')),'guest','the guest has it already');
  f.at(5000).copyKey();f.at(5010).order.copied();assert.equal(f.order.copiedText('G'),'older');assert.equal(f.order.newest(f.paste('A')),'guest');
  f.at(9000).copyHere();assert.equal(f.order.newest(f.paste('B')),'here');
  // The same text that is copied here once more is a new copy, if the browser says so.
  f.order.sent(f.paste('B'));f.at(12000).copyKey();f.at(12005).order.copied();f.at(15000).copyHere();assert.equal(f.order.newest(f.paste('B')),'here');
});

test('looking at another window, typing, clicking and waiting change nothing about the last copy (R2, R8)',()=>{
  for(const reports of [true,false]){
    const f=start({reports});f.order.sent(f.paste('A'));f.at(5000).click();f.at(5010).order.copied();
    for(let turn=1;turn<=50;turn++){f.at(6000+turn*7000).order.leave();f.time+=900;f.order.enter();f.click();f.key();assert.equal(f.order.newest(f.paste('A')),'guest',`${turn}, ${reports}`);}
  }
});

test('the moment when a key was pressed counts, and not when the copy was reported (R3)',()=>{
  // The key, then a copy here without leaving the window, and only then the report.
  for(const report of [20,300,990]){
    const f=start();f.order.sent(f.paste('A'));f.at(5000).copyKey();f.at(5010).order.reported();f.at(5000+report).order.copied();
    assert.equal(f.order.copiedText('G'),'newer',`${report} ms`);assert.equal(f.order.newest(f.paste('B')),'here',`${report} ms`);
  }
  // A key that had to wait: it was pressed at 5000, went out at 8000, and something was copied here in between.
  const f=start();f.order.sent(f.paste('A'));f.at(6000).order.reported();f.at(8000).order.pressed({at:5000,copy:true});f.at(8010).order.copied();assert.equal(f.order.copiedText('G'),'newer');
});

test('a paste waits for a copy that was asked for just before it, but not for long (R3)',()=>{
  const f=start();f.order.sent(f.paste('A'));f.at(5000).copyHere();f.at(6000).copyKey();const paste=f.at(6100).paste('B');
  assert.equal(f.order.newest(paste),'copying');assert.equal(f.order.copyEndsAt,7000);f.at(6200).order.copied();assert.equal(f.order.newest(paste),'guest');
  // Nothing was marked there, so nothing was copied.
  f.at(9000).copyHere();f.at(10000).copyKey();const other=f.at(10100).paste('C');assert.equal(f.order.newest(other),'copying');f.at(11000);assert.equal(f.order.newest(other),'here');
  // An older key: a slow program can still copy for it, and would replace the text of this computer.
  const g=start();g.order.sent(g.paste('A'));g.at(5000).copyKey();g.at(5500).copyHere();const third=g.at(6000).paste('B');assert.equal(g.order.newest(third),'copying');assert.equal(g.order.copyEndsAt,8000);g.at(8000);assert.equal(g.order.newest(third),'here');
});

test('a report of a copy here counts, also right after the return and if the browser handed over nothing (R2, R17)',()=>{
  // The person looks at another window without copying anything, and the browser refuses. Then a program copies here within half a second.
  const f=start();f.order.sent(f.paste('A'));f.at(5000).copyKey();f.at(5010).order.copied();f.at(8000).order.leave();f.at(8100).order.enter();assert.equal(f.order.newest(f.at(8200).paste(undefined)),'guest');
  f.at(8500).order.reported();assert.equal(f.order.newest(f.at(20000).paste(undefined)),'here');assert.equal(f.order.newest(f.paste('B')),'here');
  // The same if the browser hands over the text from before, because the report says that it was copied once more.
  const g=start();g.order.sent(g.paste('A'));g.at(5000).copyKey();g.at(5010).order.copied();g.at(8000).order.leave();g.at(8100).order.enter();assert.equal(g.order.newest(g.at(8110).paste('A')),'guest');
  g.at(8120).order.reported();assert.equal(g.order.newest(g.at(20000).paste('A')),'here');
  // A paste that came before the report has found the new text already.
  const h=start();h.order.sent(h.paste('A'));h.at(8000).order.leave();h.at(8100).order.enter();const paste=h.at(8110).paste('B');assert.equal(h.order.newest(paste),'here');h.order.sent(paste);
  h.at(8120).order.reported();h.at(9000).copyKey();h.at(9010).order.copied();assert.equal(h.order.newest(h.at(9500).paste('B')),'guest');
  // The browser reports an absence once. A second report right after it is about something new, also if the first content was pasted in between.
  const k=start();k.order.sent(k.paste('A'));k.at(8000).order.leave();k.at(8100).order.enter();k.at(8101).order.reported();const early=k.at(8150).paste('B');assert.equal(k.order.newest(early),'here');k.order.sent(early);
  k.at(8200).order.reported();const late=k.at(20000).paste(undefined);assert.equal(k.order.newest(late),'here');assert.equal(late.done,false);
});

test('a slow browser hands over only what was there when the key was pressed (R1, R3)',()=>{
  const slow=(f,pressedAt,text)=>f.order.newest(f.order.read(text,pressedAt));
  // One copy after the key: the text from before it belongs to the paste, and the new one does not.
  const f=start();f.order.sent(f.paste('A'));f.at(5000).copyKey();f.at(5010).order.copied();f.at(8300).order.reported();assert.equal(slow(f.at(8900),8000,'B'),'here','nobody knows what was there');assert.equal(slow(f,8000,'A'),'guest');
  // One before the key and one after it: what was copied before it is not there any more, and is not the text from long ago.
  for(const text of ['B','A',undefined]){
    const g=start();g.order.sent(g.paste('A'));g.at(5000).copyKey();g.at(5010).order.copied();g.at(7000).order.reported();g.at(8300).order.reported();
    const paste=g.at(8900).order.read(text,8000);assert.equal(g.order.newest(paste),'here',text);assert.equal(paste.text,undefined,text);
    assert.equal(g.order.newest(g.at(12000).paste('C')),'here');
  }
  // The same in a browser without reports, with two looks at another window. If the text is still the same, nothing was copied.
  const h=start({reports:false});h.order.sent(h.paste('A'));h.at(5000).copyKey();h.at(5010).order.copied();h.at(7000).copyHere();h.at(8300).copyHere();
  assert.equal(slow(h.at(8900),8000,'A'),'guest');const paste=h.order.read('B',8000);assert.equal(h.order.newest(paste),'here');assert.equal(paste.text,undefined);
});

test('two keys that copy can have two answers (R3)',()=>{
  const f=start();f.order.sent(f.paste('A'));f.at(5000).copyKey();f.at(5700).copyKey();f.at(6400).order.copied();f.at(6500).copyHere();const paste=f.at(6700).paste('B');
  assert.equal(f.order.newest(paste),'copying','the second copy can still come');f.at(8700);assert.equal(f.order.newest(paste),'here');
  // What was copied there can be pasted at once.
  const g=start();g.at(5000).copyKey();g.at(5100).copyKey();g.at(5150).order.copied();assert.equal(g.order.newest(g.paste('A')),'guest');
});

test('a copy that no key shows is unclear if something was copied here between the click and the report (R3, R9)',()=>{
  const f=start();f.order.sent(f.paste('A'));f.at(5000).click();f.at(5500).order.reported();f.at(6000).click();f.at(6100).order.copied();
  assert.equal(f.order.copiedText('G'),'unclear');assert.equal(f.order.newest(f.paste('B')),'unclear');
  // With nothing pressed after the copy here, the copy there is from before it.
  const g=start();g.order.sent(g.paste('A'));g.at(5000).click();g.at(6000).copyHere();g.at(9000).order.copied();assert.equal(g.order.copiedText('G'),'newer');assert.equal(g.order.newest(g.paste('B')),'here');
  // The person has only clicked there after the copy here.
  const h=start();h.order.sent(h.paste('A'));h.at(5000).copyHere();h.at(9000).click();h.at(9500).click();h.at(9600).order.copied();assert.equal(h.order.copiedText('G'),'older');assert.equal(h.order.newest(h.paste('B')),'guest');
});

test('a click that only brings the person back does not make an old copy on the guest new (R3)',()=>{
  const f=start();f.order.sent(f.paste('A'));f.at(5000).click();f.at(6000).copyHere();f.time+=20;f.click();f.time+=500;f.order.copied();assert.equal(f.order.copiedText('G'),'unclear');
});

test('what the guest has before anyone pressed something there is older than the text of this computer (R3)',()=>{
  // Windows can report the clipboard of an earlier session right after the start.
  for(const reports of [true,false])for(const at of [0,3,200,5000]){
    const f=start({reports});f.at(at).order.copied();assert.notEqual(f.order.copiedText('OLD'),'older',`${at}`);assert.equal(f.order.newest(f.at(at+100).paste('B')),'here',`${at}, ${reports}`);
  }
});

test('a text that was copied here between the key and the answer of the browser belongs to the next paste (R1)',()=>{
  const f=start();f.order.sent(f.paste('A'));f.at(5000).order.reported();f.at(6000);const pressedAt=f.time;f.at(6100).order.reported();
  assert.equal(f.order.read('C',pressedAt).text,undefined,'the browser can only hand over the newer one');assert.equal(f.at(7000).paste('C').text,'C');
});

test('the window does not take its own copies for new ones of the person (R9)',()=>{
  const f=start();f.order.sent(f.paste('A'));f.at(5000).copyKey();f.at(5010).order.copied();f.order.copiedText('G');f.order.wrote('G');f.at(5020).order.reported();
  f.at(9000).copyKey();f.at(9010).order.copied();assert.equal(f.order.copiedText('G2'),'older');assert.equal(f.order.newest(f.paste('G')),'guest');
});

test('without reports from the browser, only a look at another window can bring a new text (R3, R6)',()=>{
  const f=start({reports:false});f.order.sent(f.paste('A'));f.at(5000).copyKey();f.at(5010).order.copied();
  f.at(6000).order.leave();f.at(7000).order.enter();assert.equal(f.order.newest(f.paste('A')),'guest','the same text');assert.equal(f.order.newest(f.paste('B')),'here','another one');
  // If the browser does not hand over the text either, it can be a new one after each look at another window.
  const g=start({reports:false});g.order.settle(g.paste(undefined));g.at(5000).copyKey();g.at(5010).order.copied();assert.equal(g.order.newest(g.paste(undefined)),'guest');g.at(6000).order.leave();g.at(7000).order.enter();assert.equal(g.order.newest(g.paste(undefined)),'here');
});

test('a text that Windows gives back with other line ends is the same one (R2)',()=>{
  assert.ok(sameText('a\nb','a\r\nb'));assert.ok(sameText('a\r\nb','a\nb'));assert.ok(!sameText('a b','a\nb'));assert.ok(!sameText('',null));assert.ok(sameText(undefined,undefined));
});
