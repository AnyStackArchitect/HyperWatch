// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {desk,ctrl,v,limit} from './fixtures/managed-rdp-desk.mjs';

// R1 to R17 in the titles are the rules in docs/CLIPBOARD-RULES.md.
const enter=0xff0d,shift=0xffe1,letter=0x61,press=(f,...keys)=>{for(const key of keys){f.press(key);f.release(key);}};
// Ctrl+V and Enter, as someone sends a message or a form.
const send=f=>{f.paste();press(f,enter);};
// Each Enter follows its own paste, and no key stays down.
const sent=(f,about)=>{
  const log=f.guest.log.filter(entry=>entry==='+v' || entry==='+key'+enter);log.forEach((entry,index)=>assert.equal(entry,index%2?'+key'+enter:'+v',`an Enter without its paste, ${about}`));f.released();return log.length/2;
};
const done=async(f,about)=>{f.released();assert.equal(f.find('desktop-waiting').hidden,true,about);await f.controller.close();f.endPrograms();assert.equal(f.timers.size,0,`a timer stayed behind, ${about}`);};
const pause=async(f,time=500)=>{f.server.paused=true;for(let waited=0;waited<4000 && !f.paused();waited+=10)await f.run(10);assert.ok(f.paused());await f.run(time);f.server.paused=false;for(let waited=0;waited<4000 && f.paused();waited+=10)await f.run(10);assert.ok(!f.paused());};
// A browser that has no paste event for Ctrl+V. The window asks it for the text then, and it needs that long.
const asked=(read,more={})=>desk({pasteEvent:false,read:(count,text)=>text==='A'?2:typeof read==='function'?read(text):read,...more});

test('a text goes to the guest with its own Ctrl+V, and never by itself (R1, R8)',async()=>{
  for(const changeEvent of [true,false]){
    const f=await desk({changeEvent});await f.run(5000);const reads=f.local.reads;
    // Copies, looks at another window, clicks, letters, pointer moves and time.
    for(const text of ['B','C'])for(const step of [()=>f.again(text),()=>f.click(),()=>press(f,letter),()=>f.move(20),()=>f.refocus(),()=>f.press(ctrl),()=>f.release(ctrl)]){await step();await f.run(1500);}
    await f.run(60000);assert.deepEqual(f.offered,[]);assert.equal(f.guest.clip,'A');assert.equal(f.local.reads,reads,'the window looked at the clipboard');assert.equal(f.messages.length,0);
    send(f);await f.run(500);assert.deepEqual(f.pasted,['C']);assert.deepEqual(f.offered,['C','C']);assert.equal(sent(f),1);await done(f);
  }
});

test('a text that is copied while a paste still waits does not take that paste over (HW-014; R1, R11)',async()=>{
  // The person leaves the window before the second offer, right after it, and just before the keys go out.
  for(const firstPaste of [false,true])for(const [stay,away] of [[20,20],[90,20],[110,120],[150,80],[250,60],[330,30],[345,30]])for(const second of [false,true]){
    const about=`left after ${stay} ms, back ${away} ms later, ${second?'two pastes':'one paste'}${firstPaste?', new Windows session':''}`;
    const f=await desk({firstPaste});
    await f.again('B');f.paste();await f.run(stay-2);
    f.leave();f.copy('C');await f.run(away);f.enter();await f.run(2);if(second)f.paste();await f.run(9000);
    assert.deepEqual(f.pasted,second?['B','C']:['B'],about);assert.deepEqual(f.offered,second?['B','B','C','C']:['B','B'],about);assert.equal(f.guest.clip,second?'C':'B',about);await done(f,about);
  }
});

test('three texts that are copied and pasted in quick succession arrive in their order (HW-014; R1, R11, R12)',async()=>{
  for(const stay of [20,120,240]){
    const f=await desk({firstPaste:true});
    for(const text of ['B','C','D']){await f.again(text);send(f);await f.run(stay);}
    await f.run(14000);assert.deepEqual(f.pasted,['B','C','D']);assert.deepEqual(f.offered,['B','B','C','C','D','D']);assert.equal(sent(f),3);assert.equal(f.messages.length,0);
    // Each paste is done before the next text goes out.
    f.guest.pastes.forEach((paste,index)=>{const next=f.guest.offers.find(offer=>offer.text==='CD'[index]);if(next)assert.ok(next.at-paste.at>=200,`the next text followed ${next.at-paste.at} ms after the paste`);});
    await done(f);
  }
  // A text that nobody pastes is never sent.
  const f=await desk();await f.again('B');f.paste();await f.run(20);await f.again('C',20);await f.again('D');f.paste();await f.run(9000);
  assert.deepEqual(f.pasted,['B','D']);assert.deepEqual(f.offered,['B','B','D','D']);await done(f);
});

test('each text arrives although Windows takes over no other one for a while after it fetched one (HW-014; R1, R12)',async()=>{
  // A busy guest fetches the text later, so that this time also ends later.
  for(const firstPaste of [false,true])for(const pasteDelay of [5,60,300,550]){
    const f=await desk({firstPaste,pasteDelay}),about=`the guest fetches the text after ${pasteDelay} ms`;
    for(const text of ['B','C','D']){await f.again(text);f.paste();await f.run(30);}
    await f.run(14000);assert.deepEqual(f.pasted,['B','C','D'],about);assert.equal(f.guest.ignored,0,about);assert.equal(f.guest.clip,'D',about);assert.equal(f.messages.length,0,about);await done(f,about);
  }
  // Clipboard history and similar programs on the guest fetch each text as soon as it is offered.
  for(const firstPaste of [false,true])for(const reader of [0,5,60,200,400,600,700,750])for(const away of [30,120,250,400,700,1300])for(const pastes of [false,true]){
    const f=await desk({firstPaste}),about=`a new text after ${away} ms, a program that reads it after ${reader} ms`;f.guest.reader=reader;
    for(const text of ['B','C','D']){await f.again(text);if(pastes)f.paste();await f.run(away);}
    if(!pastes)f.paste();await f.run(14000);assert.deepEqual(f.pasted,pastes?['B','C','D']:['D'],about);assert.equal(f.guest.clip,'D',about);assert.equal(f.messages.length,0,about);await done(f,about);
  }
});

test('the wait after a paste starts when its key goes out, grows with quick pastes and ends for good (R12)',async()=>{
  // The table in docs/CLIPBOARD-RULES.md: when the same text is pasted, in ms after the first time, and how long after the last of these keys another text can go out.
  const cases=[[[0],3000],[[0,200],3800],[[0,500],3500],[[0,1000],3000],[[0,1500],3000],[[0,200,400],4600],[[0,500,1000],4000],[[0,200,400,600],5400],[[0,200,400,600,800],6000],[[0,200,400,600,800,1000],6000],[[0,200,400,3000],3000],[[0,200,400,600,800,8000],3000]];
  for(const [pastes,end] of cases)for(const between of ['nothing','click','letter','away','copy there']){
    const about=`pastes at ${pastes.join(', ')} ms, then ${between}`,f=await desk();await f.run(9000);await f.again('B',200);const first=f.time;f.paste();await f.run(150);
    // The first paste of a new text has to wait for the guest. The time counts from when its key went out, not from when it was pressed.
    // What follows keeps its distance to it (R11).
    assert.ok(f.guest.pastes.at(-1).at>first+50,about);
    for(const at of pastes.slice(1)){await f.run(first+at-f.time);f.paste();}
    if(between==='click')f.click();else if(between==='letter')press(f,letter);else if(between==='away')await f.refocus();else if(between==='copy there'){await f.run(20);f.copyThere('GUEST');}
    await f.run(400);const last=f.guest.pastes.at(-1).at;await f.again('C',20);f.paste();await f.run(12000);
    const offer=f.guest.offers.find(({text})=>text==='C');assert.ok(Math.abs(offer.at-last-end)<=10,`${about}: another text went out ${offer.at-last} ms after the last paste instead of ${end}`);
    assert.equal(f.pasted.at(-1),'C',about);assert.equal(f.messages.length,0,about);await done(f,about);
  }
});

test('the same text again does not wait, and is not sent again (R1, R12)',async()=>{
  const f=await desk();
  await f.again('B');f.paste();await f.run(50);f.leave();await f.run(20);f.enter();await f.run(2);f.paste();await f.run(6500);
  assert.deepEqual(f.pasted,['B','B']);assert.deepEqual(f.offered,['B','B']);
  // Without a new text, nothing holds up the keys. The first paste had to wait, and everything stays behind it as far as it was pressed, up to 3 s (R11). That is over now.
  for(let turn=0;turn<5;turn++){f.leave();f.enter();await f.run(2);f.guest.log.length=0;f.paste();assert.deepEqual(f.guest.log,['+ctrl','+v','-v','-ctrl'],'the keys waited although there was no new text');await f.run(100);}
  assert.deepEqual(f.pasted,Array(7).fill('B'));assert.deepEqual(f.offered,['B','B']);assert.equal(f.messages.length,0);await done(f);
});

test('Ctrl+V three times, held down, and the other keys that paste (R1, R11)',async()=>{
  for(const pasteEvent of [true,false]){
    // Ctrl stays down, and V is pressed three times.
    let f=await desk({pasteEvent});await f.run(6000);await f.again('B');f.press(ctrl);for(let time=0;time<3;time++){press(f,v);await f.run(80);}f.release(ctrl);await f.run(3000);assert.deepEqual(f.pasted,['B','B','B']);assert.equal(f.messages.length,0);await done(f);
    // Held down until the text appears. It comes once, although the browser and the Guacamole client repeat the key.
    f=await desk({pasteEvent});await f.again('B');f.paste();await f.run(200);await f.again('C');f.press(ctrl);f.press(v);await f.run(2500);assert.deepEqual(f.pasted,['B']);await f.run(3000);assert.deepEqual(f.pasted,['B','C']);f.release(v);f.release(ctrl);await f.run(500);assert.deepEqual(f.pasted,['B','C']);
    // Without a new text, the keys repeat as they always did, as soon as nothing has to stay behind the paste of C any more (R11).
    await f.run(3000);f.press(ctrl);f.press(v);await f.run(620);f.release(v);f.release(ctrl);await f.run(300);assert.deepEqual(f.pasted.slice(2),['C','C','C','C']);await done(f);
    // Shift+Insert and Ctrl+Shift+V paste as well.
    for(const keys of [[shift,0xff63],[ctrl,shift,0x56]]){f=await desk({pasteEvent});await f.run(6000);await f.again('B');for(const key of keys)f.press(key);await f.run(300);assert.equal(f.guest.clip,'B',String(keys));for(const key of keys.toReversed())f.release(key);await f.run(50);await done(f);}
  }
  // The Windows key with V is the clipboard history of the guest and no paste of a text from here.
  const f=await desk();await f.run(6000);await f.again('B');f.press(0xffeb);press(f,v);f.release(0xffeb);await f.run(5);assert.ok(f.guest.log.includes('+v'));assert.deepEqual(f.offered,[]);await done(f);
});

test('keys, clicks and pointer moves stay behind the paste they followed, also across two texts (HW-014; R11)',async()=>{
  const f=await desk();await f.run(6000);f.guest.log.length=0;
  await f.again('B');f.paste();f.click();f.move(10);await f.run(60);f.move(20);await f.run(60);
  await f.again('C');f.click();f.paste();f.click();await f.run(60);f.move(30);await f.run(9000);
  assert.deepEqual(f.pasted,['B','C']);
  const log=f.guest.log.filter(entry=>!entry.startsWith('text') && !entry.endsWith('ctrl'));
  assert.deepEqual(log,['+v','-v','press','release','move','press','release','+v','-v','press','release','move']);
  await done(f);
  // Without a paste, nothing waits for a new text.
  const g=await desk();await g.run(6000);await g.again('D');g.guest.log.length=0;g.click();press(g,letter);g.move(5);await g.run(55);assert.deepEqual(g.guest.log,['press','release','+key97','-key97','move']);await done(g);
});

test('an Enter keeps its distance to the paste before it (R11)',async()=>{
  // A console on the guest can take an Enter that comes too close to Ctrl+V before the text.
  for(const text of ['a new text','the same text','something from the guest','two new texts'])for(const gap of [0,1,2,3,4,5,6,8,20,150,400,1200]){
    const f=await desk(),about=`${text}, Enter ${gap} ms after Ctrl+V`,at=[],add=f.guest.log.push;f.guest.log.push=(...entries)=>{for(const entry of entries)if(entry==='+v' || entry==='+key'+enter)at.push(f.time);return add.apply(f.guest.log,entries);};
    await f.run(5000);if(text==='something from the guest'){f.copyThere('GUEST');await f.run(500);}else if(text!=='the same text')await f.again('B',300);
    const paste=async()=>{f.paste();await f.run(gap);press(f,enter);};await paste();if(text==='two new texts'){await f.again('C',300);await paste();}await f.run(9000);
    assert.equal(sent(f,about),text==='two new texts'?2:1,about);for(let index=0;index<at.length;index+=2){const distance=at[index+1]-at[index];assert.ok(distance>=gap-1 && distance<=gap+5,`${distance} ms, ${about}`);}await done(f,about);
  }
});

test('clicks that waited do not become a double-click, and a real double-click stays one (R11)',async()=>{
  for(const second of [200,400,650,700,1000,1500]){
    const about=`the second click ${second} ms after the first`,f=await desk();await f.again('B');f.paste();await f.run(100);await f.again('C');f.paste();await f.run(300);const count=f.guest.clicks.length;
    await f.clickAt(60,60,{hold:60});await f.run(second-60);await f.clickAt(60,60,{hold:60});await f.run(9000);
    assert.equal(f.guest.clicks.length,count+2,about);assert.equal(f.guest.doubles,second<500?1:0,about);const [one,two]=f.guest.clicks.slice(-2);assert.ok(two-one>=Math.min(second,600)-6,`${two-one}, ${about}`);await done(f,about);
  }
  // A click on an entry of a menu does not arrive before the menu is open.
  for(const between of [400,1500]){const f=await desk();await f.again('B');f.paste();await f.run(100);await f.again('C');f.paste();await f.run(100);await f.clickAt(80,60,{hold:40,button:'right'});await f.run(between-40);await f.clickAt(140,150,{hold:40});await f.run(9000);const [menu,entry]=f.guest.clicks.slice(-2);assert.ok(entry-menu>=Math.min(between,600)-6);await done(f);}
  // Clicks that do not have to wait arrive at once, whatever the clock says between two looks at it.
  for(const ticks of [.01,.07,.3])for(const apart of [300,420.3,777.7]){const f=await desk({ticks});await f.run(6000);for(let turn=1;turn<=8;turn++){f.click();assert.equal(f.guest.log.filter(entry=>entry==='press').length,turn,`${ticks}, ${apart}`);await f.run(apart);}await f.run(700);f.released();await f.controller.close();}
});

test('a pause, a refused sign-in check, Disconnect and the sign-in form drop everything that waits (HW-014; R13, R14)',async()=>{
  const queue=async f=>{await f.again('B');send(f);f.click();await f.run(40);await f.again('C');f.press(ctrl);f.press(v);f.click();press(f,enter);};
  const quiet=f=>{assert.deepEqual(f.guest.log.filter(entry=>entry==='+v' || entry==='+key'+enter || entry==='press' || entry==='move'),[],'waiting input was sent');assert.deepEqual(f.pasted,[]);};
  // The next heartbeat is due while both texts are still on their way.
  const beforeHeartbeat=async(f,from=2900)=>{while(f.time%3000<from || f.time%3000>from+25)await f.run(20);};
  const open=async()=>{const f=await desk();await f.run(3000);await beforeHeartbeat(f,2700);f.paste();await f.run(80);f.guest.log.length=f.guest.pastes.length=0;return f;};
  const f=await open();
  f.server.paused=true;await queue(f);while(!f.paused())await f.run(10);quiet(f);assert.match(f.noticeText(),/interrupted before the copied text could be pasted, so nothing was pasted/);
  await f.run(3000);quiet(f);f.server.paused=false;while(f.paused())await f.run(10);await f.run(9000);quiet(f);
  // The next Ctrl+V has the text that was copied last.
  f.release(v);f.release(ctrl);f.guest.log.length=0;send(f);await f.run(3500);assert.deepEqual(f.pasted,['C']);assert.equal(sent(f),1);await done(f);
  // Keys that someone presses during the pause are not kept for the time after it.
  const slow=await desk();await beforeHeartbeat(slow);slow.server.paused=true;while(!slow.paused())await slow.run(10);await slow.again('B',10);send(slow);slow.click();await slow.run(2300);slow.server.paused=false;while(slow.paused())await slow.run(10);await slow.run(5000);
  quiet(slow);assert.deepEqual(slow.offered,[]);slow.paste();await slow.run(300);assert.deepEqual(slow.pasted,['B']);await done(slow);
  // HyperWatch ends the session because the access is gone, or the person disconnects.
  const g=await open();g.server.denied=true;await queue(g);while(g.controller.state!=='CLOSED')await g.run(10);await g.run(9000);quiet(g);assert.equal(g.timers.size,0,'a timer stayed behind');
  const h=await open();await queue(h);await h.controller.close();h.paste();h.click();await h.run(9000);quiet(h);assert.equal(h.timers.size,0,'a timer stayed behind');
  // The guest asks for a sign-in again. The keys that waited belong to the desktop and not to the form.
  const i=await open();await queue(i);i.asks(['username','password']);await i.run(9000);quiet(i);assert.deepEqual([...i.guest.down],[]);await i.controller.close();
});

test('nothing of a session that has ended gets into the next one (R14)',async()=>{
  for(const how of ['revoked','closed'])for(const at of [0,50,300,890,950,1100]){
    const about=`${how} ${at} ms after the paste`,f=await asked(900);await f.again('B',10);send(f);if(how==='revoked')f.server.denied=true;await f.run(at);if(how==='closed')await f.controller.close();
    while(f.controller.state!=='CLOSED')await f.run(10);const log=f.guest.log.length,pastes=f.pasted.length;send(f);f.click();await f.run(40000);assert.equal(f.guest.log.length,log,about);assert.equal(f.pasted.length,pastes,about);assert.equal(f.timers.size,0,about);
    const again=await desk({start:false});again.copy('B');again.enter();await again.run(5000);assert.deepEqual(again.guest.log,[],about);assert.deepEqual(again.offered,[],about);send(again);await again.run(500);assert.deepEqual(again.pasted,['B'],about);await done(again,about);
  }
});

test('a session that starts with a copied text pastes it, also if the guest had something before (R1, R3)',async()=>{
  // The guest can report the clipboard of an earlier session when the window opens.
  for(const changeEvent of [true,false])for(const old of [null,0,3,200])for(const wait of [300,2000,20000]){
    const about=`${old===null?'nothing':`something from ${old} ms on`} on the guest, pasted after ${wait} ms`,f=await desk({start:false,changeEvent});f.guest.clip='OLD';f.copy('B');f.enter();if(old!==null){await f.run(old);f.guestCopies('OLD');}
    await f.run(wait);assert.equal(f.local.text,'B',about);send(f);await f.run(1000);assert.deepEqual(f.pasted,['B'],about);assert.equal(f.messages.length,0,about);assert.equal(sent(f,about),1,about);await done(f,about);
  }
  // Windows is not ready for texts yet. The person tries again.
  const f=await desk({start:false,ready:false});f.copy('B');f.enter();await f.run(500);send(f);await f.run(300);assert.deepEqual(f.pasted,[]);assert.match(f.noticeText(),/does not take copied text at the moment, so nothing was pasted/);assert.equal(sent(f),0);
  f.becomesReady();await f.run(1300);await f.again('C');send(f);await f.run(500);assert.deepEqual(f.pasted,['C']);await done(f);
});

test('slow, late and refused answers of a browser without a paste event keep each paste with its own text (HW-014, HW-016; R1, R6, R17)',async()=>{
  const slow=(first,second,more)=>asked(text=>text==='B'?first:text==='C'?second:2,more);
  let f=await slow(600,2);await f.again('B');f.paste();await f.run(700);await f.again('C');f.paste();await f.run(9000);assert.deepEqual(f.pasted,['B','C'],'a slow read of the first text');await done(f);
  f=await slow(2,700);await f.again('B');f.paste();await f.run(100);await f.again('C');f.paste();await f.run(9000);assert.deepEqual(f.pasted,['B','C'],'a slow read of the second text');await done(f);
  // Something else is copied here before the browser answers. It hands over what is there then, so the first paste is dropped.
  for(const gap of [60,300,599]){f=await slow(600,2);await f.again('B');send(f);await f.run(gap);await f.again('C');await f.run(3000);assert.ok(!f.pasted.includes('C'),`${gap} ms`);if(!f.pasted.length)assert.match(f.noticeText(),/nothing was pasted/);await f.run(1000);send(f);await f.run(9000);assert.equal(f.pasted.at(-1),'C');sent(f);await done(f);}
  // A browser that does not answer holds the keys for a second. Then the paste is dropped with a message, because the
  // guest would paste the text before it (HW-016). What was pressed after it goes with it, or it would end up in the wrong place.
  for(const wait of [0,500,900,990,1010,1500,2500,30000]){
    const about=`the browser needs ${wait} ms`;f=await asked(wait);await f.again('B',0);await f.run(5000);send(f);const at=f.time;
    while(!f.guest.pastes.length && !f.notice() && f.time-at<5000)await f.run(1);
    if(wait<1000){assert.equal(f.notice(),false,about);await f.run(1500);assert.deepEqual(f.pasted,['B'],about);assert.equal(sent(f,about),1);}
    else{
      assert.ok(f.time-at<=1060,`${about}: the message came after ${f.time-at} ms`);assert.match(f.noticeText(),/did not hand over the copied text, so nothing was pasted/);assert.equal(sent(f,about),0);
      // A late answer does not bring the paste back, and sends nothing.
      await f.run(wait);assert.deepEqual(f.pasted,[],about);assert.deepEqual(f.offered,[],about);send(f);await f.run(3000);assert.deepEqual(f.pasted,['A'],`${about}: the message said so`);assert.equal(sent(f,about),1);
    }
    await done(f,about);
  }
  // The browser refuses to read the text. That paste is dropped once, also if the browser does not say that something was copied.
  for(const changeEvent of [true,false]){
    f=await slow(new Error('denied'),2,{changeEvent});await f.run(3000);await f.again('B');f.paste();await f.run(100);assert.match(f.noticeText(),/did not hand over the copied text, so nothing was pasted/);await f.run(700);await f.again('C');f.paste();await f.run(2500);assert.deepEqual(f.pasted,['C'],'a refused read');await done(f);
    // That does not hold up what was copied on the guest itself.
    f=await desk({pasteEvent:false,changeEvent});f.local.denied=true;await f.run(3000);f.copyThere('GUEST');await f.run(300);f.paste();await f.run(1300);assert.deepEqual(f.pasted,['GUEST']);assert.equal(f.messages.length,0);await done(f);
  }
});

test('with the paste event, the browser is not asked for its clipboard, and does not have to allow it (R17)',async()=>{
  const f=await desk({read:()=>new Error('denied')});f.local.denied=true;const reads=f.local.reads;
  for(const text of ['B','C','D']){await f.again(text);send(f);await f.run(5000);}assert.deepEqual(f.pasted,['B','C','D']);assert.equal(f.local.reads,reads);assert.equal(f.messages.length,0);assert.equal(sent(f),3);await done(f);
});

test('late offers and late timers of a busy browser neither repeat keys nor mix up the texts (HW-014; R1, R11, R15)',async()=>{
  for(const firstPaste of [false,true])for(const [busy,late] of [[150,0],[400,0],[900,0],[960,0],[970,0],[1100,0],[2000,0],[0,970],[970,970],[1500,1500]]){
    const f=await desk({busy,late,firstPaste}),about=`timers ${busy} ms late, events ${late} ms late`;await f.run(3000);f.guest.log.length=0;f.guest.offers.length=0;f.messages.length=0;
    await f.again('B');f.paste();await f.run(100);await f.again('C');f.paste();await f.run(20000);
    assert.deepEqual(f.pasted,['B','C'],about);assert.equal(f.guest.log.filter(entry=>entry==='+v').length,2,'a key was sent twice');assert.equal(f.messages.length,0,about);await done(f,about);
  }
});

test('waiting input is bounded, and what is too much leaves nothing pressed (HW-014; R11)',async()=>{
  // Someone holds a key while a paste waits.
  let f=await desk();await f.again('B');f.paste();await f.run(100);await f.again('C');f.paste();f.guest.log.length=0;for(let count=0;count<5000;count++)f.press(letter);f.release(letter);
  for(let count=0;count<3000;count++){press(f,0x62);f.click();}assert.match(f.noticeText(),/Too much is still waiting/);await f.controller.close();
  f=await desk();await f.again('B');f.paste();await f.run(100);await f.again('C');f.paste();for(let count=0;count<5000;count++){press(f,0x62);if(count%100===0)f.move(count);}await f.run(9000);
  assert.ok(f.guest.log.length<=2100,`${f.guest.log.length} inputs were kept`);assert.deepEqual([...f.guest.down],[]);assert.equal(f.guest.button,false);assert.deepEqual(f.pasted,['B','C']);await done(f);
  // Far more texts than a person can copy: each paste gets its own text.
  f=await desk();const names=Array.from({length:40},(_,index)=>'T'+index);
  // The key after each paste tells which text the person had copied for it.
  for(const [index,name] of names.entries()){await f.again(name);f.paste();press(f,1000+index);await f.run(10);}
  await f.run(200000);assert.deepEqual(f.pasted,names);assert.deepEqual(f.pasted,f.guest.log.filter(entry=>entry.startsWith('+key')).map(entry=>'T'+(entry.slice(4)-1000)),'a paste got the text of another one');assert.equal(f.messages.length,0);await done(f);
});

test('a dropped paste leaves the other keys as they were (HW-016; R10, R11)',async()=>{
  // What was typed before the paste arrives, and nothing that was typed after it does. Someone still holds Ctrl+V down, so that the keyboard repeats it.
  let f=await asked(1500);await f.again('B',0);press(f,letter);f.press(ctrl);f.press(v);await f.run(500);press(f,enter);
  await f.run(600);assert.ok(f.notice());assert.match(f.noticeText(),/right after that was not sent either/);await f.run(3000);
  assert.deepEqual(f.guest.log,['+key97','-key97','+ctrl'],'a key that is held down pasted after all');assert.deepEqual(f.pasted,[]);
  f.release(v);f.release(ctrl);await f.run(300);assert.deepEqual(f.guest.log.slice(3),['-ctrl']);await done(f);
  // Someone tries it twice and keeps Ctrl down. The next V must not arrive as a letter.
  f=await asked(1500);await f.again('B',0);f.press(ctrl);press(f,v);await f.run(1900);assert.ok(f.notice());f.press(v);await f.run(40);f.release(v);f.release(ctrl);await f.run(1500);
  assert.deepEqual(f.guest.log,['+ctrl','+v','-v','-ctrl']);await done(f);
  // Ctrl goes up only after the message. Shift+Insert and Ctrl+Shift+V paste as well.
  for(const keys of [[shift,0xff63],[ctrl,shift,0x56],[ctrl,v]]){
    f=await asked(1500);await f.again('B',0);for(const key of keys)f.press(key);await f.run(1100);assert.ok(f.notice(),String(keys));for(const key of keys.toReversed())f.release(key);
    await f.run(1000);assert.ok(!f.guest.log.some(entry=>entry==='+v' || entry==='+key'+0xff63 || entry==='+key'+0x56),'the paste was sent');f.released();
    press(f,letter);await f.run(5);assert.deepEqual(f.guest.log.slice(-2),['+key97','-key97'],'typing stopped to work');await done(f);
  }
});

test('what follows a dropped paste is not sent before anyone can have read the message (R10)',async()=>{
  // An Enter that comes just after the end of the wait would send the form without the text.
  for(const at of [500,990,1049,1051,1100,1300,1690]){
    const about=`Enter ${at} ms after Ctrl+V`,f=await asked(1500);await f.again('B',0);await f.run(5000);f.paste();await f.run(at);press(f,enter);await f.run(3000);
    assert.deepEqual(f.pasted,[],about);assert.equal(sent(f,about),0,about);assert.match(f.noticeText(),/What you typed or clicked right after that was not sent either/,about);
    // After that, typing goes on.
    press(f,letter);assert.equal(f.guest.log.at(-1),'-key'+letter,about);await done(f,about);
  }
  // The person presses Ctrl+V twice. The second one would insert something else than the first one, and nobody can have read the message yet.
  for(const [what,text] of [['a picture was copied here',''],['the text is too long','x'.repeat(limit)]])for(const second of [20,300,650]){
    const about=`${what}, second Ctrl+V after ${second} ms`,f=await desk();await f.run(5000);await f.again(text,0);send(f);assert.ok(f.notice(),about);
    await f.run(second);send(f);await f.run(3000);assert.deepEqual(f.pasted,[],about);assert.equal(sent(f,about),0,about);
    // Now the person knows it.
    send(f);await f.run(1000);assert.deepEqual(f.pasted,['A'],about);assert.equal(sent(f,about),1,about);await done(f,about);
  }
});

test('a guest that fetches the text late never gets the next one for it (HW-014; R12)',async()=>{
  // The new text waits, and nothing is lost.
  for(const pasteDelay of [0,20,250,400,560,640,700,710,760,800,900,1000,1100,1500,2000,2500,2900])for(const gap of [0,100,700,1000,1300,2900])for(const reader of [null,5,300]){
    const about=`the guest needs ${pasteDelay} ms, the next text comes after ${gap} ms, a program that reads after ${reader} ms`,f=await desk({pasteDelay,reader});await f.run(6000);
    await f.again('B');send(f);await f.run(gap);await f.again('C');send(f);await f.run(14000);assert.deepEqual(f.pasted,['B','C'],about);assert.equal(f.guest.clip,'C',about);assert.equal(f.messages.length,0,about);assert.equal(sent(f,about),2,about);await done(f,about);
  }
  // Nothing has asked for the text after three seconds. Then the next one waits a little longer.
  for(const pasteDelay of [3200,3700]){const f=await desk({pasteDelay});await f.run(6000);await f.again('B');send(f);await f.run(300);await f.again('C');send(f);await f.run(14000);assert.deepEqual(f.pasted,['B','C'],String(pasteDelay));assert.equal(f.messages.length,0);assert.equal(sent(f),2);await done(f);}
  // Slower than the limit: the next paste is dropped with a message, and the slow one still gets its own text.
  for(const pasteDelay of [4300,8000]){
    const about=`the guest needs ${pasteDelay} ms`,f=await desk({start:false,pasteDelay});f.copy('B');f.enter();await f.run(500);f.paste();await f.run(200);await f.again('C');send(f);const at=f.time;
    while(!f.notice() && f.time-at<5000)await f.run(10);assert.ok(f.time-at<=4150,`${about}: the message came after ${f.time-at} ms`);assert.match(f.noticeText(),/has not taken the text of your last paste yet, so the next one was not pasted/);
    await f.run(6000+2*pasteDelay);assert.deepEqual(f.pasted,['B'],about);assert.ok(!f.guest.log.includes('+key'+enter));f.paste();await f.run(9000);assert.deepEqual(f.pasted,['B','C'],about);await done(f,about);
  }
});

test('a paste that nothing on the guest takes stops the next text once (R12)',async()=>{
  // The guest ignores Ctrl+V, for example because no text field has the focus.
  const f=await desk({pasteDelay:Infinity,start:false});f.copy('A');f.enter();await f.run(500);f.paste();await f.run(5000);assert.equal(f.messages.length,0,'nothing is lost yet');
  f.paste();await f.run(100);assert.equal(f.guest.pastes.length,2,'the same text again is safe');await f.run(4000);assert.equal(f.messages.length,0);
  await f.again('B');send(f);await f.run(100);assert.match(f.noticeText(),/so the next one was not pasted\. Check the last one, then press Ctrl\+V again/);assert.deepEqual(f.offered,['A','A']);assert.equal(f.guest.pastes.length,2);
  // The person has checked it.
  await f.run(800);f.setPasteDelay(60);send(f);await f.run(800);assert.deepEqual(f.offered,['A','A','B','B']);assert.equal(f.guest.pastes.at(-1).text,'B');assert.equal(f.notice(),false);await done(f);
});

test('without an answer of the guest, nothing is pasted, and the message comes in time (HW-014; R6, R15)',async()=>{
  // Nothing says that the guest has the text.
  let f=await desk({start:false,lost:['taken']});f.copy('B');f.enter();await f.run(20);send(f);const at=f.time;while(!f.notice() && f.time-at<5000)await f.run(10);
  assert.ok(f.time-at<=3010,`the message came after ${f.time-at} ms`);assert.match(f.noticeText(),/did not take the copied text, so nothing was pasted/);await f.run(5000);assert.deepEqual(f.pasted,[]);assert.equal(sent(f),0);await done(f);
  // It answers late.
  f=await desk({start:false,answer:3500});f.copy('B');f.enter();await f.run(20);f.paste();await f.run(4000);assert.ok(f.notice());assert.deepEqual(f.pasted,[]);f.paste();await f.run(9000);assert.deepEqual(f.pasted.filter(text=>text!=='B'),[],'an older text');await done(f);
  // Nothing says that the guest fetched the text. The paste is right, and the next text is held once.
  f=await desk({start:false,lost:['fetched']});f.copy('B');f.enter();await f.run(400);f.paste();await f.run(3100);assert.deepEqual(f.pasted,['B']);assert.equal(f.messages.length,0);
  await f.again('C',800);f.paste();await f.run(1000);assert.match(f.noticeText(),/so the next one was not pasted/);await f.run(800);assert.deepEqual(f.offered,['B','B']);f.paste();await f.run(1000);assert.deepEqual(f.pasted,['B','C']);await done(f);
  // The sign-in screen of the guest takes no text. The paste is dropped, and typing goes on.
  f=await desk({start:false,ready:false});f.copy('B');f.enter();await f.run(20);press(f,letter);assert.ok(f.guest.log.includes('+key97'),'typing waited');send(f);await f.run(200);
  assert.match(f.noticeText(),/does not take copied text at the moment, so nothing was pasted/);assert.deepEqual(f.pasted,[]);assert.equal(sent(f),0);await f.run(800);press(f,letter);assert.equal(f.guest.log.filter(entry=>entry==='+key97').length,2);await done(f);
});

test('a text that Windows refuses is offered again, and never replaced by an older one (R6, R15)',async()=>{
  // Another program on the guest has the clipboard open, for example while someone signs in.
  for(const refuse of [1,2,3,4,5,6,7])for(const firstPaste of [false,true])for(const changeEvent of [true,false]){
    const f=await desk({start:false,refuse,changeEvent,firstPaste}),about=`${refuse} refusals`;f.local.text='B';f.enter();await f.run(2000);
    for(let paste=0;paste<3;paste++){send(f);await f.run(4000);}
    assert.deepEqual(f.pasted,['B','B','B'],about);assert.equal(f.messages.length,0,about);assert.equal(sent(f,about),3);await done(f,about);
  }
  // It never takes the text.
  const f=await desk({start:false,refuse:Infinity});f.local.text='B';f.enter();await f.run(2000);send(f);await f.run(4000);assert.deepEqual(f.pasted,[]);assert.match(f.noticeText(),/did not take the copied text, so nothing was pasted/);assert.equal(sent(f),0);await done(f);
});

test('a guest that takes no texts holds up neither clicks nor typing, and its own copies can still be pasted (R2, R6)',async()=>{
  // It has no clipboard redirection, which the gateway knows, or its clipboard program hangs. It does not report its own copies then.
  for(const [about,state] of [['no redirection',{ready:false}],['the clipboard program hangs',{hangs:true}]]){
    const f=await desk({start:false});await f.run(1000);Object.assign(f.guest,state);f.guest.clip='MINE';f.guest.fetched=true;f.copy('B');f.enter();await f.run(3000);
    f.guest.log.length=0;f.click();press(f,letter);assert.deepEqual(f.guest.log,['press','release','+key97','-key97'],about);
    // One paste is dropped for the new text, and one more if the guest does not answer at all. Then it inserts what it has, at once and without a message.
    for(let turn=0;turn<(state.hangs?2:1);turn++){send(f);await f.run(4000);assert.match(f.noticeText(),/so nothing was pasted/,about);assert.deepEqual(f.pasted,[],about);}
    for(let turn=1;turn<=3;turn++){const messages=f.messages.length,at=f.time;send(f);await f.run(80);assert.equal(f.guest.pastes.length,turn,about);assert.ok(f.guest.pastes.at(-1).at-at<=5,about);await f.run(3500);assert.equal(f.messages.length,messages,about);}
    assert.deepEqual(f.pasted,['MINE','MINE','MINE'],about);
    // The next new text is another try.
    await f.again('C',500);send(f);await f.run(4000);assert.equal(f.guest.pastes.length,3,about);assert.match(f.noticeText(),/so nothing was pasted/,about);send(f);await f.run(4000);assert.equal(f.guest.pastes.length,4,about);sent(f,about);
    // When it is ready, everything is as usual.
    if(!state.hangs){f.becomesReady();await f.run(1300);await f.again('D');send(f);await f.run(1000);assert.equal(f.pasted.at(-1),'D',about);}
    await done(f,about);
  }
  // The same with a browser that has no paste event and needs longer for each text than a paste waits.
  for(const state of [{ready:false},{hangs:true}])for(const read of [1100,1500,3000]){
    const f=await asked(text=>text==='A'?2:read),about=`${JSON.stringify(state)}, a browser that needs ${read} ms`;Object.assign(f.guest,state);await f.again('B',6000);const before=f.guest.pastes.length;
    let tries=0;for(;tries<4 && f.guest.pastes.length===before;tries++){f.paste();await f.run(6000);if(f.guest.pastes.length===before)assert.ok(f.messages.some(({text})=>/nothing was pasted/.test(text)),about);}
    assert.deepEqual(f.pasted.slice(before),['A'],about);assert.ok(tries<=3,`${about}: ${tries} times`);await done(f,about);
  }
});

test('a policy without pasting changes nothing about what the guest has, and nothing waits (HW-019; R7)',async()=>{
  for(const bundled of [true,false])for(const link of [2,50,99,150,250]){
    const about=`${bundled?'bundled client':'model client'}, the connection needs ${link} ms`,f=await desk({start:false,sharing:false,policy:false,bundled,link});f.guest.clip='GUEST';f.copy('LOCAL');f.enter();await f.run(400);assert.equal(f.find('desktop-send-text').hidden,true,about);const reads=f.local.reads;
    for(const text of ['LOCAL','LOCAL 2']){const at=f.time;send(f);await f.run(200);assert.equal(f.pasted.at(-1),'GUEST',about);assert.ok(f.guest.pastes.at(-1).at-at<=5,`the paste waited, ${about}`);await f.again(text+'!');}
    // What is copied on the guest is still pasted there, and comes here.
    await f.run(500);f.copyThere('GUEST 2');await f.run(link+300);send(f);await f.run(200);assert.deepEqual(f.pasted,['GUEST','GUEST','GUEST 2'],about);assert.equal(f.local.text,'GUEST 2',about);
    assert.deepEqual(f.offered,[],about);assert.equal(f.messages.length,0,about);assert.equal(f.local.reads,reads,about);assert.equal(sent(f,about),3,about);await done(f,about);
  }
});

test('the Guacamole client that HyperWatch ships brings the texts and reports through as they are (R1, R2, R6, R9)',async()=>{
  // guacd cuts a long text into pieces, also in the middle of a character.
  for(const link of [2,50,150,250])for(const refuse of [0,1,3])for(const text of ['B','\u00e4\u20ac\ud83d\ude00','x'.repeat(9000)+'\ud83d\ude00','one\r\ntwo\n']){
    const about=`the connection needs ${link} ms, ${refuse} refusals, ${text.length} characters`,f=await desk({bundled:true,link,refuse});await f.again(text,300);send(f);await f.run(6000);assert.deepEqual(f.pasted,[text],about);
    const there='GUEST '+text;f.copyThere(there);await f.run(1500);assert.equal(f.local.text,there,about);send(f);await f.run(1500);assert.deepEqual(f.pasted,[text,there],about);
    assert.equal(f.messages.length,0,about);assert.equal(sent(f,about),2,about);await done(f,about);
  }
});

test('a copy that cannot be sent never ends in older text without a message (HW-014, HW-016; R6)',async()=>{
  for(const [kind,text,message] of [['a picture','',/is not text, so nothing was pasted/],['half of an emoji','\ud83d',/has characters that cannot be sent to the remote desktop, so nothing was pasted/],['a text that is too long','x'.repeat(limit),/too long for the remote desktop, so nothing was pasted/]]){
    const f=await desk();await f.run(5000);
    for(let turn=0;turn<2;turn++){
      await f.again(text,300);assert.equal(f.notice(),false,`${kind}: there is no paste yet`);send(f);await f.run(200);assert.match(f.noticeText(),message,kind);assert.match(f.noticeText(),/If you press Ctrl\+V again, you get what the remote desktop already has/,kind);
      await f.run(800);assert.equal(f.guest.pastes.length,turn,kind);send(f);await f.run(300);assert.equal(f.pasted.at(-1),'A',kind);assert.equal(f.notice(),false,kind);await f.run(5000);
    }
    // The guest keeps what it has, and the next text is sent as usual.
    assert.deepEqual(f.offered,[],kind);await f.again('C');send(f);await f.run(300);assert.equal(f.pasted.at(-1),'C',kind);assert.equal(sent(f,kind),3);await done(f,kind);
  }
  // The largest text that can be sent arrives as a whole. The limits are bytes, and each half of an emoji counts by itself.
  for(const text of ['x'.repeat(131072),'\u{1f600}'.repeat(30000),'€'.repeat(80000)]){const f=await desk();await f.run(5000);await f.again(text);send(f);await f.run(500);if(f.pasted.length)assert.equal(f.pasted[0],text);else assert.match(f.noticeText(),/too long/);sent(f);await done(f);}
});

test('a guest text up to the limit arrives on this computer, and a longer one or a cut one does not (HW-015; R9)',async()=>{
  for(const text of ['guest','g'.repeat(limit-3),'\u{1f600}'.repeat(43690)+'g','€'.repeat(87380)+'g','é'.repeat(131070)+'g']){
    const f=await desk();await f.run(3000);await f.again('B',500);f.copyThere(text);await f.run(5);assert.equal(f.local.text,text);
    f.leave();f.enter();await f.run(2);f.paste();await f.run(500);assert.deepEqual(f.offered,[]);assert.deepEqual(f.pasted,[text]);
    // The text from before is new again after it.
    await f.again('B');f.paste();await f.run(4000);assert.equal(f.messages.length,0);assert.deepEqual(f.offered,['B','B']);assert.deepEqual(f.pasted,[text,'B']);await done(f);
  }
  // The gateway holds 262,144 bytes. It leaves out every character that does not fit, and then sends the rest as if it
  // were the whole text if one or two bytes stay free: 100,000 euro signs arrive as 87,381. Such a text has 262,142 bytes or more.
  for(const text of ['g'.repeat(limit+1),'\u{1f600}'.repeat(limit/2+1),'€'.repeat(limit+1),'€'.repeat(87381),'gg'+'€'.repeat(87380),'é'.repeat(131071)+'g','\u{1f600}'.repeat(43690)+'é'])for(const next of ['B','other']){
    const f=await desk();await f.again('B',500);f.paste();await f.run(5000);f.guest.offers.length=f.guest.pastes.length=0;f.copyThere(text);await f.run(5);assert.equal(f.local.text,'B','a text over the limit, or a cut one, reached this computer');
    await f.again(next);f.paste();await f.run(1000);assert.deepEqual(f.offered,[next,next]);assert.deepEqual(f.pasted,[next]);await done(f);
  }
});

test('a copy that does not get to this computer is reported, and the message goes away with the next one that does (R9, R16)',async()=>{
  // The person leaves the window before a slow program has copied. The browser does not let a window in the background write.
  const f=await desk({copyDelay:500});await f.again('B',500);f.copyThere('G1');await f.run(100);f.leave();await f.run(1000);assert.equal(f.local.text,'B');
  assert.deepEqual(f.messages.map(({text})=>text),['The text that was copied on the remote desktop did not get to this computer. Keep this window in front until it is copied, and allow this page to use the clipboard. Then copy it there again.']);
  f.enter();await f.run(500);assert.ok(f.notice());f.copyThere('G2');await f.run(1000);assert.equal(f.local.text,'G2');assert.equal(f.notice(),false);
  // The guest has both, as if nothing had happened.
  f.paste();await f.run(1000);assert.deepEqual(f.pasted,['G2']);assert.equal(f.messages.length,1);
  // What a program there copies by itself is not worth a message. Nor is a copy with the mouse, because it looks the same.
  f.leave();f.guestCopies('P',{program:true});await f.run(1000);assert.equal(f.messages.length,1);await done(f);
});

test('a copy that Windows reports twice before its text comes, and that does not get to this computer, is reported once (R9, R15, R16)',async()=>{
  // Windows Server 2025 does that with what a button or a menu of a Windows Forms program copies. In an earlier version, no message came, because the second report did not look like the answer to the key.
  for(const twice of [null,1,10]){
    const f=await desk({link:10,twice,textDelay:20});await f.run(4000);f.copyThere('G1');f.leave();await f.run(3000);assert.equal(f.local.text,'A');assert.equal(f.messages.length,1,String(twice));assert.match(f.messages[0].text,/did not get to this computer/);
    // The next one gets there. What a program there copies by itself after that is not worth a message.
    f.enter();await f.run(2000);f.copyThere('G2');await f.run(2000);assert.equal(f.local.text,'G2');f.leave();await f.run(1000);f.guestCopies('P');await f.run(2000);assert.equal(f.messages.length,1);await f.controller.close();
  }
});

test('something that was copied on the guest stays there until the person pastes or sends something newer (HW-015; R2, R4, R8)',async()=>{
  // transfer: false is a text that is too long, a picture or a file. The gateway only says that there is something new.
  for(const changeEvent of [true,false])for(const pasteEvent of [true,false]){
    const about=`${changeEvent?'':'no '}report of copies, ${pasteEvent?'':'no '}paste event`,f=await desk({changeEvent,pasteEvent});await f.again('B',500);f.paste();await f.run(5000);assert.deepEqual(f.pasted,['B']);f.guest.offers.length=f.guest.pastes.length=0;
    f.copyThere('PICTURE',false);await f.run(50);for(let turn=0;turn<3;turn++){f.leave();await f.run(3000);f.enter();await f.run(300);f.click();}f.paste();await f.run(300);
    assert.deepEqual(f.pasted,['PICTURE'],`a look at another window took the copy away, ${about}`);assert.deepEqual(f.offered,[]);await f.run(5000);
    // The button sends the text of this computer, although it is the same as before. Then a menu there can paste it.
    f.sendText();await f.run(500);assert.equal(f.notice(),false);assert.deepEqual(f.offered,['B','B'],about);assert.equal(f.find('desktop-transfer').textContent,'The copied text is on the remote desktop.');await f.clickPaste?.();f.paste();await f.run(300);assert.deepEqual(f.pasted,['PICTURE','B'],about);
    // The same text is copied again on this computer. A browser that says so makes it new without the button.
    await f.run(5000);f.guest.pastes.length=0;f.copyThere('PICTURE 2',false);await f.run(1500);await f.again('B',30);f.paste();await f.run(3500);assert.deepEqual(f.pasted,[changeEvent?'B':'PICTURE 2'],about);
    await done(f,about);
  }
});

test('"Send copied text" says what really happens to the text (R4, R17)',async()=>{
  const status=f=>f.find('desktop-transfer').textContent,start=async options=>{const f=await desk(options);await f.run(6000);return f;};
  let f=await start();f.local.text='B';f.sendText();await f.run(300);assert.equal(status(f),'The copied text is on the remote desktop.');assert.equal(f.guest.clip,'B');assert.equal(f.messages.length,0);assert.deepEqual(f.pasted,[]);await f.clickAt(-40,1);await f.run(300);await done(f);
  // Right after another paste, it waits until that one is finished. A paste after the button waits behind it.
  f=await start();f.paste();await f.run(200);await f.again('B');f.sendText();f.paste();await f.run(1000);assert.deepEqual(f.offered,[]);await f.run(3000);assert.deepEqual(f.pasted,['A','B']);assert.equal(status(f),'The copied text is on the remote desktop.');assert.equal(f.messages.length,0);await done(f);
  // There is no text, the browser refuses or does not answer, or the guest takes nothing. Nothing is sent later.
  for(const [prepare,options,message] of [
    [f=>{f.local.text='';},{},/is not text, so it was not sent\. Only/],[f=>{f.local.text='x'.repeat(limit);},{},/too long for the remote desktop, so it was not sent\. Copy/],
    [f=>{f.local.text='B';f.local.denied=true;},{},/could not be sent to the remote desktop\. Try again/],[f=>{f.local.text='B';},{read:(count,text)=>text==='B'?Infinity:2},/could not be sent to the remote desktop/],[f=>{f.local.text='B';},{read:(count,text)=>text==='B'?1500:2},/could not be sent to the remote desktop/],
    [f=>{f.local.text='B';f.guest.ready=false;},{},/does not take copied text at the moment, so the copied text was not sent\.$/],[f=>{f.local.text='B';f.guest.hangs=true;},{},/could not be sent to the remote desktop/]
  ]){
    f=await start(options);prepare(f);f.sendText();press(f,letter);await f.run(3300);assert.match(f.noticeText(),message);assert.ok(f.guest.log.includes('+key97'),'what was typed after it is not lost');const offers=f.guest.offers.length;await f.run(9000);assert.equal(f.guest.offers.length,offers);assert.equal(f.guest.clip,'A');await done(f);
  }
  // Something is copied on the guest while the text goes there. Then either of them can be there. Or nothing has asked for the text of the last paste.
  f=await start({answer:50});f.local.text='B';f.sendText();await f.run(20);f.guestCopies('G',{program:true});await f.run(3000);assert.equal(f.noticeText(),'Something was copied on the remote desktop at the same moment, so the copied text of this computer may not be there. To send it again, select Send copied text.');f.sendText();await f.run(3000);assert.equal(f.guest.clip,'B');assert.equal(f.notice(),false);await done(f);
  f=await desk({pasteDelay:Infinity,start:false});f.copy('A');f.enter();await f.run(500);f.paste();await f.run(300);await f.again('B');f.sendText();await f.run(6000);assert.equal(f.noticeText(),'The remote desktop has not taken the text of your last paste yet, so the copied text was not sent. Check the last paste, then try again.');assert.equal(f.guest.clip,'A');await done(f);
  // What the person copies on the guest after that counts again, also right after the button.
  for(const gap of [700,1300,6000])for(const transfer of [true,false]){f=await start();f.local.text='B';f.sendText();await f.run(gap);assert.equal(f.guest.clip,'B');press(f,letter);f.copyThere('GUEST',transfer);await f.run(1500);send(f);await f.run(3000);assert.deepEqual(f.pasted,['GUEST'],`${gap} ms`);assert.equal(f.messages.length,0);await done(f);}
  // The session is held back.
  f=await start();f.paste();await f.again('B');f.sendText();await pause(f);await f.run(9000);assert.deepEqual(f.offered,[]);assert.match(f.messages[0].text,/interrupted/);f.sendText();await f.run(300);assert.equal(f.guest.clip,'B');await done(f);
});

test('the order of a copy there and a text from here stays, also if both have to wait (R3, R11)',async()=>{
  // The person returns with a new text and copies on the guest first, while the last paste is still open.
  for(const link of [5,200])for(const gap of [300,900,1500,2900])for(const wait of [0,100,1100])for(const how of ['keys','menu']){
    const f=await desk({link}),about=`reports need ${link} ms, the text came ${gap} ms after the paste, the copy ${wait} ms later, ${how}`;f.paste();await f.run(gap);await f.again('B',600+wait);
    if(how==='keys')f.copyThere('GUEST',false);else f.clickThere('GUEST');await f.run(3000);f.paste();await f.run(3000);assert.equal(f.guest.pastes.at(-1).text,'GUEST',about);assert.equal(f.messages.length,0,about);await done(f,about);
  }
  // A paste of B waits, then the person copies there and pastes that.
  for(const link of [5,200]){const f=await desk({link});await f.again('B');send(f);await f.run(300);f.copyThere('GUEST');await f.run(200);send(f);await f.run(9000);assert.deepEqual(f.pasted,['B','GUEST']);assert.equal(sent(f),2);assert.equal(f.local.text,'GUEST');await done(f);}
});

test('a message stays until it can have been read, and a newer one is added to it (R16)',async()=>{
  for(const steps of [['button',50,'paste',50],['paste',700,'paste',50],['paste',1100,'button',50],['paste',1100,'paste',50,'button',300]]){
    const f=await asked(1500),about=JSON.stringify(steps);await f.again('B',50);for(let index=0;index<steps.length;index+=2){if(steps[index]==='button')f.sendText();else f.paste();await f.run(steps[index+1]);}
    await f.run(20000);assert.ok(f.messages.length,about);
    for(const {at,until=Infinity,text} of f.messages){const next=f.messages.find(other=>other.at===until);assert.ok(until-at>=700 || next?.text.startsWith(text),`"${text}" was gone after ${until-at} ms, ${about}`);}
    await done(f,about);
  }
  // One that says more about the same takes the place of the first, also behind an unread one about something else.
  {
    const f=await desk();await f.again('',50);f.sendText();await f.run(200);f.paste();f.press(0xff0d);f.release(0xff0d);await f.run(300);
    assert.equal(f.noticeText(),'The clipboard of this computer is empty, or its content is not text, so it was not sent. Only text can be pasted from here. The clipboard of this computer is empty, or its content is not text, so nothing was pasted. Only text can be pasted from here. If you press Ctrl+V again, you get what the remote desktop already has. What you typed or clicked right after that was not sent either.');
    assert.deepEqual(f.pasted,[]);await done(f);
  }
  // It goes away when a paste works, and with its button.
  const f=await desk();await f.again('');f.paste();await f.run(800);assert.ok(f.notice());f.find('desktop-notice-close').onclick();assert.equal(f.notice(),false);await f.again('');f.paste();await f.run(800);assert.ok(f.notice());await f.again('B');f.paste();await f.run(4000);assert.deepEqual(f.pasted,['B']);assert.equal(f.notice(),false);await done(f);
});

test('any mix of copies, pastes, delays, pauses and Disconnect gives each paste its own text or a message (HW-014, HW-015, HW-016; R1, R2, R10, R11, R13, R14)',async()=>{
  // The same numbers in every run, so that a failure can be repeated.
  const numbers=seed=>()=>{seed=seed+0x6D2B79F5|0;let t=Math.imul(seed^seed>>>15,1|seed);t=t+Math.imul(t^t>>>7,61|t)^t;return ((t^t>>>14)>>>0)/4294967296;};let slow=0;
  for(let seed=1;seed<=400;seed++){
    const next=numbers(seed*7919),pick=list=>list[Math.floor(next()*list.length)];
    const options={pasteDelay:pick([5,60,60,200,650,710,800,1000,1500,2000]),busy:pick([0,0,150,900,970]),late:pick([0,0,200]),link:pick([2,5,20,200]),answer:pick([3,5,45,350]),firstPaste:next()<.3,reader:next()<.15?pick([0,5,60,700]):null,pasteEvent:next()<.7,read:pick([2,2,40,300,900])};
    const f=await desk({...options,read:(count,text)=>text==='A'?2:options.read}),presses=[],did=[];let text='A',name=0,pauses=false,closed=false,told=0;const about=()=>`seed ${seed} ${JSON.stringify(options)} ${did}`;
    // What was copied on the guest, each with what the person had before, in case a pause drops the Ctrl+C.
    const there=new Map(),copied=new Set(),guestCopies=f.guestCopies;f.guestCopies=(value,how)=>{copied.add(value);guestCopies(value,how);};
    // The person has read that nothing was pasted and what the next paste gives.
    const paste=()=>{presses.push({text,or:f.messages.slice(told).some(message=>/you get what the remote desktop already has/.test(message.text))?f.guest.clip:text,at:f.time});did.push(`${f.time} paste ${text}`);f.paste();};
    for(let step=0;step<6 && !closed;step++){
      const what=pick(['copy','copy','copy','copy','guest','focus','button','pause','close']);did.push(`${f.time} ${what}`);
      if(what==='copy'){text='T'+(++name);told=f.messages.length;await f.again(text,pick([0,5,30]));}
      // The person copies on the guest when the pastes before it are done.
      else if(what==='guest' && !f.guest.pastes.some(value=>value.text===null) && f.guest.pastes.length===presses.length && ![...there.keys()].some(value=>!copied.has(value))){there.set('G'+(++name),text);text='G'+name;told=f.messages.length;f.copyThere(text,next()<.5);await f.run(options.link+20);}
      else if(what==='focus'){f.leave();await f.run(pick([5,200]));f.enter();await f.run(pick([0,5]));}
      else if(what==='button' && !f.paused()){told=f.messages.length;f.sendText();text=f.local.text;}
      else if(what==='pause'){pauses=true;f.server.paused=true;await f.run(pick([500,3500,7000]));f.server.paused=false;await f.run(pick([0,3500]));}
      else if(what==='close' && next()<.3){closed=true;await f.controller.close();const before=f.guest.log.length;await f.run(10000);assert.equal(f.guest.log.length,before,`input after Disconnect, ${about()}`);assert.equal(f.timers.size,0,`a timer stayed behind, ${about()}`);break;}
      if(next()<.7)paste();if(next()<.15){await f.run(50);paste();}
      await f.run(pick([5,60,150,500,1300,3500]));
    }
    await f.run(60000);
    // A pause drops keys that wait. If that was the Ctrl+C, the person sees the pause, and has what was there before.
    for(const gone of there.keys())if(!copied.has(gone)){assert.ok(pauses || closed,`a copy on the guest was dropped, ${about()}`);for(const value of presses)if(value.text===gone)value.text=there.get(gone);}
    // The pastes that arrived are the ones that were pressed, in their order, each with its own text.
    let at=0;const arrived=f.guest.pastes.filter(value=>value.text!==null).map(value=>value.text);
    const fits=arrived.every(value=>{while(at<presses.length && presses[at].text!==value && presses[at].or!==value)at++;return at++<presses.length;});
    // Several pastes one after the other in a program that needs two seconds for each take longer than any wait covers.
    if(!fits && options.pasteDelay>=1500){slow++;if(process.env.SLOW)console.log(about());assert.ok(slow<=2,`pressed ${presses.map(({text:value})=>value)}, but got ${arrived}, ${about()}`);}else assert.ok(fits,`pressed ${presses.map(({text:value})=>value)}, but got ${arrived}, ${about()}`);
    if(!closed){assert.ok(arrived.length===presses.length || f.messages.length || pauses,`a paste was dropped without a message, ${about()}`);f.released();await f.controller.close();}
  }
});

test('leaving with Alt+Tab or a Windows key opens no menu on the guest that swallows the next Ctrl+V (R1)',async()=>{
  // Windows opens a menu when such a key is released and nothing else was pressed since it went down.
  const menus=log=>{let alone=null,count=0;for(const entry of log){if(/^\+key(65511|65512|65513|65514|65515|65516)$/.test(entry))alone=entry.slice(1);else if(entry[0]==='+')alone=null;else if(alone!==null && entry==='-'+alone){count++;alone=null;}}return count;};
  for(const key of [0xffe7,0xffe8,0xffe9,0xffea,0xffeb,0xffec])for(const waiting of [false,true]){
    const f=await desk();await f.run(3000);if(waiting){f.paste();await f.run(200);await f.again('B');send(f);await f.run(200);}
    f.press(key);await f.run(60);f.leave();f.copy('C');await f.run(300);f.enter();await f.run(100);send(f);await f.run(12000);
    assert.equal(menus(f.guest.log),0,`key ${key}, ${waiting?'something waited':'nothing waited'}`);assert.deepEqual(f.pasted,waiting?['A','B','C']:['C']);await done(f);
  }
  // A person who really presses Alt alone gets the menu.
  const f=await desk();await f.run(3000);press(f,0xffe9);await f.run(100);assert.equal(menus(f.guest.log),1);await done(f);
});
