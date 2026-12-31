// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {desk,ctrl,pasteMark} from './fixtures/managed-rdp-desk.mjs';

// R1 to R17 in the titles are the rules in docs/CLIPBOARD-RULES.md.
// Copying and pasting within the guest. The window must not notice it, change it or slow it down. Whether Windows itself copies a picture or a file right
// is not in the model. That needs a real guest. Here, a picture and a file are something that the gateway reports without a text.
const enter=0xff0d,x=0x78,insert=0xff63,shift=0xffe1;
const chord=(f,...keys)=>{for(const key of keys)f.press(key);for(const key of keys.toReversed())f.release(key);};
const menu=async(f,entry)=>{await f.clickAt(60,60,{button:'right',hold:60});await f.run(400);await f.clickAt(entry,60,{hold:60});};
let number=0;
const copies={
  'right-click, Copy':(f,text)=>menu(f,f.copyPlace(text)),
  'right-click, Cut':(f,text)=>menu(f,f.copyPlace(text)),
  'Edit menu, Copy':async(f,text)=>{await f.clickAt(20,5,{hold:60});await f.run(300);await f.clickAt(f.copyPlace(text),30,{hold:60});},
  'a Copy button':(f,text)=>f.clickAt(f.copyPlace(text),200,{hold:60}),
  'Ctrl+C':(f,text)=>f.copyThere(text),
  'Set-Clipboard':(f,text)=>f.commandThere(text),
  'a picture with the menu':(f,text)=>{f.guest.marks.push({text,transfer:false});return menu(f,f.copyPlace(text)-1);},
  'a file with Ctrl+C':(f,text)=>f.copyThere(text,false),
  'a program by itself':(f,text)=>f.guestCopies(text,{program:true})
},pastes={
  'right-click, Paste':f=>menu(f,pasteMark),
  'Edit menu, Paste':async f=>{await f.clickAt(20,5,{hold:60});await f.run(300);await f.clickAt(pasteMark,50,{hold:60});},
  'a Paste button':f=>f.clickAt(pasteMark,200,{hold:60}),
  'Ctrl+V':f=>f.paste()
};
// What happens between the copy and the paste, without a new copy on this computer.
const between={
  nothing:async()=>{},'another window for a while':async f=>{f.leave();await f.run(2500);f.enter();await f.run(300);await f.clickAt(90,60,{hold:60});},
  'three looks at another window':async f=>{for(let turn=0;turn<3;turn++){f.leave();await f.run(400);f.enter();await f.run(700);}},
  'half a minute':async f=>{await f.run(30000);},'typing and clicking':async f=>{for(const key of [0x61,0x62,enter]){f.press(key);f.release(key);await f.run(90);}f.click();await f.run(200);}
};
const native=async(options,{local='B',about})=>{
  const f=await desk(options);await f.run(4000);
  // The person has copied something here before that, and has pasted it or not.
  if(local!==null){await f.again(local);await f.run(300);if(options.sharing!==false && local){f.paste();await f.run(5000);}}
  f.guest.pastes.length=f.guest.offers.length=f.guest.checks.length=f.messages.length=0;const reads=f.local.reads;let count=0;
  for(const [copy,copies_] of Object.entries(copies))for(const [paste,pastes_] of Object.entries(pastes))for(const [what,meanwhile] of Object.entries(between)){
    const text='GUEST '+(++number),where=`${copy}, ${what}, ${paste}, ${about}`;await copies_(f,text);await f.run(200);assert.equal(f.guest.clip,text,where);
    await meanwhile(f);assert.equal(f.guest.clip,text,`${where}: the window replaced it`);await pastes_(f);const pressed=f.time;await f.run(300);
    const got=f.guest.pastes.at(-1);count++;assert.equal(f.guest.pastes.length,count,where);assert.equal(got.text,text,where);assert.ok(got.at-pressed<=5,`it waited for ${got.at-pressed} ms, ${where}`);await f.run(500);
  }
  assert.deepEqual(f.offered,[],about);assert.deepEqual(f.guest.checks,[],about);assert.deepEqual(f.messages.map(({text})=>text),[],about);assert.equal(f.local.reads,reads,`the window looked at the clipboard of this computer, ${about}`);
  f.released();await f.controller.close();
};

test('every way to copy on the guest works with every way to paste there, also after a look at another window (R2, R8)',async()=>{
  for(const [about,options] of Object.entries({usual:{},'a browser that does not report copies':{changeEvent:false},'a slow connection':{link:80},'reports that come twice':{twice:60},'a program that reads every text':{reader:5}}))await native(options,{about});
});

test('an empty text and one with half an emoji can be pasted on the guest after they were copied there (R2, R6, R9)',async()=>{
  // The browser changes both when it writes them. So what a paste finds here is not the text that the guest sent, but nobody has copied anything here.
  for(const bundled of [true,false])for(const changeEvent of [true,false])for(const [name,text] of Object.entries({'an empty text':'','half an emoji':'\ud83d','a longer text with half an emoji':'one\r\n\udc00 two'}))for(const [copy,copies_] of Object.entries(copies))for(const [what,meanwhile] of Object.entries(between)){
    if(/picture|file/.test(copy))continue;const about=`${name}, ${copy}, ${what}, ${bundled?'bundled client':'model client'}, ${changeEvent?'':'no '}reports of the browser`,f=await desk({bundled,changeEvent});await f.again('B');await f.run(300);f.paste();await f.run(5000);
    await f.clickAt(90,60,{hold:60});await f.run(600);f.guest.pastes.length=f.guest.offers.length=f.messages.length=0;await copies_(f,text);await f.run(300);assert.equal(f.local.text,text.toWellFormed(),about);await meanwhile(f);
    for(let turn=0;turn<2;turn++){f.paste();chord(f,enter);await f.run(400);}
    assert.deepEqual(f.pasted,[text,text],about);assert.deepEqual(f.offered,[],about);assert.deepEqual(f.messages.map(message=>message.text),[],about);assert.ok(f.guest.log.filter(entry=>entry==='+key'+enter).length>=2,about);
    // A new text from here still arrives, also the one from before.
    await f.again('B',4000);f.paste();await f.run(1000);assert.equal(f.pasted.at(-1),'B',about);f.released();await f.controller.close();
  }
});

test('it also works if the policy does not allow to paste from this computer, or the guest has no clipboard redirection (R7, R8)',async()=>{
  await native({sharing:false,policy:false},{about:'no pasting from this computer'});
  // Without redirection, nothing reports the copies on the guest. The person has no new text on this computer.
  const f=await desk();await f.run(4000);f.guest.ready=false;f.messages.length=0;
  for(const [copy,copies_] of Object.entries(copies))for(const [paste,pastes_] of Object.entries(pastes)){
    const text='GUEST '+(++number),where=`${copy}, ${paste}, no redirection`,count=f.guest.pastes.length;await copies_(f,text);await f.run(200);f.leave();await f.run(500);f.enter();await f.run(500);await pastes_(f);await f.run(300);assert.deepEqual(f.guest.pastes.slice(count).map(value=>value.text),[text],where);await f.run(500);
  }
  assert.deepEqual(f.offered,[]);assert.equal(f.messages.length,0);f.released();await f.controller.close();
});

test('it works while this computer has a picture, a text that is too long, or a text that was never pasted (R2, R8)',async()=>{
  for(const local of ['','x'.repeat(200000)])await native({},{local,about:local?'a long text here':'a picture here'});
  // Copied here and never pasted. The copy on the guest after that is the last one.
  for(const [copy,copies_] of Object.entries(copies))for(const [paste,pastes_] of Object.entries(pastes)){
    // The window cannot know about a program that copies by itself, and that is rule R5.
    if(copy==='a program by itself')continue;
    const f=await desk(),where=`${copy}, ${paste}`;await f.run(4000);await f.again('B');await f.run(600);await f.clickAt(90,60,{hold:60});await f.run(1500);await copies_(f,'GUEST');await f.run(1500);await pastes_(f);await f.run(500);
    assert.deepEqual(f.pasted,['GUEST'],where);assert.deepEqual(f.offered,[],where);assert.equal(f.messages.length,0,where);f.released();await f.controller.close();
  }
});

test('Ctrl+X and Ctrl+Insert, Shift+Delete and Shift+Insert, and typing between them reach the guest at once (R8)',async()=>{
  const f=await desk();await f.run(4000);await f.again('B');await f.run(1000);f.guest.log.length=0;
  for(const keys of [[ctrl,x],[ctrl,insert],[shift,0xffff],[ctrl,0x61],[0xff1b],[enter]]){const before=f.guest.log.length;chord(f,...keys);assert.equal(f.guest.log.length,before+2*keys.length,String(keys));}
  await f.run(5000);assert.deepEqual(f.offered,[]);assert.equal(f.messages.length,0);f.released();await f.controller.close();
});

test('clicks never wait and never bring a text of this computer to the guest (R8)',async()=>{
  for(const changeEvent of [true,false]){
    const f=await desk({changeEvent});await f.run(4000);f.guest.pastes.length=0;let clicks=0;const before=f.guest.clicks.length;
    for(const text of ['B','C','D']){await f.again(text,0);for(const button of ['left','right','left']){await f.clickAt(60,60,{button,hold:40});clicks++;assert.equal(f.guest.clicks.length,before+clicks);await f.run(700);}}
    // The guest inserts what it has. The person gets the text of this computer there with Ctrl+V, or with the button before it.
    await menu(f,pasteMark);await f.run(300);assert.deepEqual(f.pasted,['A']);assert.deepEqual(f.offered,[]);f.sendText();await f.run(500);await menu(f,pasteMark);await f.run(300);assert.deepEqual(f.pasted,['A','D']);assert.equal(f.messages.length,0);
    f.released();await f.controller.close();
  }
});

test('copies there and here in turn, each pasted with Ctrl+V and then with the mouse on the guest (R1, R2, R8)',async()=>{
  for(const [copy,copies_] of Object.entries(copies))for(const pasteDelay of [60,900]){
    if(copy==='a program by itself')continue;
    const f=await desk({pasteDelay}),want=[];await f.run(4000);
    for(let turn=0;turn<4;turn++){
      await copies_(f,'G'+turn);await f.run(900);await menu(f,pasteMark);await f.run(1500);f.paste();await f.run(1500);f.leave();await f.run(400);f.copy('L'+turn);await f.run(300);f.enter();await f.run(400);f.paste();await f.run(5000);await menu(f,pasteMark);await f.run(3000);
      want.push('G'+turn,'G'+turn,'L'+turn,'L'+turn);
    }
    assert.deepEqual(f.pasted,want,`${copy}, ${pasteDelay} ms`);assert.equal(f.messages.length,0,copy);f.released();await f.controller.close();
  }
});
