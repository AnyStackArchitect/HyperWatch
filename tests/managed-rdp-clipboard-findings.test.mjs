// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {desk,ctrl,c,v,pasteMark} from './fixtures/managed-rdp-desk.mjs';

// What the reviews of 1.3.9 found in earlier versions of this window, with the times that they used. R1 to R17 in the titles are the rules in docs/CLIPBOARD-RULES.md.
const enter=0xff0d,letter=0x61,press=(f,...keys)=>{for(const key of keys){f.press(key);f.release(key);}};
// Ctrl+V and Enter, as someone sends a message or a form.
const send=f=>{f.paste();press(f,enter);};
// Each Enter follows its own paste, and no key stays down. What a dropped paste leaves behind would send something else.
const sent=(f,about)=>{
  const log=f.guest.log.filter(entry=>entry==='+v' || entry==='+key'+enter);log.forEach((entry,index)=>assert.equal(entry,index%2?'+key'+enter:'+v',`an Enter without its paste, ${about}`));f.released();return log.length/2;
};
const reads=f=>f.run(800),texts=f=>f.messages.map(({text})=>text);

test('pastes that wait one behind the other in a slow program get their text before a new one goes out (R1, R11, R12)',async()=>{
  // Fourth review: so many pastes, 300 ms apart, in a program that needs so long for each, and then a new text from this computer.
  const cases=[[2,1750],[3,1400],[4,1100],[2,1500],[3,1000],[4,700],[1,2900]];
  for(const [count,pasteDelay] of cases)for(const before of [0,1])for(const [about,options] of [['nothing else',{}],['a program that reads every text',{reader:5}],['one that looks every second',{pollers:[{every:1000,offset:130}]}],['it reads the text at the start',{early:true}],['a slow connection',{link:120}]])for(const next of [300,900,2000]){
    const f=await desk({...options}),what=`${count} pastes of ${pasteDelay} ms, the new text ${next} ms later, ${before?'pasted once before':'a new first text'}, ${about}`;await f.run(6000);f.setPasteDelay(pasteDelay);f.messages.length=0;
    await f.again('OLD TEXT',500);if(before){send(f);await f.run(5500);}
    for(let paste=0;paste<count;paste++){send(f);await f.run(300);}
    await f.run(next-300);await f.again('NEW TEXT',200);send(f);await f.run(20000);
    assert.deepEqual(f.pasted,[...Array(count+before).fill('OLD TEXT'),'NEW TEXT'],what);assert.equal(sent(f,what),count+before+1,what);assert.deepEqual(texts(f),[],what);assert.equal(f.local.text,'NEW TEXT',what);await f.controller.close();
  }
});

test('a program on the guest that copies late does not replace a newer text of this computer, with or without pasting (R3, R7, R9)',async()=>{
  // Fourth review: a command there copies 2.5 s after its Enter. 0.3 s after the Enter, something is copied here. The policy does not allow to paste, or does.
  for(const how of ['commandThere','copyThere','clickThere'])for(const copyDelay of [100,400,700,1000,2500,4000,9000])for(const gap of [50,300])for(const changeEvent of [true,false])for(const allowed of [true,false])for(const local of ['L2','']){
    const about=`${how}, ${copyDelay} ms, copied here after ${gap} ms, ${allowed?'':'no '}pasting, ${changeEvent?'':'no '}reports of the browser, ${local?'a text':'a picture'}`,f=await desk({copyDelay,changeEvent,...allowed?{}:{sharing:false,policy:false}});await f.run(4000);f.messages.length=0;
    f[how]('GUEST');await f.run(gap);await f.again(local);await f.run(copyDelay+4000);assert.equal(f.local.text,local,about);
    // The paste gives what was copied last, or nothing and a message.
    f.guest.pastes.length=0;send(f);await f.run(4000);
    if(!allowed)assert.deepEqual(f.pasted,['GUEST'],about);else if(!f.pasted.length)assert.match(f.noticeText(),/nothing was pasted/i,about);else assert.deepEqual(f.pasted,[local],about);
    if(!allowed)assert.ok(texts(f).every(text=>!/pasted/.test(text)),about);sent(f,about);await f.controller.close();
  }
  // Without anything new here, the copy comes to this computer, however long it takes.
  for(const copyDelay of [100,1000,4000,9000])for(const first of [false,true])for(const how of ['commandThere','copyThere','clickThere']){
    const about=`${how}, a copy after ${copyDelay} ms${first?', L1 copied here before':''}`,f=await desk({copyDelay});await f.run(4000);if(first)await f.again('L1',400);f[how]('GUEST');await f.run(copyDelay+500);send(f);await f.run(1000);
    assert.deepEqual(f.pasted,['GUEST'],about);assert.equal(f.local.text,'GUEST',about);assert.deepEqual(texts(f),[],about);assert.equal(sent(f,about),1,about);await f.controller.close();
  }
});

test('a program that copies on the guest shortly before or after a paste does not get into it without a message (HW-017; R5, R10)',async()=>{
  // The person copies B here and pastes it. Nobody told them that a program on the guest copies something at that time. So the paste gives B, or nothing and a message.
  for(const [changeEvent,transfer] of [[true,true],[true,false],[false,true]])for(const slow of [null,2,300,900,1500])for(const open of [false,true])for(const at of [1,50,300,990,1400])for(const later of [-200,-5,5,100,400,1500]){
    const about=`${slow===null?'with the paste event':`B needs ${slow} ms`}, the program copies after ${at} ms, the paste comes ${later} ms after that${open?', another paste is open':''}${transfer?'':', without its text'}${changeEvent?'':', the browser does not say when something is copied'}`;
    const f=await desk({changeEvent,...slow===null?{}:{pasteEvent:false,read:(count,value)=>value==='B'?slow:2}});if(open){f.paste();await f.run(400);f.guest.pastes.length=0;f.guest.log.length=0;}
    const copies=()=>f.guestCopies('PROGRAM',{transfer,delay:2});
    await f.again('B',0);const from=f.time;
    for(const [when,what] of [[at,copies],[Math.max(0,at+later),()=>send(f)]].sort((one,other)=>one[0]-other[0])){await f.run(from+when-f.time);what();}
    await f.run(9000);const got=f.pasted,told=f.messages.some(message=>message.at>=from);
    assert.ok(got.length===0?told:got.length===1 && got[0]==='B',`got ${JSON.stringify(got)}, ${told?'with':'without'} a message, ${about}`);assert.equal(f.local.text,'B',about);assert.equal(sent(f,about),got.length,about);await f.controller.close();
  }
});

test('something that is copied on the guest while a text goes there does not mix with it (HW-017; R3, R5, R15)',async()=>{
  // The copy comes just before the text, between its two halves, or right after it. A program makes it, so the person still expects B.
  for(const [answer,link] of [[5,5],[45,20],[350,50]])for(const twice of [null,20,200])for(let at=0;at<answer+4*link+260;at+=answer===5?5:25){
    const about=`copied ${at} ms after the key, the guest answers after ${answer} ms${twice===null?'':`, it reports the copy again after ${twice} ms`}`,f=await desk({answer,link,twice});await f.run(6000);await f.again('B',500);f.messages.length=0;send(f);await f.run(at);
    f.guestCopies('PROGRAM',{transfer:false,delay:link});await f.run(4000);const [first]=f.pasted;
    // As on a single computer, the program can get in before the paste that is already on its way.
    if(first===undefined)assert.match(texts(f)[0],/nothing was pasted/i,about);else assert.ok(first==='B' || f.guest.pastes[0].at<=f.time,about);
    if(first==='PROGRAM')assert.ok(f.guest.offers.at(-1).at<=f.guest.pastes[0].at,about);sent(f,about);await f.controller.close();
  }
});

test('a report that comes late does not bring back a text that is no longer on the guest (HW-018; R15)',async()=>{
  // B gets to the guest and is pasted, and then something is copied there. The report about B comes only after the one about that copy. B is copied here again, and has to get there again.
  for(const late of ['taken','fetched','refused','copied'])for(const by of [5,50,200,500,900])for(const [reader,transfer] of [[null,true],[null,false],[5,false]])for(const after of [0,30,300]){
    const about=`"${late}" comes ${by} ms late, copied on the guest ${after} ms after the paste${reader===null?'':', a program reads every text'}${transfer?'':', without its text'}`;
    const f=await desk({reader,delays:{[late]:by}});await f.run(9000);await f.again('B',300);send(f);while(!f.pasted.length || f.pasted[0]===null)await f.run(5);await f.run(after);f.copyThere('GUEST',transfer);await f.run(2500);assert.equal(f.guest.clip,'GUEST',about);
    await f.again('B',30);send(f);await f.run(6000);assert.deepEqual(f.pasted,['B','B'],about);assert.deepEqual(texts(f),[],about);assert.equal(sent(f,about),2,about);
    // The other way round: what was copied there last is pasted, and not B.
    f.copyThere('GUEST 2',transfer);await f.run(by+300);send(f);await f.run(3000);assert.equal(f.pasted.at(-1),'GUEST 2',about);await f.controller.close();
  }
});

test('programs that read every text by themselves do not let a slow paste insert the next text (HW-014; R12)',async()=>{
  // Their reports look like the one of a paste. So a report proves nothing, and the second text has to wait until the first paste cannot come any more.
  const programs=[
    ['one that needs 5 ms',{reader:5}],['one that needs 60 ms',{reader:60}],['one that needs 700 ms',{reader:700}],['two, 5 and 60 ms',{readers:[{after:5},{after:60}]}],
    ['one that tries again every 20 ms',{readers:[{after:5,again:20}],before:6000}],['one that is started later',{},5],['one that is started later and needs 700 ms',{},700]
  ];
  for(const [name,options,started] of programs)for(const pasteDelay of [60,1000,2450,2500,2510,2650,2900])for(const before of [500,6000])for(const pause of [50,100,900]){
    const about=`${name}, the paste needs ${pasteDelay} ms, the next text comes after ${pause} ms, first paste after ${before} ms`,f=await desk({pasteDelay,before,...options});if(started!==undefined)f.guest.readers=[{after:started}];f.messages.length=0;
    for(const text of ['B','C','D']){await f.again(text);send(f);await f.run(pause);}
    await f.run(30000);assert.deepEqual(f.pasted,['B','C','D'],about);assert.equal(sent(f,about),3,about);assert.deepEqual(texts(f),[],about);await f.controller.close();
  }
});

test('beside a program that reads every text, a new text is pasted after pastes that nothing proves (R12)',async()=>{
  // Third review. The first text goes into two fields, or something is copied and pasted on the guest. Nothing shows then that the last paste is finished. The one after the next text was dropped after 9 to 12 seconds in an earlier version of this window.
  const back=async(f,text,gap)=>{f.leave();await f.run(800);f.copy(text);await f.run(700);f.enter();await f.clickAt(60,60,{hold:60});await f.run(gap);};
  for(const reader of [5,60,300])for(const twice of [true,false])for(const gap of [100,300,800])for(const pause of [2000,10000]){
    const f=await desk({reader}),about=`reader after ${reader} ms, ${twice?'one text twice':'a copy on the guest'}, ${gap} and ${pause} ms`;await f.run(9000);
    if(twice){await back(f,'B',500);f.paste();await f.run(900);await f.clickAt(90,60,{hold:60});await f.run(500);f.paste();}
    else{await f.clickAt(300,90,{hold:60});await f.run(300);f.copyThere('B');await f.run(900);await f.clickAt(90,60,{hold:60});await f.run(500);f.paste();}
    await f.run(5000);await back(f,'C',gap);f.paste();const at=f.time;await f.run(200);assert.equal(f.pasted.at(-1),'C',`${about}: it waited since ${at}`);await f.run(pause);await back(f,'D',gap);f.paste();await f.run(1000);
    assert.deepEqual(f.pasted,twice?['B','B','C','D']:['B','C','D'],about);assert.deepEqual(texts(f),[],about);await f.controller.close();
  }
});

test('with a slow connection, a copy on the guest does not look like one of a slow program (R3)',async()=>{
  // Third review. A report about a click needs the way there and back. In an earlier version, fixed times of 300 and 500 ms were over by then. Someone clicks there, copies a text here, and then copies something there.
  for(const link of [5,60,120,180,250,400])for(const pastes of [false,true])for(const how of ['menu','keys'])for(const next of [null,50,200]){
    const f=await desk({link}),about=`${link} ms each way, ${pastes?'pasted':'not pasted'}, ${how}, ${next===null?'nothing after that':`a click ${next} ms later`}`;await f.run(9000);
    await f.clickAt(300,90,{hold:60});await f.run(2000);f.leave();await f.run(500);f.copy('B');await f.run(700);f.enter();await f.clickAt(60,60,{hold:60});await f.run(1500);if(pastes){f.paste();await f.run(1500);}
    await f.clickAt(300,80,{hold:300});await f.run(400);if(how==='menu'){await f.clickAt(30,60,{button:'right',hold:60});await f.run(600);await f.clickAt(f.copyPlace('GUEST'),60,{hold:60});}else f.copyThere('GUEST');
    if(next!==null){await f.run(next);await f.clickAt(500,60,{hold:60});}
    await f.run(2500);assert.equal(f.local.text,'GUEST',about);f.paste();await f.run(4000);
    assert.deepEqual(f.pasted,[...pastes?['B']:[],'GUEST'],about);assert.deepEqual(texts(f),[],about);await f.controller.close();
  }
});

test('a copy from a menu on the guest is recognized, no matter how long the guest or the connection takes (R3)',async()=>{
  // A text was copied here and not pasted. Then something is copied from a menu there and pasted, and there can have been one more click meanwhile. An earlier version dropped that paste if the guest needed 100 ms or more to confirm a text.
  for(const [answer,link] of [[5,5],[100,5],[250,5],[400,5],[5,120],[5,300],[100,120],[200,200]])for(const copyDelay of [5,200])for(const next of [null,30,80,200,500]){
    const about=`the guest confirms after ${answer} ms, ${link} ms each way, ${copyDelay} ms for the copy, next click after ${next} ms`,f=await desk({answer,link,copyDelay});await f.run(3000);await f.clickAt(300,90,{hold:60});await f.run(1500);f.leave();await f.run(300);f.copy('B');await f.run(500);f.enter();await f.run(1500);
    await f.clickAt(200,60,{button:'right',hold:50});await f.run(500);await f.clickAt(f.copyPlace('GUEST'),60,{hold:50});if(next!==null){await f.run(next);await f.clickAt(500,90,{hold:50});}
    await f.run(1500);assert.equal(f.messages.length,0,about);f.paste();await f.run(4000);assert.deepEqual(f.pasted,['GUEST'],about);assert.equal(f.messages.length,0,about);f.released();await f.controller.close();
  }
});

test('the same text that is copied here once more counts as the newest one (R3)',async()=>{
  // The copy on the guest was before that, but its report needs longer.
  for(const link of [5,50,200,350])for(const gap of [10,50,150]){
    const about=`the report needs ${link} ms, copied here ${gap} ms after the key`,f=await desk({link});f.copyThere('GUEST',false);await f.run(gap);await f.again('A');await f.run(3000);send(f);await f.run(2000);
    assert.deepEqual(f.pasted,['A'],about);assert.equal(sent(f,about),1,about);await f.controller.close();
  }
  // The browser says a moment after the return to the window that something was copied. The person has pressed Ctrl+C on the guest by then, which is newer.
  const f=await desk();await f.again('B',20);f.copyThere('GUEST',false);await f.run(3000);send(f);await f.run(1000);assert.deepEqual(f.pasted,['GUEST']);await f.controller.close();
});

test('a text that is copied here while a slow program still copies stays, and a click that only brings the person back does not count as that copy (R3, R9, R12)',async()=>{
  // The person pastes, copies and pastes there, and then copies here. The program needs that long for each of the three. The report about the copy there comes only after the person is back.
  for(const slow of [1500,2000,2300])for(const away of [300,900,1500,2500])for(const next of [100,1500]){
    const about=`${slow} ms, away for ${away} ms, next paste after ${next} ms`,f=await desk({pasteDelay:slow,copyDelay:slow});await f.run(3000);await f.again('B');f.paste();f.copyThere('GUEST');f.paste();await f.run(300);
    f.leave();await f.run(away);f.copy('C');await f.run(300);f.enter();f.click();for(let time=0;time<12000 && !f.guest.reports.some(({event})=>event==='copied');time+=20)await f.run(20);await f.run(next);const from=f.time;f.paste();await f.run(9000);
    // The paste there got what was copied there. What was copied here was the last thing. It arrives, or the paste is dropped with a message, and it is still on this computer.
    assert.deepEqual(f.pasted.slice(0,2),['B','GUEST'],about);assert.equal(f.local.text,'C',about);if(f.pasted.length>2)assert.deepEqual(f.pasted.slice(2),['C'],about);else assert.ok(f.messages.some(({at,text})=>at>=from && /nothing was pasted/.test(text)),about);
    f.released();await f.controller.close();
  }
});

test('what the person did last counts, also if a report is still on its way (R3)',async()=>{
  for(const link of [5,50,200,500])for(const away of [20,100,300,600]){
    const about=`reports need ${link} ms, copied here ${away} ms after Ctrl+C on the guest`,f=await desk({link});await f.run(9000);f.copyThere('GUEST');await f.run(away);await f.again('B');f.paste();await f.run(6000);
    assert.deepEqual(f.pasted,['B'],about);assert.equal(f.local.text,'B',about);f.released();await f.controller.close();
  }
  // A busy program on the guest carries out Ctrl+C only after a text that was copied here later has arrived. Then that text has to go there again.
  for(const late of [500,1500,2800])for(const transfer of [true,false]){
    const about=`the program needs ${late} ms for the copy${transfer?'':', which has no text'}`,f=await desk({copyDelay:late});await f.run(9000);press(f,letter);f.copyThere('GUEST',transfer);
    await f.run(100);await f.again('B',300);send(f);await f.run(5000);send(f);await f.run(4000);assert.equal(f.pasted.at(-1),'B',about);assert.ok(!f.pasted.includes('GUEST'),about);assert.equal(f.local.text,'B',about);f.released();await f.controller.close();
  }
  // Something is copied here while the window keeps the focus, for example from a list of earlier copies.
  for(const second of [100,300,700])for(const mouse of [false,true])for(const pasteEvent of [true,false]){
    const f=await desk({pasteEvent}),about=`the ${mouse?'click':'key'} there, L3 after ${second} ms`;await f.again('L1',900);if(mouse)f.clickThere('G2');else f.copyThere('G2');await f.run(second);f.copy('L3');await f.run(5000);
    assert.equal(f.local.text,'L3',about);send(f);await f.run(4000);assert.deepEqual(f.pasted,['L3'],about);assert.equal(sent(f,about),1,about);await f.controller.close();
  }
});

test('quick copies and the same text again give each paste its own text (R1)',async()=>{
  for(const changeEvent of [true,false])for(const pasteEvent of [true,false]){
    const about=`${changeEvent?'':'no '}reports of copies, ${pasteEvent?'':'no '}paste event`;
    // Several texts in quick succession, and only the last one is pasted.
    for(const gap of [0,5,50,120,400]){const f=await desk({changeEvent,pasteEvent});await f.run(6000);for(const text of ['B','C','D'])await f.again(text,gap);send(f);await f.run(4000);assert.deepEqual(f.pasted,['D'],`${gap} ms between the copies, ${about}`);assert.equal(f.messages.length,0,about);f.released();await f.controller.close();}
    // The same text again, also with another one in between, and pasted each time.
    for(const list of [['B','B','B'],['B','C','B'],['A','B','A']])for(const gap of [100,900,3000]){
      const f=await desk({changeEvent,pasteEvent});await f.run(6000);for(const text of list){await f.again(text);send(f);await f.run(gap);}await f.run(9000);assert.deepEqual(f.pasted,list,`${list}, ${gap} ms, ${about}`);assert.equal(sent(f,about),3,about);assert.equal(f.messages.length,0,about);await f.controller.close();
    }
  }
});

test('the window keeps working after a long time and after its own copies (R2, R9, R12)',async()=>{
  for(const [reader,pasteDelay] of [[null,60],[null,2510],[5,60],[5,2510],[700,60]]){
    const about=`${reader===null?'no program':`a program that needs ${reader} ms`}, the paste needs ${pasteDelay} ms`,f=await desk({reader,pasteDelay});await f.run(70000);
    for(const text of ['B','C']){await f.again(text);send(f);await f.run(100);}await f.run(14000);assert.deepEqual(f.pasted,['B','C'],about);f.released();await f.controller.close();
  }
  // A text of the guest comes to this computer, and the browser says that something was copied here. That was this window itself. So the picture that is copied on the guest next stays there.
  for(const gap of [10,100,900,3000]){
    const f=await desk();await f.run(6000);f.copyThere('GUEST');await f.run(gap);assert.equal(f.local.text,'GUEST');f.copyThere('PICTURE',false);await f.run(100);f.leave();await f.run(20);f.enter();await f.run(50);f.paste();await f.run(3000);
    assert.deepEqual(f.pasted,['PICTURE'],`${gap} ms`);assert.deepEqual(f.offered,[]);f.released();await f.controller.close();
  }
});

test('something that this computer cannot send never ends in older text without a message (R5, R6)',async()=>{
  for(const [kind,options,reason] of [['a picture',{},/is not text, so nothing was pasted/],['no answer',{pasteEvent:false,read:(count,text)=>text==='B'?new Error('denied'):2},/did not hand over the copied text, so nothing was pasted/]]){
    const copied=kind==='a picture'?'':'B';
    // A program on the guest copies something by itself after that. The paste would insert it, and the person does not know of it.
    let f=await desk(options);await f.run(4000);await f.again(copied);await f.run(50);f.guestCopies('PROGRAM');await f.run(500);send(f);await reads(f);
    assert.deepEqual(f.pasted,[],kind);assert.match(f.noticeText(),/nothing was pasted/,kind);send(f);await f.run(500);assert.deepEqual(f.pasted,['PROGRAM'],kind);assert.equal(sent(f,kind),1,kind);await f.controller.close();
    f=await desk(options);await f.run(4000);send(f);await f.run(50);await f.again(copied,50);send(f);await reads(f);assert.deepEqual(f.pasted,['A'],kind);assert.match(f.noticeText(),reason,kind);assert.equal(sent(f,kind),1,kind);await f.controller.close();
  }
  // Some browsers do not say when something is copied. But the clipboard is empty now.
  const f=await desk({changeEvent:false});await f.run(3000);f.copyThere('GUEST');await reads(f);await f.again('');send(f);await reads(f);assert.deepEqual(f.pasted,[]);assert.match(f.noticeText(),/is not text/);send(f);await f.run(500);assert.deepEqual(f.pasted,['GUEST']);await f.controller.close();
});

test('a paste does not wait for more than a few seconds if the clipboard service of the guest stops (R12, R15)',async()=>{
  // Its last paste was just before that.
  for(const reader of [null,5,60,700])for(const [first,second] of [[250,400],[50,50],[900,20],[20,1500]]){
    const f=await desk({reader}),about=`a reader after ${reader} ms, pauses of ${first} and ${second} ms`;f.guest.hangs=true;await f.again('A');await f.run(first);await f.again('L1');await f.run(second);const from=f.time;send(f);
    while(f.time-from<40000 && !f.messages.some(({at})=>at>=from))await f.run(50);
    assert.ok(f.time-from<=7200,`${about}: the first message came after ${f.time-from} ms`);assert.deepEqual(f.pasted,[],about);assert.equal(sent(f,about),0);await f.controller.close();
  }
});

test('a copy on the guest while a paste waits, and a second one of the same text, keep their order (R2, R3, R11)',async()=>{
  // Ctrl+V, Ctrl+C and Ctrl+V without a pause, while the first one still waits for the paste before it.
  for(const pasteDelay of [60,900])for(const transfer of [true,false])for(const gap of [0,40,300]){
    const about=`${pasteDelay} ms, ${gap} ms apart`,f=await desk({pasteDelay});await f.again('B',50);f.paste();await f.run(gap);f.copyThere('GUEST',transfer);await f.run(gap);f.paste();await f.run(gap);await f.again('C',50);f.paste();await f.run(20000);
    assert.deepEqual(f.pasted,['B','GUEST','C'],about);assert.deepEqual(texts(f),[],about);assert.equal(f.local.text,'C',about);f.released();await f.controller.close();
  }
  // Ctrl and C on the guest go out one by one, and Ctrl stays down for the paste after it.
  const f=await desk();await f.run(5000);await f.again('B',50);f.copyThere('G1');f.press(ctrl);press(f,c);await f.run(300);press(f,0x76);f.release(ctrl);await f.run(3000);assert.deepEqual(f.pasted,['G1']);f.released();await f.controller.close();
});

// A review of an earlier version found the next ones.
test('something that is copied on the guest after a paste that waits does not get into that paste (R1, R11)',async()=>{
  // The copy is made in another program, which does not wait for the first one.
  for(const pasteDelay of [20,80,300,500])for(const first of [300,900,1700])for(const later of [600,1000,1600])for(const [about,copy] of [['a click on Copy',f=>f.clickThere('G')],['Copy in a menu',async f=>{await f.clickAt(20,20,{button:'right',hold:40});await f.run(150);f.clickThere('G');}],['a command',f=>f.commandThere('G')],['a click, then a command',async f=>{f.click();await f.run(200);press(f,letter);f.commandThere('G');}],['Ctrl+C',f=>f.copyThere('G')]]){
    const f=await desk({pasteDelay,apart:true}),what=`${about} ${later} ms after the paste, which came ${first} ms after the last one, ${pasteDelay} ms per paste`;await f.run(6000);await f.again('B');f.paste();await f.run(first);await f.again('C');f.paste();
    await f.run(later);await copy(f);await f.run(9000);assert.deepEqual(f.pasted,['B','C'],what);assert.deepEqual(f.messages,[],what);assert.equal(f.guest.clip,'G',what);assert.equal(f.local.text,'G',what);f.released();await f.controller.close();
  }
});

test('a text of the guest that arrives late does not replace a newer one of this computer (R9)',async()=>{
  for(const textDelay of [0,200,800,1500,2500,4000])for(const first of [100,500,2000])for(const second of [200,700,1500])for(const twice of [null,40])for(const changeEvent of [true,false]){
    const f=await desk({textDelay,twice,changeEvent}),what=`the text ${textDelay} ms after the report, the copy ${first} ms after a paste, the new text here ${second} ms later, reported ${twice?'twice':'once'}${changeEvent?'':', a browser that reports nothing'}`;
    await f.run(6000);await f.again('B');f.paste();await f.run(first);f.clickThere('G');await f.run(second/2);f.leave();await f.run(second/4);f.copy('C');await f.run(second/4);f.enter();await f.run(60);f.paste();await f.run(12000);
    assert.deepEqual(f.pasted,['B','C'],what);assert.equal(f.local.text,'C',what);f.released();await f.controller.close();
  }
});

test('a copy on the guest that is reported twice before its text comes is one copy (R9, R15)',async()=>{
  for(const textDelay of [100,1000,1500,2500,4000])for(const twice of [10,40,150])for(const clicks of [0,1,2,3])for(const what of ['paste','wait']){
    const f=await desk({textDelay,twice}),about=`the text ${textDelay} ms after the reports, ${twice} ms between them, ${clicks} clicks, ${what}`;await f.run(6000);await f.again('B');f.paste();await f.run(4000);f.clickThere('G');await f.run(200);
    f.leave();await f.run(300);f.copy('C');await f.run(300);f.enter();for(let time=0;time<clicks;time++){await f.clickAt(100+time*30,300);await f.run(350);}
    if(what==='wait')await f.run(5000);f.paste();await f.run(9000);assert.deepEqual(f.pasted,['B','C'],about);assert.equal(f.local.text,'C',about);assert.deepEqual(f.messages,[],about);f.released();await f.controller.close();
  }
});

test('Ctrl+V that is held down does not hold up the next text for long (R12)',async()=>{
  for(const held of [1000,2000,5000]){
    const f=await desk({pasteDelay:5});await f.run(6000);await f.again('B');f.paste();await f.run(4000);f.press(ctrl);f.press(v);await f.run(held);f.release(v);f.release(ctrl);assert.ok(f.pasted.length>10);
    await f.run(300);await f.again('C');f.paste();const from=f.time;while(f.pasted.at(-1)!=='C' && f.time-from<60000)await f.run(20);assert.ok(f.time-from<6000,`held for ${held} ms, the next text came after ${f.time-from} ms`);assert.deepEqual(f.messages,[]);f.released();await f.controller.close();
  }
});

test('the click on Copy that also brings the person back to the window counts as that copy (R2)',async()=>{
  for(const away of [600,3000,60000,600000])for(const copyDelay of [0,60,400])for(const twice of [null,40])for(const changeEvent of [true,false]){
    const f=await desk({copyDelay,twice,changeEvent}),about=`away for ${away} ms, ${copyDelay} ms for a copy`;await f.run(6000);await f.again('B');f.paste();await f.run(5000);f.leave();await f.run(300);f.copy('C');await f.run(away);
    f.enter();await f.run(20);f.clickThere('G');await f.run(1500);assert.equal(f.local.text,'G',about);f.paste();await f.run(3000);assert.deepEqual(f.pasted,['B','G'],about);assert.deepEqual(f.messages,[],about);f.released();await f.controller.close();
  }
  // But a copy from before the absence that comes only now can be meant too. Then the order is not clear, and nothing is replaced without a message.
  for(const [copyDelay,away] of [[1500,900],[2500,1500],[2500,2100]]){
    const f=await desk({copyDelay}),about=`${copyDelay} ms for the copy, away for ${away} ms`;await f.run(6000);await f.again('B');f.paste();await f.run(4000);f.clickThere('G');await f.run(150);f.leave();await f.run(away/2);f.copy('C');await f.run(away/2);
    f.enter();await f.run(20);f.click();await f.run(5000);assert.equal(f.local.text,'C',about);f.paste();await f.run(9000);assert.ok(f.pasted.at(-1)==='C' || f.messages.length>0,about);f.released();await f.controller.close();
  }
});

test('a held Ctrl+V whose text has to wait for a copy or for the browser pastes once (R11)',async()=>{
  for(const [about,options,before] of [['Ctrl+C that copied nothing',{},f=>{f.press(ctrl);press(f,c);f.release(ctrl);}],['a slow browser without a paste event',{pasteEvent:false,read:()=>700},()=>{}]]){
    const f=await desk(options);await f.run(6000);await f.again('B');f.paste();await f.run(5000);await f.again('C');before(f);await f.run(100);f.press(ctrl);f.press(v);await f.run(2500);f.release(v);f.release(ctrl);await f.run(5000);assert.deepEqual(f.pasted,['B','C'],about);f.released();await f.controller.close();
  }
});

test('a line on the picture says that input waits, and the header stays as it is (R13)',async()=>{
  const f=await desk(),line=f.find('desktop-waiting');await f.run(6000);await f.again('B');f.paste();await f.run(900);assert.equal(line.hidden,true);await f.again('C');f.paste();await f.run(1000);
  assert.deepEqual(f.pasted,['B']);assert.equal(line.hidden,false);assert.match(line.textContent,/^Your input is waiting until/);assert.ok(!f.find('desktop-transfer').textContent);
  await f.run(5000);assert.deepEqual(f.pasted,['B','C']);assert.equal(line.hidden,true);assert.equal(line.textContent,'');assert.ok(!f.find('desktop-transfer').textContent);f.released();await f.controller.close();
});

test('a click on a message leaves the keyboard with the desktop (R6)',async()=>{
  // In a browser, a click on a text takes the focus away from the desktop. Keys would then go nowhere, without a word about it.
  const f=await desk();for(const name of ['desktop-notice','desktop-paused']){let kept=false;f.find('desktop-send-text').focus();f.find(name).onmousedown({preventDefault(){kept=true;}});assert.ok(kept,name);assert.ok(f.focused(),name);}
  await f.controller.close();
});

test('a text of the guest that arrives in the moment of the return does not replace what was copied here meanwhile (R9)',async()=>{
  // The browser reports the copy only after the return, and the text can come before that.
  for(const changeDelay of [1,30,120,400])for(const back of [-30,-5,0,2,20,100,350])for(const twice of [null,5]){
    const f=await desk({changeDelay,twice}),about=`the text ${back} ms after the return, the report ${changeDelay} ms after it, copied ${twice?'twice':'once'}`;await f.run(6000);await f.again('B');f.paste();await f.run(4000);
    f.leave();await f.run(300);f.copy('C');await f.run(400);if(back<0){f.guestCopies('G',{program:true});await f.run(-back);f.enter();}else{f.enter();await f.run(back);f.guestCopies('G',{program:true});}
    await f.run(3000);assert.equal(f.local.text,'C',about);f.released();await f.controller.close();
  }
});

test('a copy on the guest right after the return never loses silently to an older one here that the browser reports only then (R3, R9)',async()=>{
  // In an earlier version, a report that came after the first key counted as a new copy here. So the older text was pasted without a message.
  for(const changeDelay of [1,30,100,250,450])for(const first of [20,50,200,400])for(const wait of [100,400,900])for(const [kind,copy] of [['a text',f=>f.copyThere('GUEST')],['a picture',f=>f.copyThere('PICTURE',false)],['a text, with a click',f=>f.clickThere('GUEST')]]){
    const f=await desk({changeDelay,copyDelay:20}),about=`${kind} ${first} ms after the return, the report ${changeDelay} ms after it, Ctrl+V ${wait} ms later`;await f.run(6000);
    f.leave();await f.run(300);f.copy('HERE');await f.run(300);f.enter();await f.run(first);await copy(f);await f.run(wait);f.paste();await f.run(6000);
    const kept=kind==='a picture'?'PICTURE':'GUEST';if(f.messages.length)assert.ok(changeDelay>first,`${about}: a message although the report came in time`);
    assert.ok(f.pasted.every(text=>text===kept),`${about}: ${f.pasted}`);if(!f.pasted.length)assert.ok(f.messages.length,`${about}: nothing, without a message`);
    // The next one inserts what was copied last, on the guest.
    f.paste();await f.run(1500);assert.equal(f.pasted.at(-1),kept,about);assert.equal(f.guest.clip,kept,about);f.released();await f.controller.close();
  }
  // What is copied here after the key is newer, and is pasted, or nothing and a message.
  // The start of a session is not a return. In an earlier version it counted as one, so the first copies in half a second had no order.
  for(const start of [0,50,200])for(const later of [30,100,250]){const f=await desk({start:false,link:1,answer:1}),about=`${start} ms after the start, copied here ${later} ms later`;f.enter();await f.run(start);f.copyThere('GUEST');await f.run(later);f.copy('HERE');await f.run(100);f.paste();await f.run(6000);assert.deepEqual(f.pasted,['HERE'],about);assert.deepEqual(f.messages,[],about);await f.controller.close();}
  // What is copied here after Ctrl+V does not belong to that paste, also if the browser has to be asked for the text. In an earlier version, it was lost for the next one.
  for(const answer of [2,1500,Infinity,new Error('refused')])for(const back of [0,20,50,200])for(const gap of [0,20,49,50,51,100,200]){
    const f=await desk({pasteEvent:false,read:(number,text)=>text==='A'?2:answer}),about=`the browser answers with ${answer}, Ctrl+V ${back} ms after the return, copied here ${gap} ms later`;await f.run(6000);f.messages.length=0;
    f.leave();f.enter();await f.run(back);f.paste();await f.run(gap);f.copy('HERE');await f.run(12000);const before=f.pasted.length;f.paste();await f.run(12000);
    // If the first paste was dropped, its message says what the next one gets.
    if(f.messages.length)assert.ok(f.pasted.length===0 || f.messages.some(({text})=>/what the remote desktop already has|did not hand over/.test(text)),about);else assert.deepEqual(f.pasted.slice(before),['HERE'],about);
    if(answer===2)assert.equal(f.pasted.at(-1),'HERE',about);await f.controller.close();
  }
  // The same if there is a picture on the guest. In an earlier version, the first paste inserted the text from before the picture.
  for(const answer of [60,300,1500])for(const back of [0,20,50,200])for(const gap of [0,20,49,51,100,200]){
    const f=await desk({pasteEvent:false,read:(number,text)=>text==='A'?2:answer}),about=`a picture there, the browser answers after ${answer} ms, Ctrl+V ${back} ms after the return, copied here ${gap} ms later`;await f.run(6000);f.copyThere('PICTURE',false);await f.run(4000);f.messages.length=0;
    f.leave();await f.run(500);f.enter();await f.run(back);f.paste();await f.run(gap);f.copy('HERE');await f.run(12000);if(!f.messages.length)assert.ok(['PICTURE','HERE'].includes(f.pasted[0]),`${about}: ${f.pasted[0]}`);f.released();await f.controller.close();
  }
  // The browser reports the copy of an absence only after the next return. In an earlier version, that report counted for the second absence, so the older text was pasted without a message.
  for(const changeDelay of [1,100,200,300,450])for(const stay of [80,150,250,400])for(const first of [20,60])for(const absence of [200,1000])for(const wait of [600,2000]){
    const f=await desk({changeDelay}),about=`copied there ${first} ms after the return, looked away after ${stay} ms for ${absence} ms, the report after ${changeDelay} ms, Ctrl+V ${wait} ms after the second return`;await f.run(6000);
    f.leave();await f.run(300);f.copy('HERE');await f.run(300);f.enter();await f.run(first);f.copyThere('GUEST');await f.run(stay-first);f.leave();await f.run(absence);f.enter();await f.run(wait);f.paste();await f.run(6000);
    assert.ok(f.pasted.every(text=>text==='GUEST'),`${about}: ${f.pasted}`);if(!f.pasted.length)assert.ok(f.messages.length,`${about}: nothing, without a message`);f.released();await f.controller.close();
  }
  // Ctrl+V before the browser has reported the copy of a second absence. In an earlier version, it inserted the older text of the guest without a message.
  for(const changeDelay of [8,100,300,450])for(const wait of [5,30,80,200,400])for(const earlier of [true,false])for(const how of ['copyThere','clickThere'])for(const stay of [20,300]){
    const f=await desk({changeDelay,copyDelay:400}),about=`${how}, looked away after ${stay} ms, the report ${changeDelay} ms and Ctrl+V ${wait} ms after the return, ${earlier?'':'not '}copied here before`;await f.run(6000);
    f.leave();await f.run(300);if(earlier)f.copy('B');await f.run(300);f.enter();await f.run(700);f[how]('GUEST');await f.run(stay);f.leave();await f.run(1000);f.copy('HERE');await f.run(1000);f.enter();await f.run(wait);f.paste();await f.run(8000);
    assert.ok(f.pasted.every(text=>text==='HERE'),`${about}: ${f.pasted}`);if(!f.pasted.length)assert.ok(f.messages.length,`${about}: nothing, without a message`);f.released();await f.controller.close();
  }
  for(const later of [600,1500]){const f=await desk();await f.run(6000);await f.refocus();f.copyThere('GUEST');await f.run(later);f.copy('HERE');await f.run(100);f.paste();await f.run(6000);assert.deepEqual(f.pasted,['HERE']);assert.deepEqual(f.messages,[]);await f.controller.close();}
});

test('Ctrl+V right after a look at another window inserts what was copied last, a picture on the guest (R2, R3)',async()=>{
  // A text from here was copied before the picture, and never pasted. In an earlier version, the paste was dropped with a message in the first half second, because the browser could still have reported something.
  for(const changeDelay of [1,8,60])for(const wait of [20,150,250,350,450,520,700])for(const absence of [300,5000])for(const how of ['copyThere','clickThere']){
    const f=await desk({changeDelay}),about=`${how}, looked away for ${absence} ms, Ctrl+V ${wait} ms after the return`;await f.run(6000);await f.again('HERE',0);await f.run(1500);f[how]('PICTURE',false);await f.run(4000);
    f.leave();await f.run(absence);f.enter();const back=f.time;await f.run(wait);f.paste();f.press(0xff0d);f.release(0xff0d);await f.run(6000);
    // The paste waits only until that half second is over, and the Enter stays behind it.
    assert.deepEqual(f.pasted,['PICTURE'],about);assert.deepEqual(f.messages,[],about);assert.ok(f.guest.pastes[0].at-back<=Math.max(500,wait)+70,`${about}: ${f.guest.pastes[0].at-back} ms`);assert.ok(f.guest.log.indexOf('+v')<f.guest.log.indexOf('+key65293'),about);
    assert.equal(f.guest.offers.length,0,about);f.released();await f.controller.close();
  }
  // If the person looks away again before that, a message says that nothing was pasted.
  const f=await desk();await f.run(6000);await f.again('HERE',0);await f.run(1500);f.copyThere('PICTURE',false);await f.run(4000);f.leave();await f.run(300);f.enter();await f.run(100);f.paste();await f.run(100);f.leave();await f.run(1000);
  assert.deepEqual(f.pasted,[]);assert.match(texts(f).join(),/not clear which copy is newer/);f.enter();await f.run(1000);f.paste();await f.run(1000);assert.deepEqual(f.pasted,['PICTURE']);f.released();await f.controller.close();
  // After a stay of less than half a second, a report can be about the absence before it or the one after it. So the next new text from here is dropped with a message, once. The rules say so.
  for(const [stay,right] of [[200,false],[400,false],[520,true],[1000,true]]){
    const f=await desk(),about=`copied there in a stay of ${stay} ms`;await f.run(6000);f.leave();await f.run(1000);f.enter();await f.run(100);f.copyThere('GUEST');await f.run(stay-100);f.leave();await f.run(1000);f.copy('HERE');await f.run(1000);f.enter();await f.run(2000);f.paste();await f.run(6000);
    assert.deepEqual(f.pasted,right?['HERE']:[],about);assert.equal(texts(f).some(text=>text.includes('not clear which copy is newer')),!right,about);f.released();await f.controller.close();
  }
});

test('what follows a paste that had to wait stays as far behind it as it was pressed, so a slow program gets the text of its paste (HW-014, HW-017; R11)',async()=>{
  // The next step is always pressed 0.1 s after a program there would be done with the paste, if nothing had to wait.
  for(const pasteDelay of [400,700,1200,2000,2800])for(const reader of [null,5])for(const link of [5,150]){
    const start=async about=>{const f=await desk({pasteDelay,reader,link,apart:true});await f.run(9000);await f.again('B');f.paste();await f.run(100);await f.again('C');f.paste();return {f,about:`${about}, ${pasteDelay} ms for a paste, ${reader?'':'no '}reader, ${link} ms`};};
    const end=async(f,about,expected,clip)=>{await f.run(20000);assert.deepEqual(f.pasted,expected,about);assert.equal(f.guest.clip,clip,about);assert.deepEqual(texts(f),[],about);f.released();await f.controller.close();};
    // Something is copied in another program there.
    for(const how of ['copyThere','clickThere','commandThere']){const {f,about}=await start(how);await f.run(pasteDelay+100);f[how]('GUEST');await end(f,about,['B','C'],'GUEST');}
    // The person pastes with the mouse, and then copies there or pastes a new text of this computer.
    for(const next of ['copyThere','a new text']){
      const {f,about}=await start(`a paste with the mouse, then ${next}`);await f.run(pasteDelay+100);await f.clickAt(pasteMark,60,{hold:60});await f.run(pasteDelay+100);
      if(next==='copyThere')f.copyThere('GUEST');else{await f.again('D');f.paste();}
      await end(f,about,['B','C','C',...next==='copyThere'?[]:['D']],next==='copyThere'?'GUEST':'D');
    }
  }
});

test('a text of the guest that arrives while the browser still reads the clipboard for a paste does not make an older text here look new (R1, R9, R17)',async()=>{
  // This browser fires no paste event. It answers with what was here when Ctrl+V was pressed.
  for(const read of [100,300,900])for(const before of [10,60,250,700])for(const twice of [null,40])for(const changeEvent of [true,false]){
    const f=await desk({pasteEvent:false,read:()=>read,textDelay:4000,twice,changeEvent}),about=`${read} ms for the browser, the text came ${before} ms after Ctrl+V, reported ${twice?'twice':'once'}, ${changeEvent?'':'no '}reports of the browser`;
    await f.run(6000);await f.again('L1',100);f.copyThere('GUEST');await f.run(4000-before);send(f);await f.run(8000);
    if(f.pasted.length)assert.deepEqual(f.pasted,['GUEST'],about);else assert.match(f.noticeText(),/nothing was pasted/,about);
    if(changeEvent)assert.deepEqual(f.pasted,['GUEST'],about);assert.equal(sent(f,about),f.pasted.length,about);if(changeEvent)assert.equal(f.local.text,'GUEST',about);f.released();await f.controller.close();
  }
});

// Second review of the keyboard-driven clipboard.
// How long after it was pressed each click gets to the guest.
const delays=(f,pressed)=>{assert.equal(f.guest.clicks.length,pressed.length);return pressed.map((at,index)=>Math.round(f.guest.clicks[index]-at));};
test('after pastes that had to wait, the clicks and keys that follow catch up again (R11)',async()=>{
  for(const [about,every,letters] of [['only clicks',1500,0],['only clicks, slowly',2500,0],['clicks and typing',2600,6],['a click and a few letters',1700,1]]){
    const f=await desk({link:20});await f.run(9000);for(const text of ['B','C','D','E','F']){await f.again(text);f.paste();await f.run(1000);}
    f.guest.clicks.length=0;const pressed=[];for(let x=1;x<=24;x++){pressed.push(f.time);await f.clickAt(x*10);const from=f.time;for(let count=0;count<letters;count++){await f.run(100);press(f,letter);}await f.run(every-(f.time-from));}
    await f.run(20000);const late=delays(f,pressed);assert.ok(late[0]>1000,`nothing had to wait, ${about}`);assert.ok(late.at(-1)<=25,`the last click is still ${late.at(-1)} ms late, ${about}: ${late}`);
    assert.ok(late.every((value,index)=>!index || value<=late[index-1]+1),`the delay grows, ${about}: ${late}`);assert.deepEqual(f.pasted,['B','C','D','E','F'],about);await f.controller.close();
  }
});

test('what is copied on the guest while input is late, and pasted right after it, is pasted (R3, R11)',async()=>{
  // The step that copies has to wait behind the paste before it. The Ctrl+V after it was pressed at the usual distance. C is on this computer, and is newer than the paste, but older than the copy on the guest.
  for(const gap of [120,160,200,240,350,600])for(const copyDelay of [0,30,80])for(const how of ['copyThere','clickThere','commandThere'])for(const before of [300,1000,2000]){
    const about=`${how}, ${copyDelay} ms to copy, ${before} ms after C, Ctrl+V ${gap} ms later`,f=await desk({link:20,copyDelay});await f.run(9000);f.messages.length=0;
    await f.again('B');f.paste();await f.run(300);await f.again('C',before);f[how]('GUEST');await f.run(gap);send(f);await f.run(12000);
    assert.deepEqual(f.pasted,['B','GUEST'],about);assert.deepEqual(texts(f),[],about);f.released();await f.controller.close();
  }
});

test('a slow command on the guest does not replace a text that was copied here after it, for three seconds and with one click after the return (R9)',async()=>{
  // The time counts from the Enter of that command. The person copies here meanwhile, comes back and clicks once.
  for(const allowed of [true,false])for(const copyDelay of [600,1100,1500,2000,2500,2900])for(const back of [50,200,350,600,1000]){
    const about=`${copyDelay} ms for the command, a click ${back} ms after the return, ${allowed?'':'no '}pasting`,f=await desk({link:20,copyDelay,apart:true,...allowed?{}:{sharing:false,policy:false}});await f.run(4000);
    f.commandThere('GUEST');await f.run(200);f.leave();await f.run(150);f.copy('B');await f.run(150);f.enter();await f.run(back);await f.clickAt(50);await f.run(6000);
    assert.equal(f.local.text,'B',about);await f.controller.close();
  }
});

test('a text of this computer that crosses a copy on the guest does not take its place (R3, R5, R15)',async()=>{
  // The person copies B here, later copies something there from the menu of a slow program, and pastes around the end of that copy. An older text of this computer must not be on the guest after that.
  for(const link of [5,20,60])for(let gap=100;gap<=700;gap+=10)for(const copyDelay of [350]){
    const about=`Ctrl+V ${gap} ms after the click on Copy, ${link} ms`,f=await desk({link,copyDelay,answer:5});await f.run(4000);await f.again('B',5000);f.messages.length=0;
    f.clickThere('GUEST');await f.run(gap);send(f);await f.run(3000);const first=f.pasted.length;if(first)assert.deepEqual(f.pasted,['GUEST'],about);else assert.match(f.noticeText(),/nothing was pasted/,about);
    // The guest answers within 5 ms. If the copy is made in that time, nobody can know it before the text takes its place. A message says so then.
    const offer=f.guest.offers.at(-1),lost=f.guest.clip!=='GUEST';if(lost)assert.ok(offer && Math.abs(offer.at-f.guest.copiedAt)<=5+1,about);
    if(!lost){send(f);await f.run(3000);assert.deepEqual(f.pasted.slice(first),['GUEST'],about);}
    assert.equal(sent(f,about),f.pasted.length,about);await f.controller.close();
  }
});

test('a guest that takes no text any more does not get an old copy pasted for a text that is copied here once more (R1, R15)',async()=>{
  for(const [about,state] of [['not ready',{ready:false}],['does not answer',{hangs:true}]])for(const gap of [50,700,1600]){
    const f=await desk();await f.run(4000);await f.again('B',500);send(f);await f.run(4000);assert.deepEqual(f.pasted,['B']);Object.assign(f.guest,state);f.messages.length=0;f.guest.pastes.length=0;
    f.copyThere('GUEST');await f.run(gap);await f.again('B',gap);send(f);await f.run(9000);
    assert.deepEqual(f.pasted,[],about);assert.match(f.noticeText(),/nothing was pasted/,about);await f.controller.close();
  }
});

test('a browser that does not report copies does not let the first text of this computer look older than a copy on the guest (R3, R5)',async()=>{
  for(const transfer of [true,false])for(const pasteEvent of [true,false]){
    const f=await desk({changeEvent:false,pasteEvent,start:false}),about=`${transfer?'a text':'a picture'} on the guest, ${pasteEvent?'':'no '}paste event`;f.copy('OLDER THAN THE SESSION');f.enter();await f.run(3000);
    f.copyThere('GUEST',transfer);await f.run(3000);await f.again('B',500);send(f);await f.run(4000);
    if(f.pasted.length)assert.deepEqual(f.pasted,['B'],about);else assert.match(f.noticeText(),/nothing was pasted/,about);
    // Without an absence, what is here is from before the session, so the copy there counts.
    await f.controller.close();const g=await desk({changeEvent:false,pasteEvent,start:false});g.copy('OLDER THAN THE SESSION');g.enter();await g.run(3000);g.copyThere('GUEST',transfer);await g.run(3000);send(g);await g.run(4000);
    assert.deepEqual(g.pasted,['GUEST'],about);await g.controller.close();
  }
});

test('a text that Windows refuses because of a fresh copy on the guest does not destroy that copy later (R2, R5, R8, R15)',async()=>{
  // The person copies B here and later something there from the menu of a slow program, and presses Ctrl+V around the end of that copy. A program there, for example the clipboard history, opens the clipboard because of the copy, so
  // Windows refuses B. The copy is still there then. An earlier version offered B again 0.1 seconds later and destroyed it. Nobody can keep back a text that the guest takes while the copy is made.
  let refused=0,crossed=0;
  for(const answer of [5,60,150,400])for(const open of [[1,15],[1,40],[1,80],[1,120],[5,120]])for(let gap=300-answer-15;gap<=430;gap+=answer>60?9:3){
    const about=`the guest answers after ${answer} ms, open from ${open[0]} to ${open[1]} ms after each change, Ctrl+V ${gap} ms after the click on Copy`,f=await desk({link:10,answer,copyDelay:300,open,pasteDelay:5});await f.run(4000);await f.again('B',5000);f.messages.length=0;
    f.clickThere('GUEST');if(gap>=0)await f.run(gap);send(f);await f.run(6000);const {copiedAt,offers,clip}=f.guest,took=offers.filter(({text,taken})=>text==='B' && taken),first=f.pasted.length;
    refused+=f.guest.reports.some(({event})=>event==='refused');
    if(clip==='B'){crossed++;assert.ok(took.some(({at})=>at<=copiedAt && copiedAt<=at+answer),`${about}: the copy is gone`);assert.match(f.noticeText(),/copied on the remote desktop at the same moment/,about);assert.equal(first,0,about);}
    else{if(first)assert.deepEqual(f.pasted,['GUEST'],about);send(f);await f.run(4000);assert.deepEqual(f.pasted.slice(first),['GUEST'],about);}
    f.released();await f.controller.close();
  }
  assert.ok(refused>50,String(refused));assert.ok(crossed>10,String(crossed));
});

test('a program on the guest that opens the clipboard after each new text does not cost the paste (R1, R6)',async()=>{
  // Windows refuses the second offer of each text then. An earlier version wanted two answers in a row and dropped the first Ctrl+V of each new text.
  for(const open of [[5,60],[5,110],[90,110],[95,140],[5,150],[5,190]])for(const reader of [null,5])for(const refuseAfter of [null,1200]){
    // refuseAfter: Windows also refuses the first offer after a pause, as Windows Server 2025 does.
    const f=await desk({link:10,open,reader,refuseAfter}),about=`open from ${open[0]} to ${open[1]} ms after each change, ${reader?'':'no '}program that reads every text, ${refuseAfter?'':'not '}refused at first`;await f.run(3000);
    for(let number=0;number<5;number++){await f.again('T'+number,1200);send(f);await f.run(6000);}
    assert.deepEqual(f.pasted,['T0','T1','T2','T3','T4'],about);assert.equal(sent(f,about),5,about);assert.equal(f.messages.length,0,about);await f.controller.close();
  }
});

test('after a Ctrl+V that nothing took, the next new text is dropped once, no matter how much later (R12)',async()=>{
  // Nothing asks for the text if a button has the focus. A program that hangs looks the same, and it can still insert the new text for the old paste.
  for(const wait of [5000,60000,600000]){
    const f=await desk({link:10});await f.run(3000);f.setPasteDelay(1e7);await f.again('OLD',1000);f.paste();await f.run(wait);
    f.paste();await f.run(1000);assert.equal(f.messages.length,0,'the same text again is not dropped');
    await f.again('NEW',1000);f.paste();await f.run(3000);assert.equal(f.messages.length,1,`after ${wait} ms`);assert.match(f.messages[0].text,/has not taken the text of your last paste yet/);assert.equal(f.guest.clip,'OLD');
    f.paste();await f.run(3000);assert.equal(f.messages.length,1);assert.equal(f.guest.clip,'NEW');await f.controller.close();
  }
});

test('the second report of a slow copy on the guest counts like the first one, so it does not replace a newer text of this computer (R9, R15)',async()=>{
  // Windows changes the clipboard twice for many copies, and both changes are reported. The first report is the answer to the key. In an earlier version, the second one looked like a copy that the last click there had made.
  for(const twice of [10,40,300])for(const copyDelay of [2200,4000,6000])for(const clicks of [1,2]){
    const f=await desk({link:10,copyDelay,twice}),about=`reported again after ${twice} ms, copied after ${copyDelay} ms, ${clicks} clicks`;await f.run(4000);
    f.copyThere('GUEST');await f.run(300);await f.again('B',400);for(let click=0;click<clicks;click++){await f.clickAt(50,60);await f.run(400);}await f.run(9000);
    assert.equal(f.local.text,'B',about);await f.controller.close();
  }
});

test('a text of the guest that waits in the window is not used any more if something else is copied there meanwhile (R9)',async()=>{
  // The text of the first copy arrives right after a return and waits for what the browser says about that absence. Then a picture is copied there. In an earlier version, the waiting text looked like the text of that newer copy.
  for(const picture of [280,350,420]){
    const f=await desk({link:10,textDelay:1500}),about=`a picture is copied ${picture} ms after the return`;await f.run(4000);
    f.copyThere('FIRST');await f.run(300);f.leave();await f.run(200);f.copy('B');await f.run(300);f.enter();await f.run(300);f.leave();await f.run(200);f.enter();await f.run(picture);f.copyThere('PICTURE',false);await f.run(9000);
    assert.equal(f.local.text,'B',about);await f.controller.close();
  }
});
