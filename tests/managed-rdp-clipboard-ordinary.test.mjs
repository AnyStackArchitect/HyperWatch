// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {desk,pasteMark} from './fixtures/managed-rdp-desk.mjs';
import {workload,play,total} from './fixtures/managed-rdp-workload.mjs';

// R1 to R17 in the titles are the rules in docs/CLIPBOARD-RULES.md.
// Ordinary use, with work whose actions and times are fixed in advance, so that the window cannot influence it. What the window does for rare cases must not be felt here.
const work=async(options,seeds=30)=>{const all=[],problems=[];for(let seed=1;seed<=seeds;seed++){const result=await play(desk,workload(seed,options));all.push(result);problems.push(...result.problems.map(problem=>`${seed}: ${problem.join(' ')}`));}return {...total(all),problems,all};};
const surroundings={
  usual:{},'a program that reads every text at once':{reader:5},'after 0.3 s':{reader:300},'two such programs':{readers:[{after:5},{after:300}]},'one that looks every second':{every:1000},'four times a second':{every:250},
  'a slow connection':{link:150},'a browser that does not report copies':{changeEvent:false},'a browser without a paste event':{pasteEvent:false,read:()=>40},'a new Windows session':{firstPaste:true},'programs that read two formats':{formats:2},'a guest that answers late':{answer:350}
};
const perfect=(made,about)=>{for(const what of ['wrong','empty','missing','blocked','duplicate','enter','overwritten'])assert.equal(made[what],0,[`${what}, ${about}`,...made.problems.slice(0,5)].join('\n'));assert.equal(made.correct,made.pastes);assert.ok(made.pastes>500);};

test('at a normal pace, every paste gives what was copied last, without a message or a wait (R1, R2, R3, R9, R12)',async()=>{
  for(const [about,options] of Object.entries(surroundings)){
    const made=await work(options);perfect(made,about);assert.equal(made.messages,0,about);
    // A new text needs the way to the guest twice. A few pastes come so soon after the last one that they also have to wait for its end.
    const usual=300+2*(options.link??30)+2*(options.answer??15);assert.ok(made.p95<=usual,`95 of 100 pastes took up to ${made.p95} ms, ${about}`);assert.ok(made.max<=3300,`${made.max} ms, ${about}`);
  }
});

test('at a quick pace, nothing gets lost or mixed up, and only quick changes of the text wait (R1, R2, R3, R9, R12)',async()=>{
  for(const [about,options] of Object.entries(surroundings)){
    const made=await work({pace:'quick',...options});perfect(made,about);
    // The copies on the guest that did not come here although nothing was pasted from them. A copy waits with the paste before it, so the person can have left the window before its text is there.
    assert.ok(made.messages<=(options.answer?3:2),`${made.messages} messages, ${about}`);// Whatever follows a paste that had to wait keeps its distance to it (R11). So one wait is passed on until there is a pause.
    // Each new text needs two answers, one after the other. A real Windows Server 2025 answers after about 0.05 seconds, and after 0.2 seconds at most with all its processors busy, so these 0.35 seconds are an extreme case.
    const [median,p95,max]=options.answer?[2700,8300,14200]:options.link?[1100,5200,10000]:[800,4700,8200];assert.ok(made.median<=median,`${made.median} ms, ${about}`);assert.ok(made.p95<=p95,`${made.p95} ms, ${about}`);assert.ok(made.max<=max,`${made.max} ms, ${about}`);
  }
});

test('a new text goes to the guest at once if the last paste was more than three seconds before it (R12)',async()=>{
  // Each pause between the last paste and the new text is longer than the wait after a paste.
  for(const pause of [3000,4000,8000])for(const reader of [null,5,300])for(const pasteDelay of [60,900,2500]){
    const f=await desk({reader,pasteDelay}),about=`${pause} ms, a paste needs ${pasteDelay} ms, a reader after ${reader} ms`;await f.run(9000);
    for(let turn=0;turn<6;turn++){await f.again('T'+turn,200);const at=f.time;f.paste();await f.run(250);assert.ok(f.guest.offers.at(-2).at-at<=5,about);assert.ok(f.guest.pastes.at(-1).at-at<=150,about);await f.run(pause-250);}
    await f.run(5000);assert.deepEqual(f.pasted.slice(-6),['T0','T1','T2','T3','T4','T5'],about);assert.equal(f.messages.length,0,about);f.released();await f.controller.close();
  }
});

test('programs that need up to 1.5 seconds for a paste get the right text at a normal pace, and slower ones nearly always (R12)',async()=>{
  const medium=await work({program:'medium'});perfect(medium,'up to 1.5 s');assert.equal(medium.messages,0);
  const quick=await work({program:'medium',pace:'quick'});assert.ok(quick.correct>=quick.pastes*.99,quick.problems.join('\n'));
  // Several pastes one after the other in a program that needs up to 2.9 s for each. The guest is then busy with them for longer than any new text waits here. The page says so in "What the window cannot know".
  const slow=await work({program:'slow'});assert.ok(slow.correct>=slow.pastes*.96,slow.problems.join('\n'));assert.equal(slow.overwritten,0);
});

test('a text of this computer that is not pasted does not get into the way of a copy from a menu on the guest (R3)',async()=>{
  for(const before of [2000,8000,20000,28000])for(const between of [1500,8000,20000]){
    const about=`${before} ms after a click, and ${between} ms after the text was copied here`,f=await desk();await f.run(9000);
    await f.clickAt(300,90,{hold:60});await f.run(before);f.leave();await f.run(500);f.copy('B');await f.run(700);f.enter();await f.clickAt(60,60,{hold:60});await f.run(between);
    await f.clickAt(60,60,{button:'right',hold:60});await f.run(600);await f.clickAt(f.copyPlace('GUEST'),60,{hold:60});await f.run(1200);f.paste();await f.run(2500);
    assert.deepEqual(f.pasted,['GUEST'],about);assert.equal(f.messages.length,0,about);await f.controller.close();
  }
});

test('the button before a click on "Paste" brings the text of this computer there (R4, R8)',async()=>{
  for(const pasteDelay of [15,60,150])for(const pause of [1500,4000,9000])for(const read of [5,60]){
    const about=`the program needs ${pasteDelay} ms, the next text comes after ${pause} ms, the browser needs ${read} ms`,f=await desk({pasteDelay,read:()=>read});await f.run(3000);
    for(const text of ['B','C','D']){
      f.leave();await f.run(300);f.copy(text);await f.run(300);f.enter();f.sendText();await f.run(700);await f.clickAt(60,60,{hold:60});await f.run(400);await f.clickAt(60,60,{button:'right',hold:60});await f.run(500);await f.clickAt(pasteMark,60,{hold:60});await f.run(pause);
    }
    await f.run(3000);assert.deepEqual(f.pasted,['B','C','D'],about);assert.equal(f.messages.length,0,about);assert.equal(f.guest.doubles,0,about);await f.controller.close();
  }
});

test('a paste right after a command that copies on the guest does not overtake it, also if both had to wait (R2, R11)',async()=>{
  for(const copyDelay of [30,200,500])for(const pause of [650,1200])for(const transfer of [true,false]){
    const about=`the command needs ${copyDelay} ms, the paste comes ${pause} ms after it`,f=await desk({copyDelay});await f.run(6000);await f.again('B',300);f.paste();await f.run(300);await f.again('C',300);f.paste();await f.run(300);
    if(transfer)f.commandThere('GUEST');else f.copyThere('GUEST',false);await f.run(pause);f.paste();await f.run(9000);assert.deepEqual(f.pasted,['B','C','GUEST'],about);assert.equal(f.messages.length,0,about);f.released();await f.controller.close();
  }
});

test('pasting the same text twice in quick succession does not hold back the next one (R12)',async()=>{
  for(const again of [300,900,1500])for(const pause of [3000,6000]){
    const about=`the second paste after ${again} ms, the next text after ${pause} ms`,f=await desk();await f.run(9000);
    await f.again('B',300);f.paste();await f.run(again);await f.clickAt(80,60,{hold:60});await f.run(200);f.paste();await f.run(pause);
    f.leave();await f.run(300);f.copy('C');await f.run(900);f.enter();await f.clickAt(100,60,{hold:60});await f.run(500);const at=f.time;f.paste();
    await f.run(5000);assert.deepEqual(f.pasted,['B','B','C'],about);assert.ok(f.guest.pastes.at(-1).at-at<=150,about);assert.equal(f.messages.length,0,about);await f.controller.close();
  }
});
