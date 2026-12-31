// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,readdirSync} from 'node:fs';
import {play,sequences,randomSequence,surroundings,pairs,allSteps,written,spelled} from './fixtures/managed-rdp-sequences.mjs';

// Every short sequence of what a person and the programs on the guest do with the clipboard, against the rules in docs/CLIPBOARD-RULES.md.
// tests/managed-rdp-sequences.mjs does the same with longer ones.
// limit: no message on the connection shows what happened, as the page says in "What the window cannot know".
const check=async(list,options,name)=>{const {wrong,limit,events}=await play(list,options);if(!limit)assert.equal(wrong,null,`${name}, ${written(list)}: ${wrong}\n${events().join('\n')}`);return limit?1:0;};

// At the end of each sequence, someone pastes once more: after four seconds, when a paste before can still be open, or after 45, when nothing is open any more.
test('every sequence of two steps gives each paste its text, or nothing and a message, in all surroundings',async()=>{
  let count=0;for(const [name,options] of Object.entries(surroundings))for(const list of sequences(2,[50]))await check(list,{...options,wait:++count%2?4000:45000},name);
});

// All sequences in all pairs take too long here. Each pair gets a few of them, and all pairs together get each one more than once.
test('sequences of two steps give each paste its text, or nothing and a message, in two kinds of surroundings at the same time',async()=>{
  const names=Object.entries(pairs),parts=48;assert.ok(names.length>parts*2);
  for(const [index,[name,options]] of names.entries())for(const list of sequences(2,[50],allSteps,[index%parts,parts]))await check(list,{...options,wait:index%2?4000:45000},name);
});

test('every sequence of three steps in quick succession gives each paste its text, or nothing and a message',async()=>{
  let count=0;for(const list of sequences(3,[50]))await check(list,{wait:++count%2?4000:45000},'usual');
});

test('every order of the reports gives each paste its text, or nothing and a message',async()=>{
  const orders=list=>list.length<2?[list]:list.flatMap((value,index)=>orders([...list.slice(0,index),...list.slice(index+1)]).map(rest=>[value,...rest]));
  for(const order of orders(['taken','fetched','copied','refused'])){
    const delays=Object.fromEntries(order.map((event,index)=>[event,index*40]));
    for(const list of sequences(3,[50],'LGPER'))await check(list,{delays,wait:4000},order.join(', '));
  }
});

test('longer sequences in mixed surroundings give each paste its text, or nothing and a message',async()=>{
  let limits=0;for(let number=1;number<=1500;number++){
    const {list,options,name}=randomSequence(number),{wrong,limit,events}=await play(list,options);if(limit){limits++;continue;}
    assert.equal(wrong,null,`${number}, ${name}, ${written(list)}: ${wrong}\n${events().join('\n')}`);
  }
  // What no message on the connection shows, as the page says in "What the window cannot know". More of these would mean that something else counts as one.
  assert.ok(limits<=16,String(limits));
});

test('sequences that failed before stay right',async()=>{
  // With the window and the gateway of an earlier version, each of these inserted another text or lost a paste without a message.
  for(const [options,lists] of [
    [{},'L50G50L50 R50L50P50 E50L700P50'],[{pasteEvent:false,read:1500},'P50g50L50 G50g700L50 L50G700g50 T50L50P50 B50L700P50 L50T700P50 G700E700E50 g700L700R50 P50G50B50'],
    [{reader:5},'B50G50g50 L50P50P50 G50L700P50 L700P700P50 L700P50R50 L50G700B50 L700P700H50'],[{link:200},'G50L50L50 T50G50L50 T700g50L50 E700P50L50 G50T50L50 R50L700P50 G50L700R50 g50L700T50'],
    [{reader:5,pasteDelay:2510},'E50L50L50 R700G50L50 E700P50L50 H50E50L50 H700R50L50 E50L700L50 R50g700L50 g50E700L50 P50R700L50 R700B700L50'],
    // These failed while this window was written, some of them only because a message was missing or not true.
    [{},'N50P50 N50R50 N700B50 E50N50E50 E50N50R50 L50R50H50'],[{pasteEvent:false,read:1500},'N50C50 N50P50 L50N50'],[{changeEvent:false},'G50N50 g700N50'],[{link:200},'G50C50 g50C50'],
    [{reader:5},'L50N50 X50N50 C50N50R50'],[{reader:700},'H50G50P50 H50g50P50'],[{deaf:0,reader:5},'H50L50P50'],[{answer:350},'E50E50g50'],[{pasteEvent:false,read:300},'G50B50N50 N50R50E50'],[{pasteEvent:false,read:900},'N50G50B50'],
    // A program there that takes long to copy, a browser that does not hand over the text, and a guest that does not take it.
    [{copyDelay:1000},'G50g50L50 G50G50B50 E50L50K50 N50G50B50'],[{copyDelay:4000},'m50L50R50 m50X50R300R50 m50L50T50 m50L50H50 m50L3650T50 K50L3650R50 G50g50L50 G50L50E50 G50B50H50 K50K50N50 K50L50E50 K50L50R50 K50L50T50 K50X50R50 K50B50N50 N50G50F50'],
    [{copyDelay:1300},'m50L50R50 K50L50R50 K50L50T50 K50L950R50'],[{copyDelay:5000},'G50L50E50 K50X50E50 m50B50T50'],[{copyDelay:4000,sharing:false,policy:false},'m50L50 K50X50'],
    // Something was copied on the guest while the browser was still reading, and a message said that the browser did not hand over the text, although nothing was missing.
    [{pasteEvent:false,read:100,twice:20,link:20},'m60E3000 m60C3000 G60E3000'],[{pollers:[{every:3000,offset:700}],pasteDelay:2000},'m700R300R700 m700K700'],
    // Something that was copied on the guest is pasted there twice, before this window knows of the copy. The text of this computer must not replace it later.
    [{link:200},'g50E50E50'],[{delays:{copied:150}},'g50E50E50'],[{copyDelay:1000},'g700E50E50'],[{copyDelay:4000},'g700E700E50'],
    // A program that reads by itself is known, and nothing shows the end of a paste that takes longer than three seconds. The text must not be kept back from it.
    [{pasteDelay:3500,wait:45000},'R300R700R50E50'],[{pasteDelay:3500,wait:45000},'R300R50R700E50'],
    // The same text pasted several times in a slow program, and another one copied right behind it.
    [{pasteDelay:2450},'E900E50R300R50R50L50'],[{pasteDelay:1700},'E900R900E50L50R50'],[{pasteDelay:3500,wait:4000},'H1600R300R2500F1600E300O4000R1000'],
    // The session is held back while the browser still reads, and then a slow copy on the guest comes. That one is newer.
    [{pasteEvent:false,read:1500,copyDelay:891,reader:700},'L700g700H2500E300E300 L700G700H700E50'],
    // Two clicks that keep their distance while a guest or a browser does not answer. What comes after them still waits for its text, and nothing gets stuck.
    [{hangs:true,pasteDelay:1000},'X2500R300R450E2500G450'],[{pasteEvent:false,read:Infinity,before:500,link:200},'X300R300R700R300R1000R1600G2500m1000'],[{pasteEvent:false,read:Infinity,reader:700,pasteDelay:2013},'X1000O450R300R450G2500O1600'],[{hangs:true,before:500},'C450H1600K1000C300L1000'],
    // The window announces its last text once more, and at the same moment something is copied on the guest. The person has to know if that copy is gone.
    [{reader:5},'L5P5N5 X5P5N5 L5P200N5 X5P200N5 L5P1500N5 X5P1500N5 R1500K5P5 R1500K200P5 F1500K5R5 T1500K5R5 R1500K5R5'],
    // A picture that is copied here right after a copy on the guest, a paste just before the message has been there for 0.7 seconds, and the button while the browser is slow.
    [{pasteEvent:false,read:900},'G5N200F5 G5N200B5 N5G5B5 N5K5B5'],[{},'R700N50E700E50 R50N700E700E50 N50E50B700E50'],
    // Two pastes with the mouse, one after the other in a slow program, and then a new text. A guest that refuses the first announcements of a text, and one that answers no more.
    [{pasteDelay:1000},'R300R400L50E50 R200R400L50E50 R200E400L50E50'],[{pasteDelay:2450},'R300R50L50E50 R1500R400L50E50 R300R50L50R50 R300R700L50R50 R300R50X50R50'],[{pasteDelay:2450,wait:4000},'R300R50L50G50 R300R50X50G50 R300R50L50g50'],[{pasteDelay:2900},'R300R50L50R300R50'],[{pasteDelay:2450},'R300R50L50R50L50R50 R300R50L50R300R50L50R50 R300R900L50R50L50E50'],[{reader:700},'X50R50 L50R300R50'],[{pasteDelay:1000,reader:5},'R300R700L50E50 R200R400L50E50 R200R2000L50E50'],
    // A copy here right after the return, or two of them, while the browser does not hand over the text. A message about the button must not speak of a paste.
    [{pasteEvent:false,read:Infinity},'L1000g1600E1000F450O4000'],[{pasteEvent:false,read:1500,twice:20,wait:4000},'X1600E4000E300G700O700E700L2500'],[{firstPaste:true,copyDelay:4727},'B2500F4000G700E1000B450F300'],[{busy:900,copyDelay:4601},'B700P450K300R1000E300m2500B300'],
    [{refuse:2,changeEvent:false},'L50E50 L700R50'],[{refuse:1},'P50L50P50 P50X50P50'],[{reader:5,hangs:true},'C250L400E50'],
    // A slow browser together with a guest that takes no text, one that hands over nothing and does not say so, and the button while a slow program still pastes.
    [{pasteEvent:false,read:1500,ready:false},'L50L50 G50L50'],[{pasteEvent:false,read:1500,hangs:true},'X50L50 K50L50'],[{pasteEvent:false,read:Infinity,changeEvent:false},'L50P50 X50P50'],[{pollers:[{every:3000,offset:700}],pasteDelay:2000},'m50B50R300R50'],
    // Two copies in a slow program one after the other, a paste that gets into a slow copy, and Ctrl+C and Ctrl+V in a slow program.
    [{copyDelay:2800},'m50m50O50R300R50'],[{copyDelay:4350},'K300G4000C50R300R50'],[{copyDelay:1400},'m50K50m50B50R300R50'],[{reader:5,copyDelay:2210},'g50B50E50'],[{reader:60,copyDelay:4286,wait:4000},'m50C50'],[{copyDelay:4000},'g50L50E50E50 m50B50R300R50L50 G50O50m50X50H50'],
    [{copyDelay:2313,pasteDelay:1187},'R300R50g50E50'],[{pasteEvent:false,read:1500,copyDelay:1000},'R300R50B2500K50O50'],[{copyDelay:2279},'N50g1600B1000m50F50'],[{changeEvent:false,copyDelay:2031},'R50G50X50H50'],
    // The same text twice, of which only the second one has a paste that waits, and a picture behind a text that cannot go out yet.
    [{reader:60,pasteDelay:2510,wait:4000},'E50O1000R300R50B50'],[{pasteDelay:1000,busy:900,wait:4000},'C50O50H50E50N50'],
    // Ctrl+V again right after the message, while the guest confirms an older text.
    [{},'L50N50E50E50 C50N50E50E50 X50N50E50E50 O50N50E700E50'],
    // Something is copied here after "Send copied text", while a slow program still copies for a click from before that.
    [{pasteDelay:2545},'R300R300P300K300B300E300L300'],
    // The guest reports a copy only after it has confirmed the repeated announcement.
    [{delays:{copied:150}},'R300R300E300R300R1000g300'],
    // What a pause drops, a click right after a copy that is gone, and a guest that answers no more.
    [{},'R300R50O50G50E50H50 m50B50R50G50H50 T50O50R300R50O1000P50 R300R50X50m50L50 m50R50O50m50B50 K4000C50N50m50 N50R300R50F450E50 T50L50K50O50'],[{reader:60,answer:350},'O1000K50R50'],[{hangs:true},'L50R50G50E50 X4000X50R50'],
    // The text of a copy there comes only after something without a text was copied there, and after a newer text here.
    [{textDelay:1500,twice:40},'P700O700g50 P700X700g50 P700L700g50 P700N700g50'],
    // The guest gets to a copy just before a paste, and the report about it is still on its way when the gateway holds the text back.
    [{delays:{copied:150},copyDelay:4250,pasteDelay:2000,wait:4000},'T1000R700O1000O1600O300m300'],[{delays:{copied:150},copyDelay:300,wait:4000},'L4000m350E50 L4000m330E50E50'],
    // Something is copied here right after a key that copies on the guest, without leaving the window, while the browser is slow.
    [{pasteEvent:false,read:300},'L200G100O50 L200G300O50'],[{pasteEvent:false,read:900},'L200G100O50 L200K700O50'],
    // A guest that reports the same copy a second time after something else was copied here.
    [{twice:200},'G50N50g50 K50N50g50 G50N50R50'],
    [{pasteEvent:false,read:'refused',changeEvent:false},'G50L50R50 B50G50L50'],[{ready:false},'L50E700B50'],[{hangs:true},'L50H50R50']
  ])for(const list of lists.split(' '))await check(spelled(list),options,JSON.stringify(options));
});

// A check that never complains would prove nothing.
test('each excuse for a wrong paste belongs to a limit on the page, and goes away with its cause',async()=>{
  const why=async(text,options)=>{const {wrong,limit,wrongs}=await play(spelled(text),{wait:4000,...options});return wrong===null?null:limit?wrongs.map(({causes,enter})=>causes.join()+(enter?', Enter':'')).join('; '):wrong;};
  // The paste had to wait. Then the person copies in another program there. That copy stays as far behind the paste as it was pressed, so a program that needs up to 3 seconds gets the right text. One that needs longer may not.
  const waits={apart:true,answer:350};for(const pasteDelay of [300,1835,1990])assert.equal(await why('B450E2000g1000',{...waits,pasteDelay}),null,String(pasteDelay));
  assert.equal(await why('L4000E3300g1000',{apart:true,pasteDelay:3250}),'slow, Enter');assert.equal(await why('L4000E3300g1000',{apart:true,pasteDelay:2990}),null);
  // If the program is so slow that the copy comes before the end of the paste anyway, a single computer does the same.
  assert.equal(await why('B450E1600g1000',{...waits,pasteDelay:1835}),'overtaken, Enter');
  // Another program there is slow to copy, and the person pastes before that. A single computer does the same.
  for(const list of ['G1000E4000','m1600E4000','L2500G1600E4000'])assert.equal(await why(list,{apart:true,copyDelay:2308}),'unfinished, Enter',list);
  for(const list of ['G1000E4000','m1600E4000','L2500G1600E4000'])assert.equal(await why(list,{apart:true,copyDelay:900}),null,list);
  // What a program there has copied by itself after the absence counts as the last copy, or the text of this computer does. Both are right without the unfinished copy, so both are possible with it.
  assert.equal(await why('L2500P4000E1600',{apart:true,copyDelay:2862}),null);assert.equal(await why('L2500P4000m300E1600',{apart:true,copyDelay:2862}),'unfinished, Enter');
  // A text of this computer and a copy on the guest can cross right before the guest, where nobody can see it any more. That is only for as long as the guest needs to answer.
  const crossing=await play(spelled('T4000L2500m300E2500E1600'),{wait:4000,copyDelay:302});assert.equal(crossing.limit,true);assert.equal(crossing.kind,'replaced');assert.ok(crossing.wrongs.every(({causes})=>causes.includes('crossing')));
  // Here both happen in the same ms, first the text and then the copy.
  const tie=await play(spelled('L700K50E50'),{apart:true,pasteDelay:1000});assert.equal(tie.limit,true,tie.wrong);assert.equal(tie.kind,'replaced');
  for(const link of [5,60])for(const copyDelay of [200,250,300,310,350,400,500])assert.equal(await why('T4000L2500m300E2500E1600R700',{link,copyDelay}),null,`${link}, ${copyDelay}`);
  // The button brings the text there, but a copy that was dropped right before the button stays lost. The message about it was gone after 0.1 s in an earlier version.
  for(const [list,options] of [['L700m300E700G50B300L700',{copyDelay:302,link:5,apart:true}]])assert.equal(await why(list,{wait:4000,...options}),null,list);
  // A guest that takes no text does not report its copies. What is copied here once more is still never an older text.
  for(const options of [{ready:false},{hangs:true}])for(const list of ['G50C50E50','G1600C1600E50'])assert.equal(await why(list,options),null,list);
  assert.equal(await why('G50C50E50',{}),null);
  // If the button fails there, and Ctrl+V was pressed before its message came, the paste gets what the guest has. If the guest answers, or after the message, nothing is wrong.
  for(const gap of [300,1600,2800])assert.equal(await why(`P2500B${gap}E1000`,{hangs:true}),'unsent, Enter');
  assert.equal(await why('P2500B3500E1000',{hangs:true}),null);assert.equal(await why('P2500B1600E1000',{ready:false}),null);assert.equal(await why('P2500B1600E1000',{}),null);
  // If the text of this computer is the newer one, none of that is an excuse for something older.
  assert.equal(await why('m1000L1600E4000',{apart:true,copyDelay:900}),null);
});
test('the check of the sequences notices a wrong text, a lost paste, a lost Enter, a late paste, a key that stays down, a lost copy and a message that is not true',async()=>{
  const list=spelled('L50E700G50E50'),result=async meddle=>(await play(list,{},meddle)).wrong;
  assert.equal(await result(),null);
  assert.equal(await result(f=>{f.guest.pastes[0].text='A';}),'text: E expected L1, but got A');
  assert.equal(await result(f=>{f.guest.pastes[1].text='L1';}),'text: E expected G2, but got L1');
  assert.match(await result(f=>{f.guest.pastes[0].text='';}),/but got nothing$/);
  assert.match(await result(f=>{f.guest.pastes.push({...f.guest.pastes[0]});}),/a paste came twice$/);
  assert.match(await result(f=>{f.guest.pastes.shift();}),/^lost: the paste E of L1 is gone without a message$/);
  assert.match(await result(f=>{f.guest.pastes[0].at+=11000;}),/^late: /);
  assert.match(await result(f=>{f.guest.log.splice(f.guest.log.indexOf('+v'),1);}),/an Enter went out without its paste/);
  assert.match(await result(f=>{f.guest.log.splice(f.guest.log.indexOf('+key65293'),1);}),/a paste went out without its Enter|before its key-down/);
  assert.match(await result(f=>{f.guest.down.add('ctrl');}),/^stuck: a key stayed down/);
  assert.match(await result(f=>{f.guest.offers.push({at:f.time,text:'X'});}),/^sent: X went to the guest, and nobody pasted or sent it$/);
  assert.match(await result(f=>{f.messages.push({at:f.guest.pastes[0].at,text:'It took too long, so nothing was pasted.'});}),/^message: nothing happened that /);
  // A text of the guest replaced one that was copied here after it.
  assert.match((await play(spelled('G300L1000'),{},f=>{const {at}=f.local.history.find(({text})=>text==='L2');f.local.history=f.local.history.filter(entry=>entry.at<=at);f.local.history.push({at:at+500,text:'G1'});})).wrong,/^overwritten: /);
  // An older text of this computer took the place of a copy on the guest. Pasting it is wrong then, also after a message.
  const taken=await play(spelled('T4000L2500m300E2500E1600'),{copyDelay:350},f=>{f.guest.offers.push({at:f.guest.copiedAt+20,text:'L1',taken:true});f.guest.pastes[0].text='L1';});
  assert.match(taken.wrong,/^replaced: L1 of this computer took the place of G2/);assert.equal(taken.limit,false);assert.deepEqual(taken.wrongs.map(({kind,step,causes})=>[kind,step,causes]),[['replaced','E',[]],['text','E',[]]]);
  // A text that crossed a copy there is an excuse only until something else gets to the guest. In an earlier version, the check also excused every later paste of it.
  const crossed=async(list,meddle)=>{const {limit,wrongs}=await play(spelled(list),{wait:4000,copyDelay:302},meddle);return [limit,...wrongs.filter(({kind})=>kind==='text').map(({causes})=>causes.join())];};
  assert.deepEqual(await crossed('T4000L2500m300E2500E1600G4000E1600'),[true,'crossing']);assert.deepEqual(await crossed('T4000L2500m300E2500E1600G4000E1600',f=>{f.guest.pastes[2].text='L1';}),[false,'crossing','']);
  // The same after a copy of a program there, and for a paste with the mouse after a new text of this computer. In an earlier version, these two were still excused.
  for(const [list,last] of [['P6000E6000',1],['L6000E6000R6000',2]])assert.deepEqual(await crossed(`T4000L2500m300E2500${list}`,f=>{f.guest.pastes[last].text='L1';}),[false,''],list);
  // Without reports of the browser, copying the same text again is the same for the window as a look at another one. So the check cannot ask for more.
  const guestSees=async list=>(await play(spelled(list),{changeEvent:false})).events().filter(line=>!/person: [CF]|on this computer/.test(line));
  for(const list of ['L700G700?700E700','P1600?1000E1000m450E1000','G700?700G700?700E700'])assert.deepEqual(await guestSees(list.replaceAll('?','C')),await guestSees(list.replaceAll('?','F')),list);
  // A dropped paste needs a message that says so and stays for long enough to be read.
  const slow=async meddle=>(await play(spelled('L50E50'),{pasteEvent:false,read:1500},meddle)).wrong;assert.equal(await slow(),null);
  assert.match(await slow(f=>{f.messages.length=0;}),/^lost: /);assert.match(await slow(f=>{for(const message of f.messages)message.text='Hello';}),/^lost: /);assert.match(await slow(f=>{f.messages[0].until=f.messages[0].at+650;}),/^message: .+ was there for only 650 ms$/);
});

test('each rule on the page has a test, and each rule that a test names is on the page',()=>{
  const page=readFileSync(new URL('../docs/CLIPBOARD-RULES.md',import.meta.url),'utf8'),rules=[...page.matchAll(/^\| (R\d+) \|/gm)].map(([,rule])=>rule);
  assert.deepEqual(rules,rules.map((rule,index)=>`R${index+1}`));assert.ok(rules.length>=17);
  const titles=readdirSync(new URL('.',import.meta.url)).filter(name=>/^managed-rdp-clipboard.*\.test\.mjs$/.test(name)).flatMap(name=>[...readFileSync(new URL(name,import.meta.url),'utf8').matchAll(/^test\('(.+)',(?:async)?\(/gm)].map(([,title])=>title));
  const named=new Set(titles.flatMap(title=>[...title.matchAll(/\bR\d+\b/g)].map(([rule])=>rule)));
  assert.deepEqual(rules.filter(rule=>!named.has(rule)),[],'rules without a test');assert.deepEqual([...named].filter(rule=>!rules.includes(rule)),[],'rules that are not on the page');
  // What the page says about the sequences.
  assert.ok(page.includes(`${allSteps.length} steps`));assert.ok(page.includes(`${Object.keys(surroundings).length} kinds of surroundings`));
});
