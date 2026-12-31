// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {desk,limit,pasteMark} from './managed-rdp-desk.mjs';

// Plays short sequences of what a person and the programs on the guest do with the clipboard, and says whether each paste got its text.
// The rules that it checks are in docs/CLIPBOARD-RULES.md. It knows nothing about how the window works.
//
// The steps, each with the pause after it in ms, for example L50E700G50:
//   L  copies a text on this computer, with a look at another window, and returns to the desktop
//   O  copies a text on this computer while the window keeps the focus, for example with a program that does so by itself
//   C  the same as L, but copies what is on the clipboard of this computer once more
//   N  the same as L with a picture                                 X  the same as L with a text that is too long
//   F  looks at another window and returns, without copying anything
//   G  marks a text on the guest and presses Ctrl+C there          g  the same with a picture
//   m  the same as G, but with the mouse, as from a menu
//   K  a command on the guest copies a text, for example with "| clip" and Enter
//   P  a program on the guest copies something by itself. The person does not know of it
//   E  Ctrl+V, and Enter right after it                             R  pastes on the guest with the mouse, as from a menu
//   B  the button "Send copied text"                                T  types a letter
//   H  the session is held back for a while, because HyperWatch cannot confirm the access
export const allSteps='LOCNXFGgmKPERBTH';
const enter=0xff0d,letter=0x61;
// A message has to stay for so long that a person can read it. A paste goes out so long after it was pressed, or after the paste before it, at the latest.
const readable=690,latest=10000;

// What can be different around the person, as options for play(): the ones of the model in managed-rdp-desk.mjs, and read, which is how many ms the browser needs if the window asks for
// the text, or 'refused' if it does not allow that. ready: false and hangs: true are for a guest that takes no texts any more after the first one.
// play() also takes wait, the ms between the last step and the paste at the end.
const noEvent={pasteEvent:false};
export const surroundings={
  usual:{},
  'program that pastes at once':{pasteDelay:5},'slow program, 0.3 s':{pasteDelay:300},'slow program, 1 s':{pasteDelay:1000},'slow program, 2.45 s':{pasteDelay:2450},'slow program, 2.9 s':{pasteDelay:2900},'slow program, 3.5 s':{pasteDelay:3500},
  'program that reads every text at once':{reader:5},'the same, after 60 ms':{reader:60},'the same, after 700 ms':{reader:700},'the same at once, and a slow program':{reader:5,pasteDelay:2510},'two such programs':{readers:[{after:5},{after:300}]},
  'program that looks at the clipboard every second':{pollers:[{every:1000,offset:130}]},'the same every 3 s, and a slow program':{pollers:[{every:3000,offset:700}],pasteDelay:2000},
  'browser without a paste event':noEvent,'the same, and slow, 0.3 s':{...noEvent,read:300},'the same, 0.9 s':{...noEvent,read:900},'the same, 1.5 s':{...noEvent,read:1500},'the same, and never answers':{...noEvent,read:Infinity},'the same, and does not allow to read':{...noEvent,read:'refused'},
  'browser that does not report copies':{changeEvent:false},'the same, and has no paste event':{...noEvent,changeEvent:false},'the same, and does not allow to read either':{...noEvent,read:'refused',changeEvent:false},'busy browser, 0.2 s':{late:200},'busy window, 0.9 s':{busy:900},
  'copies in another program than pastes':{apart:true},'the same, and pastes that take 1 s':{apart:true,pasteDelay:1000},'text of a copy that comes 1.5 s after its report':{textDelay:1500},'the same, and each copy reported twice':{textDelay:1500,twice:40},'the same, 4 s':{textDelay:4000,twice:40},
  'program that needs 1 s to copy':{copyDelay:1000},'the same, but 4 s':{copyDelay:4000},'guest that takes no text':{ready:false},'guest that does not answer':{hangs:true},'policy that does not allow to paste':{sharing:false,policy:false},
  'slow connection, 0.2 s':{link:200},'guest that answers late, 0.35 s':{answer:350},'guest that refuses each new text once':{refuse:1},'Windows whose clipboard service runs, and which refuses the first offer after a pause':{refuseAfter:1200},'the same, and a new Windows session':{refuseAfter:1200,firstPaste:true},'guest that refuses each new text twice, and a browser that does not report copies':{refuse:2,changeEvent:false},'guest that reports each copy twice, 20 ms apart':{twice:20},'the same, 200 ms apart':{twice:200},
  'new Windows session':{firstPaste:true},'first paste right after the start':{before:500},'late confirmations':{delays:{taken:150,fetched:40}},'late reports of copies':{delays:{copied:150}},
  'Windows version that ignores no text':{deaf:0},'the same, and a program that reads every text at once':{deaf:0,reader:5},'the same after 60 ms, and a slow program':{deaf:0,reader:60,pasteDelay:2510},
  'programs that read each text in two formats':{formats:2},'the same, and one that reads every text at once':{formats:2,reader:5},
  'program that opens the clipboard after each change, for 40 ms':{open:[1,40]},'the same, for 0.12 s':{open:[5,120]}
};

// Every two of these at the same time, if they do not contradict each other.
export const pairs=Object.fromEntries(Object.entries(surroundings).flatMap(([one,first],index,all)=>all.slice(index+1)
  .filter(([,second])=>Object.keys(first).length && Object.keys(second).every(key=>!(key in first))).map(([other,second])=>[`${one} + ${other}`,{...first,...second}])));

// Every sequence of so many steps with every combination of the pauses. The pause after the last step does not matter, because a long one follows. part: every nth one only, for example [0,4].
export function* sequences(length,gaps,steps=allSteps,[mine,parts]=[0,1]){
  const total=(steps.length*gaps.length)**length;
  for(let number=mine;number<total;number+=parts){
    let rest=number;const list=[];for(let index=0;index<length;index++){list.push([steps[rest%steps.length],gaps[Math.floor(rest/steps.length)%gaps.length]]);rest=Math.floor(rest/(steps.length*gaps.length));}
    if(list.at(-1)[1]===gaps[0])yield list;
  }
}
// The same sequence for the same number: four to seven steps with other pauses, in up to three kinds of surroundings at the same time, some of them with a program that needs another time to
// copy or to paste. gaps: a person does not do two things within less than 0.3 seconds.
// kinds: the surroundings to choose from. The last ones that were added are not among them, so that each number keeps its sequence.
export function randomSequence(number,gaps=[300,450,700,1000,1600,2500,4000],kinds=Object.keys(surroundings).filter(name=>!surroundings[name].open)){
  let state=number*2654435761>>>0;const next=()=>{state^=state<<13;state>>>=0;state^=state>>>17;state^=state<<5;state>>>=0;return state/4294967296;},pick=list=>list[Math.floor(next()*list.length)];for(let time=0;time<5;time++)next();
  // If the window is so slow with its offers that each one comes after a pause, a Windows that refuses the first offer after a pause never takes a text. Then every paste is dropped with a message.
  const never=({busy=0,answer=0,refuseAfter=Infinity})=>busy+answer>=refuseAfter;
  const options={},names=[],add=(name,value)=>{if(!Object.keys(value).some(key=>key in options) && !never({...options,...value})){Object.assign(options,value);names.push(name);}};
  for(let count=pick([0,1,1,2,2,3]);count>0;count--){const name=pick(kinds);add(name,surroundings[name]);}
  for(const [key,least,most] of [['copyDelay',0,5000],['pasteDelay',60,2860]])if(next()<.2)add(key,{[key]:Math.round(least+next()*(most-least))});
  return {options:{...options,wait:pick([4000,45000])},name:names.join(' + ') || 'usual',list:Array.from({length:4+Math.floor(next()*4)},()=>[pick([...allSteps]),pick(gaps)])};
}
export const written=list=>list.map(([what,gap])=>what+gap).join(''),spelled=text=>[...text.matchAll(/([A-Za-z])(\d+)/g)].map(([,what,gap])=>[what,Number(gap)]);

// Returns the kind of the first thing that is wrong, or null, what it is, and the events. The kinds:
//   text     a paste inserted something else than what was copied last, and no message says so
//   lost     a paste or a copy is gone, and no message says so
//   enter    an Enter reached the guest without its paste, or the other way round
//   late     a paste came too late              overwritten  a text of the guest replaced one that was copied here later
//   replaced  an older text of this computer took the place of something that the person had copied on the guest later
//   sent     a text went to the guest although nobody pasted or sent it
//   message  a message is wrong or cannot be read in time         stuck  something stays pressed or open, or nothing can be pasted at the end
// limit is true if only the time that RDP says nothing about is to blame: a program took a text later than any paste can be waited for, or a slow copy on the guest that
// no key shows came after the person was back.
// wrongs has every paste with another text and every overwritten text, also those at a limit: why it counts as one, whether a message was there, and whether an Enter followed.
// meddle: gets the model before the check, for a test of the check itself.
export async function play(list,{read=2,wait=45000,ready=true,hangs=false,...options}={},meddle=()=>{}){
  const f=await desk({...options,read:(number,text)=>text==='A'?2:read==='refused'?new Error('refused'):read}),from=f.time,first=f.guest.clip;Object.assign(f.guest,{ready,hangs});f.messages.length=0;
  const blocked=options.sharing===false,reports=options.changeEvent!==false,link=(options.link??5)+(options.delays?.copied??0),short=text=>text.length>limit?'long'+text.slice(-3):text;
  // did: what the person copied, pasted, sent or pressed. copies: what was copied on the guest, when, and by whom.
  const did=[],copies=[],copyThere=f.guestCopies;let name=0,kind=null,what='',limits=false;const wrongs=[];const fail=(which,text,limit=false)=>{if(kind===null || limits && !limit){kind=which;what=text;limits=limit;}};
  f.guestCopies=(text,how={})=>{if(!how.again)copies.push({at:f.time,text,program:how.program===true,passed:new Set([...f.guest.offers,...f.guest.checks])});copyThere(text,how);};
  const presses=()=>did.filter(({pastes})=>pastes),act=(step,more={})=>{const entry={at:f.time,step,clip:f.guest.clip,...more};did.push(entry);return entry;},here=async(step,text)=>{act(step,{copy:'here',text});await f.again(text,0);},there=step=>{const text='G'+(++name);act(step,{copy:'there',text});return text;};let tag=0;
  const steps={
    L:()=>here('L','L'+(++name)),N:()=>here('N',''),X:()=>here('X','X'.repeat(limit)+(++name)),C:()=>here('C',f.local.text),
    // Someone who copies here without leaving the window cannot be noticed by a browser that does not report copies.
    O(){if(!reports)return steps.L();const text='L'+(++name);act('O',{copy:'here',text});f.copy(text);},
    F(){f.leave();f.enter();},
    G(){f.copyThere(there('G'));},g(){f.copyThere(there('g'),false);},m(){f.clickThere(there('m'));},K(){f.commandThere(there('K'));},
    P(){f.guestCopies('P'+(++name),{transfer:true,delay:options.link??5,program:true});},
    E(){act('E',{pastes:true,tag:++tag,here:f.local.text});f.press(0x100d000+tag);f.release(0x100d000+tag);f.paste();f.press(enter);f.release(enter);},
    R:()=>{act('R',{pastes:true,tag:++tag});return f.clickAt(pasteMark,tag);},
    B(){if(!f.paused() && !f.find('desktop-send-text').hidden){act('B',{here:f.local.text});f.sendText();}},
    T(){act('T');f.press(letter);f.release(letter);},
    async H(){act('H');f.server.paused=true;for(let time=0;time<4000 && !f.paused();time+=50)await f.run(50);await f.run(500);f.server.paused=false;for(let time=0;time<4000 && f.paused();time+=50)await f.run(50);}
  };
  for(const [step,gap] of list){await steps[step]();await f.run(gap);}
  await f.run(wait);const atEnd=f.time;
  // At the end, a paste has to work. If a message says to press Ctrl+V again, the person does so.
  let works=false;for(let time=0;time<3 && !works;time++){await steps.E();await f.run(6000);const last=did.at(-1).tag;works=f.guest.pastes.some(paste=>paste.tag===last);}
  await f.run(20000);meddle(f);const localAt=time=>f.local.history.filter(({at})=>at<=time).at(-1)?.text,localAtEnd=localAt(atEnd);

  const messages=f.messages.map(({at,text,until=Infinity})=>({at,text,until})),{pastes}=f.guest;
  // The messages that could be read after this time. A message to which something was added still counts.
  const gone=message=>messages.reduce((end,next)=>next.at===end && next.text.startsWith(message.text)?next.until:end,message.until),readAfter=at=>messages.filter(message=>message.at>=at-1 && gone(message)-message.at>=readable || message.at<at && gone(message)-at>=readable);
  const saysDropped=/nothing was pasted|was not pasted|not sent|were not sent/,tellsAbout=at=>readAfter(at).some(({at:said,text})=>said<=at+latest+4000 && saysDropped.test(text));
  if(!works && tellsAbout(did.at(-1).at)===false)fail('stuck','nothing can be pasted at the end');
  for(const message of messages)if(gone(message)-message.at<readable && !messages.some(next=>next.at===message.until && next.text.startsWith(message.text)))fail('message',`"${message.text.slice(0,60)}" was there for only ${Math.round(message.until-message.at)} ms`);

  // When the guest got to a copy of the person, if it did. passed: the texts of this computer that the gateway had let through until then.
  const copied=text=>copies.find(copy=>copy.text===text),arrival=text=>copied(text)?.at;
  // What was on the clipboard of the guest at this time.
  const took=ready && !hangs?[...f.guest.offers,...f.guest.checks].filter(({taken})=>taken).sort((one,other)=>one.at-other.at):[];
  const onGuest=at=>[{at:-1,text:first},...copies,...took].filter(value=>value.at<=at).sort((one,other)=>one.at-other.at).at(-1).text;
  // Texts of this computer that a Ctrl+V brought to the guest although the person had copied something there later. crossing: the text that the guest took was already between the gateway and the
  // guest when that copy was made, so that nobody could keep it back. If the guest refused that one, the copy was still there, and the next text must not replace it. A browser that does not report copies cannot tell step C from a look at another window.
  const stale=[];
  for(const offer of took){
    const cause=did.filter(entry=>'EB'.includes(entry.step) && entry.here===offer.text && entry.at<=offer.at).at(-1);if(cause?.step!=='E')continue;
    const newest=did.slice(0,did.indexOf(cause)).filter(({copy,step})=>copy || step==='B').at(-1),at=newest?.copy==='there'?arrival(newest.text):undefined;
    if(at===undefined || newest.text===offer.text || at>offer.at+(options.answer??5) || stale.some(({text,copy})=>text===offer.text && copy===newest.text))continue;
    const crossing=copied(newest.text).passed.has(offer);stale.push({text:offer.text,copy:newest.text,at:offer.at,crossing});
    wrongs.push({kind:'replaced',tag:cause.tag,step:'E',causes:crossing?['crossing']:[],told:messages.some(message=>message.at>=offer.at-1 && message.at<=offer.at+latest),enter:false});
    fail('replaced',`${short(offer.text)} of this computer took the place of ${newest.text}, which was copied on the guest later`,crossing);
  }
  let before=-Infinity;
  for(const press of presses()){
    const paste=pastes.find(({tag})=>tag===press.tag),earlier=did.filter(entry=>entry.at<press.at || entry.at===press.at && did.indexOf(entry)<did.indexOf(press));
    // The copies that the person has made up to now. A paste with the mouse stays on the guest: it gets what is there, and that comes from here only with a Ctrl+V or the button before it.
    // Without permission to paste, nothing comes from here at all.
    const all=earlier.filter(entry=>entry.copy==='there' || !blocked && press.step==='E' && (entry.copy==='here' || entry.step==='B')),right=new Set();let into=right;const add=text=>into.add(text);
    const allow=own=>{
      const last=own.at(-1),told=last?readAfter(last.at).some(message=>message.at<=press.at):messages.some(message=>message.at<=press.at);
      if(!last)add(first);else if(last.copy)add(last.text);
      else{
        // The button brought the text of this computer there. If something else was copied before, it is not clear for the person which one counts.
        const copied=did.slice(0,did.indexOf(last)).filter(({copy})=>copy).at(-1);add(last.here);if(copied)add(copied.text);
      }
      // What a Ctrl+V or the button brought to the guest after that is there now.
      if(press.step==='R')for(const entry of blocked?[]:earlier.slice(last?earlier.indexOf(last)+1:0)){const got=pastes.find(({tag})=>entry.step==='E' && tag===entry.tag)?.text;if(got!==undefined)add(got);if(entry.step==='B')add(entry.here);}
      // What a program there copied after that takes its place, as on one computer.
      const since=last?.copy==='there'?arrival(last.text)??Infinity:last?.at??-1,arrived=paste?.at??press.at;
      for(const copy of copies)if(copy.program && copy.at>=since-link-1000 && copy.at<=arrived+(options.pasteDelay??60)+20000)add(copy.text);
      // After a message, the person looks what is there.
      if(told){
        const seen=new Set([press.clip,onGuest(press.at),...paste?[onGuest(paste.at-1)]:[],...own.slice(-3).map(entry=>entry.copy?entry.text:entry.here)]);
        // But what took the place of a newer copy there is wrong, until the person copies or sends it once more.
        for(const text of seen)if(!stale.some(old=>old.text===text && old.at<=(paste?.at??press.at) && !earlier.some(entry=>entry.at>old.at && (entry.copy==='here' && entry.text===text || entry.step==='B'))))add(text);
      }
      // The same text that is copied here once more can also be one that came from the guest.
      if(last?.step==='C' && copies.some(copy=>copy.text===last.text))add(own.slice(0,-1).filter(({step})=>step!=='C').at(-1)?.text ?? 'A');
    };
    // For a browser that does not report copies, copying what is on this computer already looks exactly like a look at another window, which is step F. So what is right after an F is right as well.
    const unseen=reports?[]:all.filter(entry=>entry.copy==='here' && f.local.history.filter(({at})=>at<entry.at).at(-1)?.text===entry.text);
    allow(all);if(unseen.length)allow(all.filter(entry=>!unseen.includes(entry)));
    if(!paste){if(!tellsAbout(press.at))fail('lost',`the paste ${press.step} of ${[...right].map(short)} is gone without a message`);continue;}
    const waited=paste.at-Math.max(press.at,before);before=paste.at;if(waited>latest)fail('late',`the paste of ${[...right].map(short)} came after ${Math.round(waited)} ms`);
    if(!right.has(paste.text) && !(paste.text===null && (options.pasteDelay===Infinity))){
      // The program came to this paste only when another text was there already. Or it copied something for an older command after the person was back, and nothing shows that.
      // Nobody can see that someone pastes with the mouse. So a new text does not wait for that.
      const clicked=press.step==='R' && [...copies,...f.guest.offers].some(copy=>copy.text===paste.text && copy.at>=paste.at);
      const slow=(options.pasteDelay??60)*pastes.filter(other=>other.at<=paste.at && other.at>paste.at-15000).length+(options.copyDelay??0)>2990;
      const hidden=copies.some(copy=>copy.text===paste.text && did.some(entry=>entry.text===copy.text && 'mK'.includes(entry.step) || copy.program) && (copy.at+link>=press.at || copy.at-(did.find(entry=>entry.text===copy.text)?.at??copy.at)>250));
      // A program came to a copy later than that after its key.
      const tardy=copies.some(copy=>copy.text===paste.text && copy.at-(did.find(entry=>entry.text===copy.text)?.at??copy.at)>2990);
      // Something else was copied there between that key and its copy, by a program, a command or a menu. No report says what it belongs to. So the first one looks like the answer to the key, and the
      // second one like a copy for what was pressed after that.
      const byKey=entry=>entry!==undefined && 'Gg'.includes(entry.step),answered=copies.some(copy=>copy.text===paste.text && copies.some(other=>{const key=did.find(entry=>entry.text===copy.text);return !byKey(did.find(entry=>entry.text===other.text)) && other.at<=copy.at && other.at>=(key?.at??Infinity);}));
      // The person copied in another program before the slow one had got its paste. On a single computer, the paste gets that copy as well.
      let done=-Infinity;for(const other of presses().filter(({at})=>at<=press.at))done=Math.max(done,other.at)+(options.pasteDelay??60);
      const readyAt=copy=>(did.find(entry=>entry.text===copy.text)?.at??copy.at)+(options.copyDelay??0),overtaken=options.apart===true && copies.some(copy=>copy.text===paste.text && copy.at>=press.at) && copies.some(copy=>!right.has(copy.text) && readyAt(copy)>=press.at && readyAt(copy)<=done);
      // What one computer would have at that time, if everything were copied and pasted there: the copy that was finished last. A paste with the mouse gets what the guest has.
      const alone=press.step==='R'?onGuest(paste.at):[...did.filter(entry=>entry.copy==='here').map(({at,text})=>({at,text})),...copies].filter(({at})=>at<=paste.at).sort((one,other)=>one.at-other.at).at(-1)?.text??first;
      // The person pasted before another program there had finished its copy. Then the paste gets what would be right without that copy.
      const newest=earlier.filter(entry=>entry.copy==='there').at(-1),others=new Set();into=others;allow(all.filter(entry=>entry!==newest));into=right;
      const unfinished=options.apart===true && newest!==undefined && right.has(newest.text) && (arrival(newest.text)??Infinity)>paste.at && (paste.text===alone || others.has(paste.text));
      // A slow copy there was finished after something was copied here that cannot be sent anyway. Only the message about that is missing.
      const mute=earlier.filter(entry=>entry.copy).at(-1),unsaid=mute?.copy==='here' && 'NX'.includes(mute.step) && paste.text===alone && arrival(paste.text)>mute.at;
      // Such a text counts only until something else gets to the guest, also from a program there, or until something is copied here for a Ctrl+V.
      const crossing=stale.some(old=>old.text===paste.text && old.crossing && old.at<=paste.at && ![...copies,...took].some(({at,text})=>text!==old.text && at>old.at+(options.answer??5) && at<=paste.at) && !(press.step==='E' && earlier.some(entry=>entry.at>old.at && entry.copy==='here')));
      // The program there that connects the clipboards hangs, so the button before this paste failed, and no report told of the copy there. The message is there with the paste, but not before the key.
      const unsent=hangs && all.at(-1)?.step==='B' && paste.text===onGuest(paste.at) && messages.some(({at,text})=>at>=all.at(-1).at && at<=paste.at && /could not be sent/.test(text));
      const causes=Object.entries({slow,hidden,tardy,answered,clicked,overtaken,unfinished,unsaid,crossing,unsent}).filter(([,applies])=>applies).map(([cause])=>cause);
      wrongs.push({kind:paste.text?'text':'empty',tag:press.tag,step:press.step,causes,told:messages.some(({at})=>at>=press.at-1 && at<=paste.at+(options.pasteDelay??60)+1000),enter:press.step==='E'});
      fail('text',`${press.step} expected ${[...right].map(short)}, but got ${paste.text===''?'nothing':paste.text===null?'no answer':short(paste.text)}`,causes.length>0);
    }
  }
  for(const paste of pastes)if(!did.some(({tag})=>tag===paste.tag) || pastes.filter(({tag})=>tag===paste.tag).length>1)fail('text','a paste came twice');
  // Each message is about something that really happened: a paste that is gone, a text that the button did not bring to the guest, or a copy on the guest that is not on this computer.
  const goneNow=presses().filter(({tag})=>!pastes.some(paste=>paste.tag===tag));
  for(const [index,{at,text}] of messages.entries()){
    // A message can stand behind an unread one, but what happened once is not there twice.
    const said=text.match(/[^.]*(?:pasted|sent|not on this computer)\b[^.]*\./g)?.filter(sentence=>!sentence.includes('Only text can be')) ?? [];if(new Set(said.map(sentence=>sentence.trim())).size<said.length)fail('message',`it says the same thing twice: "${text}"`);
    if(messages.some((other,number)=>number<index && other.until===at && text.startsWith(other.text)))continue;
    const recent=entry=>entry.at<=at+1 && entry.at>=at-latest-4000;let about=true;
    if(/nothing was pasted|was not pasted/.test(text)){const found=goneNow.findIndex(entry=>recent(entry) && entry.step==='E');about=found>=0;if(about)goneNow.splice(found,1);}
    else if(/was not sent|could not be sent/.test(text))about=did.some(entry=>recent(entry) && 'BE'.includes(entry.step));
    else if(/not on this computer|did not get to this computer/.test(text)){
      // The window cannot see what is copied here. If it is the text of the guest once more, that looks like any other text.
      about=copies.some(copy=>copy.at<=at && (copy.text!==localAt(at) || did.some(entry=>entry.step==='C' && entry.at>=copy.at && entry.at<=at)));
    }
    if(!about)fail('message',`nothing happened that "${text.slice(0,70)}" could be about`);
  }
  // Each copy of the person got to the guest, or a message says that keys were not sent.
  for(const entry of did)if(entry.copy==='there' && arrival(entry.text)===undefined && !tellsAbout(entry.at))fail('lost',`the copy ${entry.text} is gone without a message`);
  // No text goes to the guest by itself.
  for(const offer of [...f.guest.offers,...f.guest.checks])if(!did.some(entry=>'EB'.includes(entry.step) && entry.here===offer.text && entry.at<=offer.at))fail('sent',`${short(offer.text)} went to the guest, and nobody pasted or sent it`);
  // A text of the guest replaces only what is older on this computer.
  const mine=did.filter(({copy,step,at})=>copy==='here' && at<=atEnd && step!=='C').at(-1),theirs=copies.find(({text})=>text===localAtEnd);
  if(mine && theirs){
    const wanted=did.find(({text})=>text===localAtEnd)?.at??theirs.at,later=did.some(entry=>entry.at>mine.at && entry.at<=theirs.at+link && !entry.copy?.startsWith('here') && 'ERTGgmK'.includes(entry.step));
    if(wanted<mine.at && did.indexOf(did.find(({text})=>text===localAtEnd))<did.indexOf(mine)){
      // The window waits for a slow copy on the guest for three seconds, and then takes it for something that was copied after the return.
      const excused=later && theirs.at+link>=mine.at && theirs.at-wanted>2990 || mine.at-theirs.at<=(options.twice??0) || copies.some(copy=>copy.at>theirs.at && copy.at<=theirs.at+link+(options.textDelay??0) && copy.at>=mine.at);
      wrongs.push({kind:'overwritten',text:localAtEnd,lost:mine.text,causes:excused?['copiedLate']:[],told:messages.some(({at})=>at>=theirs.at-1),enter:false});
      fail('overwritten',`${localAtEnd} of the guest replaced ${short(mine.text)}, which was copied here later`,excused);
    }
  }
  // Each Enter comes right after its paste.
  const log=f.guest.log.filter(entry=>entry==='+v' || entry==='+key'+enter);log.forEach((entry,index)=>{if(entry==='+key'+enter && log[index-1]!=='+v')fail('enter','an Enter went out without its paste');if(entry==='+v' && log[index+1]!=='+key'+enter)fail('enter','a paste went out without its Enter');});
  try{f.released();}catch(error){fail('stuck',error.message);}
  if(!f.find('desktop-waiting').hidden)fail('stuck','the line about waiting input is still there');
  await f.controller.close();f.endPrograms();if(f.timers.size)fail('stuck','a timer stayed behind');
  const events=()=>[...did.map(entry=>[entry.at,`person: ${entry.step} ${short(entry.text??'')}`]),...copies.map(copy=>[copy.at,`  copied on the guest: ${copy.text}${copy.program?', by a program':''}`]),...f.guest.reports.map(report=>[report.at,`  report: ${report.event} ${report.number}`]),
    ...f.guest.offers.map(offer=>[offer.at,`  sent: ${short(offer.text)}`]),...pastes.map(paste=>[paste.at,`  paste ${paste.tag} gets: ${paste.text===null?null:short(paste.text)}`]),...f.local.history.map(({at,text})=>[at,`  on this computer: ${short(text)}`]),
    ...messages.map(({at,text,until})=>[at,`message until ${Math.round(until-from)}: ${text}`])].filter(([at])=>at>=from).sort((one,other)=>one[0]-other[0]).map(([at,text])=>`${String(Math.round(at-from)).padStart(8)} ${text}`);
  const dropped=presses().filter(({tag})=>!pastes.some(paste=>paste.tag===tag)).length;
  return {wrong:kind===null?null:`${kind}: ${what}`,kind,limit:limits,wrongs,messages:messages.length,pastes:presses().length,dropped,events};
}
