// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {pasteMark,tagKey} from './managed-rdp-desk.mjs';

// What a person does at the remote desktop, with every action and its time fixed in advance. So each version of the page gets
// the same work, no matter how it reacts, and the person never repeats a paste that was dropped.
//
// Every copy has a text of its own, so each paste shows where its text came from. A paste has to insert what the person
// copied last, on either side. A paste with the mouse is only used for what was copied on the guest.
export const paces={normal:2,quick:1,brisk:.6},programs={quick:[30,200],medium:[300,1500],slow:[1500,2900],'very slow':[3200,5000]};
const random=seed=>{let state=seed*2654435761>>>0||1;const next=()=>{state^=state<<13;state>>>=0;state^=state>>>17;state^=state<<5;state>>>=0;return state/4294967296;};for(let turn=0;turn<9;turn++)next();return next;};
export function workload(seed,{pace='normal',program='quick',count=14,guestShare=.35,every=null,...desk}={}){
  const next=random(seed),between=(low,high)=>Math.round(low+next()*(high-low)),chance=share=>next()<share,pause=(low,high)=>{at+=Math.round(between(low,high)*paces[pace]);};
  let at=between(500,5000),name=0,last='A',onGuest=false;const steps=[],add=(kind,more={})=>steps.push({at,kind,...more});
  const options={link:between(3,30),answer:between(2,15),copyDelay:between(5,60),pasteDelay:between(...programs[program]),twice:chance(.7)?between(5,120):null,...every?{pollers:[{every,offset:between(0,every-1)}]}:{},...desk};
  for(let turn=0;turn<count;turn++){
    if(chance(guestShare)){
      last='G'+(++name);onGuest=true;const how=['keys','menu','command','other'][between(0,3)];
      if(how==='menu'){add('menu');pause(350,900);}
      add('guest copy',{how,text:last});pause(400,1500);
    }else if(turn===0 || chance(.8)){
      last='H'+(++name);onGuest=false;add('leave');pause(200,900);add('copy',{text:last});pause(150,900);add('return');pause(150,900);
    }else if(chance(.5)){add('leave');pause(300,2000);add('return');pause(150,900);}
    if(chance(.3)){add('click');pause(150,600);}
    for(let more=chance(.15)?between(2,4):1;more>0;more--){
      const mouse=onGuest && chance(.4);if(mouse){add('menu');pause(350,900);}
      add('paste',{text:last,mouse,enter:!mouse && chance(.4)});if(more>1)at+=between(150,400);
    }
    pause(200,2500);
  }
  return {options,steps};
}
// Plays it, and says what became of each paste, how long it took until the guest got it, and what else went wrong.
export async function play(desk,{options,steps},{trace=false}={}){
  const f=await desk(options),start=f.time;f.messages.length=0;f.guest.pastes.length=0;let tag=0;const copied=new Map(),pastes=[];
  for(const step of steps){
    await f.run(start+step.at-f.time);const {kind,text}=step;if(text && kind!=='paste')copied.set(text,step.at);
    if(kind==='leave')f.leave();else if(kind==='return')f.enter();else if(kind==='copy')f.copy(text);
    else if(kind==='menu')await f.clickAt(10,0,{button:'right',hold:0});else if(kind==='click')await f.clickAt(20);
    else if(kind==='guest copy'){if(step.how==='menu')await f.clickAt(f.copyPlace(text));else if(step.how==='command')f.commandThere(text);else f.copyThere(text,step.how!=='other');}
    else{
      const typed=tagKey+ ++tag;pastes.push({...step,tag});
      // The person types a character before each Ctrl+V. It shows later which paste this was.
      if(step.mouse)await f.clickAt(pasteMark,tag);else{f.press(typed);f.release(typed);f.paste();if(step.enter){f.press(0xff0d);f.release(0xff0d);}}
    }
  }
  await f.run(40000);f.released();
  const result={pastes:0,correct:0,wrong:0,empty:0,missing:0,blocked:0,duplicate:0,enter:0,overwritten:0,lostCopies:0,falseWarnings:0,messages:f.messages.length,times:[]},arrived=[...f.guest.pastes],problems=[];
  const relative=time=>Math.round(time-start),explained=new Set();
  for(const paste of pastes){
    result.pastes++;const index=arrived.findIndex(found=>found.tag===paste.tag),found=index<0?null:arrived.splice(index,1)[0];
    const until=(found?.at??start+paste.at)+16000,said=f.messages.find(message=>(!found || !explained.has(message)) && message.at>=start+paste.at-(found?1:3000) && message.at<=until);
    if(found?.text===paste.text){result.correct++;result.times.push(Math.round(found.at-start-paste.at));continue;}
    if(said)explained.add(said);
    if(!found && said)result.blocked++;else if(!found)result.missing++;else if(!found.text)result.empty++;else if(said)result.blocked++;else result.wrong++;
    if(!found && said){if(trace)problems.push([paste.at,'blocked',paste.text,said.text]);}else problems.push([paste.at,'paste',paste.text,'got',found?.text??'nothing',said?.text??'no message']);
  }
  result.duplicate=arrived.length;result.falseWarnings=f.messages.filter(message=>!explained.has(message)).length;
  // An Enter that came although its paste did not get its text.
  let open=null;const byKey=f.guest.pastes.filter(found=>!pastes[found.tag-1].mouse),right=new Set(byKey.filter(found=>pastes[found.tag-1].text===found.text));let turn=0;
  for(const entry of f.guest.log)if(entry==='+v')open=byKey[turn++];else if(entry==='+key65293'){if(!open || !right.has(open))result.enter++;open=null;}
  // A text of the guest that took the place of one that was copied here after it.
  f.local.history.forEach(({text},index)=>{const before=f.local.history[index-1]?.text;if(text?.[0]==='G' && before?.[0]==='H' && copied.get(before)>copied.get(text)){result.overwritten++;problems.push(['overwritten',before,text]);}});
  await f.controller.close();
  return {...result,problems,...trace?{trace:[...steps.map(step=>[step.at,step.kind,step.how??'',step.text??'']),...f.guest.reports.map(report=>[relative(report.at),'   report',report.event,report.number]),...f.guest.offers.map(offer=>[relative(offer.at),'   offer',offer.text]),...f.guest.pastes.map(paste=>[relative(paste.at),'   gets',paste.text]),...f.messages.map(message=>[relative(message.at),'   MESSAGE',message.text])].sort((one,other)=>one[0]-other[0]).map(line=>line.join(' '))}:{}};
}
export const total=results=>{
  const sum={};for(const result of results)for(const [key,value] of Object.entries(result))if(typeof value==='number')sum[key]=(sum[key]??0)+value;
  const times=results.flatMap(result=>result.times).sort((one,other)=>one-other),part=share=>times[Math.min(times.length-1,Math.floor(times.length*share))];
  return {...sum,median:part(.5),p95:part(.95),p99:part(.99),max:times.at(-1)};
};
