// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {pathToFileURL} from 'node:url';

// Plays every short sequence of clipboard steps with the window and a model of the guest. The normal tests do that with few steps only, because it takes long.
// The steps are in tests/fixtures/managed-rdp-sequences.mjs, and the rules in docs/CLIPBOARD-RULES.md.
//
//   node tests/managed-rdp-sequences.mjs 3 50,700                                      every sequence of three steps with these pauses in ms, in all surroundings
//   node tests/managed-rdp-sequences.mjs 4 50,700 usual 1/4                            the first quarter of the ones with four steps, in one of the surroundings
//   node tests/managed-rdp-sequences.mjs 2 50,700 pairs                                every sequence of two steps in every two of the surroundings at the same time
//   node tests/managed-rdp-sequences.mjs 3 5,50,200 '{"reader":5,"pasteDelay":2510}'   the same in surroundings of your own
//   node tests/managed-rdp-sequences.mjs random 20000 1                                20,000 sequences with four to seven steps in mixed surroundings, from this number on
//   node tests/managed-rdp-sequences.mjs random 20000 1 every                          the same with every kind of surroundings, also those that were added later
//   node tests/managed-rdp-sequences.mjs L50E700G50 '{"link":200}'                     one sequence, with everything that happens in it
//
// Variables change that: STEPS=LGE for these steps only, WAIT=4000 for the ms between the last step and the paste at the end, SHOW=10 for the number of failures to
// print in full, and ROOT for the folder of another version of HyperWatch that has these fixtures.
const {ROOT,STEPS,WAIT,SHOW='3'}=process.env,at=path=>ROOT?pathToFileURL(`${ROOT}/tests/fixtures/${path}`).href:new URL('./fixtures/'+path,import.meta.url).href;
const {play,sequences,randomSequence,surroundings,pairs,written,spelled,allSteps}=await import(at('managed-rdp-sequences.mjs'));
const [,,what='2',second='50,700',third='all',fourth='1/1']=process.argv,random=what==='random',one=/[A-Za-z]/.test(what) && !random,named=one?second==='50,700'?'usual':second:third;
const own=()=>JSON.parse(named,(key,value)=>value==='Infinity'?Infinity:value),chosen=random?{}:named==='all'?surroundings:named==='pairs'?pairs:pairs[named]?{[named]:pairs[named]}:surroundings[named]?{[named]:surroundings[named]}:{[named]:own()};
// A session that does not even start as it should, or that an error ends, is a failure like the others.
const run=(list,options)=>play(list,options).catch(error=>({wrong:`stopped: ${error.message.replace(/\s+/g,' ')}`,kind:'stopped',messages:0,pastes:0,dropped:0,events:()=>[]}));
const count=()=>({sequences:0,'without a message':0,pastes:0,dropped:0,wrong:0,limit:0,kinds:{},limits:{}}),add=(sum,result)=>{
  sum.sequences++;if(!result.messages)sum['without a message']++;sum.pastes+=result.pastes;sum.dropped+=result.dropped;
  if(result.limit){
    sum.limit++;const {limits}=sum,plus=(key,value=1)=>{limits[key]=(limits[key]??0)+value;};plus('dropped',result.dropped);plus('messages',result.messages);
    for(const {kind,causes,told,enter} of result.wrongs){const key=`${kind}, ${told?'with':'no'} message`;plus(key);plus(`${key}: ${causes.join('+')}`);if(enter)plus('Enter after it');}
  }else if(result.wrong){sum.wrong++;sum.kinds[result.kind]=(sum.kinds[result.kind]??0)+1;}
};
const say=sum=>`${sum.sequences} sequences, ${sum['without a message']} without a message, ${sum.pastes} pastes, ${sum.dropped} of them dropped with a message, ${sum.wrong} sequences wrong ${sum.wrong?JSON.stringify(sum.kinds):''}, ${sum.limit} beyond what RDP shows${sum.limit?' '+JSON.stringify(sum.limits):''}`;
const [part,parts]=fourth.split('/').map(Number);let failed=0;
for(const [name,options] of Object.entries(chosen)){
  const sum=count();for(const list of one?[spelled(what)]:sequences(Number(what),second.split(',').map(Number),STEPS??allSteps,[part-1,parts])){
    const result=await run(list,WAIT?{wait:Number(WAIT),...options}:options);add(sum,result);
    if(result.wrong && !result.limit && sum.wrong<=Number(SHOW) || one)console.log(`${written(list)}: ${result.wrong??'right'}${result.limit?' (limit)':''}\n${result.events().join('\n')}`);
  }
  failed+=sum.wrong;console.log(`${sum.wrong?'WRONG':'right'}  ${name}: ${say(sum)}`);
}
if(random){
  const sum=count(),first=third==='all'?1:Number(third),gaps=process.env.GAPS?.split(',').map(Number),kinds=fourth==='every'?Object.keys(surroundings):undefined;
  for(let number=first;number<first+Number(second);number++){
    const {list,options,name}=randomSequence(number,gaps,kinds),result=await run(list,options);add(sum,result);
    if(result.wrong && !result.limit && sum.wrong<=Number(SHOW))console.log(`${number}, ${written(list)}, ${name}, ${JSON.stringify(options)}: ${result.wrong}\n${result.events().join('\n')}`);
  }
  failed+=sum.wrong;console.log(`${sum.wrong?'WRONG':'right'}  random: ${say(sum)}`);
}
process.exitCode=failed?1:0;
