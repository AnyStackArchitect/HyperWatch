// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

const rejected=()=>Object.assign(new Error('GW_INSTRUCTION_REJECTED'),{code:'GW_INSTRUCTION_REJECTED'});

// Splits text into complete Guacamole instructions. Every element carries its length,
// so a delimiter inside an element never ends an instruction.
export function* instructions(text){
  let cursor=0,start=0,elements=[];
  while(cursor<text.length){
    const dot=text.indexOf('.',cursor),length=text.slice(cursor,dot);
    if(dot<0 || !/^(?:0|[1-9][0-9]{0,4})$/.test(length))throw rejected();
    const count=Number(length),from=cursor=dot+1;
    for(let i=0;i<count;i++){
      if(cursor>=text.length)throw rejected();cursor+=text.codePointAt(cursor)>65535?2:1;
    }
    elements.push(text.slice(from,cursor));
    const separator=text[cursor++];if(separator===',')continue;if(separator!==';')throw rejected();
    yield {text:text.slice(start,cursor),elements};start=cursor;elements=[];
  }
  if(start!==cursor)throw rejected();
}

// Drops what someone typed or clicked. Releasing a key still passes, so that no key
// stays pressed on the guest.
export const withoutPresses=text=>[...instructions(text)]
  .filter(({elements:[opcode,,pressed]})=>!['mouse','touch'].includes(opcode) && !(opcode==='key' && pressed!=='0'))
  .map(instruction=>instruction.text).join('');
