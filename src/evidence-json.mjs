// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Bound structured evidence, never a serialized JSON token. Retained data is
// exact when it fits; every lossy representation carries explicit metadata.
export function evidenceJson(value,maxBytes=8000) {
  if(!value||typeof value!=='object'||Array.isArray(value))return null;
  let original;
  try{original=JSON.stringify(value);}catch{return JSON.stringify({_truncation:{truncated:true,reason:'unserializable evidence'}});}
  const originalBytes=Buffer.byteLength(original);
  if(originalBytes<=maxBytes)return original;
  const source=JSON.parse(original);
  for(const budget of [512,256,128,64,16,0]){
    let omitted=0;
    const prune=(item,depth=0)=>{
      if(typeof item==='string'){
        const chars=[...item];
        if(chars.length>budget){omitted++;return chars.slice(0,budget).join('');}
        return item;
      }
      if(item===null||typeof item!=='object')return item;
      if(depth>=4){omitted++;return null;}
      if(Array.isArray(item)){
        const count=Math.min(item.length,Math.min(20,budget));omitted+=item.length-count;
        return item.slice(0,count).map(x=>prune(x,depth+1));
      }
      const entries=Object.entries(item),limit=Math.min(entries.length,30);omitted+=entries.length-limit;
      return Object.fromEntries(entries.slice(0,limit).map(([key,field])=>[key,prune(field,depth+1)]));
    };
    const result=prune(source);
    result._truncation={truncated:true,originalBytes,omittedItems:omitted};
    const text=JSON.stringify(result);
    if(Buffer.byteLength(text)<=maxBytes)return text;
  }
  return JSON.stringify({_truncation:{truncated:true,originalBytes,reason:'evidence keys exceed storage budget'}});
}
