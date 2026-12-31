// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {inflateSync} from 'node:zlib';

// Decode ONLY a trusted CDP 1x1 RGB/RGBA screenshot. Sampling canvas backing
// pixels misses CSS stacking/compositor defects; this samples browser output.
export function compositorPixel(base64){
  const data=Buffer.from(base64,'base64');
  if(data.length>65536 || !data.subarray(0,8).equals(Buffer.from([137,80,78,71,13,10,26,10])))throw new Error('Invalid compositor PNG');
  let offset=8,channels=null,ended=false;const chunks=[];
  while(offset+12<=data.length){
    const length=data.readUInt32BE(offset),type=data.toString('ascii',offset+4,offset+8),end=offset+12+length;
    if(end>data.length)throw new Error('Truncated compositor PNG');const value=data.subarray(offset+8,end-4);
    if(type==='IHDR'){
      if(channels!==null || length!==13 || value.readUInt32BE(0)!==1 || value.readUInt32BE(4)!==1 || value[8]!==8 || ![2,6].includes(value[9]) || value[10]!==0 || value[11]!==0 || value[12]!==0)throw new Error('Unsupported compositor pixel');
      channels=value[9]===2?3:4;
    }else if(type==='IDAT'){if(channels===null)throw new Error('Missing compositor dimensions');chunks.push(value);}
    else if(type==='IEND'){if(length!==0 || end!==data.length)throw new Error('Invalid compositor end');ended=true;break;}
    offset=end;
  }
  if(!ended || !chunks.length)throw new Error('Incomplete compositor PNG');
  const raw=inflateSync(Buffer.concat(chunks),{maxOutputLength:5});
  // At (0,0), every legal PNG filter has zero left/up neighbours.
  if(raw.length!==channels+1 || raw[0]>4 || (channels===4 && raw[4]!==255))throw new Error('Invalid compositor pixel encoding');
  return [raw[1],raw[2],raw[3]];
}
