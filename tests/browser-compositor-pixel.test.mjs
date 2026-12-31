// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {deflateSync} from 'node:zlib';
import {compositorPixel} from './browser/compositor-pixel.mjs';
const chunk=(type,data)=>{const value=Buffer.alloc(data.length+12);value.writeUInt32BE(data.length);value.write(type,4,'ascii');data.copy(value,8);return value;};
function png(type=2,filter=0){const header=Buffer.alloc(13);header.writeUInt32BE(1,0);header.writeUInt32BE(1,4);header[8]=8;header[9]=type;
  return Buffer.concat([Buffer.from([137,80,78,71,13,10,26,10]),chunk('IHDR',header),chunk('IDAT',deflateSync(Buffer.from(type===6?[filter,18,100,163,255]:[filter,18,100,163]))),chunk('IEND',Buffer.alloc(0))]).toString('base64');}
test('compositor sampler reads a captured single opaque RGB or RGBA pixel with each legal filter',()=>{
  for(const type of [2,6])for(let filter=0;filter<=4;filter++)assert.deepEqual(compositorPixel(png(type,filter)),[18,100,163]);
});
test('compositor sampler rejects non-PNG incomplete invalid filter and unsupported color data',()=>{
  for(const value of ['',Buffer.from('not png').toString('base64'),png(2,5),png(0),png().slice(0,20)])assert.throws(()=>compositorPixel(value));
});
