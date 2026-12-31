// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// An accepted limit, kept apart from the tests of the rules: a slow copy on the guest and two returns to the window. See "Slow copies on the guest" in docs/CLIPBOARD-RULES.md.
// The script of the review that found it is unchanged. It fails on purpose, because it asks for a behavior that this version does not have.
// This test says that exactly the known cases fail. If more fail, something else broke. If fewer fail, the document is out of date.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {fileURLToPath} from 'node:url';

const script=fileURLToPath(new URL('./accepted/HyperWatch-139-Clipboard-Regression.mjs',import.meta.url)),root=fileURLToPath(new URL('..',import.meta.url));
const known=[1250,1500,2000,2500,2900].map(delay=>`two returns ${delay}ms`),controls=['one return','no change event','no intervening input','Ctrl+C'];

test('a slow copy on the guest replaces a newer text of this computer after two returns, and only in the accepted cases (limit of R3 and R9)',()=>{
  assert.equal(createHash('sha256').update(readFileSync(script)).digest('hex'),'3ed60ae9b0e4055752f97c689e95cd51f976d401d2205113b64e3b60e7e984ce','the script was changed');
  const {status,stdout,stderr}=spawnSync(process.execPath,[script,'--all'],{cwd:root,encoding:'utf8',windowsHide:true}),cases=stdout.split('\n').filter(line=>line.startsWith('{')).map(line=>JSON.parse(line));
  assert.equal(status,1,stderr);assert.match(stdout,/Guest menu controls passed\. Failed ordering cases: 80\s*$/);assert.equal(cases.length,80);

  // The same 40 cases with and without pasting: five durations of the copy, two ways to copy, a click or a key in between, a new and a used session.
  const name=value=>[value.name,value.how,value.action,value.warm,value.allowed].join(' | '),expected=[];
  for(const delay of known)for(const how of ['commandThere','clickThere'])for(const action of ['click','key'])for(const warm of [true,false])for(const allowed of [true,false])expected.push([delay,how,action,warm,allowed].join(' | '));
  assert.deepEqual(cases.map(name).sort(),expected.sort());

  // The older text of the guest is on this computer. With pasting, the next Ctrl+V inserts it once, and one Enter goes out. There is no message.
  for(const value of cases){
    assert.deepEqual(value.history.map(([,text])=>text),['PC-LATER','VM-EARLIER'],name(value));assert.deepEqual(value.messages,[],name(value));
    assert.deepEqual(value.pasted,value.allowed?['VM-EARLIER']:[],name(value));assert.equal(value.enters,value.allowed?1:0,name(value));
  }

  // The table at the end has every group. In the 48 other cases, nothing was replaced and nothing failed.
  const rows=new Map(stdout.split('\n').filter(line=>/ \/ (enabled|disabled)/.test(line)).map(line=>{const [title,...numbers]=line.split('│').map(cell=>cell.trim()).filter(Boolean);return [title,numbers.map(Number)];}));
  assert.equal(rows.size,18);let others=0;
  for(const group of controls)for(const policy of ['enabled','disabled']){const [runs,...bad]=rows.get(`${group} / ${policy}`);others+=runs;assert.deepEqual(bad,[0,0,0,0,0],`${group}, ${policy}`);}
  assert.equal(others,48);
});
