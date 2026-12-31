// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync, rmSync} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import {once} from 'node:events';
import {capacityModel} from '../src/health.mjs';
import {readBody} from '../src/http-utils.mjs';
const dir=mkdtempSync(path.join(os.tmpdir(),'hw-review-data-'));
process.env.HYPERWATCH_DATA_DIR=dir;
const store=await import('../src/db.mjs');
after(()=>{store.db.close();rmSync(dir,{recursive:true,force:true});});

test('HW-08 independent CPU N+2 survives unknown memory without inventing combined capacity',()=>{
  const nodes=['N1','N2','N3'].map(name=>({name,state:'Up',logicalProcessorCount:16,cpuPercent:20,memoryTotalBytes:1000}));
  const vms=[{id:'vm1',state:'Running',host:'N1',memoryAssignedBytes:10,memoryStartupBytes:null}];
  const result=capacityModel(nodes,vms,{vmInventoryComplete:true});
  assert.equal(result.memoryAvailable,false);
  assert.equal(result.available,false);
  assert.equal(result.survivableNodeFailures,null);
  assert.equal(result.cpuSurvivableNodeFailures,2);
  assert.deepEqual(result.scenarios.map(x=>x.cpuHeadroomPercent),[70,40]);
  assert.ok(result.scenarios.every(x=>x.memoryHeadroomPercent===null&&x.sufficient===null));
});

test('HW-10 real HTTP chunks preserve UTF-8 at every byte boundary',async()=>{
  const server=http.createServer(async(req,res)=>{
    try {const body=await readBody(req);res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify(body));}
    catch(error){res.writeHead(error.statusCode||500);res.end(error.message);}
  });
  server.listen(0,'127.0.0.1');await once(server,'listening');
  const bytes=Buffer.from(JSON.stringify({note:'caf\u00e9 \u4e2d\u6587 \ud83d\udcbb'}));
  try {
    for(let split=1;split<bytes.length;split++){
      const response=await new Promise((resolve,reject)=>{
        const req=http.request({host:'127.0.0.1',port:server.address().port,method:'POST',headers:{'content-type':'application/json'}},res=>{
          let data='';res.setEncoding('utf8');res.on('data',x=>data+=x);res.on('end',()=>resolve({status:res.statusCode,body:data}));
        });
        req.on('error',reject);req.write(bytes.subarray(0,split));
        setTimeout(()=>req.end(bytes.subarray(split)),3);
      });
      assert.equal(response.status,200);
      assert.deepEqual(JSON.parse(response.body),JSON.parse(bytes.toString()),'split='+split);
    }
  } finally {await new Promise(resolve=>server.close(resolve));}
});

test('HW-11 large audit evidence remains valid JSON and declares omitted content',()=>{
  store.recordAuditEvent({eventType:'review',actor:'tester',details:{action:'saved',moves:Array.from({length:250},(_,i)=>({id:i,name:'\u4e2d'.repeat(100)}))}});
  const row=store.listAuditEvents().find(x=>x.eventType==='review');
  assert.ok(row.details);
  assert.equal(row.details.action,'saved');
  assert.equal(row.details._truncation.truncated,true);
  const raw=store.db.prepare("SELECT details_json FROM audit_events WHERE event_type='review'").get().details_json;
  assert.ok(Buffer.byteLength(raw)<=4000);
  assert.doesNotThrow(()=>JSON.parse(raw));
});

test('HW-12 long shared-prefix fingerprints keep actions and history isolated',()=>{
  const prefix='c-review|storage|'+'x'.repeat(270);
  const at=new Date().toISOString();
  const make=suffix=>({id:suffix,clusterId:'c-review',clusterName:'Review',severity:'critical',category:'storage',resource:'CSV',resourceKind:'csv',title:'Condition',message:'Test',firstSeenAt:at,lastSeenAt:at,fingerprint:prefix+suffix});
  store.upsertAlerts([make('A'),make('B')],'c-review');
  const result=store.acknowledgeAlert(prefix+'A','operator','ack');
  assert.ok(result);assert.equal(result.fingerprint,prefix+'A');
  store.addAlertNote(prefix+'A','operator','only A');
  assert.equal(store.listActiveAlerts().find(x=>x.fingerprint===prefix+'B').acknowledgedAt,null);
  const events=store.listAlertEvents({fingerprint:prefix+'A'});
  assert.ok(events.some(x=>x.note==='only A'));
  assert.ok(events.every(x=>x.fingerprint===prefix+'A'));
});
