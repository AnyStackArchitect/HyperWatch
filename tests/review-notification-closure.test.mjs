// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after} from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import os from 'node:os';import path from 'node:path';import net from 'node:net';import {spawn} from 'node:child_process';import {once} from 'node:events';
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-closure-review-'));process.env.HYPERWATCH_DATA_DIR=dir;
const store=await import('../src/db.mjs');const runtime=await import('../src/runtime.mjs');const {acquireRuntimeLease}=await import('../src/runtime-lease.mjs');const {defaultNotificationPolicy}=await import('../src/notification-policy.mjs');const {evaluate}=await import('../src/health.mjs');let fixtureLease=acquireRuntimeLease(dir);
after(()=>{store.db.close();fixtureLease.release();fs.rmSync(dir,{recursive:true,force:true});});
let clock=Date.now()-30000;
function sample(id,used){const s={clusterId:id,clusterName:id,collectedAt:new Date(clock+=1000).toISOString(),nodes:[],vms:[],csvs:[{name:'CSV',sizeBytes:100,freeBytes:100-used,usedPercent:used,redirected:false}],capacity:{available:true,scenarios:[]}};return Object.assign(s,evaluate(s));}
async function relay(onAccepted=()=>{}){
 const delivered=[],sockets=new Set(),refusedRecipients=new Map();let refuse=false;
 const server=net.createServer(socket=>{
  sockets.add(socket);socket.on('close',()=>sockets.delete(socket));socket.on('error',()=>{});socket.write('220 review.local ESMTP\r\n');let buffer='',mode=false,current={recipients:[],data:''};
  socket.on('data',chunk=>{buffer+=chunk.toString();while(buffer.includes('\r\n')){const n=buffer.indexOf('\r\n'),line=buffer.slice(0,n);buffer=buffer.slice(n+2);
   if(mode){if(line==='.'){mode=false;delivered.push(current);onAccepted();socket.write('250 accepted\r\n');}else current.data+=line+'\n';continue;}
   if(line.startsWith('EHLO'))socket.write('250 review.local\r\n');
   else if(line.startsWith('MAIL FROM')){current={recipients:[],data:''};socket.write(refuse?'451 transient fixture failure\r\n':'250 sender\r\n');}
   else if(line.startsWith('RCPT TO')){const address=line.match(/^RCPT TO:<(.+)>$/)[1],reply=refusedRecipients.get(address);if(!reply)current.recipients.push(address);socket.write((reply||'250 recipient')+'\r\n');}
   else if(line==='DATA'){mode=true;socket.write('354 continue\r\n');}
   else if(line==='QUIT'){socket.end('221 bye\r\n');}
  }});
 });
 server.listen(0,'127.0.0.1');await once(server,'listening');
 return{delivered,refusedRecipients,port:server.address().port,refuse:value=>{refuse=value;},close:async()=>{for(const socket of sockets)socket.destroy();await new Promise(resolve=>server.close(resolve));}};
}
async function freshProcessDrain(){
 // Model a real restart handoff: the old runtime relinquishes singleton ownership
 // before the replacement process opens the same data directory, then reacquire it
 // before this test process resumes using its already-open fixture connection.
 assert.equal(fixtureLease.release(),true,'fixture must own the runtime lease before restart handoff');
 try{
  const child=spawn(process.execPath,['--input-type=module','-e',"const r=await import('./src/runtime.mjs'); await r.drainNotificationOutbox(); (await import('./src/db.mjs')).db.close();"],{cwd:process.cwd(),env:{...process.env,HYPERWATCH_DATA_DIR:dir},stdio:['ignore','pipe','pipe']});
  let logs='';child.stdout.on('data',data=>logs+=data);child.stderr.on('data',data=>logs+=data);const [code]=await once(child,'exit');assert.equal(code,0,logs);
 }finally{
  fixtureLease=acquireRuntimeLease(dir);
 }
}
function subject(message){return (message.data.match(/^Subject: (.+)$/m)?.[1]||'').replace(/=\?UTF-8\?B\?([^?]+)\?=/gi,(_,data)=>Buffer.from(data,'base64').toString('utf8'));}
function cluster(id){store.insertCluster({id,name:id,endpoint:id+'.invalid',enabled:true,pollIntervalSeconds:60,createdAt:new Date().toISOString()});}
function settings(port,recipients){process.env.HYPERWATCH_SMTP_ALLOWLIST=JSON.stringify([{host:'127.0.0.1',port,addresses:['127.0.0.1'],tlsServername:'127.0.0.1'}]);runtime.saveEmailSettings({enabled:true,host:'127.0.0.1',port,security:'none',auth:'none',username:'',password:'',from:'hyperwatch@invalid.test',to:recipients.join(','),minSeverity:'critical'}, {...defaultNotificationPolicy(),minSeverity:'critical',recipients});}
test('HW-09 an empty current recipient set neither queues nor retries notification delivery',async()=>{
 const smtp=await relay();cluster('no-recipient-queue');cluster('no-recipient-drain');
 const emptyPolicy={...defaultNotificationPolicy(),minSeverity:'critical',recipients:[]};
 try{
  settings(smtp.port,['ops@invalid.test']);
  store.saveSetting('notification-policy',emptyPolicy);
  store.commitSuccessfulPoll(sample('no-recipient-queue',95));
  assert.equal(store.getNotificationOutboxStatus().pending,0,'event with no current recipients must not be queued');

  settings(smtp.port,['ops@invalid.test']);
  store.commitSuccessfulPoll(sample('no-recipient-drain',95));
  assert.equal(store.getNotificationOutboxStatus().pending,1,'fixture must queue while a recipient exists');
  store.saveSetting('notification-policy',emptyPolicy);
  await runtime.drainNotificationOutbox();
  assert.equal(store.getNotificationOutboxStatus().pending,0,'queued item must be discarded when recipients are removed');
  assert.equal(smtp.delivered.length,0,'SMTP must not be attempted with an empty envelope recipient set');
 }finally{
  await smtp.close();store.deleteCluster('no-recipient-queue');store.deleteCluster('no-recipient-drain');
 }
});

test('a queued SMTP drain cannot send after relinquishing runtime ownership',async()=>{
 const smtp=await relay();cluster('relinquished');
 try{
  settings(smtp.port,['ops@invalid.test']);
  store.commitSuccessfulPoll(sample('relinquished',95));
  assert.equal(fixtureLease.release(),true);
  await runtime.drainNotificationOutbox();
  // Also let the settings microtask run while this process has no lease.
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(smtp.delivered.length,0,'the old runtime must not send');
  assert.equal(store.getNotificationOutboxStatus().pending,1,'replacement retains the pending event');
  fixtureLease=acquireRuntimeLease(dir);
  await runtime.drainNotificationOutbox();
  assert.equal(smtp.delivered.length,1,'the current owner sends the retained event');
 }finally{
  fixtureLease=acquireRuntimeLease(dir);
  await smtp.close();store.deleteCluster('relinquished');
 }
});

test('HW-09 actual SMTP receipt survives restart and closes critical to warning to healthy',async()=>{
 const smtp=await relay();cluster('receipt');settings(smtp.port,['ops@invalid.test','removed@invalid.test']);
 try{
  store.commitSuccessfulPoll(sample('receipt',95));await runtime.drainNotificationOutbox();assert.equal(smtp.delivered.length,1);assert.match(subject(smtp.delivered[0]),/CRITICAL/);
  store.commitSuccessfulPoll(sample('receipt',85));await runtime.drainNotificationOutbox();assert.equal(smtp.delivered.length,1,'still-warning is not recovery');
  settings(smtp.port,['ops@invalid.test','added@invalid.test']);
  store.commitSuccessfulPoll(sample('receipt',20));await freshProcessDrain();
  assert.equal(smtp.delivered.length,2);assert.match(subject(smtp.delivered[1]),/RESOLVED/);
  assert.deepEqual(smtp.delivered[1].recipients,['ops@invalid.test'],'explicit recipient removal remains effective');
  await freshProcessDrain();assert.equal(smtp.delivered.length,2,'closure is not replayed after restart');
 }finally{await smtp.close();store.deleteCluster('receipt');}
});
test('a recipient the relay refuses does not stop the alert for the others',async()=>{
 const smtp=await relay();cluster('refused-one');settings(smtp.port,['bad@invalid.test','ops@invalid.test']);
 try{
  smtp.refusedRecipients.set('bad@invalid.test','550 no such user');
  store.commitSuccessfulPoll(sample('refused-one',95));await runtime.drainNotificationOutbox();
  assert.deepEqual(smtp.delivered.map(message=>message.recipients),[['ops@invalid.test']]);
  assert.equal(store.getNotificationOutboxStatus().pending,0,'the accepted email must not be sent again');
  assert.match(fs.readFileSync(path.join(dir,'logs','hyperwatch.log'),'utf8'),/WARN SMTP server refused 1 of 2 recipients \(bad@invalid\.test\).*SMTP 550/);
 }finally{await smtp.close();store.deleteCluster('refused-one');}
});
test('an email every recipient is refused for, or that the relay aborts, stays queued',async()=>{
 for(const [name,replies] of [['all-refused',['550 no such user','451 try later']],['aborted',['421 closing',null]],['protocol',['354 unexpected',null]]]){
  const smtp=await relay();cluster(name);settings(smtp.port,['a@invalid.test','b@invalid.test']);
  try{
   for(const [index,address] of ['a@invalid.test','b@invalid.test'].entries())if(replies[index])smtp.refusedRecipients.set(address,replies[index]);
   store.commitSuccessfulPoll(sample(name,95));await runtime.drainNotificationOutbox();
   assert.equal(smtp.delivered.length,0,name);
   assert.equal(store.getNotificationOutboxStatus().pending,1,name);
  }finally{await smtp.close();store.deleteCluster(name);}
 }
});
test('HW-09 a queued critical retry retains its later closure until successful delivery',async()=>{
 const smtp=await relay();cluster('retry');settings(smtp.port,['ops@invalid.test']);
 try{
  smtp.refuse(true);store.commitSuccessfulPoll(sample('retry',95));await runtime.drainNotificationOutbox();assert.equal(smtp.delivered.length,0);
  store.commitSuccessfulPoll(sample('retry',85));store.commitSuccessfulPoll(sample('retry',20));
  smtp.refuse(false);store.db.prepare('UPDATE notification_outbox SET next_attempt_at=?').run(new Date(0).toISOString());
  await freshProcessDrain();await freshProcessDrain();
  assert.equal(smtp.delivered.length,2);assert.match(subject(smtp.delivered[1]),/RESOLVED/);
 }finally{await smtp.close();store.deleteCluster('retry');}
});
test('HW-09 maintenance defers a delivered occurrence closure but does not erase it',async()=>{
 const smtp=await relay();cluster('maintenance');settings(smtp.port,['ops@invalid.test']);
 try{
  // Maintenance start/end notices (HW-36) are separate messages; this test is about alert closure.
  const alerts=()=>smtp.delivered.filter(message=>!/MAINTENANCE (STARTED|ENDED)/.test(subject(message)));
  store.commitSuccessfulPoll(sample('maintenance',95));await runtime.drainNotificationOutbox();assert.equal(alerts().length,1);
  const at=new Date(Date.now()-60000).toISOString();
  store.insertMaintenanceWindow({id:'mw-receipt',scopeType:'cluster',clusterId:'maintenance',clusterName:'maintenance',resources:[],startsAt:at,endsAt:null,reason:'test',description:''},'tester');
  store.commitSuccessfulPoll(sample('maintenance',85));store.commitSuccessfulPoll(sample('maintenance',20));await runtime.drainNotificationOutbox();assert.equal(alerts().length,1);
  assert.ok(smtp.delivered.some(message=>/MAINTENANCE STARTED/.test(subject(message))),'maintenance start notice was not sent');
  store.endMaintenanceWindow('mw-receipt','tester');await freshProcessDrain();
  assert.equal(alerts().length,2);assert.match(subject(alerts()[1]),/RESOLVED/);
  assert.ok(smtp.delivered.some(message=>/MAINTENANCE ENDED/.test(subject(message))),'maintenance end notice was not sent');
 }finally{await smtp.close();store.deleteCluster('maintenance');}
});

test('a settings change during SMTP submission applies to the next message in the same drain',async()=>{
  for (const change of ['disable','reroute']) {
    const firstId='drain-'+change+'-first', secondId='drain-'+change+'-second';
    const replacement=await relay();
    const relayOne=await relay(()=>{
      if (relayOne.delivered.length!==1) return;
      if (change==='disable') runtime.saveEmailSettings({...runtime.loadSmtp(),enabled:false},runtime.loadNotificationPolicy());
      else settings(replacement.port,['current@invalid.test']);
    });
    try {
      cluster(firstId);cluster(secondId);
      settings(relayOne.port,['original@invalid.test']);
      store.commitSuccessfulPoll(sample(firstId,95));
      store.commitSuccessfulPoll(sample(secondId,95));
      await runtime.drainNotificationOutbox();
      assert.deepEqual(relayOne.delivered.map(message=>message.recipients),[['original@invalid.test']]);
      if (change==='disable') {
        assert.equal(store.getNotificationOutboxStatus().pending,1);
        assert.equal(replacement.delivered.length,0);
        settings(replacement.port,['current@invalid.test']);
        await runtime.drainNotificationOutbox();
      }
      assert.deepEqual(replacement.delivered.map(message=>message.recipients),[['current@invalid.test']]);
      assert.equal(store.getNotificationOutboxStatus().pending,0);
    } finally {
      store.deleteCluster(firstId);store.deleteCluster(secondId);
      await relayOne.close();await replacement.close();
    }
  }
});
