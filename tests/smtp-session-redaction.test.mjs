// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import tls from 'node:tls';
import net from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {tlsFixture} from './tls-fixture.mjs';

const password='TEST_ONLY_SMTP_SESSION_SECRET';
const encoded=Buffer.from(password).toString('base64');
const moduleUrl=name=>JSON.stringify(pathToFileURL(path.resolve(`src/${name}.mjs`)).href);
const relayPolicy=settings=>JSON.stringify([{host:settings.host,port:settings.port,addresses:[settings.host],tlsServername:settings.host}]);

async function withServer(stage,run,{starttls=false}={}) {
 const fixture=tlsFixture();
 const sockets=new Set();let authenticated=false,accepted=false;
 const handle=(socket,greeting=true,upgraded=!starttls)=>{
  sockets.add(socket);socket.on('close',()=>sockets.delete(socket));socket.on('error',()=>{});
  let buffer='',authStep=0,inData=false;
  const reply=(current,success)=>socket.write(`${current===stage ? `550 echoed ${password} ${encoded}` : success}\r\n`);
  if(greeting)reply('greeting','220 fixture');
  const onData=chunk=>{
   buffer+=chunk;
   while(buffer.includes('\r\n')) {
    const i=buffer.indexOf('\r\n'),line=buffer.slice(0,i);buffer=buffer.slice(i+2);
    if(inData) {if(line==='.') {inData=false;accepted=stage!=='final';reply('final','250 queued');}continue;}
    if(authStep===1){authStep=2;reply('username','334 password');}
    else if(authStep===2){authStep=0;authenticated=line===encoded;reply('password','235 authenticated');}
    else if(line.startsWith('EHLO '))reply(upgraded?(stage==='secure-ehlo'?'secure-ehlo':'ehlo'):'plain-ehlo','250 fixture');
    else if(line==='STARTTLS'){
     reply('starttls','220 ready');
     if(stage!=='starttls'){
      socket.off('data',onData);
      const secure=new tls.TLSSocket(socket,{isServer:true,secureContext:tls.createSecureContext(fixture.options)});
      handle(secure,false,true);
     }
    }
    else if(line==='AUTH LOGIN'){authStep=1;reply('auth','334 username');}
    else if(line.startsWith('MAIL FROM:'))reply('mail','250 sender');
    else if(line.startsWith('RCPT TO:'))reply('rcpt','250 recipient');
    else if(line==='DATA'){inData=stage!=='data';reply('data','354 message');}
    else if(line==='QUIT')socket.end(`${stage==='quit'?`550 ${password} ${encoded}`:'221 bye'}\r\n`);
   }
  };
  socket.on('data',onData);
 };
 const server=starttls?net.createServer(socket=>handle(socket)):tls.createServer(fixture.options,socket=>handle(socket));
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 const settings={host:'127.0.0.1',port:server.address().port,security:starttls?'starttls':'tls',auth:'login',username:'fixture',password,from:'sender@example.invalid',to:'recipient@example.invalid',timeoutMs:2000};
 try {await run(fixture,settings,()=>({authenticated,accepted}));}
 finally {for(const socket of sockets)socket.destroy();await new Promise(resolve=>server.close(resolve));fixture.close();}
}

for(const stage of ['greeting','ehlo','auth','username','password','mail','rcpt','data','final','plain-ehlo','starttls','secure-ehlo']) {
 test(`credentialed SMTP redacts untrusted ${stage} replies`,async()=>{
  await withServer(stage,async(fixture,settings)=>{
   const result=await fixture.run(`import {sendMail} from ${moduleUrl('smtp')};try {await sendMail(JSON.parse(process.env.TEST_SMTP_SETTINGS),{subject:'Test',text:'Body'});process.exitCode=2;}catch(error){console.log(JSON.stringify({message:error.message}));}`,{TEST_SMTP_SETTINGS:JSON.stringify(settings),HYPERWATCH_SMTP_ALLOWLIST:relayPolicy(settings)});
   assert.match(JSON.parse(result.stdout).message,/SMTP 550: authentication response text redacted/);
   for(const secret of [password,encoded])assert.equal((result.stdout+result.stderr).includes(secret),false);
  },{starttls:['plain-ehlo','starttls','secure-ehlo'].includes(stage)});
 });
}

for(const stage of ['success','quit','starttls-success'])test(`authenticated delivery succeeds with ${stage} response`,async()=>{
 await withServer(stage,async(fixture,settings,state)=>{
  await fixture.run(`import {sendMail} from ${moduleUrl('smtp')};await sendMail(JSON.parse(process.env.TEST_SMTP_SETTINGS),{subject:'Test',text:'Body'});`,{TEST_SMTP_SETTINGS:JSON.stringify(settings),HYPERWATCH_SMTP_ALLOWLIST:relayPolicy(settings)});
  assert.deepEqual(state(),{authenticated:true,accepted:true});
 },{starttls:stage==='starttls-success'});
});

test('post-auth SMTP errors cannot reach outbox, status, logs or Reader alerts as credentials',async()=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hw-smtp-redaction-'));
 try {await withServer('mail',async(fixture,settings,state)=>{
  const code=`
   const db=await import(${moduleUrl('db')});
   const runtime=await import(${moduleUrl('runtime')});
   const {protect}=await import(${moduleUrl('secrets')});
   const {password,...safe}=JSON.parse(process.env.TEST_SMTP_SETTINGS);
   db.saveSetting('smtp',{...safe,enabled:true,passwordEnc:protect(password)});
   const now=new Date().toISOString();
   db.queueNotificationEvents([{type:'new',alert:{id:'fixture',clusterId:'fixture',clusterName:'Fixture',severity:'critical',category:'storage',resource:'CSV',title:'Fixture',message:'Fixture',firstSeenAt:now,lastSeenAt:now,active:true,fingerprint:'fixture'}}]);
   await runtime.drainNotificationOutbox();
   const {createApi}=await import(${moduleUrl('routes')});
   const {accessPolicy}=await import(${moduleUrl('auth')});
   let status,body;
   await createApi('1.3.5')({method:'GET',hyperwatchUser:{name:'Fixture Reader',role:'Reader'}},{writeHead(code){status=code;},end(value){body=value;}},new URL('http://localhost/api/alerts'));
   console.log('RESULT='+JSON.stringify({status,role:accessPolicy('GET','/api/alerts').requiredRole,body,delivery:runtime.loadSmtpDeliveryStatus(),alerts:db.listActiveAlerts(),outbox:db.db.prepare('SELECT last_error FROM notification_outbox').all()}));
   db.db.close();`;
  const result=await fixture.run(code,{TEST_SMTP_SETTINGS:JSON.stringify(settings),HYPERWATCH_SMTP_ALLOWLIST:relayPolicy(settings),HYPERWATCH_DATA_DIR:dir,NODE_ENV:'test',HYPERWATCH_COLLECTOR_MODE:'mock'});
  const evidence=JSON.parse(result.stdout.match(/RESULT=(.*)/)[1]);
  assert.equal(state().authenticated,true);
  assert.equal(evidence.status,200);assert.equal(evidence.role,'Reader');
  assert.match(evidence.outbox[0].last_error,/SMTP 550/);
  assert.match(JSON.stringify(evidence.delivery),/response text redacted/);
  assert.match(evidence.body,/response text redacted/);
  for(const secret of [password,encoded])assert.equal((result.stdout+result.stderr).includes(secret),false);
 });}finally {fs.rmSync(dir,{recursive:true,force:true,maxRetries:5,retryDelay:100});}
});
