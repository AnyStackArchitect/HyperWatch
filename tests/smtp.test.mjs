// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import tls from 'node:tls';
import {readFile} from 'node:fs/promises';
import {tlsFixture} from './tls-fixture.mjs';
import {sendMail, testSmtpConnection} from '../src/smtp.mjs';
import {resolveSmtpDestination} from '../src/smtp-policy.mjs';

const smtpSource=await readFile(new URL('../src/smtp.mjs',import.meta.url),'utf8');
const relayPolicy=(host,port,{addresses=net.isIP(host)?[host]:undefined,tlsServername=host}={})=>JSON.stringify([
  {host,port,...(addresses?{addresses}:{}),tlsServername}
]);
const approveTestRelay=(host,port)=>{process.env.HYPERWATCH_SMTP_ALLOWLIST=relayPolicy(host,port);};

test('SMTP relay policy rejects unlisted destinations before DNS resolution', async () => {
  let lookups=0;
  await assert.rejects(
    resolveSmtpDestination(
      {host:'127.0.0.1',port:25},
      {allowlist:relayPolicy('smtp.example.com',587),lookup:async()=>{lookups++;return [{address:'127.0.0.1',family:4}];}}
    ),
    /does not approve this destination/
  );
  assert.equal(lookups,0);
});

test('SMTP relay policy rejects special DNS results without exact address approval', async () => {
  for (const address of ['127.0.0.1','169.254.169.254','10.20.30.40','::ffff:127.0.0.1','fc00::25']) {
    await assert.rejects(
      resolveSmtpDestination(
        {host:'smtp.example.com',port:25},
        {allowlist:relayPolicy('smtp.example.com',25),lookup:async()=>[{address,family:net.isIP(address)}]}
      ),
      /does not approve any resolved relay address/
    );
  }
  await assert.rejects(
    resolveSmtpDestination(
      {host:'127.0.0.1',port:25},
      {allowlist:JSON.stringify([{host:'127.0.0.1',port:25}])}
    ),
    /does not approve any resolved relay address/
  );
});

test('SMTP relay policy pins exact internal addresses and TLS identity', async () => {
  const destination=await resolveSmtpDestination(
    {host:'relay.internal.example',port:587},
    {
      allowlist:relayPolicy('relay.internal.example',587,{addresses:['10.20.30.40'],tlsServername:'smtp-cert.internal.example'}),
      lookup:async(host,options)=>{
        assert.equal(host,'relay.internal.example');
        assert.deepEqual(options,{all:true,verbatim:true});
        return [{address:'10.20.30.40',family:4},{address:'127.0.0.1',family:4}];
      }
    }
  );
  assert.deepEqual(destination,{address:'10.20.30.40',family:4,tlsServername:'smtp-cert.internal.example'});
});

test('SMTP relay policy preserves approved public hostname delivery', async () => {
  const destination=await resolveSmtpDestination(
    {host:'SMTP.EXAMPLE.COM.',port:587},
    {allowlist:relayPolicy('smtp.example.com',587),lookup:async()=>[{address:'8.8.8.8',family:4}]}
  );
  assert.deepEqual(destination,{address:'8.8.8.8',family:4,tlsServername:'smtp.example.com'});
});

test('SMTP relay policy without an allowlist keeps public relays on mail ports', async () => {
  for (const port of [25,465,587,2525]) {
    const destination=await resolveSmtpDestination(
      {host:'smtp.example.com',port},
      {allowlist:undefined,lookup:async()=>[{address:'8.8.8.8',family:4}]}
    );
    assert.deepEqual(destination,{address:'8.8.8.8',family:4,tlsServername:'smtp.example.com'});
  }
});

test('SMTP relay policy without an allowlist refuses other ports and internal addresses', async () => {
  let lookups=0;
  for (const port of [22,80,443,3389,6379,8080]) {
    await assert.rejects(
      resolveSmtpDestination({host:'smtp.example.com',port},{allowlist:'',lookup:async()=>{lookups++;return [{address:'8.8.8.8',family:4}];}}),
      /allows only ports 25, 465, 587 and 2525 until HYPERWATCH_SMTP_ALLOWLIST is set/
    );
  }
  assert.equal(lookups,0);
  for (const address of ['127.0.0.1','10.0.0.25','169.254.169.254','192.168.1.10','::1','fc00::25','::ffff:10.0.0.25']) {
    await assert.rejects(
      resolveSmtpDestination({host:'smtp.example.com',port:587},{allowlist:'  ',lookup:async()=>[{address,family:net.isIP(address)}]}),
      /Internal relays must be listed/
    );
  }
});

test('SMTP relay policy accepts public IPv4 and IPv6 results under an allowlist', async () => {
  for (const [address,family] of [['8.8.8.8',4],['2001:4860:4860::8888',6]]) {
    const destination=await resolveSmtpDestination(
      {host:'smtp.example.com',port:587},
      {allowlist:relayPolicy('smtp.example.com',587),lookup:async()=>[{address,family}]}
    );
    assert.equal(destination.address,address);
  }
});

test('SMTP provider sends multipart HTML and plain-text alternatives', async () => {
  let transcript = '';
  const server = net.createServer(socket => {
    socket.write('220 test.local ESMTP\r\n');
    let dataMode = false;
    let buffer = '';
    socket.on('data', chunk => {
      buffer += chunk.toString();
      while (buffer.includes('\r\n')) {
        const index = buffer.indexOf('\r\n');
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 2);
        transcript += line + '\n';

        if (dataMode) {
          if (line === '.') {
            dataMode = false;
            socket.write('250 queued\r\n');
          }
          continue;
        }

        if (/^EHLO /.test(line)) socket.write('250-test.local\r\n250 SIZE 1000000\r\n');
        else if (/^MAIL FROM:/.test(line)) socket.write('250 ok\r\n');
        else if (/^RCPT TO:/.test(line)) socket.write('250 ok\r\n');
        else if (line === 'DATA') {
          dataMode = true;
          socket.write('354 end with dot\r\n');
        } else if (line === 'QUIT') {
          socket.write('221 bye\r\n');
          socket.end();
        }
      }
    });
  });

  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  approveTestRelay('127.0.0.1',port);

  try {
    await sendMail(
      {
        host:'127.0.0.1',
        port,
        security:'none',
        username:'',
        password:'',
        from:'hyperwatch@test.local',
        to:'ops@test.local',
        senderName:'HyperWatch'
      },
      {
        subject:'[HyperWatch] [CRITICAL] CSV alert',
        text:'CSV01 is full',
        html:'<html><body><strong>CSV01 is full</strong></body></html>'
      }
    );

    assert.match(transcript, /MAIL FROM:<hyperwatch@test\.local>/);
    assert.match(transcript, /RCPT TO:<ops@test\.local>/);
    assert.match(transcript, /From: HyperWatch <hyperwatch@test\.local>/);
    assert.match(transcript, /Subject: \[HyperWatch\] \[CRITICAL\] CSV alert/);
    assert.match(transcript, /Content-Type: multipart\/alternative/);
    assert.match(transcript, /Content-Type: text\/plain; charset=UTF-8/);
    assert.match(transcript, /Content-Type: text\/html; charset=UTF-8/);
    assert.match(transcript, new RegExp(Buffer.from('CSV01 is full').toString('base64')));
    const htmlBase64 = Buffer.from('<html><body><strong>CSV01 is full</strong></body></html>').toString('base64');
    assert.ok(transcript.includes(htmlBase64.slice(0, 40)));
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('a refusal sent as a bare code does not stop delivery to the next recipient',async()=>{
  let sent=0,recipients=0;
  const server=net.createServer(socket=>{
    let buffer='',dataMode=false;
    socket.on('error',()=>{});
    socket.write('220 local.test\r\n');
    socket.on('data',chunk=>{
      const lines=(buffer+chunk).split('\r\n');buffer=lines.pop();
      for(const line of lines){
        if(dataMode){if(line==='.'){sent++;dataMode=false;socket.write('250 ok\r\n');}}
        // The first reply is split inside its final code, so "25" must not end it.
        else if(line.startsWith('EHLO')){socket.write('250-local.test\r\n25');setTimeout(()=>socket.write('0\r\n'),15);}
        else if(line.startsWith('RCPT TO'))socket.write(++recipients===1?'550\r\n':'250\r\n');
        else if(line==='DATA'){dataMode=true;socket.write('354 go\r\n');}
        else if(line==='QUIT')socket.end('221 bye\r\n');
        else socket.write('250 ok\r\n');
      }
    });
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const port=server.address().port;approveTestRelay('127.0.0.1',port);
  try{
    const result=await sendMail({host:'127.0.0.1',port,timeoutMs:2000,security:'none',username:'',password:'',
      from:'hyperwatch@test.local',to:'a@test.local,b@test.local'},{subject:'fixture',text:'fixture'});
    assert.deepEqual([result.accepted,result.refused,sent],[['b@test.local'],['a@test.local'],1]);
  }finally{await new Promise(resolve=>server.close(resolve));}
});

test('SMTP arms the DATA completion reply listener before writing the message terminator',()=>{
  const arm=smtpSource.indexOf('const dataReply = readReply(socket)');
  const write=smtpSource.indexOf("socket.write(dotStuff(built.body) + '\\r\\n.\\r\\n')");
  const awaitReply=smtpSource.indexOf('const done = await dataReply');
  assert.ok(arm>=0 && write>arm && awaitReply>write,'DATA reply listener must be attached before the message body is written');
});

test('SMTP rejects header injection', async () => {
  await assert.rejects(
    sendMail(
      {host:'127.0.0.1',port:25,security:'none',username:'',password:'',from:'hyperwatch@test.local',to:'ops@test.local'},
      {subject:'Alert\r\nBcc: attacker@example.com',text:'x'}
    ),
    /cannot contain CR\/LF/
  );
});

test('SMTP rejects sender-name injection', async () => {
  await assert.rejects(
    sendMail(
      {host:'127.0.0.1',port:25,security:'none',username:'',password:'',from:'hyperwatch@test.local',to:'ops@test.local',senderName:'HyperWatch\r\nBcc: attacker@example.com'},
      {subject:'Alert',text:'x'}
    ),
    /cannot contain CR\/LF/
  );
});

test('SMTP times out instead of stalling a poll forever', async () => {
  const server = net.createServer(() => {});
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port;
  approveTestRelay('127.0.0.1',port);
  const started = Date.now();

  try {
    await assert.rejects(
      sendMail(
        {host:'127.0.0.1',port,security:'none',username:'',password:'',from:'hyperwatch@test.local',to:'ops@test.local',timeoutMs:1000},
        {subject:'Timeout test',text:'x'}
      ),
      /timed out/
    );
    assert.ok(Date.now() - started < 5000);
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});


test('SMTP rejects whitespace and display syntax in envelope addresses', async () => {
  await assert.rejects(
    sendMail(
      {host:'127.0.0.1',port:25,security:'none',username:'',password:'',from:'Hyper Watch <hyperwatch@test.local>',to:'ops@test.local'},
      {subject:'Alert',text:'x'}
    ),
    /Invalid SMTP from address/
  );
});

test('SMTP aborts an oversized server reply', async () => {
  const server = net.createServer(socket => {
    socket.write('220 test.local ESMTP\r\n');
    socket.on('data', chunk => {
      if (/EHLO/.test(chunk.toString())) {
        socket.write('250-' + 'x'.repeat(70 * 1024) + '\r\n');
      }
    });
  });
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  const port=server.address().port;
  approveTestRelay('127.0.0.1',port);
  try {
    await assert.rejects(
      sendMail(
        {host:'127.0.0.1',port,security:'none',username:'',password:'',from:'hyperwatch@test.local',to:'ops@test.local',timeoutMs:2000},
        {subject:'Large reply',text:'x'}
      ),
      /exceeded 64 KB/
    );
  } finally {
    await new Promise(resolve=>server.close(resolve));
  }
});


test('SMTP waits for a complete CRLF-terminated reply when TCP splits a status line', async () => {
  const server = net.createServer(socket => {
    socket.write('220 test.local ESMTP\r\n');
    let buffer = '';
    socket.on('data', chunk => {
      buffer += chunk.toString();
      while (buffer.includes('\r\n')) {
        const index = buffer.indexOf('\r\n');
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 2);

        if (/^EHLO /.test(line)) {
          socket.write('250 split reply');
          setTimeout(() => socket.write('\r\n'), 25);
        } else if (/^MAIL FROM:/.test(line)) socket.write('250 ok\r\n');
        else if (/^RCPT TO:/.test(line)) socket.write('250 ok\r\n');
        else if (line === 'DATA') socket.write('354 continue\r\n');
        else if (line === '.') socket.write('250 queued\r\n');
        else if (line === 'QUIT') {
          socket.write('221 bye\r\n');
          socket.end();
        }
      }
    });
  });

  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  const port=server.address().port;
  approveTestRelay('127.0.0.1',port);
  try {
    await sendMail(
      {host:'127.0.0.1',port,security:'none',username:'',password:'',from:'hyperwatch@test.local',to:'ops@test.local',timeoutMs:2000},
      {subject:'Split reply',text:'x'}
    );
  } finally {
    await new Promise(resolve=>server.close(resolve));
  }
});


test('SMTP connection test authenticates without sending a message', async () => {
  const commands=[];
  let authStep=0;
  const fixture=tlsFixture();
  const server=tls.createServer(fixture.options,socket=>{
    socket.on('error',error=>{assert.equal(error.code,'ECONNRESET');});
    socket.write('220 test.local ESMTP\r\n');
    let buffer='';
    socket.on('data',chunk=>{
      buffer+=chunk.toString();
      while(buffer.includes('\r\n')){
        const index=buffer.indexOf('\r\n');
        const line=buffer.slice(0,index);
        buffer=buffer.slice(index+2);
        commands.push(line);
        if(/^EHLO /.test(line)) socket.write('250 test.local\r\n');
        else if(line==='AUTH LOGIN'){authStep=1;socket.write('334 VXNlcm5hbWU6\r\n');}
        else if(authStep===1){authStep=2;socket.write('334 UGFzc3dvcmQ6\r\n');}
        else if(authStep===2){authStep=0;socket.write('235 authenticated\r\n');}
        else if(line==='QUIT'){socket.write('221 bye\r\n');socket.end();}
      }
    });
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const port=server.address().port;
  try{
    const result=await fixture.connect({
      host:'127.0.0.1',port,security:'tls',auth:'login',
      username:'svc-hyperwatch',password:'secret',timeoutMs:2000
    });
    assert.deepEqual(result,{ok:true,security:'tls',auth:'login'});
    assert.ok(commands.includes('AUTH LOGIN'));
    assert.equal(commands.some(line=>/^MAIL FROM:/.test(line)),false);
    assert.equal(commands.at(-1),'QUIT');
  }finally{
    await new Promise(resolve=>server.close(resolve));
    fixture.close();
  }
});

test('SMTP LOGIN authentication requires both username and password before connecting', async () => {
  await assert.rejects(
    testSmtpConnection({host:'127.0.0.1',port:25,security:'none',auth:'login',username:'svc',password:''}),
    /password is required/
  );
  await assert.rejects(
    testSmtpConnection({host:'127.0.0.1',port:25,security:'none',auth:'login',username:'',password:'secret'}),
    /username is required/
  );
});

test('legacy SMTP settings with a username still infer LOGIN authentication', async () => {
  let sawAuth=false;
  let authStep=0;
  const fixture=tlsFixture();
  const server=tls.createServer(fixture.options,socket=>{
    socket.on('error',error=>{assert.equal(error.code,'ECONNRESET');});
    socket.write('220 test.local ESMTP\r\n');
    let buffer='';
    socket.on('data',chunk=>{
      buffer+=chunk.toString();
      while(buffer.includes('\r\n')){
        const index=buffer.indexOf('\r\n');
        const line=buffer.slice(0,index);
        buffer=buffer.slice(index+2);
        if(/^EHLO /.test(line)) socket.write('250 test.local\r\n');
        else if(line==='AUTH LOGIN'){sawAuth=true;authStep=1;socket.write('334 VXNlcm5hbWU6\r\n');}
        else if(authStep===1){authStep=2;socket.write('334 UGFzc3dvcmQ6\r\n');}
        else if(authStep===2){authStep=0;socket.write('235 authenticated\r\n');}
        else if(line==='QUIT'){socket.write('221 bye\r\n');socket.end();}
      }
    });
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const port=server.address().port;
  try{
    await fixture.connect({host:'127.0.0.1',port,security:'tls',username:'legacy',password:'legacy-secret',timeoutMs:2000});
    assert.equal(sawAuth,true);
  }finally{
    await new Promise(resolve=>server.close(resolve));
    fixture.close();
  }
});


test('SMTP treats a 250 DATA response as delivered even if QUIT fails afterward', async () => {
  let accepted = 0;
  const server = net.createServer(socket => {
    socket.write('220 test.local ESMTP\r\n');
    let dataMode = false;
    let buffer = '';
    socket.on('data', chunk => {
      buffer += chunk.toString();
      while (buffer.includes('\r\n')) {
        const index = buffer.indexOf('\r\n');
        const line = buffer.slice(0, index);
        buffer = buffer.slice(index + 2);

        if (dataMode) {
          if (line === '.') {
            dataMode = false;
            accepted++;
            socket.write('250 queued\r\n');
          }
          continue;
        }

        if (/^EHLO /.test(line)) socket.write('250 test.local\r\n');
        else if (/^MAIL FROM:/.test(line)) socket.write('250 ok\r\n');
        else if (/^RCPT TO:/.test(line)) socket.write('250 ok\r\n');
        else if (line === 'DATA') {
          dataMode = true;
          socket.write('354 continue\r\n');
        } else if (line === 'QUIT') {
          socket.destroy();
        }
      }
    });
  });

  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  const port=server.address().port;
  approveTestRelay('127.0.0.1',port);
  try {
    await sendMail(
      {host:'127.0.0.1',port,security:'none',auth:'none',username:'',password:'',from:'hyperwatch@test.local',to:'ops@test.local',timeoutMs:1000},
      {subject:'Accepted before QUIT',text:'x'}
    );
    assert.equal(accepted,1);
  } finally {
    await new Promise(resolve=>server.close(resolve));
  }
});


test('HW-14 password authentication never opens a plain transport, including inferred LOGIN',async()=>{
 let connections=0;const server=net.createServer(socket=>{connections++;socket.destroy();});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 try{
  for(const auth of ['login',undefined])await assert.rejects(testSmtpConnection({
   host:'127.0.0.1',port:server.address().port,security:'none',auth,username:'test',password:'not-a-real-password'
  }),/verified TLS/);
  assert.equal(connections,0);
 }finally{await new Promise(resolve=>server.close(resolve));}
});

test('SMTP authentication failures redact server-echoed credential payloads',async()=>{
 const fixture=tlsFixture();
 const password='smtp-regression-secret';
 const encodedPassword=Buffer.from(password).toString('base64');
 let authStep=0;
 const server=tls.createServer(fixture.options,socket=>{
  socket.write('220 test.local ESMTP\r\n');
  let buffer='';
  socket.on('data',chunk=>{
   buffer+=chunk.toString();
   while(buffer.includes('\r\n')){
    const index=buffer.indexOf('\r\n');
    const line=buffer.slice(0,index);
    buffer=buffer.slice(index+2);
    if(/^EHLO /.test(line)) socket.write('250 test.local\r\n');
    else if(line==='AUTH LOGIN'){authStep=1;socket.write('334 VXNlcm5hbWU6\r\n');}
    else if(authStep===1){authStep=2;socket.write('334 UGFzc3dvcmQ6\r\n');}
    else if(authStep===2){authStep=0;socket.write('535 rejected '+line+'\r\n');}
   }
  });
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 try{
  let failure;
  try{
   await fixture.connect({host:'127.0.0.1',port:server.address().port,security:'tls',auth:'login',username:'svc-hyperwatch',password,timeoutMs:2000});
  }catch(error){failure=error;}
  assert.ok(failure,'authentication failure was expected');
  const exposed=[failure?.message,failure?.stderr,failure?.stdout].filter(Boolean).join(' ');
  assert.match(exposed,/authentication response text redacted/);
  assert.doesNotMatch(exposed,new RegExp(password));
  assert.doesNotMatch(exposed,new RegExp(encodedPassword));
 }finally{
  await new Promise(resolve=>server.close(resolve));
  fixture.close();
 }
});

test('HW-14 untrusted TLS cannot send SMTP credentials',async()=>{
 const fixture=tlsFixture();let bytes='';
 const server=tls.createServer(fixture.options,socket=>{socket.write('220 test.local ESMTP\r\n');socket.on('data',chunk=>{bytes+=chunk;});});
 server.on('tlsClientError',()=>{});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 try{
  await assert.rejects(fixture.connect({host:'127.0.0.1',port:server.address().port,security:'tls',auth:'login',username:'test',password:'not-a-real-password'},{trusted:false}));
  assert.equal(bytes,'');
 }finally{await new Promise(resolve=>server.close(resolve));fixture.close();}
});

test('SMTP relay policy offers only approved fallback addresses and alternates families',async()=>{
  const lookup=async()=>[
    {address:'2001:4860:4860::8888',family:6},{address:'2001:4860:4860::8844',family:6},
    {address:'10.0.0.25',family:4},{address:'8.8.8.8',family:4},{address:'8.8.4.4',family:4}
  ];
  const destination=await resolveSmtpDestination({host:'smtp.example.com',port:587},{allowlist:'',lookup});
  assert.deepEqual(destination,{address:'2001:4860:4860::8888',family:6,tlsServername:'smtp.example.com',
    fallbacks:[{address:'8.8.8.8',family:4},{address:'2001:4860:4860::8844',family:6}]});
});

test('SMTP delivers through the next approved address when the first refuses',async()=>{
  const server=net.createServer(socket=>{
    socket.write('220 test ESMTP\r\n');
    socket.on('data',data=>{for(const line of data.toString().split('\r\n').filter(Boolean))socket.write(line.startsWith('QUIT')?'221 bye\r\n':'250 ok\r\n');});
    socket.on('error',()=>{});
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const {port}=server.address();
  const saved=process.env.HYPERWATCH_SMTP_ALLOWLIST;
  process.env.HYPERWATCH_SMTP_ALLOWLIST=JSON.stringify([{host:'localhost',port,addresses:['::1','127.0.0.1']}]);
  try{
    const destination=await resolveSmtpDestination({host:'localhost',port},{lookup:async()=>[{address:'::1',family:6},{address:'127.0.0.1',family:4}]});
    assert.deepEqual(destination.fallbacks,[{address:'127.0.0.1',family:4}]);
    assert.deepEqual(await testSmtpConnection({host:'localhost',port,security:'none',timeoutMs:2000}),{ok:true,security:'none',auth:'none'});
  }finally{
    if(saved===undefined)delete process.env.HYPERWATCH_SMTP_ALLOWLIST;else process.env.HYPERWATCH_SMTP_ALLOWLIST=saved;
    await new Promise(resolve=>server.close(resolve));
  }
});

test('SMTP folds long subjects and recipient lists below the line limit',async()=>{
  let data='';
  const server=net.createServer(socket=>{
    socket.write('220 test ESMTP\r\n');let inData=false,buffer='';
    socket.on('data',chunk=>{
      buffer+=chunk;
      while(buffer.includes('\r\n')){
        const line=buffer.slice(0,buffer.indexOf('\r\n'));buffer=buffer.slice(line.length+2);
        if(inData){if(line==='.'){inData=false;socket.write('250 queued\r\n');}else data+=line+'\r\n';}
        else if(line==='DATA'){inData=true;socket.write('354 go\r\n');}
        else socket.write(line==='QUIT'?'221 bye\r\n':'250 ok\r\n');
      }
    });
    socket.on('error',()=>{});
  });
  await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
  const {port}=server.address();approveTestRelay('127.0.0.1',port);
  const subject='[HyperWatch] '+'Datenträger 😀 voll, '.repeat(60);
  const to=Array.from({length:60},(_,i)=>`operator-number-${i}@test.example`);
  try{
    await sendMail({host:'127.0.0.1',port,security:'none',from:'hyperwatch@test.local',to:to.join(', ')},{subject,text:'body'});
    assert.ok(data.split('\r\n').every(line=>line.length<=78),'a header line is too long');
    const headers=data.slice(0,data.indexOf('\r\n\r\n')).replace(/\r\n /g,' ');
    const encoded=headers.match(/^Subject: (.*)$/m)[1];
    assert.equal(encoded.split(' ').map(word=>Buffer.from(word.match(/^=\?UTF-8\?B\?(.*)\?=$/)[1],'base64').toString('utf8')).join(''),subject);
    assert.equal(headers.match(/^To: (.*)$/m)[1],to.join(', '));
  }finally{await new Promise(resolve=>server.close(resolve));}
});
