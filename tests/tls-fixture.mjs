// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {execFileSync,execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {pathToFileURL} from 'node:url';
const exec=promisify(execFile);
// Disposable test CA/key. Never production trust material or a global trust override.
export function tlsFixture(){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hyperwatch-test-tls-'));
 const key=path.join(dir,'key.pem'),cert=path.join(dir,'cert.pem');
 const windowsOpenSSL='C:\\Program Files\\Git\\usr\\bin\\openssl.exe';
 const openssl=process.platform==='win32'&&fs.existsSync(windowsOpenSSL)?windowsOpenSSL:'openssl';
 try{execFileSync(openssl,['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=IP:127.0.0.1,DNS:localhost','-keyout',key,'-out',cert],{stdio:'pipe'});}
 catch(error){fs.rmSync(dir,{recursive:true,force:true});throw error;}
 return{
  options:{key:fs.readFileSync(key),cert:fs.readFileSync(cert)},
  async run(code,extraEnv={}){
   const env={...process.env,...extraEnv};delete env.NODE_TLS_REJECT_UNAUTHORIZED;
   env.NODE_EXTRA_CA_CERTS=cert;
   return exec(process.execPath,['--input-type=module','-e',code],{env,timeout:15000});
  },
  async connect(settings,{trusted=true}={}){
   const module=pathToFileURL(path.resolve('src/smtp.mjs')).href;
   const settingsEnv='HYPERWATCH_TLS_FIXTURE_SMTP_SETTINGS';
   const code=`import {testSmtpConnection} from ${JSON.stringify(module)};const raw=process.env.${settingsEnv};delete process.env.${settingsEnv};console.log(JSON.stringify(await testSmtpConnection(JSON.parse(raw))));`;
   const env={...process.env};delete env.NODE_TLS_REJECT_UNAUTHORIZED;delete env.NODE_EXTRA_CA_CERTS;
   env[settingsEnv]=JSON.stringify(settings);
   env.HYPERWATCH_SMTP_ALLOWLIST=JSON.stringify([{
    host:settings.host,
    port:settings.port,
    ...(net.isIP(settings.host)?{addresses:[settings.host]}:{}),
    tlsServername:settings.host
   }]);
   if(trusted)env.NODE_EXTRA_CA_CERTS=cert;
   const result=await exec(process.execPath,['--input-type=module','-e',code],{env,timeout:15000});
   return JSON.parse(result.stdout.trim());
  },
  close(){fs.rmSync(dir,{recursive:true,force:true});}
 };
}
