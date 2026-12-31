// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const secretRefPattern=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const vaultFormatVersion=1;
const aadPrefix='HyperWatch-Collector-Vault-v1';
export const COLLECTOR_VAULT_KEY_BYTES=32;
export const COLLECTOR_VAULT_RECORD_MAX_BYTES=1024*1024;

const defaultRoot=()=>path.resolve(
  process.env.NODE_ENV==='test' && process.env.HYPERWATCH_COLLECTOR_VAULT_DIR
    ? process.env.HYPERWATCH_COLLECTOR_VAULT_DIR
    : path.join(process.env.ProgramData || 'C:\\ProgramData','HyperWatch-CollectorVault')
);

const clean=value=>String(value??'').trim();
const validBound=value=>{
  const text=clean(value);
  return Boolean(text && text.length<=512 && !/[\r\n\0]/.test(text));
};
const assertRegularFile=(file,label)=>{
  const stat=fs.lstatSync(file);
  if(!stat.isFile()||stat.isSymbolicLink()||Number(stat.nlink||0)!==1)throw new Error(`${label} must be a single-link regular file.`);
};
const assertDirectory=(dir,label)=>{
  const stat=fs.lstatSync(dir);
  if(!stat.isDirectory()||stat.isSymbolicLink())throw new Error(`${label} must be a regular directory.`);
};
const readBoundedFile=(file,label,maxBytes,encoding=null)=>{
  const fd=fs.openSync(file,'r');
  try{
    const stat=fs.fstatSync(fd);
    if(!stat.isFile()||Number(stat.nlink||0)!==1)throw new Error(`${label} must be a single-link regular file.`);
    if(!Number.isSafeInteger(stat.size)||stat.size<0||stat.size>maxBytes)throw new Error(`${label} exceeds its ${maxBytes}-byte limit.`);
    const buffer=Buffer.allocUnsafe(maxBytes+1);
    let total=0,count=0;
    while(total<buffer.length&&(count=fs.readSync(fd,buffer,total,buffer.length-total,null))>0)total+=count;
    if(total>maxBytes||fs.readSync(fd,Buffer.allocUnsafe(1),0,1,null)>0)throw new Error(`${label} exceeds its ${maxBytes}-byte limit.`);
    const value=buffer.subarray(0,total);
    return encoding?value.toString(encoding):Buffer.from(value);
  }finally{fs.closeSync(fd);}
};
const encode=value=>Buffer.from(value).toString('base64');
const decode=value=>Buffer.from(String(value||''),'base64');

function normalizeBinding({targetId,endpoint,username}){
  const id=clean(targetId),host=clean(endpoint),user=clean(username);
  if(!validBound(id)||id.length>128)throw new Error('Vault target ID is invalid.');
  if(!validBound(host)||host.length>255)throw new Error('Vault endpoint is invalid.');
  if(!validBound(user)||user.length>256)throw new Error('Vault username is invalid.');
  return {targetId:id,endpoint:host.toLowerCase(),username:user};
}

export function collectorVaultDefaultRoot(){return defaultRoot();}

export function createCollectorVault({root=defaultRoot()}={}){
  const vaultRoot=path.resolve(root);
  const keyPath=path.join(vaultRoot,'vault.key');
  const secretsPath=path.join(vaultRoot,'secrets');

  const readKey=()=>{
    if(!fs.existsSync(keyPath))throw new Error('Collector vault key is missing.');
    assertRegularFile(keyPath,'Collector vault key');
    const key=readBoundedFile(keyPath,'Collector vault key',COLLECTOR_VAULT_KEY_BYTES);
    if(key.length!==COLLECTOR_VAULT_KEY_BYTES)throw new Error('Collector vault key length is invalid.');
    return key;
  };
  const ensureLayout=()=>{
    if(!fs.existsSync(vaultRoot))throw new Error('Collector vault root is missing.');
    assertDirectory(vaultRoot,'Collector vault root');
    if(!fs.existsSync(secretsPath))throw new Error('Collector vault secrets directory is missing.');
    assertDirectory(secretsPath,'Collector vault secrets directory');
    readKey();
  };
  const secretPath=secretRef=>{
    if(!secretRefPattern.test(String(secretRef||'')))throw new Error('Collector vault secret reference is invalid.');
    return path.join(secretsPath,`${secretRef}.json`);
  };
  const decryptRecord=(record,expected={})=>{
    if(!record||typeof record!=='object'||Array.isArray(record)||record.formatVersion!==vaultFormatVersion||record.algorithm!=='aes-256-gcm'){
      throw new Error('Collector vault record format is invalid.');
    }
    const secretRef=String(record.secretRef||'');
    if(!secretRefPattern.test(secretRef))throw new Error('Collector vault record secret reference is invalid.');
    const iv=decode(record.iv),tag=decode(record.tag),ciphertext=decode(record.ciphertext);
    if(iv.length!==12||tag.length!==16||ciphertext.length<1)throw new Error('Collector vault ciphertext metadata is invalid.');
    const key=readKey();
    let plaintext;
    try{
      const decipher=crypto.createDecipheriv('aes-256-gcm',key,iv);
      decipher.setAAD(Buffer.from(`${aadPrefix}\0${secretRef}`,'utf8'));
      decipher.setAuthTag(tag);
      plaintext=Buffer.concat([decipher.update(ciphertext),decipher.final()]);
    }finally{key.fill(0);}
    let payload;
    try{payload=JSON.parse(plaintext.toString('utf8'));}finally{plaintext.fill(0);}
    if(!payload||payload.formatVersion!==vaultFormatVersion||payload.secretRef!==secretRef||payload.targetType!=='standalone'){
      throw new Error('Collector vault decrypted payload identity is invalid.');
    }
    const binding=normalizeBinding(payload);
    if(expected.targetId && binding.targetId!==String(expected.targetId))throw new Error('Collector vault secret is bound to a different target.');
    if(expected.endpoint && binding.endpoint!==String(expected.endpoint).trim().toLowerCase())throw new Error('Collector vault secret is bound to a different endpoint.');
    if(expected.username && binding.username.localeCompare(String(expected.username),undefined,{sensitivity:'accent'})!==0)throw new Error('Collector vault secret is bound to a different username.');
    const password=String(payload.password||'');
    if(!password||password.length>4096||/[\r\n\0]/.test(password))throw new Error('Collector vault decrypted password is invalid.');
    return {...binding,secretRef,password,createdAt:String(payload.createdAt||'')};
  };
  const readRecord=secretRef=>{
    ensureLayout();
    const file=secretPath(secretRef);
    if(!fs.existsSync(file))throw new Error('Collector vault secret was not found.');
    assertRegularFile(file,'Collector vault secret');
    let record;
    try{record=JSON.parse(readBoundedFile(file,'Collector vault secret record',COLLECTOR_VAULT_RECORD_MAX_BYTES,'utf8'));}catch(error){
      if(String(error?.message||'').includes('exceeds'))throw error;
      throw new Error('Collector vault secret record is invalid JSON.');
    }
    return record;
  };

  return {
    root:vaultRoot,
    status(){
      ensureLayout();
      const refs=[];
      for(const entry of fs.readdirSync(secretsPath,{withFileTypes:true})){
        if(!entry.isFile()||!secretRefPattern.test(entry.name.replace(/\.json$/i,''))||!entry.name.toLowerCase().endsWith('.json')){
          throw new Error('Collector vault contains an unrecognized entry.');
        }
        const ref=entry.name.slice(0,-5);
        const record=readRecord(ref);
        const decrypted=decryptRecord(record);
        refs.push({secretRef:ref,targetId:decrypted.targetId,endpoint:decrypted.endpoint,username:decrypted.username});
      }
      return {ok:true,formatVersion:vaultFormatVersion,secretCount:refs.length,secrets:refs};
    },
    create({targetId,endpoint,username,password,secretRef=crypto.randomUUID()}){
      ensureLayout();
      const binding=normalizeBinding({targetId,endpoint,username});
      const secret=String(password||'');
      if(!secret||secret.length>4096||/[\r\n\0]/.test(secret))throw new Error('Vault password is invalid.');
      secretPath(secretRef); // Validate the caller's durable reservation before encryption.
      const payload={formatVersion:vaultFormatVersion,secretRef,targetType:'standalone',...binding,password:secret,createdAt:new Date().toISOString()};
      const key=readKey(),iv=crypto.randomBytes(12);
      let plaintext=Buffer.from(JSON.stringify(payload),'utf8');
      let ciphertext,tag;
      try{
        const cipher=crypto.createCipheriv('aes-256-gcm',key,iv);
        cipher.setAAD(Buffer.from(`${aadPrefix}\0${secretRef}`,'utf8'));
        ciphertext=Buffer.concat([cipher.update(plaintext),cipher.final()]);
        tag=cipher.getAuthTag();
      }finally{key.fill(0);plaintext.fill(0);}
      const record={formatVersion:vaultFormatVersion,algorithm:'aes-256-gcm',secretRef,iv:encode(iv),tag:encode(tag),ciphertext:encode(ciphertext)};
      const file=secretPath(secretRef);
      fs.writeFileSync(file,JSON.stringify(record),{encoding:'utf8',flag:'wx',mode:0o600});
      try{
        assertRegularFile(file,'Collector vault secret');
        const verify=decryptRecord(readRecord(secretRef),binding);
        return {secretRef,targetId:verify.targetId,endpoint:verify.endpoint,username:verify.username};
      }catch(error){
        try{fs.rmSync(file,{force:true});}catch{}
        throw error;
      }
    },
    read({secretRef,targetId,endpoint,username}){
      return decryptRecord(readRecord(secretRef),{targetId,endpoint,username});
    },
    remove({secretRef,targetId,endpoint,username}){
      ensureLayout();
      const binding=normalizeBinding({targetId,endpoint,username});
      const file=secretPath(secretRef);
      try{fs.lstatSync(file);}catch(error){
        // A retry after vault success / database failure may find no secret.
        // Only proven absence in a validated vault counts as completed deletion.
        if(error?.code==='ENOENT')return {ok:true,secretRef,targetId:binding.targetId,alreadyAbsent:true};
        throw error;
      }
      const decrypted=decryptRecord(readRecord(secretRef),binding);
      fs.rmSync(file,{force:false});
      if(fs.existsSync(file))throw new Error('Collector vault secret deletion could not be proven.');
      return {ok:true,secretRef,targetId:decrypted.targetId};
    }
  };
}
