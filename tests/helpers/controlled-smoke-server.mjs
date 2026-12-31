// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {getSetting,saveSetting} from '../../src/db.mjs';
import {setMockCollectionBarrier} from '../../src/mock.mjs';
if(!process.send)throw new Error('A parent fixture IPC channel is required.');
let held=null;
process.on('message',message=>{
  if(message?.type==='arm'){
    if(held)throw new Error('Collection fixture is already armed.');
    let release;
    const wait=new Promise(resolve=>{release=resolve;});
    held={id:message.id,wait,release,entered:false};
    process.send({type:'armed',id:message.id});
  }else if(message?.type==='release'){
    if(!held || held.id!==message.id)throw new Error('Collection fixture identity differs.');
    held.release();held=null;
    process.send({type:'released',id:message.id});
  }else if(message?.type==='approve-certificate'){
    // Mock VMs have no RDP listener to read, so store the approval an Admin
    // would record. tests/rdp-certificate.test.mjs covers the approval route.
    const {clusterId,vmId,target,fingerprint}=message;
    const saved=getSetting('remote-access-certificates',{});
    saveSetting('remote-access-certificates',{...saved,[clusterId]:{...saved[clusterId],
      [vmId]:{target,fingerprint,approvedBy:'CONTOSO\\smoke-admin',approvedAt:new Date().toISOString()}}});
    process.send({type:'certificate-approved',id:message.id});
  }
});
setMockCollectionBarrier(async()=>{
  const current=held;if(!current)return;
  if(!current.entered){current.entered=true;process.send({type:'entered',id:current.id});}
  let timer;
  try{await Promise.race([current.wait,new Promise((_,reject)=>{timer=setTimeout(()=>reject(new Error('Collection fixture was not released.')),15000);})]);}
  finally{clearTimeout(timer);}
});
await import('../../src/bootstrap.mjs');
