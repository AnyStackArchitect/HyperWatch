// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {Worker} from 'node:worker_threads';

// Trend and operator-history requests share one admission budget. A new UI
// query cannot silently add another independent pool of memory-heavy workers.
let active=0;
const waiting=[];
async function acquire(){
 if(active<3){active++;return release;}
 if(waiting.length>=32)throw new Error('History worker queue is full');
 return new Promise((resolve,reject)=>{
  const entry={start:()=>{clearTimeout(entry.timer);resolve(release);}};
  entry.timer=setTimeout(()=>{
   const index=waiting.indexOf(entry);if(index>=0)waiting.splice(index,1);
   reject(new Error('History worker admission timed out'));
  },10000);
  waiting.push(entry);
 });
}
function release(){const next=waiting.shift();if(next)next.start();else active--;}

export async function runHistoryJob(workerData){
 const slot=await acquire();
 try {
  return await new Promise((resolve,reject)=>{
   let worker,settled=false;
   const finish=async(error,value)=>{
    if(settled)return;
    settled=true;clearTimeout(timer);
    try{await worker?.terminate();}catch{}
    if(error)reject(error);else resolve(value);
   };
   const timer=setTimeout(()=>finish(new Error('Historical telemetry work exceeded its deadline')),10000);
   try {
    worker=new Worker(new URL('./trend-worker.mjs',import.meta.url),{workerData,resourceLimits:{maxOldGenerationSizeMb:128}});
    worker.once('message',value=>finish(null,value));
    worker.once('error',error=>finish(error));
    worker.once('exit',code=>{if(!settled)finish(new Error('History worker exited without a result: '+code));});
   }catch(error){finish(error);}
  });
 } finally {slot();}
}
