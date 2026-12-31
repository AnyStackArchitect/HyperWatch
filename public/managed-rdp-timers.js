// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Browsers hold back the timers of a page in the background, sometimes for longer than
// a minute. An open desktop has to report and renew itself in time, so its timers also
// run in a worker, where that does not happen. Whichever is first counts, so a browser
// that refuses the worker still has the timers of the page.
export function createManagedRdpTimers({WorkerType=globalThis.Worker,setTimer=setTimeout,clearTimer=clearTimeout}={}){
  const waiting=new Map();let worker=null,last=0;
  const send=message=>{try{worker?.postMessage(message);}catch{}};
  const cancel=id=>{
    const item=waiting.get(id);if(!item)return null;
    waiting.delete(id);clearTimer(item.timer);send({id});return item;
  };
  const fire=id=>{cancel(id)?.callback();};
  const schedule=(callback,delay)=>{
    const id=++last;waiting.set(id,{callback,timer:setTimer(()=>fire(id),delay)});send({id,delay});return id;
  };
  try{worker=new WorkerType(new URL('managed-rdp-timer-worker.js',import.meta.url));worker.onmessage=({data})=>fire(data);}catch{worker=null;}
  // The page has just sent this report to this address. Null ends the reports.
  const reported=(url,body)=>send({url,body});
  return Object.freeze({schedule,cancel(id){cancel(id);},reported});
}
