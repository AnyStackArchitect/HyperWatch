// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// The timers of managed-rdp-timers.js. A message without a delay cancels one.
const timers=new Map();
// The page reports to HyperWatch every three seconds. On a busy computer its own thread
// can stand still for half a minute while this one still gets its turns, so a report
// that is overdue is sent from here. It names the session of this page, as the page's own
// reports do. The page alone reads the answers to its own ones.
let overdue=null,asked=0;
const report=(url,body)=>{
  overdue=setTimeout(report,3000,url,body);if(asked>=2)return;asked++;
  fetch(url,{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'content-type':'application/json'},body,signal:AbortSignal.timeout(9000)})
    .then(response=>response.arrayBuffer()).catch(()=>{}).then(()=>{asked--;});
};
self.onmessage=({data:{id,delay,url,body}})=>{
  if(url!==undefined){clearTimeout(overdue);if(url)overdue=setTimeout(report,4000,url,body);return;}
  clearTimeout(timers.get(id));timers.delete(id);
  if(delay!==undefined)timers.set(id,setTimeout(()=>{timers.delete(id);self.postMessage(id);},delay));
};
