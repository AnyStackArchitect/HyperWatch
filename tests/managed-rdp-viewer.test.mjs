// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {canonicalManagedPublicationPath,expectedManagedPublicationPath} from './fixtures/managed-publication.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createManagedRdpViewer,pasteFits} from '../public/managed-rdp-viewer.js';
const id='33333333-3333-4333-8333-333333333333';
const tick=()=>new Promise(resolve=>setImmediate(resolve));
const deferred=()=>{let resolve;const promise=new Promise(done=>{resolve=done;});return {promise,resolve};};
function fixture(extra={},locks=null){
  const calls=[],events=[],reports=[],timers=new Map(),clients=[],writers=[],tunnels=[],options={};let clock=0,next=0,ends=0;
  const metadata={id,clusterId:'cluster',vmId:'vm',state:'ACTIVE',vmName:'<untrusted-name>',clusterName:'Cluster',renewAfterMilliseconds:15000};
  class Client{
    static State={CONNECTED:3,DISCONNECTED:5};
    constructor(){clients.push(this);}
    getDisplay(){return 'DISPLAY';}connect(){events.push('connect');}disconnect(){events.push('disconnect');this.onstatechange?.(5);}
    sendKeyEvent(...args){events.push(['key',...args]);}sendMouseState(...args){events.push(['mouse',...args]);}sendSize(...args){events.push(['size',...args]);}
    createArgumentValueStream(type,name){const stream={type,name};events.push(['argument',type,name]);return stream;}
  }
  class StringWriter{
    constructor(stream){this.stream=stream;writers.push(this);}sendText(value){events.push(['text',this.stream.name,value]);}sendEnd(){events.push(['stream-end',this.stream.name]);}
  }
  const view={status:value=>events.push(['status',value]),display:(display,input,metadata)=>{events.push(['display',display,metadata]);view.input=input;},
    credentials:names=>events.push(['credentials',names]),clearCredentials:()=>{events.push('clear');options.clear?.();},closed:()=>events.push('closed'),paused:value=>events.push(['paused',value]),ended:(...args)=>events.push(['ended',...args])};
  const fetchRequest=async(path,settings)=>{
    path=canonicalManagedPublicationPath(path);
    calls.push({path,settings});assert.equal(settings.body,path.endsWith('/heartbeat')?JSON.stringify({session:id}):'{}');assert.equal(settings.redirect,'error');assert.equal(settings.credentials,'same-origin');
    if(options.fetch)await options.fetch(path,settings);
    const result=path.endsWith('/heartbeat')?{refreshed:true,sessions:options.ended?[]:[{id,paused:options.paused===true}]}:path.endsWith('/view')?metadata:{renewAfterMilliseconds:15000};
    let sent=false;return {ok:!options.denied && !options.status,status:options.status??(options.denied?403:200),body:{getReader(){return {async read(){if(sent)return {done:true};sent=true;return {value:new TextEncoder().encode(JSON.stringify(result)),done:false};},releaseLock(){},async cancel(){}};}}};
  };
  class StringReader{constructor(stream){this.stream=stream;stream.reader=this;}}
  const controller=createManagedRdpViewer({sessionId:id,Guacamole:{Client,StringWriter,StringReader,...extra},view,fetchRequest,
    tunnelFactory:settings=>{events.push('tunnel');options.tunnel=settings;const tunnel={sendMessage:(...args)=>events.push(['sent',...args]),sendMessageBatch(callback){callback();},async disconnect(){ends++;return options.end?options.end():true;},oninstruction:options.oninstruction};tunnels.push(tunnel);return tunnel;},now:()=>clock,locks,
    schedule:(callback,delay)=>{const key=++next;timers.set(key,{callback,delay});return key;},cancel:key=>timers.delete(key),reported:(url,body)=>{reports.push(url);if(url!==null)assert.equal(body,JSON.stringify({session:id}));if(options.report)throw new Error('gone');}});
  return {controller,view,calls,events,reports,timers,clients,writers,tunnels,options,metadata,get ends(){return ends;},advance:value=>{clock=value;},
    // The timer of the pause message is not one of those that keep the session going.
    fire(){const [key,value]=[...timers].find(([,timer])=>timer.delay!==9050);timers.delete(key);value.callback();}};
}

test('viewer tears down immediately and distinguishes unconfirmed gateway disconnects',async()=>{
  const f=fixture(), end=deferred();
  f.options.end=()=>end.promise;
  await f.controller.start();
  const closing=f.controller.close();
  assert.equal(f.controller.state,'CLOSED');
  assert.ok(f.events.includes('closed'));
  assert.ok(!f.events.some(event=>event[0]==='status' && event[1]==='Disconnected'));
  end.resolve(false);
  assert.equal(await closing,false);
  assert.deepEqual(f.events.at(-1),['status','Gateway disconnect unconfirmed']);
});

test('viewer factory is inert and uses only fixed same-origin control endpoints before connecting',async()=>{
  const f=fixture();assert.deepEqual(f.calls,[]);assert.deepEqual(f.events,[]);await f.controller.start();
  assert.deepEqual(f.calls.map(value=>value.path),['/api/managed-rdp/heartbeat',`/api/managed-rdp/sessions/${id}/view`]);
  assert.equal(f.events.at(-1),'connect');f.clients[0].onstatechange(3);assert.equal(f.controller.state,'OPEN');
  f.view.input.key(1,42);f.view.input.mouse({x:4,y:8});assert.deepEqual(f.events.at(-1),['mouse',{x:4,y:8},true]);await f.controller.close();
  assert.equal(f.ends,1);assert.equal(f.timers.size,0);
});

test('heartbeat stays finite and renewal uses relative retained-native timing without rewriting its deadline early',async()=>{
  const f=fixture();await f.controller.start();f.advance(3000);f.fire();await tick();assert.equal(f.calls.at(-1).path,'/api/managed-rdp/heartbeat');
  f.advance(15100);f.fire();await tick();assert.equal(f.calls.at(-1).path,`/api/managed-rdp/sessions/${id}/renew`);await f.controller.close();
});

test('required guest credentials are cleared before sending and never enter HTTP calls or retained controller metadata',async()=>{
  const f=fixture();await f.controller.start();f.clients[0].onrequired(['username','password']);
  const values={username:'guest',password:'PRIVATE_GUEST_PASSWORD'};f.controller.submitCredentials(values);
  assert.deepEqual(values,{username:'',password:''});const clear=f.events.lastIndexOf('clear'),argument=f.events.findIndex(value=>Array.isArray(value)&&value[0]==='argument');assert.ok(clear<argument);
  assert.deepEqual(f.events.filter(value=>Array.isArray(value)&&value[0]==='text'),[['text','username','guest'],['text','password','PRIVATE_GUEST_PASSWORD']]);
  assert.ok(!JSON.stringify(f.calls).includes('PRIVATE_GUEST_PASSWORD'));f.writers[0].onack({isError:()=>true});await tick();assert.equal(f.controller.state,'CLOSED');await f.controller.close();
});

test('unsupported required parameters are denied and credentials cannot be submitted after closure',async()=>{
  for(const names of [['hostname'],['password','password'],[],['password','domain','username','secret']]){
    const f=fixture();await f.controller.start();f.clients[0].onrequired(names);await tick();assert.equal(f.controller.state,'CLOSED');
    assert.throws(()=>f.controller.submitCredentials({password:'secret'}));assert.equal(f.writers.length,0);await f.controller.close();
  }
});

test('loss of fresh authentication closes the actual client and tunnel without a renewal or retry',async()=>{
  const f=fixture();await f.controller.start();f.options.denied=true;f.advance(3000);f.fire();await tick();
  assert.equal(f.controller.state,'CLOSED');assert.equal(f.ends,1);assert.equal(f.calls.filter(value=>value.path.endsWith('/renew')).length,0);
});

test('transport failure immediately clears the guest form without waiting for a control request',async()=>{
  const f=fixture();await f.controller.start();f.clients[0].onstatechange(3);f.clients[0].onrequired(['username','password','domain']);
  const before=f.calls.length;assert.equal(typeof f.tunnels[0].onerror,'function');f.tunnels[0].onerror();
  assert.equal(f.controller.state,'CLOSED');assert.equal(f.events.at(-1),'closed');await tick();
  assert.equal(f.calls.length,before);assert.equal(f.ends,1);assert.equal(f.timers.size,0);await f.controller.close();
});

test('startup denial still owns termination and close reentry shares one promise',async()=>{
  const f=fixture();f.options.denied=true;await assert.rejects(f.controller.start());await f.controller.close();assert.equal(f.ends,1);
  const g=fixture();await g.controller.start();const first=g.controller.close(),second=g.controller.close();assert.equal(first,second);await first;assert.equal(g.ends,1);
});

test('close during an ignored-abort pending control request cannot create a client or accept a late result',async()=>{
  const f=fixture(),wait=deferred();f.options.fetch=()=>wait.promise;const started=f.controller.start(),rejection=assert.rejects(started);await tick();
  await f.controller.close();wait.resolve();await rejection;assert.equal(f.clients.length,0);assert.equal(f.ends,1);assert.equal(f.calls.length,1);
});

test('late control results and malformed native relative timing fail closed',async()=>{
  for(const time of [-1,9000,NaN]){
    const f=fixture();f.options.fetch=async()=>f.advance(time);await assert.rejects(f.controller.start());await f.controller.close();assert.equal(f.clients.length,0);
  }
  for(const delay of [-1,NaN,60001,'15000']){
    const f=fixture();f.metadata.renewAfterMilliseconds=delay;await assert.rejects(f.controller.start());await f.controller.close();assert.equal(f.clients.length,0);
  }
});


test('an open desktop holds a Web Lock so that the browser does not put its page to sleep',async()=>{
  const held=[],locks={request(name,callback){const entry={name,released:false};held.push(entry);return Promise.resolve().then(callback).then(()=>{entry.released=true;});}};
  const f=fixture({},locks);assert.equal(held.length,0);await f.controller.start();await tick();
  assert.deepEqual(held,[{name:`hyperwatch-desktop-${id}`,released:false}]);
  await f.controller.close();await tick();assert.equal(held[0].released,true);
  for(const broken of [{},{request(){throw new Error('unavailable');}},{async request(){throw new Error('refused');}}]){
    const g=fixture({},broken);await g.controller.start();await tick();assert.notEqual(g.controller.state,'CLOSED');await g.controller.close();
  }
});
test('a window that was paused says so instead of reporting a transport error',async()=>{
  const lost={code:0x0200,message:'transport ws-closed-1006'},shown=f=>f.events.filter(event=>event[0]==='status').at(-1)[1];
  for(const first of ['close','timer']){
    const f=fixture();f.options.end=()=>false;await f.controller.start();f.advance(60000);
    if(first==='timer'){f.fire();await tick();f.advance(60500);}
    f.tunnels[0].onerror(lost);await tick();await tick();assert.equal(shown(f),'Disconnected (this window was paused)');
  }
  const f=fixture();f.options.end=()=>false;await f.controller.start();f.advance(9000);f.tunnels[0].onerror(lost);await tick();await tick();
  assert.equal(shown(f),'Gateway disconnect unconfirmed (transport ws-closed-1006)');
  const g=fixture();g.options.end=()=>false;await g.controller.start();g.advance(60000);await g.controller.close();
  assert.equal(shown(g),'Gateway disconnect unconfirmed');
});
test('a heartbeat answered after six seconds is followed at once, and an unanswered one is repeated for thirty seconds',async()=>{
  const f=fixture();await f.controller.start();f.clients[0].onstatechange(3);
  const heartbeat=()=>{const [key,value]=[...f.timers].find(([,timer])=>timer.delay===3000);f.timers.delete(key);value.callback();};
  const limit=()=>[...f.timers].find(([,timer])=>timer.delay===9000);
  const slow=deferred();f.options.fetch=()=>slow.promise;
  f.advance(3000);heartbeat();await tick();assert.ok(limit());
  const beats=()=>f.calls.filter(value=>value.path.endsWith('/heartbeat')).length,before=beats();
  f.options.fetch=null;f.advance(9000);slow.resolve();await tick();await tick();
  assert.equal(f.controller.state,'OPEN','a slow heartbeat ended the session');
  assert.equal(beats(),before+1,'the next heartbeat did not follow at once');
  // The last answer belongs to the heartbeat that started at nine seconds.
  f.options.fetch=()=>new Promise(()=>{});f.advance(12000);heartbeat();await tick();
  for(const time of [21000,30000]){
    f.advance(time);const [key,value]=limit();f.timers.delete(key);value.callback();await tick();await tick();
    assert.equal(f.controller.state,'OPEN');assert.equal(beats(),before+(time===21000?3:4),'an unanswered heartbeat was not repeated');
  }
  f.advance(39000);limit()[1].callback();await tick();await tick();
  assert.equal(f.controller.state,'CLOSED');assert.ok(f.events.some(event=>event[0]==='status' && /\(heartbeat\)$/.test(event[1])));
});
test('a renewal answered after fifteen seconds keeps the session, an unanswered one is repeated and a refused one ends it',async()=>{
  const f=fixture();await f.controller.start();f.clients[0].onstatechange(3);
  const poll=()=>{const [key,value]=[...f.timers].find(([,timer])=>timer.delay>14000 && timer.delay<16000);f.timers.delete(key);value.callback();};
  const slow=deferred();f.options.fetch=path=>path.endsWith('/renew')?slow.promise:Promise.resolve();
  f.advance(15100);poll();await tick();assert.equal(f.calls.at(-1).path.endsWith('/renew'),true);
  f.advance(30100);slow.resolve();await tick();await tick();assert.equal(f.controller.state,'OPEN','a slow renewal ended the session');
  f.options.fetch=()=>new Promise(()=>{});f.advance(45300);poll();await tick();
  const take=delay=>{const [key,value]=[...f.timers].find(([,timer])=>timer.delay===delay);f.timers.delete(key);value.callback();};
  const renewals=()=>f.calls.filter(value=>value.path.endsWith('/renew')).length,before=renewals();
  f.advance(65300);take(20000);await tick();await tick();assert.equal(f.controller.state,'OPEN');assert.equal(renewals(),before);
  f.options.fetch=null;f.options.denied=true;f.advance(66300);take(1000);await tick();await tick();
  assert.equal(renewals(),before+1);assert.equal(f.controller.state,'CLOSED');
});
test('a window learns within seconds that its session has ended, and its closing message may still give the reason',async()=>{
  for(const told of [false,true]){
    const f=fixture();await f.controller.start();f.clients[0].onstatechange(3);
    const take=delay=>{const [key,value]=[...f.timers].find(([,timer])=>timer.delay===delay);f.timers.delete(key);value.callback();};
    f.options.ended=true;f.advance(3000);take(3000);await tick();await tick();assert.equal(f.controller.state,'OPEN');
    if(told)f.tunnels[0].onerror({message:'transport ws-closed-1008'});else take(1000);
    await tick();await tick();assert.equal(f.controller.state,'CLOSED');assert.equal(f.events.find(event=>event[0]==='ended')[2],told?'transport ws-closed-1008':'connection lost');
    assert.equal(f.timers.size,0);
  }
});
test('every heartbeat of the page holds back the one of the worker, and closing ends them',async()=>{
  for(const report of [false,true]){
    const f=fixture();f.options.report=report;await f.controller.start();
    const beats=()=>f.calls.filter(call=>call.path.endsWith('/heartbeat')).length,url=expectedManagedPublicationPath('/api/managed-rdp/heartbeat');
    f.advance(3000);const [key,value]=[...f.timers].find(([,timer])=>timer.delay===3000);f.timers.delete(key);value.callback();await tick();await tick();
    assert.equal(beats(),2);assert.deepEqual(f.reports,[url,url]);
    await f.controller.close();assert.deepEqual(f.reports,[url,url,null]);assert.equal(f.timers.size,0);
  }
});
test('a server that is too busy to answer the first view or a renewal is asked again',async()=>{
  const f=fixture(),asked=part=>f.calls.filter(value=>value.path.endsWith(part)).length,take=delay=>{const [key,value]=[...f.timers].find(([,timer])=>timer.delay===delay);f.timers.delete(key);value.callback();};
  f.options.fetch=path=>{f.options.status=/\/(view|renew)$/.test(path)?503:undefined;};
  const started=f.controller.start();for(let turn=0;turn<4;turn++)await tick();
  assert.equal(asked('/view'),1);assert.equal(f.controller.state,'STARTING');f.options.fetch=()=>{f.options.status=undefined;};take(1000);await started;
  f.clients[0].onstatechange(3);assert.equal(asked('/view'),2);
  f.options.fetch=path=>{f.options.status=path.endsWith('/renew')?503:undefined;};f.advance(15100);take(15100);for(let turn=0;turn<4;turn++)await tick();
  assert.equal(asked('/renew'),1);f.options.fetch=()=>{f.options.status=undefined;};take(1000);for(let turn=0;turn<4;turn++)await tick();
  assert.equal(asked('/renew'),2);assert.equal(f.controller.state,'OPEN');await f.controller.close();assert.equal(f.timers.size,0);
});
test('a session that is not confirmed for nine seconds is shown as paused and takes no input until it is',async()=>{
  const f=fixture();await f.controller.start();f.clients[0].onstatechange(3);
  const shown=()=>f.events.filter(event=>event[0]==='paused').map(event=>event[1]),take=delay=>{const [key,value]=[...f.timers].find(([,timer])=>timer.delay===delay);f.timers.delete(key);value.callback();};
  const sent=()=>f.events.filter(event=>['key','mouse','argument'].includes(event[0])).length;
  const wait=deferred();f.options.fetch=()=>wait.promise;f.advance(3000);take(3000);await tick();f.view.input.key(1,65);assert.equal(sent(),1);
  f.advance(9050);take(9050);assert.deepEqual(shown(),[true]);
  // A key that was held down is released on the remote computer. Nothing new is pressed there.
  f.view.input.key(1,66);f.view.input.mouse({x:1,y:1});f.view.input.clipboard('text');assert.equal(sent(),1);
  f.view.input.key(0,65);assert.deepEqual(f.events.at(-1),['key',0,65]);
  f.options.fetch=null;wait.resolve();await tick();await tick();assert.deepEqual(shown(),[true,false]);
  f.view.input.key(1,67);assert.deepEqual(f.events.at(-1),['key',1,67]);
  // Input is also held back when this window was asleep and no timer has run yet.
  f.advance(29000);const before=sent();f.view.input.key(1,68);assert.equal(sent(),before);await f.controller.close();
});
test('the page also shows a pause that the server reports, and ends when it is refused',async()=>{
  const f=fixture();await f.controller.start();f.clients[0].onstatechange(3);
  const shown=()=>f.events.filter(event=>event[0]==='paused').map(event=>event[1]),beat=async at=>{f.advance(at);const [key,value]=[...f.timers].find(([,timer])=>timer.delay===3000);f.timers.delete(key);value.callback();await tick();await tick();};
  f.options.paused=true;await beat(3000);assert.deepEqual(shown(),[true]);
  const before=f.events.length;f.view.input.key(1,65);assert.equal(f.events.length,before);await beat(6000);assert.deepEqual(shown(),[true]);
  f.options.paused=false;await beat(9000);assert.deepEqual(shown(),[true,false]);
  f.options.status=503;await beat(12000);assert.equal(f.controller.state,'OPEN','a server without an answer was taken for a refusal');
  f.options.status=403;await beat(15000);assert.equal(f.controller.state,'CLOSED');
  assert.ok(f.events.some(event=>event[0]==='status' && /\(heartbeat\)$/.test(event[1])));
});
test('a session that ended by itself is explained in plain words and one the user closed is not',async()=>{
  for(const [end,text,detail] of [
    [f=>f.clients[0].onerror({code:0x0308}),/stalled for too long/,'gateway status 0x0308'],
    [f=>f.clients[0].onerror({code:0x0209}),/Another connection took over/,'gateway status 0x0209'],
    [f=>f.clients[0].onerror({code:0x0777}),/gateway ended the session/,'gateway status 0x0777'],
    [f=>f.tunnels[0].onerror({message:'transport ws-closed-1006'}),/connection to HyperWatch was interrupted/,'transport ws-closed-1006'],
    [f=>f.clients[0].onstatechange(5),/remote computer ended the session/,'remote disconnected'],
  ]){
    const f=fixture();await f.controller.start();end(f);await tick();await tick();
    const shown=f.events.filter(event=>event[0]==='ended');assert.equal(shown.length,1);
    assert.match(shown[0][1],text);assert.doesNotMatch(shown[0][1],/0x/);assert.equal(shown[0][2],detail);
  }
  const g=fixture();await g.controller.start();await g.controller.close();assert.equal(g.events.some(event=>event[0]==='ended'),false);
});
test('heartbeat refresh is independently scheduled while renewal remains pending',async()=>{
  const f=fixture(),wait=deferred();await f.controller.start();
  f.advance(15100);f.fire();await tick(); // overdue heartbeat; next heartbeat owns another timer
  f.options.fetch=path=>path.endsWith('/renew')?wait.promise:Promise.resolve();
  f.fire();await tick();assert.equal(f.calls.at(-1).path.endsWith('/renew'),true);
  f.advance(18100);f.fire();await tick();assert.equal(f.calls.at(-1).path,'/api/managed-rdp/heartbeat');
  assert.equal(f.controller.state,'STARTING');wait.resolve();await tick();await f.controller.close();
});

test('credential form cleanup failure closes the controller and still wipes every supplied value before any stream effect',async()=>{
  const f=fixture();await f.controller.start();f.clients[0].onrequired(['password']);f.options.clear=()=>{throw new Error('DOM_FAILURE');};
  const values={password:'PRIVATE'};assert.throws(()=>f.controller.submitCredentials(values));
  assert.deepEqual(values,{password:''});assert.equal(f.controller.state,'CLOSED');assert.equal(f.writers.length,0);await f.controller.close();assert.equal(f.ends,1);
});

test('a disconnect shows a fixed reason label and never server-supplied text (HW-22)',async()=>{
  const f=fixture();await f.controller.start();f.clients[0].onstatechange(3);
  f.tunnels[0].onerror({code:0x0200,message:'transport ws-closed-1006'});await tick();await tick();
  assert.ok(f.events.some(event=>event[0]==='status' && /^(Disconnected|Gateway disconnect unconfirmed) \(transport ws-closed-1006\)$/.test(event[1])));
  const g=fixture();await g.controller.start();g.clients[0].onerror({code:0x0209,message:'PRIVATE server text'});await tick();await tick();
  assert.ok(g.events.some(event=>event[0]==='status' && /\(gateway status 0x0209\)$/.test(event[1])));
  assert.ok(!g.events.some(event=>String(event[1]).includes('PRIVATE')));
});

test('viewer asks the guest to match the viewport only with bounded sizes after the session is connected (HW-25)',async()=>{
  const f=fixture();await f.controller.start();
  f.view.input.size(1300,700);assert.ok(!f.events.some(event=>event[0]==='size'));
  f.clients[0].onstatechange(3);assert.deepEqual(f.events.filter(event=>event[0]==='size'),[['size',1300,700]]);
  for(const [width,height] of [[199,700],[1300,8193],[1.5,700],['1300',700],[NaN,700]])f.view.input.size(width,height);
  assert.equal(f.events.filter(event=>event[0]==='size').length,1);
  f.view.input.size(1600,900);assert.deepEqual(f.events.filter(event=>event[0]==='size').at(-1),['size',1600,900]);
  await f.controller.close();f.view.input.size(1700,900);assert.equal(f.events.filter(event=>event[0]==='size').length,2);
});
test('viewer asks again while the desktop keeps another size, also after a long wait at a Windows dialog',async()=>{
  const f=fixture();await f.controller.start();
  let shown=[1024,768];f.clients[0].getDisplay=()=>({getWidth:()=>shown[0],getHeight:()=>shown[1]});
  const sizes=()=>f.events.filter(event=>event[0]==='size').length,before=new Set(f.timers.keys());
  f.view.input.size(1600,900);f.clients[0].onstatechange(3);assert.equal(sizes(),1);
  const check=()=>{
    const own=[...f.timers].filter(([key])=>!before.has(key));assert.equal(own.length,1);
    const [key,value]=own[0];f.timers.delete(key);value.callback();return value.delay;
  };
  assert.deepEqual(Array.from({length:8},check),[2000,2000,2000,2000,2000,10000,10000,10000]);assert.equal(sizes(),9);
  shown=[1600,900];check();assert.equal(sizes(),9);assert.equal(check(),2000);assert.equal(sizes(),9);
  // Switching to an existing session can bring the first size back.
  shown=[1024,768];check();assert.equal(sizes(),10);
  assert.deepEqual(f.events.filter(event=>event[0]==='size').at(-1),['size',1600,900]);
  await f.controller.close();assert.equal(f.timers.size,0);
});

test('clipboard text flows both ways only while connected and within bounds (HW-33)',async()=>{
  const f=fixture(),received=[],copied=[],streams=[],answers=[],offer=text=>f.view.input.clipboard(text,answer=>answers.push(answer));f.view.clipboardText=text=>received.push(text);f.view.clipboardCopied=()=>copied.push('copied');
  await f.controller.start();const client=f.clients[0];
  client.createClipboardStream=type=>{const stream={type,name:'clipboard'};streams.push(stream);return stream;};
  assert.equal(offer('before connect'),null,'clipboard sent before the session connected');
  client.onstatechange(3);assert.equal(offer('local text'),1);
  assert.deepEqual(streams.map(stream=>stream.type),['text/plain']);
  assert.ok(f.events.some(event=>event[0]==='text' && event[1]==='clipboard' && event[2]==='local text'));
  // guacd would cut off 131,073 characters, or 87,382 of three bytes, without a message. Guacamole sends both halves of an emoji by themselves, with three bytes each.
  const euro=String.fromCharCode(0x20ac),emoji='\u{1f600}';let count=1;
  for(const text of ['x'.repeat(131072),euro.repeat(87381),emoji.repeat(43690)])assert.equal(offer(text),++count);
  for(const text of ['x'.repeat(131073),euro.repeat(87382),emoji.repeat(43691),'x'.repeat(262145)]){assert.equal(offer(text),null);assert.equal(pasteFits(text),false);}
  // Nothing else goes to the guest for a text that is not sent. What it has stays.
  assert.equal(streams.length,count);assert.equal(f.controller.state,'OPEN','a long copied text ended the session');assert.deepEqual(answers,Array(count-1).fill('replaced'));
  // Guest -> browser: text/plain is read through StringReader; other types are refused.
  // The gateway reports each copy, and always before its text.
  const guest=(...chunks)=>{for(const [type,texts] of [['application/vnd.hyperwatch.clipboard',['copied 0']],['text/plain',chunks]]){const stream={sendAck(){}};client.onclipboard(stream,type);for(const chunk of texts)stream.reader.ontext(chunk);stream.reader.onend();}};
  guest('guest ','text');assert.deepEqual(received,['guest text']);assert.equal(copied.length,1);
  // The page learns of a copy that is too long for this computer, but does not get a part of it.
  for(const text of ['y'.repeat(262145),'y'.repeat(262142),euro.repeat(87381)])guest(text);assert.deepEqual(received,['guest text'],'oversized guest clipboard reached the browser');assert.equal(copied.length,4);
  guest('y'.repeat(262141));assert.equal(received.length,2);
  const acks=[];const other={sendAck:(...args)=>acks.push(args)};client.onclipboard(other,'image/png');assert.equal(acks.length,1,'non-text clipboard not refused');
  await f.controller.close();assert.equal(offer('after close'),null);
});

test('a text is offered to the guest twice, and answered when the guest has taken both',async()=>{
  // A new Windows session does not take over the first text offered after its first paste, although it says so.
  const f=fixture();await f.controller.start();const client=f.clients[0];client.createClipboardStream=()=>({name:'clipboard'});client.onstatechange(3);
  const offered=()=>f.events.filter(event=>event[0]==='text' && event[1]==='clipboard').map(event=>event[2]),waiting=()=>[...f.timers].filter(([,timer])=>timer.delay===100),repeat=()=>{const [[key,value]]=waiting();f.timers.delete(key);value.callback();};
  const say=(event,number)=>{const stream={sendAck(){}};client.onclipboard(stream,'application/vnd.hyperwatch.clipboard');stream.reader.ontext(`${event} ${number}`);stream.reader.onend();};
  const settled=[],offer=text=>f.view.input.clipboard(text,answer=>settled.push([text,answer])),ends=()=>settled.splice(0);
  assert.equal(offer('one'),1);assert.deepEqual(offered(),['one']);assert.equal(waiting().length,0,'the second offer does not wait for the answer to the first one');say('taken',1);assert.deepEqual(ends(),[],'the answer to the first offer let the keys go');
  repeat();assert.deepEqual(offered(),['one','one']);say('taken',1);assert.deepEqual(ends(),[],'the keys went on before Windows took over the text');say('taken',2);assert.deepEqual(ends(),[['one','taken']]);assert.equal(waiting().length,0,'the text is offered without end');
  // Windows refuses the first one while its clipboard service runs, and takes the next ones. The text is there when it was taken twice.
  offer('two');say('refused',3);assert.deepEqual(ends(),[]);repeat();say('taken',4);assert.deepEqual(ends(),[],'taken once');repeat();say('taken',4);assert.deepEqual(ends(),[],'the same answer twice');say('taken',5);assert.deepEqual(ends(),[['two','taken']]);assert.equal(waiting().length,0);
  // It refuses a later one, or all of them, because a program there has the clipboard open. After four, the page learns of it. A program that opens the clipboard after each new text can lead to a refusal between the two that count.
  for(const [answers,result] of [[['refused','refused','refused','refused'],'refused'],[['taken','refused','taken'],'taken'],[['refused','taken','refused','taken'],'taken'],[['refused','refused','refused','taken'],'refused'],[['taken','refused','refused','refused'],'refused']]){offer('three');for(const [index,answer] of answers.entries()){if(index)repeat();assert.deepEqual(ends(),[]);say(answer,f.events.filter(event=>event[0]==='text').length);}assert.deepEqual(ends(),[['three',result]],answers.join());assert.equal(waiting().length,0);}
  // A newer text replaces the one that was still to be repeated, and the answers to the earlier one do not count.
  assert.equal(offer('four'),25);assert.equal(offer('five'),26);assert.deepEqual(ends(),[['four','replaced']]);say('taken',25);assert.deepEqual(ends(),[]);assert.equal(waiting().length,0);say('taken',26);assert.equal(waiting().length,1);repeat();assert.deepEqual(offered().slice(-3),['four','five','five']);say('taken',27);assert.deepEqual(ends(),[['five','taken']]);
  // Something was copied on the guest after the text, or at the same time. The repeated text would replace it there.
  offer('six');say('copied',27);assert.deepEqual(ends(),[],'that copy was before the text');say('taken',28);say('copied',28);assert.deepEqual(ends(),[['six','replaced']]);assert.equal(waiting().length,0);
  // The repeated text was already on its way, so it takes the place of that copy. A copy after both takes the place of the text.
  offer('six again');say('taken',29);repeat();say('copied',29);assert.deepEqual(ends(),[]);say('taken',30);assert.deepEqual(ends(),[['six again','taken']]);
  offer('and again');say('taken',31);repeat();say('copied',32);assert.deepEqual(ends(),[['and again','replaced']]);
  // Nothing is sent to a paused session, neither the second offer nor another text.
  offer('seven');say('taken',33);f.options.paused=true;f.advance(3000);const [key,beat]=[...f.timers].find(([,timer])=>timer.delay===3000);f.timers.delete(key);beat.callback();await tick();await tick();
  const count=offered().length;repeat();assert.equal(offered().length,count,'a paused session got the text');assert.equal(offer('eight'),null);assert.equal(offered().length,count);assert.deepEqual(ends(),[]);
  await f.controller.close();assert.equal(f.timers.size,0);assert.deepEqual(ends(),[],'an answer after the end');
});

test('with each text, the gateway learns which copies on the guest the window knew when the paste was decided',async()=>{
  const f=fixture();await f.controller.start();const client=f.clients[0],types=[];client.createClipboardStream=type=>{types.push(type);return {name:'clipboard'};};client.onstatechange(3);
  const say=report=>{const stream={sendAck(){}};client.onclipboard(stream,'application/vnd.hyperwatch.clipboard');stream.reader.ontext(report);stream.reader.onend();},sent=()=>types.splice(0);
  const waiting=()=>[...f.timers].filter(([,timer])=>timer.delay===100),repeat=()=>{const [[key,value]]=waiting();f.timers.delete(key);value.callback();},settled=[],offer=text=>f.view.input.clipboard(text,answer=>settled.push([text,answer])),ends=()=>settled.splice(0);
  const news=[],heard=()=>news.splice(0).length;f.view.clipboardCopied=()=>news.push('copy');
  // Without a copy there, nothing is added.
  offer('one');say('taken 1');repeat();assert.deepEqual(sent(),['text/plain','text/plain']);say('taken 2');assert.deepEqual(ends(),[['one','taken']]);
  say('copied 2 1');say('copied 2 2');assert.equal(heard(),2);offer('two');assert.deepEqual(sent(),['text/plain;copies=2']);
  // This copy was made before the text got there. The text that is sent once more must not take its place, although the window knows of it by now.
  say('copied 2 3');say('refused 3');repeat();assert.deepEqual(sent(),['text/plain;copies=2']);say('crossed 4 3');assert.deepEqual(ends(),[['two','replaced']]);assert.equal(waiting().length,0);say('crossed 4 3');assert.deepEqual(ends(),[]);assert.equal(heard(),1);
  offer('three');assert.deepEqual(sent(),['text/plain;copies=3']);say('taken 5');repeat();say('taken 6');assert.deepEqual(ends(),[['three','taken']]);sent();
  // The report about the fourth copy is late or lost. Then the page learns of it now, and only once, and decides again what is newer.
  offer('four');say('crossed 7 4');assert.deepEqual(ends(),[['four','replaced']]);assert.equal(heard(),1);assert.equal(waiting().length,0);say('copied 6 4');assert.equal(heard(),0);assert.deepEqual(ends(),[]);
  offer('four');say('taken 8');repeat();assert.deepEqual(sent(),['text/plain;copies=3','text/plain;copies=4','text/plain;copies=4']);say('taken 9');assert.deepEqual(ends(),[['four','taken']]);
  // An older number changes nothing.
  say('copied 9 2');assert.equal(heard(),0);offer('five');assert.deepEqual(sent().at(-1),'text/plain;copies=4');
  for(const report of ['crossed 10','taken 10 5','waiting 10 5','copied 9 5 5','crossed 10 x'])say(report);assert.deepEqual(ends(),[]);await f.controller.close();
});

test('the reports of the gateway tell the page what the guest did with each text',async()=>{
  const f=fixture(),told=[],settled=[];Object.assign(f.view,{clipboardText:text=>told.push(['text',text]),clipboardFetched:number=>told.push(['fetched',number]),clipboardCopied:()=>told.push(['copied'])});
  await f.controller.start();const client=f.clients[0];client.createClipboardStream=()=>({name:'clipboard'});client.onstatechange(3);
  const say=(...chunks)=>{const stream={sendAck(){}};client.onclipboard(stream,'application/vnd.hyperwatch.clipboard');for(const chunk of chunks)stream.reader?.ontext(chunk);stream.reader?.onend();};
  const guest=text=>{const stream={sendAck(){}};client.onclipboard(stream,'text/plain');stream.reader?.ontext(text);stream.reader?.onend();};
  const offer=text=>f.view.input.clipboard(text,answer=>settled.push([text,answer])),again=()=>{const [key,value]=[...f.timers].find(([,timer])=>timer.delay===100);f.timers.delete(key);value.callback();},news=()=>told.splice(0),ends=()=>settled.splice(0);
  // Before the first text, and for a number that this window never sent.
  for(const report of ['taken 0','taken 1','fetched 1','copied 9'])say(report);assert.deepEqual(news(),[]);
  offer('one');say('tak','en 1');again();say('fetched 1');say('taken 2');assert.deepEqual(news(),[['fetched',1]]);assert.deepEqual(ends(),[['one','taken']]);
  // Nothing else is a report. The words with more behind them are from other versions of the gateway.
  for(const report of ['','taken','taken x','taken -1','taken 2 ','Taken 2','other 2','taken 99999999999','taken 2\n','fetched 2 1','declined 2','x'.repeat(100000)])say(report);assert.deepEqual(news(),[]);
  // The guest is not ready for texts, for example at its sign-in screen. The answers to an earlier text do not count.
  offer('two');say('waiting 2');assert.deepEqual(ends(),[]);say('waiting 3');assert.deepEqual(ends(),[['two','waiting']]);assert.equal([...f.timers].filter(([,timer])=>timer.delay===100).length,0);
  // Something was copied on the guest. The text of it follows, or does not. The page hears of each copy once.
  say('copied 3');guest('from the guest');assert.deepEqual(news(),[['copied'],['text','from the guest']]);say('copied 3');assert.deepEqual(news(),[['copied']]);
  // Two copies, whose texts arrive after both reports. Windows also reports many copies twice. A text is never a copy of its own, or it would seem newer than something that was copied here meanwhile.
  say('copied 3');say('copied 3');guest('first');guest('second');assert.deepEqual(news(),[['copied'],['copied'],['text','first'],['text','second']]);
  guest('without a report');guest('without a report again');assert.deepEqual(news(),[['text','without a report'],['text','without a report again']]);
  // A fetched text that was there before the copy says nothing about a paste now.
  say('fetched 3');assert.deepEqual(news(),[]);offer('three');say('taken 4');again();say('taken 5');say('fetched 5');assert.deepEqual(news(),[['fetched',5]]);assert.deepEqual(ends(),[['three','taken']]);
  await f.controller.close();say('taken 5');say('copied 5');guest('late');assert.deepEqual(news(),[]);assert.equal(f.timers.size,0);
});

test('a refused microphone or upload that has the number of an earlier text changes nothing about pasting (HW-019)',async()=>{
  // Guacamole gives the number of a finished stream to the next one. So the refusal of a stream says nothing about the policy. The description of the session does.
  for(const clipboardPaste of [true,false]){
    const f=fixture(),received=[],shown=[];const display=f.view.display;f.metadata.clipboardPaste=clipboardPaste;f.view.display=(...values)=>{shown.push(values[2]);return display(...values);};f.options.oninstruction=(...values)=>{received.push(values);};
    await f.controller.start();const client=f.clients[0];client.createClipboardStream=()=>({name:'clipboard',index:3});client.onstatechange(3);assert.equal(shown.at(-1).clipboardPaste,clipboardPaste);
    assert.equal(f.view.input.clipboard('text',()=>{}),1);f.tunnels[0].oninstruction('ack',['3','refused','256']);assert.deepEqual(received,[['ack',['3','refused','256']]],'the client did not get the answer');
    assert.equal(f.controller.state,'OPEN');assert.equal(f.view.input.clipboard('text 2',()=>{}),2);await f.controller.close();
  }
});

test('HW-37 drive uploads, gateway files and print jobs, and microphone input follow the gateway policy',async()=>{
  const recorders=[],blobWriters=[];
  class AudioRecorder{static isSupportedType(type){return type==='audio/L16;rate=44100,channels=2';}static getInstance(stream,type){const value={stream,type,onclose:null};recorders.push(value);return value;}}
  class BlobWriter{constructor(stream){this.stream=stream;blobWriters.push(this);stream.writer=this;}sendBlob(file){this.file=file;}sendEnd(){this.ended=true;}}
  const f=fixture({AudioRecorder,BlobWriter});
  const transfers=[],downloads=[],statuses=[];
  f.view.transfer=value=>transfers.push(value);f.view.download=value=>{downloads.push(value);return true;};f.view.transferStatus=value=>statuses.push(value);
  await f.controller.start();const client=f.clients[0],audio=[];
  client.createAudioStream=type=>{const stream={type,ended:0,sendEnd(){this.ended++;}};audio.push(stream);return stream;};
  client.onstatechange(3);
  // Microphone: one L16 stream is offered when connected; guacd decides.
  assert.deepEqual(audio.map(stream=>stream.type),['audio/L16;rate=44100,channels=2']);
  assert.equal(recorders.length,1);
  // Upload is refused until guacd exposes the transfer drive.
  const file={name:'..\\report<1>.txt',size:5,type:'text/plain',slice(){}};
  assert.equal(await f.view.input.upload(file),false);
  const streams=[];
  client.onfilesystem({createOutputStream(type,name){const stream={type,name};streams.push(stream);return stream;}},'HyperWatch Transfer');
  assert.deepEqual(transfers,[true]);
  const ok={isError:()=>false},bad={isError:()=>true};
  const sending=f.view.input.upload(file);
  assert.deepEqual(streams.map(stream=>[stream.type,stream.name]),[['text/plain','/report_1_.txt']],'unsafe file name reached the guest');
  streams[0].onack(ok);assert.equal(blobWriters[0].file,file);
  blobWriters[0].oncomplete();assert.equal(await sending,true);assert.equal(blobWriters[0].ended,true);
  const refused=f.view.input.upload({name:'b.bin',size:1,type:'',slice(){}});streams[1].onack(bad);assert.equal(await refused,false);
  assert.equal(await f.view.input.upload({name:'huge.iso',size:268435457,type:'',slice(){}}),false,'oversized upload');
  // Files from the guest (its Download folder or a print job) download here.
  const acks=[],incoming={sendAck:(...args)=>acks.push(args)};
  client.onfile(incoming,'application/pdf','Job 1.pdf');
  assert.deepEqual(acks.at(-1),['Ready',0]);
  incoming.onblob(Buffer.from('%PDF-1.4 test').toString('base64'));assert.deepEqual(acks.at(-1),['Received',0]);
  incoming.onend();assert.deepEqual(downloads.map(value=>[value.name,value.type]),[['Job 1.pdf','application/pdf']]);
  assert.equal(downloads[0].blob.type,'application/pdf');assert.equal(await downloads[0].blob.text(),'%PDF-1.4 test');downloads[0].release();
  const big={sendAck:(...args)=>acks.push(args)};client.onfile(big,'bad type','x/../../evil.exe');
  const megabyte=Buffer.alloc(1048576).toString('base64');for(let index=0;index<32;index++)big.onblob(megabyte);
  big.onblob('AA==');assert.deepEqual(acks.at(-1),['File too large',0x030d]);
  assert.equal(big.onblob,null);assert.equal(acks.filter(value=>value[0]==='File too large').length,1,'oversized file received multiple terminal acknowledgements');
  assert.equal(downloads.length,1,'oversized file was delivered');assert.ok(statuses.some(text=>/evil\.exe is larger than 32 MB/.test(text)));
  await f.controller.close();
  assert.equal(await f.view.input.upload(file),false,'upload after close');
  const late=[];client.onfile({sendAck:(...args)=>late.push(args)},'text/plain','late.txt');assert.deepEqual(late,[['Unsupported file',0x0100]]);
});

test('an upload or print job over the storage limits of the gateway tells the user the reason',async()=>{
  const writers=[];class BlobWriter{constructor(){writers.push(this);}sendBlob(){}sendEnd(){}}
  const f=fixture({BlobWriter}),downloads=[],statuses=[];
  f.view.transfer=()=>{};f.view.download=value=>{downloads.push(value);return true;};f.view.transferStatus=value=>statuses.push(value);
  await f.controller.start();const client=f.clients[0],streams=[];client.onstatechange(3);
  client.onfilesystem({createOutputStream(){const stream={};streams.push(stream);return stream;}},'HyperWatch Transfer');
  const ok={isError:()=>false},status=code=>({isError:()=>true,code}),file={name:'a.bin',size:9,type:'',slice(){}};
  for(const [code,reason] of [[0x030d,'drive full'],[0x0201,'gateway full'],[0x0303,false]]){
    const opening=f.view.input.upload(file);streams.at(-1).onack(status(code));assert.equal(await opening,reason,'refused when opened');
    const writing=f.view.input.upload(file);streams.at(-1).onack(ok);writers.at(-1).onack(ok);writers.at(-1).onack(status(code));assert.equal(await writing,reason,'refused while writing');
  }
  const stream=()=>{const value={acks:[],sendAck(...args){this.acks.push(args);}};return value;};
  const other=stream(),pdf=stream(),large=stream(),full=stream(),part=Buffer.from('%PDF-1.4').toString('base64');
  client.onfile(other,'application/octet-stream','Report.pdf');client.onfile(pdf,'application/pdf','Report.pdf');pdf.onblob(part);
  client.onfile(large,'application/vnd.hyperwatch.print-too-large','Report.pdf');
  assert.equal(statuses.at(-1),'Report.pdf was not printed because it needs more than 256 MB on the gateway. Print fewer pages at a time.');
  assert.deepEqual([pdf.onblob,pdf.onend,large.onblob,large.onend],[null,null,null,null]);assert.equal(downloads.length,0,'incomplete print job was delivered');
  client.onfile(full,'application/vnd.hyperwatch.print-refused','Letter.pdf');
  assert.equal(statuses.at(-1),'Letter.pdf was not printed because the gateway has no room left for it. Try again when another session has ended.');
  other.onblob(part);other.onend();assert.deepEqual(downloads.map(value=>value.name),['Report.pdf'],'a download with the same name was dropped');
  await f.controller.close();
});

test('incoming guest files share retained slots until each completed download releases ownership',async()=>{
  const f=fixture(),downloads=[];f.view.download=value=>{downloads.push(value);return true;};await f.controller.start();const client=f.clients[0];
  const stream=()=>{const acks=[];return {acks,sendAck:(...value)=>acks.push(value)};};
  const first=stream(),second=stream(),third=stream(),blocked=stream();
  client.onfile(first,'text/plain','first.txt');client.onfile(second,'text/plain','second.txt');client.onfile(third,'text/plain','third.txt');client.onfile(blocked,'text/plain','blocked.txt');
  assert.deepEqual([first,second,third].map(value=>value.acks.at(-1)),[['Ready',0],['Ready',0],['Ready',0]]);
  assert.deepEqual(blocked.acks,[['Transfer limit reached',0x030d]],'a fourth retained transfer was accepted');
  first.onblob(Buffer.from('ordinary download').toString('base64'));first.onend();assert.equal(await downloads[0].blob.text(),'ordinary download');
  const stillBlocked=stream();client.onfile(stillBlocked,'text/plain','still-blocked.txt');assert.deepEqual(stillBlocked.acks,[['Transfer limit reached',0x030d]],'completed Blob did not retain its slot');
  downloads[0].release();const accepted=stream();client.onfile(accepted,'text/plain','accepted.txt');assert.deepEqual(accepted.acks,[['Ready',0]],'revocation did not release the transfer slot');
  await f.controller.close();
});

test('a download cut off by the end of its session is reported',async()=>{
  const f=fixture(),messages=[];f.view.download=()=>true;f.view.transferStatus=text=>messages.push(text);await f.controller.start();const client=f.clients[0];
  const done={sendAck(){}},cut={sendAck(){}};client.onfile(done,'application/pdf','Done.pdf');done.onend();client.onfile(cut,'application/pdf','Report.pdf');
  await f.controller.close();
  assert.equal(messages.at(-1),'Report.pdf did not finish downloading because the session ended.');
});

test('interleaved guest files cannot exceed the shared incoming byte budget',async()=>{
  const f=fixture();f.view.download=()=>true;await f.controller.start();const client=f.clients[0];
  const stream=()=>{const acks=[];return {acks,sendAck:(...value)=>acks.push(value)};};
  const first=stream(),second=stream(),excess=stream();client.onfile(first,'application/octet-stream','first.bin');client.onfile(second,'application/octet-stream','second.bin');client.onfile(excess,'application/octet-stream','excess.bin');
  const megabyte=Buffer.alloc(1048576).toString('base64');for(let index=0;index<32;index++){first.onblob(megabyte);second.onblob(megabyte);}
  assert.deepEqual(first.acks.at(-1),['Received',0]);assert.deepEqual(second.acks.at(-1),['Received',0]);
  excess.onblob('AA==');assert.deepEqual(excess.acks.at(-1),['Transfer limit reached',0x030d]);assert.equal(excess.onblob,null,'aggregate overflow stream remained active');
  assert.equal(typeof first.onblob,'function');assert.equal(typeof second.onblob,'function');await f.controller.close();assert.equal(first.onblob,null);assert.equal(second.onblob,null);
});
