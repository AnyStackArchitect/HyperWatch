// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {mountManagedRdpPage} from '../../public/managed-rdp-page.js';
import {createManagedRdpViewer} from '../../public/managed-rdp-viewer.js';

// The real page and the real viewer together, on a clock that the test moves. The
// browser's DOM, Guacamole's wire, the gateway and the guest are models. The guest fetches
// the clipboard a moment after Ctrl+V, as Windows does, so every paste is checked by the
// text that ends up in the guest, and not by the number of offers or keys.
//
// The guest does what was measured on Windows Server 2025 with about 150 pastes: a text that
// is offered to it opens a window of about 0.77 s, unless one is open already. If the guest
// fetches a text while the window is open, it ignores every other one until the end of the
// window. It says that it took them over all the same, and does not make up for it later. It
// fetches each text only once, and only when something pastes.
//
// The browser hands over the text of this computer in the paste event of Ctrl+V, right after the key, if the page lets the browser have that key.
export const id='33333333-3333-4333-8333-333333333333',ctrl=0xffe3,v=0x76,c=0x63,tagKey=0x100d000,mark=0x100e000,command=0x100f000,copyMark=1000000,pasteMark=999999,limit=262144,reportType='application/vnd.hyperwatch.clipboard';
// pasteDelay: how long the program in the guest takes for a paste, or Infinity if it takes none. early: it reads the text at the start of that time, and not at the end. It does one after the other. copyDelay: how long it takes for Ctrl+C, and what is pressed after that waits. link: how long a report of the gateway is on its way. answer: how long the guest takes to answer an offer.
// textDelay: how much later than the report the text of a copy arrives, for example because it is long. apart: copies are made in another program than pastes, which does not wait for a slow paste.
// changeDelay: how long after the return the browser reports a copy from the absence.
// lost: reports that never arrive. ready: false while the guest has no clipboard redirection. Then it reports no copies either. sharing: false if the policy
// does not allow to paste. reader: a program in the guest fetches each text after so many ms, as a clipboard history does. readers: more of them, each with after and, if it tries again when it got nothing, again. changeEvent: false for a browser that does not say when the clipboard changes.
// pollers: programs in the guest that look at fixed intervals if the clipboard has changed, and fetch it then, each with every and offset in ms.
// twice: a copy on the guest changes the clipboard there a second time after so many ms, and is reported again. Windows does that.
// refuseAfter: Windows refuses each text that is offered after a pause of so many ms, as it does while its clipboard service runs in the session.
// refuse: how many announcements of each new text the guest refuses first, because another program there has its clipboard open.
// open: a program there opens the clipboard so many ms after each change of it, and closes it again after so many, for example [1,40]. Windows refuses each text that comes in between.
// formats: 2 for programs in the guest that read each text in two formats, one right after the other. The gateway reports both.
// deaf: for how long the guest takes over no other text after it was offered one that is fetched. 0 is for a Windows version that does not do that.
// delays: more ms that a kind of report is on its way, so that it comes after a later one. One connection does not do that, but the window must not depend on it.
// policy: what the server says about pasting before the session starts, or undefined if it says nothing. bundled: true for the Guacamole client that HyperWatch ships, and not a model of it.
// pasteEvent: false for a browser that fires no paste event for Ctrl+V. before: for how long the person looks at the desktop before the first paste of the session. Until then, nothing shows whether a program there reads texts by itself.
const bundledClient=new vm.Script(readFileSync(new URL('../../public/vendor/guacamole/guacamole-common-1.6.0.min.js',import.meta.url),'utf8'));
export async function desk({read=()=>2,busy=0,firstPaste=false,pasteDelay=60,early=false,copyDelay=0,link=5,delays={},answer=5,lost=[],ready=true,sharing=true,policy,bundled=false,changeEvent=true,late=0,reader=null,readers=[],pollers=[],twice=null,refuse=0,refuseAfter=null,open=null,formats=1,deaf=800,pasteEvent=true,start=true,before=6000,ticks=.01,textDelay=0,apart=false,changeDelay=1}={}){
  // The viewer catches every error of the page, so that a session goes on. Here such an error must not stay unseen.
  // own: a timer of the window, and not of the browser, the gateway or the guest.
  // ticks: how much later it is each time the window looks at the clock, as with a real one. Its code can never rely on two looks giving the same time.
  // A timer of the browser leaves out parts of a millisecond, so that it can come too early.
  let time=0,order=0,looked=-Infinity;const look=()=>ticks?looked=Math.max(time,looked+ticks):time,timers=new Map(),errors=[];
  const watched=view=>Object.fromEntries(Object.entries(view).map(([name,call])=>[name,(...values)=>{try{return call(...values);}catch(error){errors.push(error);throw error;}}]));
  const schedule=(callback,delay=0,own=false)=>{timers.set(++order,{callback,at:time+Math.max(0,delay),own});return order;},cancel=key=>{timers.delete(key);};
  const settle=async()=>{for(let turn=0;turn<4;turn++)await new Promise(resolve=>setImmediate(resolve));};
  const run=async milliseconds=>{
    const end=time+milliseconds;await settle();
    for(;;){
      const next=[...timers].filter(([,timer])=>timer.at<=end).sort((a,b)=>a[1].at-b[1].at || a[0]-b[0])[0];if(!next)break;
      timers.delete(next[0]);time=Math.max(time,next[1].at);next[1].callback();await settle();
    }
    time=end;if(errors.length)throw errors[0];
  };
  let active=null;const elements=new Map();
  class Element{
    constructor(){this.listeners={};this.hidden=false;this.clientWidth=800;this.clientHeight=600;this.classList={add(){}};}
    addEventListener(type,listener){(this.listeners[type]??=[]).push(listener);}removeEventListener(type,listener){this.listeners[type]=(this.listeners[type]??[]).filter(value=>value!==listener);}
    fire(type,event={}){for(const listener of [...(this.listeners[type]??[])])listener(event);}
    focus(){if(active===this)return;const before=active;active=this;before?.fire('blur');this.fire('focus');}
    querySelector(){return new Element();}querySelectorAll(){return [];}replaceChildren(){}append(){}setAttribute(){}remove(){}
  }
  const find=name=>{if(!elements.has(name))elements.set(name,new Element());return elements.get(name);};
  for(const name of ['desktop-notice','desktop-paused','desktop-send-text','desktop-waiting'])find(name).hidden=true;
  // Every message that the person got to see, from when, and until when if it is gone.
  const messages=[],gone=()=>{const last=messages.at(-1);if(last)last.until??=time;};let message='',hidden=true;
  Object.defineProperty(find('desktop-notice-text'),'textContent',{get:()=>message,set(text){gone();message=text;if(text)messages.push({at:time,text,clip:guest?.clip});}});
  Object.defineProperty(find('desktop-notice'),'hidden',{get:()=>hidden,set(value){hidden=value;if(value)gone();}});
  // history: what was on this computer's clipboard, and since when.
  const local={history:[],get text(){return this.history.at(-1)?.text??'';},set text(text){this.history.push({at:time,text});},reads:0,denied:false,changed:false},display=new Element(),window=new Element(),clipboardListeners=[];
  // The browser says that the clipboard has changed, but only to a page that has the focus.
  const tellChange=()=>{if(changeEvent && active && local.changed){local.changed=false;for(const listener of clipboardListeners)listener({types:['text/plain']});}};
  Object.assign(window,{setTimeout:(callback,delay=0)=>schedule(callback,Math.floor(delay)+late,true),clearTimeout:cancel,performance:{now:look},location:{origin:'https://test',hash:''},Blob,URL,navigator:{clipboard:{
    ...changeEvent?{onclipboardchange:null}:{},
    addEventListener(type,listener){if(type==='clipboardchange')clipboardListeners.push(listener);},removeEventListener(type,listener){const index=clipboardListeners.indexOf(listener);if(type==='clipboardchange' && index>=0)clipboardListeners.splice(index,1);},
    readText(){
      const text=local.text,wait=read(++local.reads,text);if(local.denied)return Promise.reject(new Error('denied'));
      return new Promise((resolve,reject)=>{if(wait instanceof Error)schedule(()=>reject(wait),2);else if(Number.isFinite(wait))schedule(()=>resolve(text),wait);});
    },async writeText(text){if(!active)throw new Error('Document is not focused.');local.text=text.toWellFormed();local.changed=true;schedule(tellChange,1);}}}});
  const firePaste=()=>{const {text}=local;window.fire('paste',{isTrusted:true,preventDefault(){},clipboardData:{types:text?['text/plain']:['Files'],getData:type=>type==='text/plain'?text:''}});};
  const document={getElementById:find,createElement:()=>new Element(),body:new Element(),title:''};
  // log has everything that reaches the guest, in order. pastes has the text of each paste, and the number of the key that was typed before Ctrl+V (tagKey and more) or the height of the click. checks has the texts that the guest had fetched before and got once more.
  const guest={crossed:[],clip:'OLD',fetched:true,windowEnd:0,windowFetched:false,ready,hangs:false,pastes:[],offers:[],checks:[],log:[],reports:[],down:new Set(),button:false,clickPastes:false,clicks:[],doubles:0,clicked:null,reader,readers,ignored:0,marks:[],marked:null};let client,keyboard,mouse,ignored=false;
  // The gateway counts the texts that arrive, and has the last one ready for the guest. It also counts what is copied there, and holds back a text if the window did not know the last copy yet.
  // After an answer, it knows whether the last copy is still there: copied. over: the number of the last copy whose place a text of the window has taken.
  const gateway={copies:0,over:0,withoutText:-1,count:0,answered:0,text:null,copied:false,kept:false,halves:0,check:false,taken:false};let busyUntil=0;
  // The program works off its keys and clicks one after the other, and comes to this one when it is done with the ones before.
  const inTurn=(callback,delay,first=false)=>{const from=Math.max(time,busyUntil);busyUntil=from+delay;schedule(callback,(first?from:busyUntil)-time);};
  const report=(event,number=gateway.count)=>{
    guest.reports.push({at:time,event,number});if(lost.includes(event))return;
    schedule(()=>{const stream={sendAck(){}};client.onclipboard(stream,reportType);stream.reader?.ontext(`${event} ${number}`);stream.reader?.onend();},link+(delays[event]??0));
  };
  const fetchText=paste=>{
    if(!guest.fetched && guest.ready && !guest.hangs){
      if(time<guest.windowEnd)guest.windowFetched=true;
      guest.fetched=true;guest.clip=gateway.text;report('fetched');if(formats>1)schedule(()=>{if(guest.clip===paste.text)report('fetched');},2);
    }
    paste.text=guest.clip;
  };
  const readText=({again})=>{const read={};fetchText(read);if(read.text==='' && again!==undefined)schedule(()=>readText({again}),again);};
  let changes=0;for(const {every,offset=0} of pollers){let seen=0;const look=()=>{schedule(look,every);if(changes!==seen){seen=changes;readText({});}};schedule(look,offset);}
  const answers=(event,number)=>{
    gateway.answered=number;if(event==='refused'){if(number===gateway.count && gateway.copies>gateway.over && !gateway.copied)gateway.copied=gateway.kept=true;}else if(!gateway.copied)gateway.over=gateway.copies;
    report(event,number);
  };
  let announcedAt=0,changedAt=-Infinity;const isOpen=()=>open!==null && time>=changedAt+open[0] && time<changedAt+open[1];const announce=()=>{
    // The program that connects the clipboards has ended, or it hangs. Then nobody answers.
    if(guest.hangs)return;
    if(!guest.ready){report('waiting');return;}
    const number=gateway.count,{last}=gateway;let crossed=()=>{};
    const paused=refuseAfter!==null && time-announcedAt>=refuseAfter;announcedAt=time;
    if(paused || !gateway.taken && gateway.halves<=refuse || isOpen()){schedule(()=>answers('refused',number),answer);return;}
    gateway.taken=true;changes++;changedAt=time;
    if(ignored)ignored=false;
    else if(time<guest.windowEnd && guest.windowFetched)guest.ignored++;
    else{
      const text=gateway.text;if(last)last.taken=true;guest.clip=text;guest.fetched=false;crossed=()=>{guest.clip=text;guest.fetched=false;};if(time>=guest.windowEnd){guest.windowEnd=time+deaf;guest.windowFetched=false;}
      for(const program of [...guest.reader===null?[]:[{after:guest.reader}],...guest.readers])schedule(()=>readText(program),answer+program.after);
    }
    // Something that is copied on the guest before its answer is replaced by the text, unless a program opens the clipboard because of that copy.
    schedule(()=>{
      if(gateway.replaced>=number){gateway.replaced=0;if(isOpen()){if(last)last.taken=false;answers('refused',number);return;}crossed();}
      answers('taken',number);
    },answer);
  };
  const copies=({text,transfer})=>{
    const open=guest.pastes.filter(paste=>paste.text===null),copyNow=()=>desktop.guestCopies(text,{transfer,delay:link,open});
    if(apart)schedule(copyNow,copyDelay);else if(copyDelay || busyUntil>time)inTurn(copyNow,copyDelay);else copyNow();
  };
  const Guacamole={
    Client:class{
      static State={CONNECTED:3,DISCONNECTED:5};
      constructor(){client=this;}getDisplay(){return {getElement:()=>display,showCursor(){},getWidth:()=>0,getHeight:()=>0,getScale:()=>1,scale(){}};}
      connect(){}disconnect(){}sendSize(){}createClipboardStream(type){return {type};}createArgumentValueStream(){return {};}
      sendMouseState(state){
        const down=state.left===true || state.right===true,first=down && !guest.button;guest.log.push(down?'press':guest.button?'release':'move');
        const copied=state.left && first?guest.marks[state.x-copyMark]:undefined;
        // Two clicks on the same place within half a second are a double-click.
        if(first){guest.clicks.push(time);const before=guest.clicked;guest.clicked={at:time,...state};if(before?.left && state.left && before.x===state.x && before.y===state.y && time-before.at<500)guest.doubles++;}
        if(copied)copies(copied);
        else if(state.left && first && (guest.clickPastes || state.x===pasteMark)){const paste={at:time,text:null,tag:state.y};guest.pastes.push(paste);inTurn(()=>fetchText(paste),pasteDelay,early);}
        guest.button=down;
      }
      sendKeyEvent(down,keysym){
        const name=keysym===ctrl?'ctrl':keysym===v?'v':'key'+keysym;guest.log.push((down?'+':'-')+name);
        if(!down){guest.down.delete(keysym);return;}
        guest.down.add(keysym);if(keysym>=tagKey && keysym<mark)guest.tag=keysym-tagKey;
        if(keysym>=mark && keysym<command)guest.marked=guest.marks[keysym-mark];else if(keysym>=command)guest.marked=guest.marks[keysym-command];
        if((keysym>=command || keysym===c && guest.down.has(ctrl)) && guest.marked){
          copies(guest.marked);
        }
        if(keysym===v && guest.down.has(ctrl)){
          const paste={at:time,text:null,tag:guest.tag};guest.pastes.push(paste);if(Number.isFinite(pasteDelay))inTurn(()=>fetchText(paste),pasteDelay,early);
          // A new Windows session does not take over the first text that is offered after its first paste.
          if(firstPaste){firstPaste=false;ignored=true;}
        }
      }
    },
    StringWriter:class{constructor(stream){this.text='';const type=/^text\/plain(?:;copies=(\d+))?$/.exec(stream.type);assert.ok(type);this.known=Number(type[1]??0);}sendText(text){this.text+=text;}sendEnd(){
      if(!sharing){schedule(()=>this.onack?.({code:0x0100,isError:()=>true}),link);return;}
      if(gateway.copied && gateway.copies>this.known){guest.crossed.push({at:time,text:this.text});gateway.answered=++gateway.count;report('crossed',`${gateway.count} ${gateway.copies}`);return;}
      const same=gateway.count>0 && gateway.text===this.text && (!gateway.copied || gateway.kept);gateway.halves=same?gateway.halves+1:1;
      // Each text comes twice. If the guest has fetched it since, the next two only check that.
      if(!same)gateway.taken=false;if(gateway.halves%2===1)gateway.check=same && gateway.taken && guest.fetched;
      // taken: whether the guest really took it.
      gateway.last={at:time,text:this.text,taken:false};if(gateway.check)guest.checks.push(gateway.last);else{guest.offers.push(gateway.last);guest.log.push('text:'+this.text.slice(0,12));}
      gateway.copied=gateway.kept=false;gateway.count++;gateway.text=this.text;announce();
    }},
    StringReader:class{constructor(stream){stream.reader=this;}},
    Keyboard:class{
      // Guacamole 1.6 releases a key that is held down and presses it again at once, first after half a second and then every
      // 50 ms, but not a modifier key. A second press() without a release() stands for one such repeat.
      constructor(){keyboard=this;this.pressed=new Map();}
      press(keysym){
        const again=()=>{this.onkeyup?.(keysym);this.onkeydown?.(keysym);};if(this.pressed.has(keysym)){again();return;}
        const held={timer:null},repeat=()=>{held.timer=schedule(repeat,50,true);again();};this.pressed.set(keysym,held);
        // The browser goes on with a key only if the page says so. For Ctrl+V, it fires the paste event then, and again with each of its own repeats.
        if(this.onkeydown?.(keysym)===true && pasteEvent && keysym===v && (this.pressed.has(ctrl) || this.pressed.has(0xffe4))){
          const pasteAgain=()=>{if(this.pressed.get(keysym)===held){firePaste();schedule(pasteAgain,33);}};firePaste();schedule(pasteAgain,500);
        }
        if(!(keysym>=0xffe1 && keysym<=0xffee) && this.pressed.get(keysym)===held)held.timer=schedule(repeat,500,true);
      }
      release(keysym){const held=this.pressed.get(keysym);if(!held)return;this.pressed.delete(keysym);if(held.timer!==null)cancel(held.timer);this.onkeyup?.(keysym);}
      reset(){for(const keysym of [...this.pressed.keys()])this.release(keysym);}
    },
    Mouse:class{constructor(){mouse=this;}setCursor(){return true;}}
  };
  // The bundled client sends its instructions to the model, and gets the ones of the model, as if a tunnel and the gateway were between them.
  const bundle=()=>{
    const context=vm.createContext({window:{setTimeout(){},clearTimeout(){},setInterval(){},clearInterval(){},atob,btoa},navigator:{}});bundledClient.runInContext(context);
    const real=context.Guacamole,tunnel=new real.Tunnel(),streams=new Map();let received=0;
    real.Display=class{getElement(){return display;}showCursor(){}getWidth(){return 0;}getHeight(){return 0;}getScale(){return 1;}scale(){}moveCursor(){}flush(callback){callback();}};
    const receive=(opcode,...args)=>tunnel.oninstruction?.(opcode,args.map(String)),model=new Guacamole.Client();
    model.onstatechange=()=>receive('sync',1);model.onrequired=names=>receive('required',...names);
    // The client and guacd both write each half of an emoji by itself. guacd cuts a text into pieces of so many bytes, also in the middle of a character.
    const piece=4096,bytesOf=text=>{const bytes=[];for(let index=0;index<text.length;index++){const unit=text.charCodeAt(index);bytes.push(...unit<0x80?[unit]:unit<0x800?[0xc0|unit>>6,0x80|unit&0x3f]:[0xe0|unit>>12,0x80|unit>>6&0x3f,0x80|unit&0x3f]);}return Buffer.from(bytes);};
    const textOf=bytes=>{const units=[];for(let at=0;at<bytes.length;){const first=bytes[at++];units.push(first<0x80?first:first<0xe0?(first&0x1f)<<6|bytes[at++]&0x3f:(first&0x0f)<<12|(bytes[at++]&0x3f)<<6|bytes[at++]&0x3f);}return units.map(unit=>String.fromCharCode(unit)).join('');};
    model.onclipboard=(stream,type)=>{
      const index=received++,texts=[];receive('clipboard',index,type);
      stream.reader={ontext(text){texts.push(text);},onend(){const bytes=bytesOf(texts.join(''));for(let at=0;at<bytes.length;at+=piece)receive('blob',index,bytes.subarray(at,at+piece).toString('base64'));receive('end',index);}};
    };
    tunnel.connect=()=>tunnel.setState(real.Tunnel.State.OPEN);tunnel.disconnect=async()=>true;tunnel.sendMessageBatch=callback=>callback();
    tunnel.sendMessage=(opcode,...args)=>{
      if(opcode==='key')model.sendKeyEvent(args[1],args[0]);else if(opcode==='mouse')model.sendMouseState({left:(args[2]&1)===1,right:(args[2]&4)===4,x:args[0],y:args[1]});
      // A gateway that takes no texts says so as soon as one begins, and does not look at the rest.
      else if(opcode==='clipboard' && !sharing)schedule(()=>receive('ack',args[0],'Clipboard unsupported',0x0100),link);
      else if(opcode==='clipboard')streams.set(args[0],{writer:new Guacamole.StringWriter({type:args[1]}),chunks:[]});
      else if(opcode==='blob')streams.get(args[0])?.chunks.push(Buffer.from(args[1],'base64'));
      else if(opcode==='end' && streams.has(args[0])){const {writer,chunks}=streams.get(args[0]);streams.delete(args[0]);writer.sendText(textOf(Buffer.concat(chunks)));writer.sendEnd();}
    };
    return {Guacamole:{...real,Keyboard:Guacamole.Keyboard,Mouse:Guacamole.Mouse},tunnel};
  };
  const wire=bundled?bundle():{Guacamole,tunnel:{sendMessage(){},sendMessageBatch(callback){callback();},async disconnect(){return true;}}};
  const server={paused:false,denied:false};
  const fetchRequest=async path=>{
    if(server.denied)return {ok:false,status:403,body:null};
    const value=path.endsWith('/heartbeat')?{refreshed:true,sessions:[{id,paused:server.paused}]}:path.endsWith('/view')?{id,clusterId:'c',vmId:'v',state:'ACTIVE',vmName:'VM',clusterName:'',renewAfterMilliseconds:15000,...policy===undefined?{}:{clipboardPaste:policy}}:{renewAfterMilliseconds:15000};
    let sent=false;return {ok:true,status:200,body:{getReader(){return {async read(){if(sent)return {done:true};sent=true;return {value:new TextEncoder().encode(JSON.stringify(value)),done:false};},releaseLock(){},async cancel(){}};}}};
  };
  const controller=mountManagedRdpPage({document,window,Guacamole:wire.Guacamole,sessionId:id,controllerFactory:({view,...options})=>createManagedRdpViewer({...options,view:watched(view),fetchRequest,now:()=>time,locks:null,reported(){},
    // A busy browser runs the viewer's timers late.
    schedule:(callback,delay)=>schedule(callback,delay<1000?delay+busy:delay,true),cancel,tunnelFactory:()=>wire.tunnel})});
  await run(10);client.onstatechange(3);await run(10);
  const desktop={
    local,guest,server,controller,run,messages,get time(){return time;},timers,
    copy(text){local.text=text;local.changed=true;tellChange();},
    leave(){window.fire('blur');const before=active;active=null;before?.fire('blur');},enter(){window.fire('focus');display.focus();schedule(tellChange,changeDelay);},
    refocus(){window.fire('focus');},focused:()=>active===display,
    // From now on, the person pastes into a program that needs so long.
    setPasteDelay(value){pasteDelay=value;},
    async again(text,wait=2){desktop.leave();desktop.copy(text);desktop.enter();await run(wait);},
    press(keysym){keyboard.press(keysym);},release(keysym){keyboard.release(keysym);},
    paste(){for(const key of [ctrl,v])keyboard.press(key);for(const key of [v,ctrl])keyboard.release(key);},
    click(){display.fire('pointerdown');mouse.onmousedown?.({left:true});mouse.onmouseup?.({left:false});},
    // A click with one of the buttons on one place, which takes as long as hold says. A click on the place pasteMark pastes, as on "Paste" in a menu.
    async clickAt(x,y=0,{button='left',hold=0}={}){display.fire('pointerdown');mouse.onmousedown?.({left:button==='left',right:button==='right',x,y});if(hold)await run(hold);mouse.onmouseup?.({left:false,right:false,x,y});},
    // The place of a click that copies this text, as on "Copy" in a menu.
    copyPlace(text){return copyMark+guest.marks.push({text,transfer:true})-1;},
    move(x){mouse.onmousemove?.({left:false,x});},
    asks(names){client.onrequired(names);},
    // The person marks a text on the guest and presses Ctrl+C. A key of its own stands for the marking, because that has to wait with the other keys.
    copyThere(text,transfer=true){const key=mark+guest.marks.push({text,transfer})-1;keyboard.press(key);keyboard.release(key);for(const value of [ctrl,c])keyboard.press(value);for(const value of [c,ctrl])keyboard.release(value);},
    // The same with a key that says nothing about copying, for example the Enter after a command that ends in "| clip".
    commandThere(text){const key=command+guest.marks.push({text,transfer:true})-1;keyboard.press(key);keyboard.release(key);},
    // The same with a click, as on "Copy" in a menu. The place of the click stands for the text.
    clickThere(text){display.fire('pointerdown');mouse.onmousedown?.({left:true,x:copyMark+guest.marks.push({text,transfer:true})-1});mouse.onmouseup?.({left:false});},
    // Everything ends but the window. What is in timers after that was left behind by the window.
    endPrograms(){for(const [key,{own}] of timers)if(!own)cancel(key);},
    // Something is copied on the guest. transfer: false if the gateway sends nothing of it, because it is too long or is no text.
    guestCopies(text,{transfer=true,delay=0,again=false}={}){
      if(twice!==null && !again)schedule(()=>desktop.guestCopies(text,{transfer,delay,again:true}),twice);
      guest.clip=text;guest.fetched=true;guest.copiedAt=changedAt=time;changes++;if(!guest.ready || guest.hangs)return;gateway.copied=gateway.answered===gateway.count;gateway.kept=false;if(!gateway.copied)gateway.replaced=gateway.count;const copies=++gateway.copies,made=time;if(!transfer)gateway.withoutText=time;
      const stream={sendAck(){}},say={sendAck(){}},number=gateway.answered,wait=delay+(delays.copied??0);
      const arrive=()=>{
        if(!lost.includes('copied')){client.onclipboard(say,reportType);say.reader?.ontext(`copied ${number} ${copies}`);say.reader?.onend();}
        const come=()=>{client.onclipboard(stream,'text/plain');for(let at=0;at<text.length;at+=100000)stream.reader.ontext(text.slice(at,at+100000));stream.reader.onend();};
        // The gateway drops a text that comes after a newer copy without a text.
        if(transfer && textDelay)schedule(()=>{if(!(gateway.withoutText>made && gateway.withoutText<=made+textDelay))come();},textDelay);else if(transfer)come();
      };
      if(wait)schedule(arrive,wait);else arrive();
    },
    becomesReady(){guest.ready=true;announce();},
    sendText(){find('desktop-send-text').onclick();},find,
    get pasted(){return guest.pastes.map(paste=>paste.text);},get offered(){return guest.offers.map(offer=>offer.text);},
    notice:()=>!find('desktop-notice').hidden,noticeText:()=>find('desktop-notice').hidden?'':find('desktop-notice-text').textContent,paused:()=>!find('desktop-paused').hidden,
    // Nothing stays pressed in the guest, and every key goes down before it goes up.
    released(){
      assert.deepEqual([...guest.down],[],'a key stayed down in the guest');assert.equal(guest.button,false,'a mouse button stayed down in the guest');const down=new Set();
      for(const entry of guest.log){if(entry[0]==='+'){assert.ok(!down.has(entry),`${entry} went down twice`);down.add(entry);}else if(entry[0]==='-')assert.ok(down.delete('+'+entry.slice(1)),`${entry} came before its key-down`);}
    }
  };
  // The first text and paste of the session, so that every case starts with text that the guest knows.
  if(!start)return desktop;
  desktop.copy('A');desktop.enter();await run(before+3*(busy+late+link+answer));desktop.paste();await run(Math.max(1500,pasteDelay+link+1300)+refuse*1500);const pastedOnce=async()=>{for(let wait=0;wait<20 && !desktop.pasted[0];wait++)await run(500);};await pastedOnce();
  // If each timer of the window comes almost a second late and the guest refuses each text twice, the four offers take longer than the page waits. Its message says to press Ctrl+V again, and that works.
  if(busy>=900 && refuse>1 && !desktop.pasted[0]){assert.match(desktop.messages.at(-1).text,/did not take the copied text, so nothing was pasted\. Press Ctrl\+V/);desktop.paste();await pastedOnce();}
  assert.deepEqual(desktop.pasted,[sharing?'A':'OLD']);
  guest.pastes.length=0;guest.offers.length=0;guest.checks.length=0;guest.log.length=0;return desktop;
}
