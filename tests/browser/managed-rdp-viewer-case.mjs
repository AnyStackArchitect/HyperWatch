// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {compositorPixel} from './compositor-pixel.mjs';
// Actual DOM, pinned Guacamole client/canvas/keyboard and page controls.
// Only Core metadata and the Guacamole wire producer are fixtures: this does
// not prove a gateway, guest RDP, Windows scaling, or an installed runtime.
export async function verifyManagedRdpViewer({caseRun,evaluate,cdp,wait,assert,base,saveScreenshot}){
  const navigate=async(width,theme,before='')=>{
    await cdp('Emulation.setDeviceMetricsOverride',{width,height:800,deviceScaleFactor:1,mobile:false});
    await cdp('Page.navigate',{url:base+'/managed-rdp.html'});
    await wait("document.getElementById('desktop-status') && !!globalThis.Guacamole");
    await evaluate(`(async()=>{
      HyperWatchAppearance.set(${JSON.stringify(theme)});${before}
      const {mountManagedRdpPage}=await import(new URL('managed-rdp-page.js',location.href).href);
      const {createManagedRdpViewer}=await import(new URL('managed-rdp-viewer.js',location.href).href);
      const id='33333333-3333-4333-8333-333333333333';window.__viewerWire=[];window.__viewerPosts=[];window.__viewerEnds=0;
      const tunnel=new Guacamole.Tunnel();tunnel.sendMessage=(...args)=>{__viewerWire.push(args);answer(...args);};tunnel.sendMessageBatch=callback=>callback();
      // As the gateway does, the fixture counts the texts that arrive, and says that the guest took over each one.
      let texts=0,open=null;window.__answerAfter=5;
      window.__say=(event,number=texts)=>{for(const [type,...values] of [['clipboard','9','application/vnd.hyperwatch.clipboard'],['blob','9',btoa(event+' '+number)],['end','9']])tunnel.oninstruction(type,values);};
      const answer=(type,index)=>{if(type==='clipboard')open=index;else if(type==='end' && index===open){open=null;const number=++texts;setTimeout(()=>__say('taken',number),__answerAfter);}};
      tunnel.connect=()=>queueMicrotask(()=>{tunnel.setState(Guacamole.Tunnel.State.OPEN);tunnel.oninstruction('size',['0','800','600']);tunnel.oninstruction('rect',['0','0','0','800','600']);tunnel.oninstruction('cfill',['14','0','18','100','163','255']);tunnel.oninstruction('sync',['1']);});
      tunnel.disconnect=()=>{if(tunnel.state!==Guacamole.Tunnel.State.CLOSED){__viewerEnds++;tunnel.setState(Guacamole.Tunnel.State.CLOSED);}return Promise.resolve(true);};
      window.__viewerTunnel=tunnel;
      window.__viewer=mountManagedRdpPage({document,window,Guacamole,sessionId:id,controllerFactory:options=>createManagedRdpViewer({...options,
        tunnelFactory:()=>tunnel,fetchRequest:async(path,settings)=>{__viewerPosts.push({path,body:settings.body});return new Response(JSON.stringify(path.endsWith('/heartbeat')?{refreshed:true,sessions:[{id,paused:window.__paused===true}]}:!path.endsWith('/view')?{renewAfterMilliseconds:15000}:{id,clusterId:'cluster',vmId:'vm',state:'ACTIVE',vmName:'VM <safe>',clusterName:'Test cluster',renewAfterMilliseconds:15000,...window.__policy}),{status:200});}})});
    })()`);
    await wait("__viewer.state==='OPEN' && document.querySelector('#desktop-viewport canvas')");
    assert(await evaluate("__viewerPosts.length>0 && __viewerPosts.every(value=>value.path.startsWith(new URL('.',location.href).pathname+'api/managed-rdp/'))"),'Viewer control escaped its actual published module base');
  };
  await caseRun('Managed viewer renders pinned client pixels and safe names in light dark and constrained browser layouts',async()=>{
    for(const width of [1366,390])for(const theme of ['light','dark']){
      await navigate(width,theme);
      assert(await evaluate("document.getElementById('desktop-name').textContent==='Test cluster / VM <safe>' && !document.getElementById('desktop-name').querySelector('safe')"),'VM name became markup');
      // HW-25: the desktop is scaled to fit a viewport that never scrolls.
      assert(await evaluate("(()=>{const v=document.getElementById('desktop-viewport'),r=v.getBoundingClientRect(),d=document.querySelector('#desktop-viewport>[tabindex]').getBoundingClientRect();return document.documentElement.scrollWidth<=innerWidth && v.scrollWidth<=v.clientWidth && v.scrollHeight<=v.clientHeight && d.left>=r.left-0.5 && d.right<=r.right+0.5 && d.top>=r.top-0.5 && d.bottom<=r.bottom+0.5 && (Math.abs(d.width-v.clientWidth)<1 || Math.abs(d.height-v.clientHeight)<1)})()"),'Desktop is not fitted inside its viewport');
      assert(await evaluate("(()=>{const d=document.querySelector('#desktop-viewport canvas').getContext('2d').getImageData(10,10,1,1).data;return d[0]===18&&d[1]===100&&d[2]===163})()"),'Actual Guacamole canvas did not render wire color');
      const sample=await evaluate("(()=>{const r=document.querySelector('#desktop-viewport>[tabindex]').getBoundingClientRect();return{x:Math.ceil(r.left)+20,y:Math.ceil(r.top)+20,width:1,height:1,scale:1}})()");
      const pixel=compositorPixel((await cdp('Page.captureScreenshot',{format:'png',captureBeyondViewport:false,clip:sample})).data);
      assert(pixel[0]===18 && pixel[1]===100 && pixel[2]===163,'Actual captured browser pixel is hidden or incorrectly composited');
      await evaluate("document.querySelector('#desktop-viewport>[tabindex]').focus();__viewerWire.length=0");
      await cdp('Input.dispatchKeyEvent',{type:'keyDown',key:'Shift',code:'ShiftLeft',windowsVirtualKeyCode:16,modifiers:11});
      await cdp('Input.dispatchKeyEvent',{type:'keyUp',key:'Shift',code:'ShiftLeft',windowsVirtualKeyCode:16,modifiers:0});
      assert(await evaluate("document.activeElement===document.getElementById('desktop-disconnect') && !__viewerWire.some(x=>x[0]==='key'&&x[1]===65505&&x[2]===1)"),'Local release chord reached the guest or failed to release focus');
      await saveScreenshot(`managed-viewer-${theme}-${width}.png`);
      await evaluate('window.__paused=true');await wait("!document.getElementById('desktop-paused').hidden");
      assert(await evaluate("(()=>{const a=document.getElementById('desktop-area').getBoundingClientRect(),d=document.querySelector('#desktop-paused>div').getBoundingClientRect();return document.getElementById('desktop-status').textContent==='Paused' && document.documentElement.scrollWidth<=innerWidth && d.left>=a.left && d.right<=a.right && d.top>=a.top && d.bottom<=a.bottom})()"),'The pause is not shown or does not fit');
      await evaluate("document.querySelector('#desktop-viewport>[tabindex]').focus();__viewerWire.length=0");
      await cdp('Input.dispatchKeyEvent',{type:'keyDown',key:'a',code:'KeyA',windowsVirtualKeyCode:65});await cdp('Input.dispatchKeyEvent',{type:'keyUp',key:'a',code:'KeyA',windowsVirtualKeyCode:65});
      const note=await evaluate("(()=>{const r=document.querySelector('#desktop-paused h2').getBoundingClientRect();return{x:r.left+5,y:r.top+5}})()");
      for(const type of ['mousePressed','mouseReleased'])await cdp('Input.dispatchMouseEvent',{type,...note,button:'left',clickCount:1});
      assert(await evaluate("!__viewerWire.some(x=>(x[0]==='key'&&x[2]===1)||x[0]==='mouse')"),'A key or click reached a paused session');
      await saveScreenshot(`managed-paused-${theme}-${width}.png`);
      await evaluate('window.__paused=false');await wait("document.getElementById('desktop-paused').hidden && document.getElementById('desktop-status').textContent!=='Paused' && __viewer.state==='OPEN'");
      await cdp('Input.dispatchKeyEvent',{type:'keyDown',key:'b',code:'KeyB',windowsVirtualKeyCode:66,text:'b'});await cdp('Input.dispatchKeyEvent',{type:'keyUp',key:'b',code:'KeyB',windowsVirtualKeyCode:66});
      assert(await evaluate("__viewerWire.some(x=>x[0]==='key'&&x[2]===1)"),'A click on the pause message took the keyboard away from the desktop');
      await evaluate('__viewer.close()');
    }
  });
  await caseRun('A desktop that ended by itself explains why in plain words and reconnects from the same window',async()=>{
    for(const width of [1366,390])for(const theme of ['light','dark']){
      await cdp('Emulation.setDeviceMetricsOverride',{width,height:800,deviceScaleFactor:1,mobile:false});
      await cdp('Page.navigate',{url:base+'/managed-rdp.html'});
      await wait("document.getElementById('desktop-status') && !!globalThis.Guacamole");
      // The session and the launch are fixtures; the page, DOM and button are actual.
      await evaluate(`(async()=>{
        HyperWatchAppearance.set(${JSON.stringify(theme)});
        const {mountManagedRdpPage}=await import(new URL('managed-rdp-page.js',location.href).href);
        const client=new Guacamole.Client(new Guacamole.Tunnel());window.__launches=[];window.__reopened=[];
        mountManagedRdpPage({document,window,Guacamole,sessionId:'44444444-4444-4444-8444-444444444444',
          launch:async target=>{__launches.push(target);if(__launches.length===1)throw new Error('refused');return {launchUrl:'/again'};},reopen:url=>__reopened.push(url),
          controllerFactory:({view})=>{window.__view=view;return {state:'OPEN',async start(){view.display(client.getDisplay(),{key(){},mouse(){},size(){}},{vmName:'VM',clusterId:'cluster',vmId:'vm'});},async close(){view.closed();},submitCredentials(){}};}});
        __view.closed();__view.status('Disconnected (gateway status 0x0308)');__view.ended('The connection stalled.','gateway status 0x0308');
      })()`);
      assert(await evaluate("document.getElementById('desktop-status').textContent==='Disconnected' && !document.getElementById('desktop-ended').hidden && document.getElementById('desktop-ended-reason').textContent==='The connection stalled.' && document.getElementById('desktop-ended-detail').textContent.includes('0x0308') && document.activeElement.id==='desktop-reconnect'"),'The reason or the Reconnect button is missing');
      assert(await evaluate("(()=>{const a=document.getElementById('desktop-area').getBoundingClientRect(),d=document.querySelector('#desktop-ended>div').getBoundingClientRect();return document.documentElement.scrollWidth<=innerWidth && d.left>=a.left && d.right<=a.right && d.top>=a.top && d.bottom<=a.bottom})()"),'The panel does not fit');
      await saveScreenshot(`managed-ended-${theme}-${width}.png`);
      await evaluate("document.getElementById('desktop-reconnect').click()");
      await wait("/could not open/.test(document.getElementById('desktop-ended-reason').textContent) && !document.getElementById('desktop-reconnect').disabled");
      await evaluate("document.getElementById('desktop-reconnect').click()");await wait('__reopened.length===1');
      assert(await evaluate("__reopened[0]==='/again' && __launches.length===2 && __launches[1].clusterId==='cluster' && __launches[1].vmId==='vm' && document.getElementById('desktop-reconnect').disabled"),'Reconnect did not open the same VM');
    }
  });
  await caseRun('Managed viewer upload shows a progress bar beside Upload file while a file transfers',async()=>{
    await cdp('Emulation.setDeviceMetricsOverride',{width:1366,height:800,deviceScaleFactor:1,mobile:false});
    await cdp('Page.navigate',{url:base+'/managed-rdp.html'});
    await wait("document.getElementById('desktop-status') && !!globalThis.Guacamole");
    // Only the session's upload stream is a fixture; the page, DOM and bar are actual.
    await evaluate(`(async()=>{
      const {mountManagedRdpPage}=await import(new URL('managed-rdp-page.js',location.href).href);
      const client=new Guacamole.Client(new Guacamole.Tunnel());window.__uploads=[];
      window.__viewer=mountManagedRdpPage({document,window,Guacamole,sessionId:'44444444-4444-4444-8444-444444444444',controllerFactory:({view})=>({
        state:'OPEN',async start(){view.display(client.getDisplay(),{key(){},mouse(){},size(){},clipboard(){return true;},
          upload:(file,progress)=>new Promise(resolve=>__uploads.push({file,progress,resolve}))},{vmName:'VM'});view.transfer(true);},
        async close(){view.closed();},submitCredentials(){}})});
    })()`);
    await wait("!document.getElementById('desktop-upload').hidden");
    assert(await evaluate("document.getElementById('desktop-transfer-bar').hidden"),'Progress bar shown before any upload');
    await evaluate(`(()=>{const input=document.getElementById('desktop-upload-file'),files=new DataTransfer();
      files.items.add(new File([new Uint8Array(4194304)],'first.bin'));files.items.add(new File([new Uint8Array(2048)],'second.txt'));
      input.files=files.files;input.dispatchEvent(new Event('change'));})()`);
    await wait("__uploads.length===1");
    await evaluate("__uploads[0].progress(1048576,4194304)");
    assert(await evaluate("(()=>{const bar=document.getElementById('desktop-transfer-bar'),r=bar.getBoundingClientRect(),u=document.getElementById('desktop-upload').getBoundingClientRect();return !bar.hidden&&bar.value===25&&r.width>0&&r.left>=u.right&&r.left-u.right<24})()"),'Progress bar missing, wrong or not beside Upload file');
    assert(await evaluate("document.getElementById('desktop-transfer').textContent==='Uploading first.bin (1 of 2) 25% · 1.0 MB of 4.0 MB'"),'Transfer text mismatch');
    await saveScreenshot('managed-viewer-upload-progress-1366.png');
    await evaluate("__uploads[0].resolve(true)");await wait("__uploads.length===2");
    assert(await evaluate("!document.getElementById('desktop-transfer-bar').hidden && document.getElementById('desktop-transfer-bar').value===0"),'Bar did not restart for the next file');
    await evaluate("__uploads[1].progress(2048,2048);__uploads[1].resolve(true)");
    await wait("document.getElementById('desktop-transfer-bar').hidden");
    assert(await evaluate("document.getElementById('desktop-transfer').textContent==='Uploaded second.txt to HyperWatch Transfer'"),'Completion text mismatch');
    await evaluate('__viewer.close()');
  });
  // The wire is read as a guest does: it fetches the text a moment after Ctrl+V, and then ignores every other one until 0.8 seconds after it was offered, although it says
  // that it took them over. Windows Server 2025 does that. The clipboard of the browser, its events and the keys are real.
  const pasting=async(width=1366,theme='light',{noEvent=false}={})=>{
    await cdp('Browser.resetPermissions',{});await cdp('Emulation.setFocusEmulationEnabled',{enabled:true});
    await navigate(width,theme,noEvent?"window.addEventListener('paste',event=>event.stopImmediatePropagation(),true);":'');
    await evaluate(`(()=>{window.__clip='';window.__events=[];window.__pastes=[];window.__reads=0;const send=__viewerTunnel.sendMessage;let text=null,fetched=true,windowEnd=0,taken=false,ctrl=false;const at=()=>Math.round(performance.now());
      __viewerTunnel.sendMessage=(...message)=>{const [type,first,second]=message;
        if(type==='clipboard')text='';else if(type==='blob'&&text!==null)text+=atob(second);else if(type==='end'&&text!==null){const now=performance.now();if(now>=windowEnd || !taken){__clip=text;fetched=false;if(now>=windowEnd){windowEnd=now+800;taken=false;}}__events.push([at(),'text',text.slice(0,20)]);text=null;}
        else if(type==='key'){if(first===65507)ctrl=second===1;
          if(first===118&&second===1&&ctrl){const paste={at:at(),text:null};__pastes.push(paste);__events.push([at(),'paste']);setTimeout(()=>{paste.text=__clip;if(!fetched){fetched=true;if(performance.now()<windowEnd)taken=true;__say('fetched');}},60);}
          else if(second===1&&first!==65507)__events.push([at(),'key',first]);}
        else if(type==='mouse'&&message[3]===1)__events.push([at(),'click']);
        return send(...message);};
      window.__guestCopies=(text,sends=true)=>{__clip=text;fetched=true;__say('copied');if(sends){__viewerTunnel.oninstruction('clipboard',['7','text/plain']);for(let from=0;from<text.length;from+=6000)__viewerTunnel.oninstruction('blob',['7',btoa(text.slice(from,from+6000))]);__viewerTunnel.oninstruction('end',['7']);}};
      window.__leave=()=>window.dispatchEvent(new Event('blur'));window.__enter=()=>{document.querySelector('#desktop-viewport>[tabindex]').focus();window.dispatchEvent(new Event('focus'));};
      window.__order=()=>__events.map(event=>event[2]??event[1]).join(' ');const read=navigator.clipboard.readText.bind(navigator.clipboard);navigator.clipboard.readText=()=>{__reads++;return read();};
      // The person copies in another program. A page can do that only with its own content, so a text field stands for it. The browser reports it as any other copy.
      window.__copy=text=>{__leave();const field=document.body.appendChild(document.createElement('textarea'));field.value=text;field.select();const done=document.execCommand('copy');field.remove();__enter();return done;};__enter();})()`);
  };
  const pause=ms=>evaluate(`new Promise(resolve=>setTimeout(()=>resolve(true),${ms}))`);
  const key=(type,name,code,number,modifiers=0)=>cdp('Input.dispatchKeyEvent',{type,key:name,code,windowsVirtualKeyCode:number,modifiers});
  const press=async(name,code,number)=>{await key('rawKeyDown',name,code,number);await key('keyUp',name,code,number);};
  const chord=async letter=>{const code='Key'+letter.toUpperCase(),number=letter.toUpperCase().charCodeAt(0);await key('rawKeyDown','Control','ControlLeft',17,2);await key('rawKeyDown',letter,code,number,2);await key('keyUp',letter,code,number,2);await key('keyUp','Control','ControlLeft',17);};
  const copy=async text=>assert(await cdp('Runtime.evaluate',{expression:`__copy(${JSON.stringify(text)})`,returnByValue:true,userGesture:true}).then(({result})=>result.value),'The text field did not copy');
  const spot=()=>evaluate("(()=>{const r=document.querySelector('#desktop-viewport>[tabindex]').getBoundingClientRect();return{x:Math.ceil(r.left)+20,y:Math.ceil(r.top)+20}})()");
  const click=async()=>{const place=await spot();for(const type of ['mousePressed','mouseReleased'])await cdp('Input.dispatchMouseEvent',{type,...place,button:'left',clickCount:1});};
  const pressed=()=>evaluate("(()=>{const down=new Set();for(const x of __viewerWire)if(x[0]==='key'){if(x[2]===1)down.add(x[1]);else down.delete(x[1]);}return down.size;})()");
  const pasted=count=>wait(`__pastes.length===${count} && __pastes.every(paste=>paste.text!==null)`);
  const finish=async()=>{assert(await pressed()===0,'A key stayed down');await evaluate('__viewer.close()');assert(await evaluate("document.getElementById('desktop-send-text').hidden"),'The button stayed after the end of the session');await cdp('Emulation.setFocusEmulationEnabled',{enabled:false});};
  await caseRun('Managed viewer pastes the copied text with the paste event of the browser, without asking for the clipboard',async()=>{
    await pasting();
    // Copying, returning, clicking and typing send nothing.
    await copy('first text');await click();await press('a','KeyA',65);await pause(400);assert(await evaluate("__order()==='click 97'"),`Something was sent without a paste: ${await evaluate('__order()')}`);
    await chord('v');await press('Enter','Enter',13);await pasted(1);await pause(100);
    assert(await evaluate("__order()==='click 97 first text first text paste 65293' && __pastes[0].text==='first text'"),`The text, the paste and Enter are not in their order: ${await evaluate('__order()')}`);
    // The same text again goes at once, and is not sent again. The paste and the Enter had to wait, and what follows within 3 seconds keeps its distance to that.
    await pause(3000);await evaluate('__events.length=0');await chord('v');assert(await evaluate("__order()==='paste'"),'The same text waited or was sent again');await pasted(2);
    assert(await evaluate("__reads===0 && document.getElementById('desktop-notice').hidden"),'The page asked for the clipboard of this computer, or there is a message');
    // Three texts in quick succession. Each paste gets its own one, and nothing gets into the page itself.
    await evaluate('__events.length=0;__pastes.length=0');for(const text of ['B','C','D']){await copy(text);await chord('v');}await click();
    await pasted(3);await wait("__events.at(-1)[1]==='click'");assert(await evaluate("__pastes.map(paste=>paste.text).join()==='B,C,D' && __order()==='B B paste C C paste D D paste click'"),`Three quick texts were mixed up: ${await evaluate('__order()')}`);
    const gaps=await evaluate("__events.filter(event=>event[1]==='paste').map((event,index,all)=>index?event[0]-all[index-1][0]:0)");assert(gaps.slice(1).every(gap=>gap>=1200),`The next text followed too soon: ${gaps}`);
    await finish();
  });
  await caseRun('Managed viewer leaves what was copied on the guest alone, and brings its text to this computer',async()=>{
    await pasting();await copy('local text');await chord('v');await pasted(1);await pause(3000);
    // A picture, a text that is too long for this computer, an empty one, one with half an emoji, and a text. The browser hands over the empty one and the half emoji differently from how
    // the page wrote them. A look at another window changes nothing.
    for(const [text,sends] of [['PICTURE',false],['x'.repeat(262142),true],['',true],['half \xed\xa0\xbd',true],['guest text',true]]){
      await chord('c');await evaluate(`__guestCopies(${JSON.stringify(text)},${sends})`);await evaluate('__events.length=0;__pastes.length=0');
      await evaluate('__leave()');await pause(100);await evaluate('__enter()');await click();await chord('v');await pasted(1);
      assert(await evaluate(`__pastes[0].text===${JSON.stringify(text)} && __order()==='click paste'`),`The copy on the guest was replaced: ${await evaluate('__order()')}`);
    }
    // The text is on this computer now. A paste into a field of the page shows it.
    await cdp('Browser.grantPermissions',{origin:new URL(base).origin,permissions:['clipboardReadWrite','clipboardSanitizedWrite']});await wait("navigator.clipboard.readText().then(text=>text==='guest text')");await cdp('Browser.resetPermissions',{});
    assert(await evaluate("document.getElementById('desktop-notice').hidden"),'There is a message about copying on the guest');await finish();
  });
  await caseRun('Managed viewer tells the person over the desktop when a copied text is too long, and leaves the guest clipboard as it is',async()=>{
    for(const [width,theme] of [[1366,'light'],[390,'dark']]){
      await pasting(width,theme);await copy('first text');await chord('v');await pasted(1);await evaluate('__events.length=0');
      await copy('x'.repeat(140000));await pause(200);assert(await evaluate("document.getElementById('desktop-notice').hidden"),'There is a message although nobody has pasted');
      await chord('v');await press('Enter','Enter',13);await wait("!document.getElementById('desktop-notice').hidden");await pause(100);assert(await evaluate("__order()===''"),`The paste or its Enter reached the guest: ${await evaluate('__order()')}`);
      assert(await evaluate("(()=>{const n=document.getElementById('desktop-notice'),r=n.getBoundingClientRect(),v=document.getElementById('desktop-viewport').getBoundingClientRect(),top=document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);return n.contains(top)&&/too long/.test(n.textContent)&&/nothing was pasted/.test(n.textContent)&&/was not sent either/.test(n.textContent)&&r.top>=v.top&&r.left>=0&&r.right<=innerWidth&&r.bottom<=innerHeight&&document.documentElement.scrollWidth<=innerWidth})()"),'The message is not visible over the desktop');
      await saveScreenshot(`managed-viewer-long-text-${width}.png`);
      // After the message, the same keys paste what the guest has.
      await pause(800);await chord('v');await pasted(2);assert(await evaluate("__pastes[1].text==='first text' && __order()==='paste' && document.getElementById('desktop-notice').hidden"),'The guest clipboard was changed, or the message stayed');
      await copy('short');await chord('v');await pasted(3);assert(await evaluate("__pastes[2].text==='short' && document.getElementById('desktop-notice').hidden"),'The next text did not work');await finish();
    }
  });
  await caseRun('Managed viewer keeps the size of the remote desktop while input waits for the copied text',async()=>{
    // Windows closes an open menu when the size changes. So the line about it must not take any space, also where the header has no room left.
    for(const width of [1366,1016,390]){
      await pasting(width);await evaluate(`(()=>{for(const id of ['desktop-send-text','desktop-upload','transfer-help'])document.getElementById(id).hidden=false;
        window.__size=()=>{const r=document.getElementById('desktop-viewport').getBoundingClientRect();return [r.left,r.top,r.width,r.height].join(' ');};window.dispatchEvent(new Event('resize'));})()`);
      // The guest takes over the size that the page asks for now.
      await pause(600);await evaluate("(()=>{const size=__viewerWire.filter(x=>x[0]==='size').at(-1);__viewerTunnel.oninstruction('size',['0',String(size[1]),String(size[2])]);__viewerTunnel.oninstruction('sync',['2']);})()");
      await copy('first text');await chord('v');await pasted(1);await copy('second text');await evaluate("__viewerWire.length=0;window.__before=__size()");await chord('v');await click();
      await wait("!document.getElementById('desktop-waiting').hidden");await pause(400);
      assert(await evaluate("__size()===__before && !__viewerWire.some(x=>x[0]==='size' || x[0]==='mouse')"),`The remote desktop got another size while a click waited at ${width} pixels`);
      assert(await evaluate("(()=>{const r=document.getElementById('desktop-waiting').getBoundingClientRect(),v=document.getElementById('desktop-viewport').getBoundingClientRect(),under=document.elementFromPoint(r.left+r.width/2,r.top+r.height/2);return r.height>0&&r.left>=0&&r.right<=innerWidth&&r.top>=v.top&&r.bottom<=v.bottom&&document.getElementById('desktop-viewport').contains(under)})()"),'The line about waiting input is not on the picture, or takes the clicks');
      await saveScreenshot(`managed-viewer-waiting-${width}.png`);
      await wait("document.getElementById('desktop-waiting').hidden && __viewerWire.some(x=>x[0]==='mouse')");await pasted(2);assert(await evaluate("__size()===__before && !__viewerWire.some(x=>x[0]==='size') && __pastes[1].text==='second text'"),'The remote desktop got another size after the click, or the paste got another text');
      await evaluate("document.getElementById('desktop-transfer').textContent=''");await finish();
    }
  });
  await caseRun('Managed viewer drops a paste with a message if the browser does not hand over the copied text, and lets what follows go',async()=>{
    for(const [width,theme] of [[1366,'light'],[390,'dark']]){
      // A browser without a paste event for the key, which also does not allow to read the clipboard.
      await pasting(width,theme,{noEvent:true});await evaluate("navigator.clipboard.readText=()=>{__reads++;return new Promise(()=>{});}");await copy('text');await evaluate('__viewerWire.length=0');
      const wire=()=>evaluate("__viewerWire.filter(x=>x[0]==='key').map(x=>(x[2]===1?'+':'-')+x[1]).join(' ')"),started=Date.now();
      await press('a','KeyA',65);await key('rawKeyDown','Control','ControlLeft',17,2);await key('rawKeyDown','v','KeyV',86,2);await key('keyUp','v','KeyV',86,2);await key('rawKeyDown','Enter','Enter',13,2);await key('keyUp','Enter','Enter',13,2);
      assert(await wire()==='+97 -97 +65507','A key overtook the copied text');await wait("!document.getElementById('desktop-notice').hidden");assert(Date.now()-started<3000,'The message came too late');
      // What was pressed before the paste arrives. The paste and what followed it do not. Ctrl is still down here and there.
      assert(await evaluate("__reads===1 && /did not hand over/.test(document.getElementById('desktop-notice').textContent) && /was not sent either/.test(document.getElementById('desktop-notice').textContent)"),'The message does not say what happened');await saveScreenshot(`managed-viewer-late-text-${width}.png`);
      await pause(800);assert(await wire()==='+97 -97 +65507','A paste without its text, or a key that followed it, reached the guest');
      // The next Ctrl+V gets what the guest has, as the message says. What is typed after it goes on.
      await key('rawKeyDown','v','KeyV',86,2);await key('keyUp','v','KeyV',86,2);await key('keyUp','Control','ControlLeft',17);await wait("document.getElementById('desktop-notice').hidden && __pastes.length===1");await press('b','KeyB',66);
      // That paste had to wait for the browser, so the letter stays as far behind it as it was pressed.
      await wait("__viewerWire.some(x=>x[0]==='key' && x[1]===98 && x[2]===0)");assert(await wire()==='+97 -97 +65507 +118 -118 -65507 +98 -98',`The repeated paste did not work, or a key stayed down: ${await wire()}`);await finish();
    }
  });
  await caseRun('Managed viewer says in its tips how to paste text of this computer, but only what the session can do',async()=>{
    const start='Click the desktop to use the keyboard. Press Ctrl+Alt+Shift to release it.',keys=' Ctrl+V also pastes text from this computer.',mouse=' To paste it with the mouse, select Send copied text first.';
    // The policy does not allow to paste, or the browser cannot read the clipboard for the button.
    for(const [before,text,button] of [['',start+keys+mouse,true],['window.__policy={clipboardPaste:false};',start,false],["Object.defineProperty(navigator.clipboard,'readText',{value:undefined});",start+keys,false]]){
      await navigate(1366,'light',before);const [tips,shown]=await evaluate("[document.getElementById('input-help').innerText,!document.getElementById('desktop-send-text').hidden]");
      assert(tips===text && shown===button,`The tips do not fit the session: ${tips}`);await evaluate('__viewer.close()');assert(await evaluate("document.getElementById('clipboard-help').hidden"),'The tip about pasting stayed after the end of the session');
    }
    for(const width of [1366,1016,390])for(const theme of ['light','dark']){
      await navigate(width,theme);
      assert(await evaluate("(()=>{const inside=r=>r.width>0 && r.left>=0 && r.right<=innerWidth,p=document.getElementById('input-help').getBoundingClientRect(),close=document.getElementById('input-help-close').getBoundingClientRect(),v=document.getElementById('desktop-viewport').getBoundingClientRect(),lines=[...document.getElementById('clipboard-help').getClientRects(),...document.getElementById('mouse-paste-help').getClientRects()];return lines.length>1 && lines.every(r=>inside(r) && r.right<=close.left && r.top>=p.top && r.bottom<=p.bottom+1) && inside(close) && p.bottom<=v.top && document.documentElement.scrollWidth<=innerWidth})()"),`The tips do not fit at ${width} pixels`);
      await saveScreenshot(`managed-viewer-tips-${theme}-${width}.png`);await evaluate('__viewer.close()');
    }
  });
  await caseRun('Managed viewer sends the copied text with its button, so that a menu on the guest can paste it',async()=>{
    await pasting();await cdp('Browser.grantPermissions',{origin:new URL(base).origin,permissions:['clipboardReadWrite','clipboardSanitizedWrite']});await copy('for a menu');
    const place=await evaluate("(()=>{const b=document.getElementById('desktop-send-text'),r=b.getBoundingClientRect();return b.hidden?null:{x:r.left+r.width/2,y:r.top+r.height/2}})()");assert(place,'The button is hidden');
    for(const type of ['mousePressed','mouseReleased'])await cdp('Input.dispatchMouseEvent',{type,...place,button:'left',clickCount:1});
    await wait("document.getElementById('desktop-transfer').textContent==='The copied text is on the remote desktop.'");
    assert(await evaluate("__order()==='for a menu for a menu' && __clip==='for a menu' && document.activeElement===document.querySelector('#desktop-viewport>[tabindex]')"),`The text is not there, or the button took the keyboard away: ${await evaluate('__order()')}`);
    await finish();await cdp('Browser.resetPermissions',{});
  });
  await caseRun('Managed viewer guest form has native password reveal controls and clears the actual form before credential streaming',async()=>{
    await navigate(390,'dark');await evaluate("__viewerTunnel.oninstruction('required',['username','password','domain'])");
    assert(await evaluate("!document.getElementById('guest-credentials').hidden && document.activeElement.name==='username'"),'Guest form is not focused');
    await evaluate("document.getElementById('guest-username').value='test-user';document.getElementById('guest-password').value='fixture-only-password';document.getElementById('guest-domain').value='TEST';document.querySelector('.password-control button').click()");
    assert(await evaluate("document.getElementById('guest-password').type==='text' && document.querySelector('.password-control button').getAttribute('aria-pressed')==='true'"),'Password reveal mismatch');
    await saveScreenshot('managed-viewer-guest-form-390.png');
    await evaluate("document.getElementById('guest-form').requestSubmit()");
    assert(await evaluate("document.getElementById('guest-credentials').hidden && !document.querySelector('#guest-fields input') && __viewerWire.filter(x=>x[0]==='argv').length===3 && !JSON.stringify(__viewerPosts).includes('fixture-only-password')"),'Credentials leaked or did not stream/clear');
    await evaluate("document.getElementById('desktop-disconnect').click()");await wait("__viewer.state==='CLOSED'");
    assert(await evaluate("__viewerEnds===1 && !document.querySelector('#desktop-viewport canvas') && document.getElementById('desktop-escape').disabled"),'Closure retained active controls');
  });
  await caseRun('Managed viewer limits pointer bursts and preserves button transitions',async()=>{
    await navigate(1366,'dark');
    await evaluate(`(()=>{
      const display=document.querySelector('#desktop-viewport>[tabindex]'),bounds=display.getBoundingClientRect();
      window.__left=bounds.left;window.__viewerScale=bounds.width/800;
      const mouse=(type,x)=>display.dispatchEvent(new MouseEvent(type,{bubbles:true,clientX:Math.ceil(bounds.left)+x,clientY:Math.ceil(bounds.top)+30,button:0}));
      window.__viewerMouse=mouse;__viewerWire.length=0;
      mouse('mousemove',20);
      for(let x=21;x<=100;x++)mouse('mousemove',x);
    })()`);
    await wait("__viewerWire.some(message=>message[0]==='mouse')");
    const moves=await evaluate("__viewerWire.filter(message=>message[0]==='mouse')");
    const expected=await evaluate("Math.floor((Math.ceil(__left)+100-__left)/__viewerScale)");
    assert(moves.length===1 && Math.abs(moves[0][1]-expected)<=1 && moves[0][3]===0,'Pointer burst did not keep only the latest absolute coordinates');
    const edges=await evaluate(`(async()=>{
      __viewerWire.length=0;
      __viewerMouse('mousemove',110);__viewerMouse('mousedown',110);
      __viewerMouse('mousemove',130);__viewerMouse('mouseup',130);
      __viewerMouse('mousemove',140);window.dispatchEvent(new Event('blur'));
      await new Promise(resolve=>setTimeout(resolve,100));
      return __viewerWire.filter(message=>message[0]==='mouse');
    })()`);
    assert(edges.length===2 && edges[0][3]===1 && edges[1][3]===0 && edges[0][1]<edges[1][1],'Pointer batching delayed buttons or sent stale motion after focus changed');
    await evaluate('__viewer.close()');
  });
  await caseRun('Managed viewer fits the desktop, maps the pointer through the scale and asks the guest to match the viewport (HW-25)',async()=>{
    await navigate(1366,'light');
    await wait("__viewerWire.some(message=>message[0]==='size')");
    const size=await evaluate("(()=>{const v=document.getElementById('desktop-viewport');return {sent:__viewerWire.filter(m=>m[0]==='size').at(-1),width:Math.floor(v.clientWidth/2)*2,height:v.clientHeight}})()");
    assert(size.sent[1]===size.width && size.sent[2]===size.height,'Guest size request does not match the viewport');
    // The guest display update arrives: the fitted scale returns to 1.
    await evaluate(`__viewerTunnel.oninstruction('size',['0','${size.width}','${size.height}']);__viewerTunnel.oninstruction('sync',['2'])`);
    await wait(`Math.abs(document.querySelector('#desktop-viewport>[tabindex]').getBoundingClientRect().width-${size.width})<1`);
    const hit=await evaluate(`(()=>{
      __viewerWire.length=0;const d=document.querySelector('#desktop-viewport>[tabindex]'),r=d.getBoundingClientRect();
      for(const type of ['mousemove','mousedown'])d.dispatchEvent(new MouseEvent(type,{bubbles:true,clientX:r.left+400,clientY:r.top+300,button:0}));
      return __viewerWire.filter(m=>m[0]==='mouse').at(-1);
    })()`);
    assert(Math.abs(hit[1]-400)<=1 && Math.abs(hit[2]-300)<=1,'Pointer does not land on the same guest pixel');
    // HW-26: the guest cursor image becomes the browser's own pointer and the
    // lagging software cursor layer is not drawn.
    await evaluate("__viewerTunnel.oninstruction('cursor',['1','1','0','0','0','16','16']);__viewerTunnel.oninstruction('sync',['3'])");
    await wait("document.querySelector('#desktop-viewport>[tabindex]').style.cursor.startsWith('url(')");
    assert(await evaluate(`(()=>{const d=document.querySelector('#desktop-viewport>[tabindex]'),r=d.getBoundingClientRect();
      d.dispatchEvent(new MouseEvent('mousemove',{bubbles:true,clientX:r.left+50,clientY:r.top+50}));
      return d.querySelectorAll('canvas').length===1;})()`),'Software cursor layer is drawn alongside the browser pointer');
    await evaluate('__viewer.close()');
  });
  await caseRun('Managed viewer carries clipboard text both ways and Disconnect closes its window (HW-33, HW-34)',async()=>{
    const origin=new URL(base).origin;
    await cdp('Browser.grantPermissions',{origin,permissions:['clipboardReadWrite','clipboardSanitizedWrite']});
    await cdp('Emulation.setFocusEmulationEnabled',{enabled:true});
    try{
      await navigate(1366,'light');
      // Guest -> browser: a text that the person copies on the guest lands on the local clipboard. The gateway reports each copy before its text.
      await evaluate("document.querySelector('#desktop-viewport>[tabindex]').focus()");await chord('c');
      await evaluate(`(()=>{const b64=btoa('guest text');__viewerTunnel.oninstruction('clipboard',['6','application/vnd.hyperwatch.clipboard']);__viewerTunnel.oninstruction('blob',['6',btoa('copied 0')]);__viewerTunnel.oninstruction('end',['6']);__viewerTunnel.oninstruction('clipboard',['7','text/plain']);__viewerTunnel.oninstruction('blob',['7',b64]);__viewerTunnel.oninstruction('end',['7']);})()`);
      await wait("navigator.clipboard.readText().then(text=>text==='guest text')");
      // Browser -> guest: text copied locally is sent with Ctrl+V.
      await evaluate("(async()=>{__viewerWire.length=0;await navigator.clipboard.writeText('local text');})()");await pause(700);assert(await evaluate("!__viewerWire.some(m=>m[0]==='clipboard')"),'The copied text was sent without a paste');await chord('v');
      await wait("__viewerWire.some(m=>m[0]==='clipboard' && m[2]==='text/plain') && __viewerWire.some(m=>m[0]==='blob' && atob(m[2])==='local text')");
      // Disconnect ends the session and then closes the window HyperWatch opened.
      await evaluate("window.__closed=0;window.close=()=>{window.__closed++;};document.getElementById('desktop-disconnect').click()");
      await wait("window.__closed===1 && __viewerEnds===1");
    }finally{
      await cdp('Emulation.setFocusEmulationEnabled',{enabled:false});
      await cdp('Browser.resetPermissions',{});
    }
  });
  await caseRun('Managed viewer moves files through the transfer drive, downloads print jobs and offers microphone input (HW-37)',async()=>{
    await navigate(1366,'light');
    // Connected: one L16 microphone stream is offered to guacd.
    assert(await evaluate("__viewerWire.some(m=>m[0]==='audio' && m[2]==='audio/L16;rate=44100,channels=2')"),'Microphone stream was not offered');
    assert(await evaluate("document.getElementById('desktop-upload').hidden && document.getElementById('transfer-help').hidden"),'Upload shown before guacd exposed a drive');
    await evaluate("__viewerTunnel.oninstruction('filesystem',['3','HyperWatch Transfer'])");
    await wait("!document.getElementById('desktop-upload').hidden && !document.getElementById('transfer-help').hidden");
    // The tips bar can be closed; the desktop then takes the freed space.
    const before=await evaluate("document.getElementById('desktop-viewport').getBoundingClientRect().height");
    await evaluate("document.getElementById('input-help-close').click()");
    assert(await evaluate("document.body.classList.contains('help-hidden') && getComputedStyle(document.getElementById('input-help-bar')).display==='none' && localStorage.getItem('hyperwatch.managedRdp.tipsHidden')==='1'"),'Tips bar did not close');
    assert(await evaluate("document.getElementById('desktop-viewport').getBoundingClientRect().height")>before,'Desktop did not grow after the tips bar closed');
    await evaluate("localStorage.removeItem('hyperwatch.managedRdp.tipsHidden');document.body.classList.remove('help-hidden')");
    // Drop a file on the desktop: it is streamed into the drive root, one acknowledged blob at a time.
    await evaluate(`(()=>{__viewerWire.length=0;const data=new DataTransfer();data.items.add(new File(['hello drive'],'notes.txt',{type:'text/plain'}));
      document.getElementById('desktop-viewport').dispatchEvent(new DragEvent('drop',{bubbles:true,cancelable:true,dataTransfer:data}));})()`);
    await wait("__viewerWire.some(m=>m[0]==='put' && String(m[1])==='3' && m[3]==='text/plain' && m[4]==='/notes.txt')");
    const stream=await evaluate("__viewerWire.find(m=>m[0]==='put')[2]");
    await evaluate(`__viewerTunnel.oninstruction('ack',[String(${JSON.stringify(stream)}),'OK','0'])`);
    await wait(`__viewerWire.some(m=>m[0]==='blob' && String(m[1])===String(${JSON.stringify(stream)}) && atob(m[2])==='hello drive')`);
    await evaluate(`__viewerTunnel.oninstruction('ack',[String(${JSON.stringify(stream)}),'OK','0'])`);
    await wait(`__viewerWire.some(m=>m[0]==='end' && String(m[1])===String(${JSON.stringify(stream)})) && /Uploaded notes\.txt/.test(document.getElementById('desktop-transfer').textContent)`);
    // A print job (or a file saved to the drive's Download folder) downloads in this browser.
    await evaluate(`(()=>{window.__downloads=[];window.__blobs=[];window.__revoked=[];const create=URL.createObjectURL.bind(URL),revoke=URL.revokeObjectURL.bind(URL);URL.createObjectURL=blob=>{__blobs.push(blob);return create(blob);};URL.revokeObjectURL=url=>{__revoked.push(url);return revoke(url);};HTMLAnchorElement.prototype.click=function(){__downloads.push({name:this.download,href:this.href});};
      __viewerTunnel.oninstruction('file',['9','application/pdf','Job 1.pdf']);__viewerTunnel.oninstruction('blob',['9',btoa('%PDF-1.4 test')]);__viewerTunnel.oninstruction('end',['9']);})()`);
    await wait("__downloads.length===1 && __downloads[0].name==='Job 1.pdf' && __downloads[0].href.startsWith('blob:')");
    assert(await evaluate("__blobs.length===1 && __blobs[0].type==='application/pdf' && __blobs[0].text().then(t=>t==='%PDF-1.4 test')"),'Downloaded print job bytes changed');
    assert(await evaluate("__viewerWire.some(m=>m[0]==='ack' && String(m[1])==='9')"),'Incoming file was not acknowledged');
    await wait('__revoked.includes(__downloads[0].href)');
    // The place comes first and stays visible, also with a long file name.
    assert(await evaluate("document.getElementById('desktop-transfer').textContent==='In Downloads on the computer running this browser, not in the remote desktop: Job 1.pdf'"),'Download location text mismatch');
    assert(await evaluate(`(()=>{const e=document.getElementById('desktop-transfer'),old=e.textContent;e.textContent=old.replace('Job 1','A very long document name '.repeat(8));const node=e.firstChild,at=old.indexOf(': ')+1,range=document.createRange();range.setStart(node,0);range.setEnd(node,at);const box=e.getBoundingClientRect(),place=range.getBoundingClientRect(),ok=place.bottom<=box.bottom+1&&place.right<=box.right+1;e.textContent=old;return ok;})()`),'Download location is cut off');
    await saveScreenshot('managed-viewer-transfer-1366.png');
    // In a narrower window the message does not squeeze the computer name or push the desktop down.
    for(const [width,most] of [[1018,80],[900,110]]){
      await cdp('Emulation.setDeviceMetricsOverride',{width,height:800,deviceScaleFactor:1,mobile:false});
      const box=await evaluate("(()=>{const h=document.querySelector('header').getBoundingClientRect(),n=document.getElementById('desktop-name').getBoundingClientRect();return {header:h.height,name:n.width};})()");
      assert(box.header<=most && box.name>=140,`Header with a file message at ${width} pixels: ${JSON.stringify(box)}`);
      await saveScreenshot(`managed-viewer-transfer-${width}.png`);
    }
    await cdp('Emulation.setDeviceMetricsOverride',{width:1366,height:800,deviceScaleFactor:1,mobile:false});
    await evaluate('__viewer.close()');
    assert(await evaluate("document.getElementById('desktop-upload').hidden"),'Upload stayed available after close');
  });
  await caseRun('Managed viewer accepts only a same-origin account close message',async()=>{
    await navigate(390,'light');await evaluate("window.dispatchEvent(new MessageEvent('message',{origin:'https://foreign.test',data:{type:'hyperwatch-managed-signoff'}}))");
    assert(await evaluate("__viewer.state==='OPEN'"),'Foreign-origin message revoked a viewer');
    await evaluate("window.postMessage({type:'hyperwatch-managed-signoff'},window.location.origin)");
    await wait("__viewer.state==='CLOSED'");assert(await evaluate("__viewerEnds===1 && !document.querySelector('#desktop-viewport canvas')"),'Account sign-off left a viewer active');
  });

}
