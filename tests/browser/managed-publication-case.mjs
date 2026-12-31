// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Actual package modules served beneath /app/, with root APIs denied by the
// test proxy. Only server replies and transport sockets below are synthetic.
export async function verifyManagedPublication({caseRun,evaluate,cdp,wait,assert,base}){
  await caseRun('Published /app/ managed launch transport and signed-off cleanup retain their fixed package base',async()=>{
    await cdp('Page.navigate',{url:base+'/managed-rdp.html'});
    await wait("document.getElementById('desktop-status') && !!globalThis.Guacamole");
    const result=await evaluate(`(async()=>{
      const {launchManagedDesktop}=await import(new URL('managed-rdp-launch.js',location.href).href);
      const {signOffManagedDesktops}=await import(new URL('managed-rdp-control.js',location.href).href);
      const {createAccountSession}=await import(new URL('account-menu.js',location.href).href);
      const {createManagedRdpTunnel}=await import(new URL('managed-rdp-tunnel.js',location.href).href);
      const id='33333333-3333-4333-8333-333333333333',channel='55555555-5555-4555-8555-555555555555';
      const paths=[],sockets=[],account=createAccountSession(()=>null);let delivered=false;
      const check=path=>{if(!path.startsWith('/app/api/managed-rdp/'))throw Error('Publication escaped /app/');paths.push(path);};
      const fetchRequest=async(path,settings)=>{
        check(path);if(settings.credentials!=='same-origin' || settings.redirect!=='error')throw Error('Unprotected request');
        let result=path.endsWith('/sessions')?{id,clusterId:'cluster',vmId:'vm',state:'ACTIVE'}:path.endsWith('/connect')?{connected:true}:{closed:true};
        if(path.endsWith('/read')){
          if(!delivered){delivered=true;result={sequence:1,messages:['0.,36.'+id+';']};}
          else return new Promise((yes,no)=>settings.signal.addEventListener('abort',()=>no(new DOMException('Aborted','AbortError')),{once:true}));
        }
        return new Response(JSON.stringify(result));
      };
      const api=async(path)=>{
        account.capture();const actual=new URL(path.slice(1),new URL('.',location.href)).pathname;check(actual);return {ready:true};
      };
      const launch=await launchManagedDesktop({api,fetchRequest,clusterId:'cluster',vmId:'vm',assertCurrent:()=>account.capture()});
      if(launch.launchUrl!=='/app/managed-rdp.html#session='+id)throw Error('Wrong published viewer');
      account.signOff();let denied=false;try{account.capture();}catch{denied=true;}
      await launch.close();await signOffManagedDesktops({fetchRequest});
      class Socket{
        constructor(url,protocol){this.url=url;sockets.push(this);if(protocol!=='guacamole')throw Error('Wrong protocol');queueMicrotask(()=>this.onerror?.());}
        close(){}send(){throw Error('No WebSocket accepted');}
      }
      const tunnel=createManagedRdpTunnel({sessionId:id,Guacamole,fetchRequest,WebSocketType:Socket,origin:'https://'+location.host,randomUUID:()=>channel});
      tunnel.connect();const deadline=performance.now()+2000;
      while(tunnel.uuid===null && performance.now()<deadline)await new Promise(resolve=>setTimeout(resolve,10));
      if(tunnel.uuid!==id)throw Error('Published HTTP fallback did not open');await tunnel.disconnect();
      return {denied,paths,websocket:sockets[0].url,expectedSocket:'wss://'+location.host+'/app/api/managed-rdp/sessions/'+id+'/websocket',launch:launch.launchUrl};
    })()`);
    assert(result.denied,'Account sign-off did not latch ordinary forwards');
    assert(result.websocket===result.expectedSocket,'WebSocket escaped the published application base');
    for(const suffix of ['/browser','/sessions','/end','/signoff','/connect','/read'])assert(result.paths.some(path=>path.endsWith(suffix)),'Missing published path '+suffix);
    assert(result.paths.every(path=>path.startsWith('/app/api/managed-rdp/')),'Managed request used anonymous root publication');
  });
}
