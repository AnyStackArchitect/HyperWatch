// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {canonicalManagedPublicationPath,expectedManagedPublicationPath} from './fixtures/managed-publication.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {bindRemoteAccessActions,closeManagedRemoteWindows,remoteAccessVmCells} from '../public/remote-access-ui.js';
import {resolveRdpReadiness,remoteAccessRoleAllowed} from '../src/remote-access.mjs';
const id='33333333-3333-4333-8333-333333333333';
async function fixture(managed,operation,initialPolicy={}){
  const saved={window:globalThis.window,document:globalThis.document,CSS:globalThis.CSS,fetch:globalThis.fetch};
  const calls=[],intervals=[];
  // Pass actual production readiness through the actual renderer. Never inject
  // gatewayMode into a synthetic VM or hardcode the rendered managed selector.
  const policy={enabled:true,...(managed?{gatewayMode:'local-wsl'}:{baseUrl:'https://approved-gateway.test/guacamole'}),...initialPolicy};
  const state={selected:'cluster',user:{name:'TEST\\user',role:'Operator',capabilities:{operate:true}}},options={};
  function makeView({address='192.0.2.10',power='Running',policy:policyOverrides={}}={}){
    const vm={id:'vm',state:power,ipAddresses:[address]};
    const currentPolicy={...policy,...policyOverrides};
    vm.rdp={...resolveRdpReadiness(vm,{policy:currentPolicy,certificate:{target:address,fingerprint:'sha256:'+'ab:'.repeat(31)+'ab'}}),roleAllowed:remoteAccessRoleAllowed('Operator',currentPolicy)};
    const rendered=remoteAccessVmCells(vm,{clusterId:'cluster',user:state.user,esc:value=>value});
    const selector=/data-rdp-managed="(true|false)"/.exec(rendered);assert.ok(selector);
    const handlers={},result={isConnected:true,textContent:''};
    const button={disabled:/data-rdp-connect[^>]*disabled/.test(rendered),isConnected:true,
      dataset:{clusterId:'cluster',vmId:'vm',rdpManaged:selector[1],rdpEndpoint:/data-rdp-endpoint="([^"]*)"/.exec(rendered)?.[1],
        rdpPolicyFingerprint:/data-rdp-policy-fingerprint="([^"]*)"/.exec(rendered)?.[1]},
      addEventListener:(name,fn)=>handlers[name]=fn};
    return {button,result,handlers};
  }
  let view=makeView();
  const popup={closed:false,location:{replace(value){popup.url=value;}},close(){this.closed=true;}};
  globalThis.CSS={escape:value=>value};globalThis.document={querySelector:selector=>selector.startsWith('[data-rdp-result=')?view.result:null,
    querySelectorAll:selector=>selector==='[data-rdp-connect]'?[view.button]:[]};
  globalThis.window={location:{origin:'https://hyperwatch.test'},open:()=>popup,setInterval:callback=>{intervals.push(callback);return 1;},clearInterval(){}};
  const api=async(path,settings)=>{
    calls.push({path,settings});if(options.call)await options.call(path);
    if(path.endsWith('/browser'))return {ready:true};if(path.endsWith('/end'))return {closed:true};
    return managed?{id,clusterId:'cluster',vmId:'vm',state:'ACTIVE'}:{session:{id},launch:{launchUrl:'https://approved-gateway.test/guacamole/#fixture',expiresAt:'2026-10-21T12:00:00Z'}};
  };
  globalThis.fetch=async(path,settings)=>new Response(JSON.stringify(await api(canonicalManagedPublicationPath(path),settings)));
  const bind=()=>bindRemoteAccessActions({api,state,esc:value=>value});
  const redraw=overrides=>{
    view.button.isConnected=false;view.result.isConnected=false;view=makeView(overrides);bind();return view;
  };
  try{bind();await operation({calls,popup,intervals,state,options,redraw,...view});}
  finally{for(const [key,value] of Object.entries(saved)){if(value===undefined)delete globalThis[key];else globalThis[key]=value;}}
}
test('actual VM action dispatches managed launch through Core and closes through the managed session owner',async()=>{
  await fixture(true,async f=>{
    await f.handlers.click();assert.equal(f.popup.opener,null);assert.equal(f.popup.url,expectedManagedPublicationPath('/managed-rdp.html#session='+id));
    assert.deepEqual(f.calls.map(x=>x.path),['/api/managed-rdp/browser','/api/managed-rdp/sessions']);assert.equal(f.button.disabled,false);
    f.popup.closed=true;await f.intervals[0]();assert.equal(f.calls.at(-1).path,`/api/managed-rdp/sessions/${id}/end`);
  });
});
test('existing external gateway VM action retains its exact broker launch and close paths',async()=>{
  await fixture(false,async f=>{
    await f.handlers.click();assert.equal(f.calls[0].path,'/api/clusters/cluster/vms/vm/rdp/sessions');
    assert.equal(f.popup.url,'https://approved-gateway.test/guacamole/#fixture');assert.equal(f.calls.length,1);
    f.popup.closed=true;await f.intervals[0]();assert.equal(f.calls.at(-1).path,`/api/remote-access/sessions/${id}/end`);
  });
});
test('managed launch survives dashboard redraws during both browser preparation and session issuance',async()=>{
  await fixture(true,async f=>{
    const redraws=[];
    f.options.call=async path=>{
      if(!['/api/managed-rdp/browser','/api/managed-rdp/sessions'].includes(path))return;
      const current=f.redraw();
      redraws.push({current,disabled:current.button.disabled,pending:current.result.textContent,closed:f.popup.closed});
      if(current.button.disabled)await current.handlers.click();
    };
    await f.handlers.click();
    assert.equal(f.popup.url,expectedManagedPublicationPath('/managed-rdp.html#session='+id));
    assert.equal(redraws.length,2);
    for(const redraw of redraws){
      assert.equal(redraw.disabled,true);assert.equal(redraw.closed,false);assert.match(redraw.pending,/Requesting secure session/);
    }
    assert.equal(redraws[1].current.button.disabled,false);
    assert.match(redraws[1].current.result.textContent,/Managed session window opened/);
    assert.deepEqual(f.calls.map(x=>x.path),['/api/managed-rdp/browser','/api/managed-rdp/sessions']);
    f.popup.closed=true;await f.intervals[0]();
    assert.equal(f.calls.filter(x=>x.path.endsWith('/end')).length,1);
  });
});
test('external launch survives dashboard redraw without issuing a second session',async()=>{
  await fixture(false,async f=>{
    let current,pending;
    f.options.call=async path=>{
      if(!path.endsWith('/rdp/sessions'))return;
      current=f.redraw();pending=current.button.disabled;
      if(pending)await current.handlers.click();
    };
    await f.handlers.click();
    assert.equal(f.popup.url,'https://approved-gateway.test/guacamole/#fixture');
    assert.equal(pending,true);assert.equal(current.button.disabled,false);
    assert.match(current.result.textContent,/Session issued/);
    assert.deepEqual(f.calls.map(x=>x.path),['/api/clusters/cluster/vms/vm/rdp/sessions']);
    f.popup.closed=true;await f.intervals[0]();
    assert.equal(f.calls.at(-1).path,`/api/remote-access/sessions/${id}/end`);
  });
});
test('a failed launch stays readable across dashboard refreshes until the next launch or another user',async()=>{
  await fixture(false,async f=>{
    f.options.call=async path=>{if(path.endsWith('/rdp/sessions'))throw new Error('Fixture gateway is busy.');};
    await f.handlers.click();
    const shown=f.result.textContent;assert.match(shown,/Launch failed: Fixture gateway is busy\./);
    assert.equal(f.redraw().result.textContent,shown);const current=f.redraw();
    assert.equal(current.result.textContent,shown);assert.equal(current.button.disabled,false);
    let next;f.options.call=async()=>{next=f.redraw();};f.popup.closed=false;
    await current.handlers.click();assert.match(next.result.textContent,/Session issued/);
    f.state.user.name='TEST\\other';assert.equal(f.redraw().result.textContent,'');
  });
});
test('same-mode gateway or redirection changes close an issued external session before navigation',async()=>{
  for(const [change,policy] of [
    ['gateway',{baseUrl:'https://replacement-gateway.test/guacamole'}],
    ['redirection',{redirection:{clipboardPaste:false}}]
  ]){
    await fixture(false,async f=>{
      let current;
      f.options.call=async path=>{
        if(path.endsWith('/rdp/sessions'))current=f.redraw({policy});
      };
      await f.handlers.click();
      assert.equal(current.button.dataset.rdpManaged,f.button.dataset.rdpManaged,change);
      assert.equal(current.button.dataset.rdpEndpoint,f.button.dataset.rdpEndpoint,change);
      assert.equal(f.popup.url,undefined,change);
      assert.equal(f.popup.closed,true,change);
      assert.equal(current.button.disabled,false,change);
      assert.equal(f.calls[0].settings.signal.aborted,true,change);
      assert.equal(f.intervals.length,0,change);
      assert.deepEqual(f.calls.map(x=>x.path),[
        '/api/clusters/cluster/vms/vm/rdp/sessions',`/api/remote-access/sessions/${id}/end`
      ],change);
    },{redirection:{clipboardPaste:true}});
  }
});
test('dashboard redraw cancels managed launch if its view, endpoint, or readiness changed',async()=>{
  for(const change of ['view','endpoint','readiness']){
    await fixture(true,async f=>{
      f.options.call=async path=>{
        if(path!=='/api/managed-rdp/sessions')return;
        if(change==='view')f.state.selected='another-cluster';
        f.redraw(change==='endpoint'?{address:'192.0.2.20'}:change==='readiness'?{power:'Off'}:{});
      };
      await f.handlers.click();
      assert.equal(f.popup.closed,true,change);
      assert.equal(f.popup.url,undefined,change);
      assert.equal(f.calls.filter(x=>x.path.endsWith('/end')).length,1,change);
    });
  }
});
test('identity change after managed issuance closes the exact late session once and never navigates the popup',async()=>{
  await fixture(true,async f=>{
    f.options.call=async path=>{if(path==='/api/managed-rdp/sessions')f.state.user.name='TEST\\other';};
    await f.handlers.click();assert.equal(f.popup.url,undefined);assert.equal(f.popup.closed,true);
    assert.equal(f.calls.filter(x=>x.path.endsWith('/end')).length,1);assert.equal(f.intervals.length,0);
  });
});


test('account close latches pending managed launch and closes owned windows before any later session receipt can navigate',async()=>{
  await fixture(true,async f=>{
    f.options.call=async path=>{if(path==='/api/managed-rdp/sessions'){assert.equal(closeManagedRemoteWindows(),true);}};
    await f.handlers.click();assert.equal(f.popup.closed,true);assert.equal(f.popup.url,undefined);
    assert.equal(f.calls.filter(x=>x.path.endsWith('/end')).length,1);
  });
});
