// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export function createCollectionControl(child,diagnostics=()=> ''){
  let sequence=0;
  function waitFor(type,id){
    let cancel;
    const promise=new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>finish(new Error(`Collection control ${type} timed out`)),15000);
      const onMessage=message=>{if(message?.type===type && message.id===id)finish();};
      const onExit=()=>finish(new Error('Controlled server exited: '+diagnostics()));
      function clean(){clearTimeout(timer);child.off('message',onMessage);child.off('exit',onExit);}
      function finish(error){clean();error?reject(error):resolve();}
      cancel=clean;child.on('message',onMessage);child.on('exit',onExit);
    });
    return {promise,cancel:()=>cancel()};
  }
  return async function holdCollection(start,assertWhileHeld){
    const id=++sequence;
    const armed=waitFor('armed',id);child.send({type:'arm',id});await armed.promise;
    const entered=waitFor('entered',id);
    const request=Promise.resolve().then(start);
    try{
      await Promise.race([entered.promise,request.then(()=>{throw new Error('Collection completed before the overlap fixture was entered');})]);
      await assertWhileHeld();
    }finally{
      entered.cancel();
      try{const released=waitFor('released',id);child.send({type:'release',id});await released.promise;}
      finally{await request.catch(()=>{});}
    }
    return await request;
  };
}
