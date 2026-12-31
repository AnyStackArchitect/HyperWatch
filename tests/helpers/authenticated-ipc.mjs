// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import {callHyperWatchService as callService} from '../../src/service-ipc.mjs';
export {HYPERWATCH_IPC_PACKAGE_VERSION,HYPERWATCH_IPC_PROTOCOL_VERSION,HYPERWATCH_IPC_SERVICES} from '../../src/service-ipc.mjs';
export const fixtureIpcKey=Buffer.alloc(32,19);

// Existing framing/retry fixtures describe the application request. Supply a
// separate deterministic authenticated endpoint before forwarding that frame.
export function callHyperWatchService(service,operation,payload={},options={}){
  const {connect,...rest}=options;
  return callService(service,operation,payload,{...rest,authenticationKey:fixtureIpcKey,
    ...(connect?{connect:()=>{
      const socket=connect();const write=socket.write.bind(socket);
      socket.write=bytes=>{
        const request=JSON.parse(bytes.toString());
        if(request.kind!=='server-auth')return write(bytes);
        const proof=crypto.createHmac('sha256',fixtureIpcKey)
          .update(`HyperWatch-ServiceIpc-auth-v1|${request.service}|${request.packageVersion}|${request.nonce}`).digest('base64');
        queueMicrotask(()=>socket.emit('data',Buffer.from(JSON.stringify({kind:'server-auth',nonce:request.nonce,proof})+'\n')));
        return true;
      };return socket;
    }}:{})});
}
