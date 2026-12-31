// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {log} from '../src/log.mjs';
import {recordGatewayTransportFailure} from '../src/gateway-transport-evidence.mjs';

test('transport evidence accepts fixed stages without inspecting or logging private failure objects',()=>{
  const original=log.warn,calls=[];log.warn=(...args)=>calls.push(args);
  try{
    const privateFailure={toString(){throw new Error('must not inspect');},token:'PRIVATE'};
    for(const value of [privateFailure,new Error('PRIVATE'),123,'https://private.test/session?token=PRIVATE','browser-input-capacity PRIVATE'])recordGatewayTransportFailure(value);
    assert.deepEqual(calls,[]);
    recordGatewayTransportFailure('browser-input-capacity');
    assert.deepEqual(calls,[['GW_TRANSPORT_FAILURE','browser-input-capacity']]);
    log.warn=()=>{throw new Error('unavailable');};assert.doesNotThrow(()=>recordGatewayTransportFailure('upstream-deadline'));
  }finally{log.warn=original;}
});

test('every teardown reason and close code has a fixed label; slow stages are rate limited (HW-22)',async()=>{
  const {recordGatewayTransportTiming}=await import('../src/gateway-transport-evidence.mjs');
  const original=log.warn,calls=[];log.warn=(...args)=>calls.push(args);
  try{
    for(const stage of ['browser-closed-1006','upstream-closed-1011','browser-closed-other','browser-socket-closed','upstream-result-deadline','session-end-requested','browser-proof-stale'])recordGatewayTransportFailure(stage);
    assert.equal(calls.length,7);calls.length=0;
    recordGatewayTransportTiming('native-validation-ipc-slow',999,1000);recordGatewayTransportTiming('native-validation-ipc-slow',1500,1000);
    recordGatewayTransportTiming('native-validation-ipc-slow',2500,5000);recordGatewayTransportTiming('native-validation-ipc-slow',1200,12000);
    recordGatewayTransportTiming('PRIVATE',5000,20000);
    assert.deepEqual(calls,[['GW_TRANSPORT_SLOW','native-validation-ipc-slow',1500],['GW_TRANSPORT_SLOW','native-validation-ipc-slow',1200]]);
  }finally{log.warn=original;}
});
