// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import tls from 'node:tls';
import {performance} from 'node:perf_hooks';

const maximumMilliseconds=45000;
// From here on the gateway may have done what it was asked, and giving up would leave
// that unknown, which ends every session. So the answer has its own time, which a
// server without a free processor can need.
const answerMilliseconds=15000;
// Once the gateway has answered, it is known what it did. The check after that has
// its own time, so that a slow helper cannot make a known outcome uncertain again. It
// is a little longer than the helper's own limit for a check.
const lastCheckMilliseconds=31000;
const denied=code=>Object.assign(new Error(code),{code});

// Dormant Core transport primitive. The protected IPC/session composition must
// supply a closure that checks the exact current native grant, including its
// worker session/key generation. A pin alone never grants user/VM permission.
// No browser route, configurable endpoint, proxy, pool or readiness is added.
export async function withLocalGatewayTls({webCertificateSha256,authorize,remainingMilliseconds=5000,originalFence=()=>maximumMilliseconds},exchange,{
  connect=tls.connect,now=()=>performance.now(),setTimer=setTimeout,clearTimer=clearTimeout,afterClose=()=>{},
}={}) {
  if(typeof originalFence!=='function' || !Number.isFinite(remainingMilliseconds) || remainingMilliseconds<100 || remainingMilliseconds>maximumMilliseconds || typeof afterClose!=='function' || typeof webCertificateSha256!=='string' || webCertificateSha256.length!==64 || !/^[0-9a-f]{64}$/.test(webCertificateSha256) || typeof authorize!=='function' || typeof exchange!=='function')
    throw denied('GW_LOCAL_TLS_ARGUMENT');
  let socket=null,closed=false,closing=false,connectionFault=false,cleanupFailure=null,expired=false,timer=null,last=now(),sent=false,answered=false;
  let start=last,limit=remainingMilliseconds;
  const fence=()=>{
    const current=now();
    if(expired || !Number.isFinite(current) || !Number.isFinite(start) || current<0 || start<0 || current<last || current-start>=limit) {
      expired=true;throw denied('GW_LOCAL_TLS_DEADLINE');
    }
    if(connectionFault || (socket?.destroyed && !closing))throw denied('GW_LOCAL_TLS_CONNECTION');
    // The parent's absolute original budget is checked at EVERY effect fence,
    // not rebased at socket construction or only around awaited authorization.
    const outer=sent?limit:originalFence();
    if(!Number.isFinite(outer) || outer<=0 || (!sent && outer>maximumMilliseconds))throw denied('GW_LOCAL_TLS_DEADLINE');
    last=current;return Math.min(outer,limit-(current-start));
  };
  const close=()=>{
    if(cleanupFailure)throw cleanupFailure;
    if(closed)return;
    closing=true;
    {
      try {if(socket){socket.destroy();if(!socket.destroyed)throw new Error('not-destroyed');}afterClose();}
      catch {
        cleanupFailure=denied('GW_LOCAL_TLS_CLEANUP_UNCONFIRMED');
        const retained=cleanupFailure;
        // Retain this exact managed socket behind a close-only capability.
        // No automatic destroy retry, new connection, fd number, exchange or
        // native authority can be obtained through this error. This is socket
        // cleanup custody, never independent OS/native process-stop proof.
        Object.defineProperty(retained,'recoverCleanup',{value:()=>{
          if(closed)return;
          try {if(socket && !socket.destroyed)socket.destroy();if(socket && !socket.destroyed)throw retained;afterClose();}
          catch {throw retained;}
          closed=true;cleanupFailure=null;
        }});
        throw retained;
      }
    }
    closed=true;
  };
  let rejectDeadline;
  const timeout=new Promise((_,reject)=>{rejectDeadline=reject;});
  const work=async()=>{
    fence();await authorize(fence());fence();
    // Per-install self-signed TLS uses exact-leaf authentication below. This
    // exception is confined to fixed loopback; no system trust is modified.
    socket=connect({host:'127.0.0.1',port:8080,rejectUnauthorized:false,
      minVersion:'TLSv1.2',maxVersion:'TLSv1.3',ALPNProtocols:['http/1.1']});
    fence();
    await new Promise((resolve,reject)=>{
      let settled=false;
      const fail=()=>{
        if(!closing)connectionFault=true;
        if(!settled){settled=true;reject(denied('GW_LOCAL_TLS_CONNECTION'));}
      };
      socket.on('error',fail);
      socket.once('close',fail);
      socket.once('secureConnect',()=>{
        if(settled)return;
        try {
          fence();
          if(socket.destroyed || !['TLSv1.2','TLSv1.3'].includes(socket.getProtocol()))throw denied('GW_LOCAL_TLS_PROTOCOL');
          const raw=socket.getPeerCertificate()?.raw;
          if(!Buffer.isBuffer(raw) || raw.length===0 || raw.length>16384)throw denied('GW_LOCAL_TLS_PIN');
          const actual=crypto.createHash('sha256').update(raw).digest();
          if(!crypto.timingSafeEqual(actual,Buffer.from(webCertificateSha256,'hex')))throw denied('GW_LOCAL_TLS_PIN');
          fence();settled=true;resolve();
        } catch(error) {settled=true;reject(error);}
      });
    });
    fence();await authorize(fence());fence();
    if(socket.destroyed)throw denied('GW_LOCAL_TLS_CONNECTION');
    // Private headers/token/body may first be written inside this callback.
    // Every later asynchronous output boundary must use the same fence.
    sent=true;start=last;limit=answerMilliseconds;arm();
    const result=await exchange(socket,fence);
    fence();answered=true;start=last;limit=lastCheckMilliseconds;arm();
    await authorize(fence());fence();
    close();fence();return result;
  };
  const arm=()=>{
    if(timer!==null){clearTimer(timer);timer=null;}
    timer=setTimer(()=>{
      expired=true;
      try {close();rejectDeadline(denied('GW_LOCAL_TLS_DEADLINE'));}
      catch(error) {rejectDeadline(error);}
    },fence());
  };
  let result,completed=false;
  try {
    fence();arm();
    result=await Promise.race([work(),timeout]);completed=true;
  } finally {
    try {if(timer!==null)clearTimer(timer);}
    finally {close();if(completed)fence();expired=true;}
  }
  return result;
}
