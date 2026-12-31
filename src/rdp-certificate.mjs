// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';

// RDP server certificate trust for browser RDP (HW-21).
//
// The gateway connects with NLA and certificate verification on. A Windows
// VM normally presents a self-signed RDP certificate, which no CA trusts, so
// an Admin approves the exact certificate once per VM and target. The
// approved SHA-256 fingerprint is passed to FreeRDP as cert-fingerprints and
// is accepted only for that exact certificate.

const fingerprintPattern=/^sha256:(?:[0-9a-f]{2}:){31}[0-9a-f]{2}$/;

// Canonical form: "sha256:" + 32 lowercase hex bytes joined by colons, the
// form FreeRDP itself produces. Bare 64-hex input and upper case are accepted.
export function normalizeRdpCertificateFingerprint(value) {
  let text=String(value ?? '').trim().toLowerCase();
  if(!text)return '';
  if(text.startsWith('sha256:'))text=text.slice(7);
  const hex=text.replace(/:/g,'');
  if(!/^[0-9a-f]{64}$/.test(hex) || (text.includes(':') && !/^(?:[0-9a-f]{2}:){31}[0-9a-f]{2}$/.test(text))){
    throw new Error('RDP certificate fingerprint must be a SHA-256 fingerprint.');
  }
  return 'sha256:'+hex.match(/../g).join(':');
}

export function isRdpCertificateFingerprint(value) {
  return typeof value==='string' && fingerprintPattern.test(value);
}

export function rdpCertificateFingerprintOf(der) {
  return 'sha256:'+crypto.createHash('sha256').update(der).digest('hex').match(/../g).join(':');
}

// A stored approval is {target, fingerprint, approvedBy, approvedAt}. It is
// valid only for the target it was approved for; changing the VM's RDP
// target makes it inapplicable until an Admin approves again.
export function rdpCertificateApprovalFor(approval, target) {
  if(!approval || typeof approval!=='object' || Array.isArray(approval))return null;
  if(typeof approval.target!=='string' || approval.target!==target || !isRdpCertificateFingerprint(approval.fingerprint))return null;
  return approval.fingerprint;
}

const isoTime=value=>{const time=new Date(value);return Number.isNaN(time.getTime())?null:time.toISOString();};

// X.224 Connection Request carrying RDP_NEG_REQ for TLS or CredSSP.
const connectionRequest=Buffer.from([
  0x03,0x00,0x00,0x13,             // TPKT, length 19
  0x0e,0xe0,0x00,0x00,0x00,0x00,0x00, // X.224 CR TPDU
  0x01,0x00,0x08,0x00,0x03,0x00,0x00,0x00 // RDP_NEG_REQ: PROTOCOL_SSL | PROTOCOL_HYBRID
]);

function readTpkt(socket, deadline) {
  return new Promise((resolve,reject)=>{
    let buffer=Buffer.alloc(0);
    const done=(error,value)=>{socket.off('data',onData);socket.off('error',onError);socket.off('close',onClose);clearTimeout(timer);error?reject(error):resolve(value);};
    const onData=chunk=>{
      buffer=Buffer.concat([buffer,chunk]);
      if(buffer.length>=4){
        if(buffer[0]!==0x03)return done(new Error('The target did not answer as an RDP server.'));
        const length=buffer.readUInt16BE(2);
        if(length<11 || length>512)return done(new Error('The target sent an invalid RDP negotiation response.'));
        if(buffer.length>=length){
          if(buffer.length>length)return done(new Error('The target sent unexpected data during RDP negotiation.'));
          socket.pause();return done(null,buffer);
        }
      }
    };
    const onError=error=>done(error);
    const onClose=()=>done(new Error('The target closed the connection during RDP negotiation.'));
    const timer=setTimeout(()=>done(new Error('The target did not complete RDP negotiation in time.')),Math.max(1,deadline-Date.now()));
    socket.on('data',onData);socket.once('error',onError);socket.once('close',onClose);
  });
}

// Reads the certificate the target presents on its RDP port. Verification is
// deliberately off here: this only reports what the server presents so an
// Admin can compare and approve it. The gateway verifies against it later.
export async function probeRdpCertificate(target,{port=3389,timeoutMilliseconds=8000}={}) {
  if(typeof target!=='string' || !target)throw new Error('RDP target is required.');
  const deadline=Date.now()+timeoutMilliseconds;
  const socket=net.connect({host:target,port});
  socket.setNoDelay(true);
  try{
    await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(new Error('The RDP target did not accept a connection in time.')),timeoutMilliseconds);
      socket.once('connect',()=>{clearTimeout(timer);resolve();});
      socket.once('error',error=>{clearTimeout(timer);reject(error);});
    });
    socket.write(connectionRequest);
    const reply=await readTpkt(socket,deadline);
    // TPKT(4) + X.224 CC(7) + optional RDP_NEG_RSP/RDP_NEG_FAILURE(8).
    if(reply.length<11 || (reply[5]&0xf0)!==0xd0)throw new Error('The target sent an invalid RDP negotiation response.');
    if(reply.length>=19){
      if(reply[11]===0x03)throw new Error('The target refused TLS for RDP (negotiation failure code '+reply.readUInt32LE(15)+').');
      if(reply[11]!==0x02)throw new Error('The target sent an invalid RDP negotiation response.');
      const selected=reply.readUInt32LE(15);
      if(selected!==0x1 && selected!==0x2 && selected!==0x8)throw new Error('The target did not select TLS for RDP.');
    }else{
      throw new Error('The target only offers legacy RDP security, which browser RDP does not support.');
    }
    const secure=tls.connect({socket,rejectUnauthorized:false,...(net.isIP(target)?{}:{servername:target})});
    const certificate=await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(new Error('The RDP target did not complete TLS in time.')),Math.max(1,deadline-Date.now()));
      secure.once('secureConnect',()=>{clearTimeout(timer);resolve(secure.getPeerCertificate(false));});
      secure.once('error',error=>{clearTimeout(timer);reject(error);});
    });
    secure.destroy();
    if(!certificate?.raw || !Buffer.isBuffer(certificate.raw))throw new Error('The RDP target presented no certificate.');
    const pick=value=>Array.isArray(value)?value.join(', '):String(value||'');
    return Object.freeze({
      target,
      fingerprint:rdpCertificateFingerprintOf(certificate.raw),
      subject:pick(certificate.subject?.CN).slice(0,256),
      issuer:pick(certificate.issuer?.CN).slice(0,256),
      selfSigned:pick(certificate.subject?.CN)===pick(certificate.issuer?.CN),
      validFrom:isoTime(certificate.valid_from),
      validTo:isoTime(certificate.valid_to)
    });
  }finally{
    socket.destroy();
  }
}
