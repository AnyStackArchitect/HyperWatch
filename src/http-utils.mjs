// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs';
import path from 'node:path';

export const securityHeaders = {
  'x-content-type-options': 'nosniff',
  'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer',
  'content-security-policy': "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
};

export class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
  }
}

export const json = (res, status, obj) => {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    ...securityHeaders,
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store'
  });
  res.end(body);
};

export const readBody = req => new Promise((resolve, reject) => {
  const chunks=[];
  let bytes=0, settled=false;
  const cleanup=({keepError=false}={})=>{
    req.off('data',onData);req.off('end',onEnd);req.off('aborted',onAborted);
    req.off('close',onClose);
    if(!keepError)req.off('error',fail);
  };
  const releaseLateErrorGuard=()=>req.off('error',fail);
  const fail=error=>{
    if(settled)return;
    settled=true;chunks.length=0;
    // The request can still emit a late stream error after an oversized body
    // or client abort. Keep this handler attached until close so EventEmitter
    // never turns that expected late error into an uncaught exception.
    cleanup({keepError:true});
    req.once('close',releaseLateErrorGuard);
    reject(error);
  };
  const onData=chunk=>{
    if(settled)return;
    const buffer=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);
    bytes+=buffer.length;
    if(bytes>1e6){fail(new HttpError(413,'Request too large'));req.resume();return;}
    chunks.push(buffer);
  };
  const onEnd=()=>{
    if(settled)return;
    let value;
    try{
      const text=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks,bytes));
      value=text?JSON.parse(text):{};
    }catch{
      // Parse/decode rejection has the same late-stream-error boundary as an
      // oversized or aborted request, so keep the guard until request close.
      fail(new HttpError(400,'Invalid JSON or UTF-8'));
      return;
    }
    settled=true;cleanup();chunks.length=0;resolve(value);
  };
  const onAborted=()=>fail(new HttpError(400,'Request interrupted'));
  const onClose=()=>{if(!settled)onAborted();};
  req.on('data',onData);req.on('end',onEnd);req.on('aborted',onAborted);
  req.on('close',onClose);req.on('error',fail);
});

export const readJsonObject = async req => {
  const body = await readBody(req);
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new HttpError(400, 'JSON object body required');
  }
  return body;
};

export const validEndpoint = value => {
  if (typeof value !== 'string') return false;
  const endpoint = value.trim();
  return endpoint.length > 0 &&
    endpoint.length <= 255 &&
    /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(endpoint);
};

export function sameOriginMutation(req, res) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return true;

  if ((req.headers['sec-fetch-site'] || '').toLowerCase() === 'cross-site') {
    json(res, 403, {error: 'Cross-site request blocked'});
    return false;
  }

  if (['POST', 'PUT', 'PATCH'].includes(req.method)) {
    const type = String(req.headers['content-type'] || '').split(';', 1)[0].trim().toLowerCase();
    if (type !== 'application/json') {
      json(res, 415, {error: 'Mutating API requests must use application/json'});
      return false;
    }
  }

  return true;
}

export function serveStatic(res, url, publicDir, {head = false} = {}) {
  let rel;
  try {
    rel = decodeURIComponent(url.pathname === '/' ? 'index.html' : url.pathname.slice(1));
  } catch {
    res.writeHead(400, securityHeaders);
    return res.end('Bad request');
  }

  const filePath = path.resolve(publicDir, rel);
  const relative = path.relative(publicDir, filePath);
  if (relative.startsWith('..') || path.isAbsolute(relative) || !fs.existsSync(filePath)) {
    res.writeHead(404, securityHeaders);
    return res.end('Not found');
  }
  const stat = fs.statSync(filePath);
  if (stat.isDirectory()) {
    res.writeHead(404, securityHeaders);
    return res.end('Not found');
  }

  const ext = path.extname(filePath).toLowerCase();
  const type = {
    '.html': 'text/html; charset=utf-8',
    '.js': 'text/javascript; charset=utf-8',
    '.css': 'text/css; charset=utf-8',
    '.svg': 'image/svg+xml'
  }[ext] || 'application/octet-stream';

  res.writeHead(200, {
    ...securityHeaders,
    ...(rel === 'managed-rdp.html' ? {'content-security-policy': securityHeaders['content-security-policy'].replace("img-src 'self' data:", "img-src 'self' data: blob:")} : {}),
    'content-type': type,
    'content-length': stat.size,
    'cache-control': 'private, no-store'
  });
  if (head) return res.end();

  const stream = fs.createReadStream(filePath);
  stream.on('error', () => {
    if (!res.headersSent) res.writeHead(500, securityHeaders);
    res.end();
  });
  stream.pipe(res);
}
