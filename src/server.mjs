// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs';
import {createApplicationRequestAuthenticator} from './application-request-auth.mjs';
import {createGatewayServerBinding,startGatewayServerBinding,isInstalledGatewayServerBinding} from './gateway-server-binding.mjs';
import {readGatewayInstalledAdmission} from './gateway-installed-admission.mjs';
import {assertSupportedNodeVersion} from './runtime-version.mjs';
import http from 'node:http';
import {createConnection} from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {accessPolicy, createAuthConfig, createAuthenticator, isDirectLoopbackRequest, roleAtLeast} from './auth.mjs';
import {completeAuditEvent, createRemoteAccessSession, endInterruptedRemoteAccessSessions, endRemoteAccessSession, getSetting, getCluster, getLatestSnapshot, recordAuditEvent} from './db.mjs';
import {createManagedSessionHistory} from './managed-session-history.mjs';
import {json, sameOriginMutation, securityHeaders, serveStatic} from './http-utils.mjs';
import {createApi} from './routes.mjs';
import {createPrivilegedActionAudit} from './privileged-action-audit.mjs';
import {getCollectionIdentityStatus} from './collection-identity.mjs';
import {clearCollectionPause, seedDemo, setCollectionPause, startPolling} from './runtime.mjs';
import {log} from './log.mjs';

assertSupportedNodeVersion();

// Open remote desktops are checked every second. On a busy server these checks go
// before ordinary programs. The Host Helper does the same.
if (process.platform === 'win32' && process.env.HYPERWATCH_CORE_SERVICE === 'true') {
  try { os.setPriority(os.constants.priority.PRIORITY_ABOVE_NORMAL); } catch {}
}

const serviceStopPipe=process.env.HYPERWATCH_CORE_STOP_PIPE;
delete process.env.HYPERWATCH_CORE_STOP_PIPE;

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const publicDir = path.resolve(__dirname, '../public');
const authPageDir = path.resolve(__dirname, '../iis/public');
const authFailurePages = Object.freeze({
  403: fs.readFileSync(path.join(authPageDir, 'access-denied.html'), 'utf8'),
  503: fs.readFileSync(path.join(authPageDir, 'authentication-unavailable.html'), 'utf8')
});
const packageJson = JSON.parse(fs.readFileSync(path.resolve(__dirname, '../package.json'), 'utf8'));
const VERSION = packageJson.version;
const port = Number(process.env.PORT || 8787);
const bind = process.env.HYPERWATCH_BIND || '127.0.0.1';

if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error('PORT must be an integer between 1 and 65535.');
}

if (process.env.HYPERWATCH_ADMIN_USER || process.env.HYPERWATCH_ADMIN_PASSWORD || process.env.HYPERWATCH_ALLOW_UNAUTHENTICATED_LAN) {
  throw new Error('Legacy Basic Auth/LAN-bypass settings are not supported in HyperWatch production. Configure Windows authentication or explicit loopback-only development mode.');
}

const secretKey = process.env.HYPERWATCH_SECRET_KEY || '';
if (secretKey && (secretKey.length < 32 || /replace-with|changeme|password|secret/i.test(secretKey))) {
  throw new Error('HYPERWATCH_SECRET_KEY must be at least 32 characters and must not use a placeholder/default value.');
}

const persistedRoleGroups = getSetting('auth-role-groups', null);
const authConfig = createAuthConfig(process.env, bind, persistedRoleGroups);
const authenticator = createAuthenticator({
  config: authConfig,
  roleGroupProvider: () => getSetting('auth-role-groups', authConfig.roleGroups)
});

const managedRuntime = process.env.HYPERWATCH_MANAGED_RUNTIME === 'true' || process.env.HYPERWATCH_CORE_SERVICE==='true';
const managedStartupPauseReason = 'collection identity startup proof is pending';
if (managedRuntime) setCollectionPause(managedStartupPauseReason);

seedDemo();
startPolling();

const remoteAddress = req => String(req.socket?.remoteAddress || '');

const browserDocumentRequested = (req, url) =>
  ['GET', 'HEAD'].includes(String(req.method || '').toUpperCase()) &&
  !url.pathname.startsWith('/api/') &&
  /(?:^|[,;\s])text\/html(?:[,;\s]|$)/i.test(String(req.headers.accept || ''));

const writeAuthFailure = (req, res, result, url) => {
  const status = result.status || 401;
  const browserPage = authFailurePages[status];
  if (browserPage && browserDocumentRequested(req, url)) {
    const headers = {
      ...securityHeaders,
      'cache-control': 'private, no-store',
      'content-type': 'text/html; charset=utf-8',
      'content-length': Buffer.byteLength(browserPage)
    };
    res.writeHead(status, headers);
    return res.end(req.method === 'HEAD' ? undefined : browserPage);
  }

  const headers = {...securityHeaders, 'cache-control': 'no-store', 'content-type': 'application/json; charset=utf-8'};
  if (authConfig.breakglass.enabled && isDirectLoopbackRequest(req)) {
    headers['www-authenticate'] = 'Basic realm="HyperWatch break-glass"';
  }
  const body = JSON.stringify({error: result.reason || 'Authentication required.'});
  headers['content-length'] = Buffer.byteLength(body);
  res.writeHead(status, headers);
  res.end(body);
};

const audit = event => {
  try {
    return recordAuditEvent(event);
  } catch (error) {
    log.error('Audit event persistence failed:', error);
    return null;
  }
};

const completeAudit = (id,event) => {
  try {
    return completeAuditEvent(id,event);
  } catch (error) {
    log.error('Audit event completion failed:', error);
    return false;
  }
};

// Only actual protected installed selection admits a native startup attempt.
// Default monitoring remains closed; neither env nor browser input selects it.
const gatewayAdmission = await readGatewayInstalledAdmission();
log.info('Managed gateway installed-package custody:',gatewayAdmission);
const sessionHistory = createManagedSessionHistory({create:createRemoteAccessSession,end:endRemoteAccessSession,endInterrupted:endInterruptedRemoteAccessSessions,log});
sessionHistory.recover();
const gateway = createGatewayServerBinding({admission:gatewayAdmission,currentState:{getCluster,getLatestSnapshot,getSetting},recordSession:sessionHistory.record});
await startGatewayServerBinding(gateway);
const api = createApi(VERSION, {authConfig,...(isInstalledGatewayServerBinding(gateway)?{gatewayBinding:gateway}:{})});
const authenticateRequest=createApplicationRequestAuthenticator({authenticator,observeAuthenticated:req=>gateway.observeAuthenticated(req),audit,log});

const server = http.createServer(async (req, res) => {
  let url,managedHandoff=false;
  try {
    url = new URL(req.url, 'http://localhost');

    const authentication = await authenticateRequest(req,url);
    if (!authentication.ok) {
      writeAuthFailure(req,res,authentication,url);
      return;
    }

    const policy = accessPolicy(req.method, url.pathname);
    if (!roleAtLeast(authentication.user.role, policy.requiredRole)) {
      audit({
        eventType: 'authorization.denied',
        actor: authentication.user.name,
        role: authentication.user.role,
        authType: authentication.user.authType,
        action: policy.action,
        method: req.method,
        path: url.pathname,
        outcome: 'denied',
        statusCode: 403,
        remoteAddress: remoteAddress(req),
        details: {requiredRole: policy.requiredRole}
      });
      json(res, 403, {error: 'Forbidden'});
      return;
    }

    const completePrivilegedAction=()=>req.hyperwatchPrivilegedAction?.complete({
      outcome:res.statusCode < 400 ? 'success' : 'failed',
      statusCode:res.statusCode,
      details:req.hyperwatchAuditDetails || null
    });

    if (policy.action) {
      const actionAudit=createPrivilegedActionAudit({
        audit,
        completeAudit,
        actor: authentication.user.name,
        role: authentication.user.role,
        authType: authentication.user.authType,
        action: policy.action,
        method: req.method,
        path: url.pathname,
        remoteAddress: remoteAddress(req)
      });
      Object.defineProperty(req,'hyperwatchPrivilegedAction',{value:actionAudit,enumerable:false});
      let responseFinished=false;
      const responseClosed=()=>{
        if(!responseFinished)actionAudit.transportClosed({statusCode:res.headersSent?res.statusCode:undefined});
      };
      res.once('close',responseClosed);
      res.once('finish', () => {
        responseFinished=true;
        res.off('close',responseClosed);
        completePrivilegedAction();
      });
    }

    if (!sameOriginMutation(req, res)) return;

    managedHandoff=typeof req.url==='string' && req.url.startsWith('/api/managed-rdp/');
    if (await gateway.handleHttp(req,res)) {
      completePrivilegedAction();
      return;
    }

    if (url.pathname.startsWith('/api/')) {
      const handled = await api(req, res, url);
      if (handled === false) json(res, 404, {error: 'Not found'});
      completePrivilegedAction();
      return;
    }

    if (!['GET', 'HEAD'].includes(req.method)) {
      res.writeHead(405, {...securityHeaders, allow: 'GET, HEAD', 'cache-control': 'no-store'});
      return res.end('Method not allowed');
    }

    serveStatic(res, url, publicDir, {head: req.method === 'HEAD'});
  } catch (error) {
    if(managedHandoff){log.error('Managed HTTP request failed.');res.destroy();return;}
    log.error('HTTP request failed:', error);
    if (!res.headersSent) json(res, 500, {error: 'Internal server error'});
    else if (!res.writableEnded) res.end();
  }
});

server.requestTimeout = 15000;
server.headersTimeout = 10000;
// IIS keeps an idle connection for reuse for about two minutes. HyperWatch must
// not close it first. A request that IIS sends at that moment would fail, and
// the browser would get error 502.
server.keepAliveTimeout = 180000;
server.maxHeadersCount = 100;
server.maxRequestsPerSocket = 1000;
// Bounds the outer lifecycle owner, including ingress rejected before transfer
// into the private64+1 gateway socket slots.
server.maxConnections = 128;
server.on('connection',socket=>{
  const error=()=>{socket.destroy();};socket.on('error',error);socket.once('close',()=>socket.off('error',error));
});

server.on('upgrade', (req,socket,head) => {
  void gateway.handleUpgrade(req,socket,head,request=>authenticateRequest(request,new URL(request.url,'http://localhost')))
    .catch(()=>log.warn('Managed upgrade request rejected.'));
});

server.on('clientError', (error, socket) => {
  log.warn('HTTP client error:', error.message);
  if (socket.writable) socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
});

server.on('error', error => {
  log.error('HTTP server error:', error);
  void gateway.stop().catch(()=>{});
  process.exit(1);
});

let managedStartupRetryTimer = null;
const proveManagedCollectionIdentityStartup = async () => {
  if(shutdownWork)return false;
  let lastError = null;
  for (let attempt = 1; attempt <= 3; attempt++) {
    if(shutdownWork)return false;
    try {
      const status = await getCollectionIdentityStatus();
      if (status?.restartRequired === true || status?.status?.restartRequired === true) {
        throw new Error('Managed runtime identity does not match the configured collection identity.');
      }
      // Clear only the startup-owned pause. A concurrent identity operation may
      // have replaced the reason and must retain its own collection lock.
      if(shutdownWork)return false;
      clearCollectionPause(managedStartupPauseReason);
      return true;
    } catch (error) {
      lastError = error;
      if (attempt < 3) await new Promise(resolve => setTimeout(resolve, 1000));
    }
  }

  log.warn('Collection identity startup proof failed after bounded retries; collection remains paused and prior identity recovery access remains staged:', lastError?.message || lastError);
  if (!shutdownWork && !managedStartupRetryTimer) {
    // Task Scheduler/service startup can legitimately lag the application after
    // boot. Stay fail-closed, but retry without requiring an operator to open the
    // Connections page merely to resume collection.
    managedStartupRetryTimer = setTimeout(() => {
      managedStartupRetryTimer = null;
      void proveManagedCollectionIdentityStartup();
    }, 2000);
    managedStartupRetryTimer.unref?.();
  }
  return false;
};

server.listen(port, bind, () => {
  log.info(`HyperWatch ${VERSION} listening privately on http://${bind}:${port}`);
  if (authConfig.mode === 'windows-proxy') {
    log.info('Windows authentication is required through the approved HTTPS proxy; HyperWatch enforces bridge-role authorization from the owned local HyperWatch role groups.');
  } else {
    log.warn('Authentication is disabled for explicit loopback-only development/testing.');
  }

  if (managedRuntime) {
    // A successful request from the configured runtime SID is the durable proof
    // the LocalSystem helper uses to commit collection-identity handoff cleanup.
    // Keep this nonblocking, but retry beyond runPipe's single transient-connect
    // window so a legitimate stalled helper client cannot strand old grace state.
    void proveManagedCollectionIdentityStartup();
  }
});

let shutdownWork=null;
const shutdown=exitCode=>{
  if(shutdownWork)return shutdownWork;
  let resolve,reject;const work=new Promise((yes,no)=>{resolve=yes;reject=no;});shutdownWork=work;
  // Reserve before any synchronous callback. Gateway stop latches denial before
  // HTTP close waits for pending responses. Unknown cleanup remains retained.
  let gatewayClose;try{gatewayClose=gateway.stop();}catch(error){gatewayClose=Promise.reject(error);}
  if(managedStartupRetryTimer){clearTimeout(managedStartupRetryTimer);managedStartupRetryTimer=null;}
  // A connection that still answers a request now closes right after it.
  server.keepAliveTimeout=1;
  const httpClose=new Promise((yes,no)=>{try{server.close(error=>error?no(error):yes());}catch(error){no(error);}});
  Promise.all([gatewayClose,httpClose]).then(()=>{resolve();process.exit(exitCode);},error=>{log.error('Application shutdown remains unconfirmed:',error);process.exitCode=1;reject(error);});
  return work;
};
process.on('SIGTERM',()=>{void shutdown(0).catch(()=>{});});
process.on('SIGINT',()=>{void shutdown(0).catch(()=>{});});
if(process.platform==='win32' && process.env.HYPERWATCH_CORE_SERVICE==='true' && /^HyperWatchCoreStop-[0-9a-f]{32}$/.test(serviceStopPipe ?? '')){
  const control=createConnection(`\\\\.\\pipe\\${serviceStopPipe}`);
  control.unref();
  control.once('data',signal=>{
    control.destroy();
    if(signal.length===1 && signal[0]===0x53)void shutdown(0).catch(()=>{});
  });
  control.on('error',()=>log.warn('Windows service stop channel is unavailable.'));
}

process.on('uncaughtException', error => {
  log.error('Uncaught exception:', error);
  void gateway.stop().catch(()=>{});
  process.exit(1);
});

process.on('unhandledRejection', reason => {
  log.error('Unhandled promise rejection:', reason);
  void gateway.stop().catch(()=>{});
  process.exit(1);
});

// HW-41: the managed gateway fails closed (HOLD) on native uncertainty and
// never reopens in-process. A held gateway that had been serving is recovered
// the way an operator would: Core stops, exits with a recovery code, and the
// Windows service manager restarts it, which re-proves helper custody.
const gatewayRecoveryExitCode=75;
if(managedRuntime && process.env.HYPERWATCH_CORE_SERVICE==='true'){
  const watch=setInterval(()=>{
    let held=false;try{held=gateway.recoveryRequired===true;}catch{held=false;}
    if(!held || shutdownWork)return;
    clearInterval(watch);
    log.error('Managed remote access stopped after a gateway failure; restarting HyperWatch Core to recover it.');
    const forced=setTimeout(()=>process.exit(gatewayRecoveryExitCode),30000);forced.unref?.();
    shutdown(gatewayRecoveryExitCode).catch(()=>{}).finally(()=>process.exit(gatewayRecoveryExitCode));
  },5000);
  watch.unref?.();
}
