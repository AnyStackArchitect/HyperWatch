// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import net from 'node:net';
import {callHostHelperOperation} from './host-helper-operations.mjs';

const timeoutMs = Math.max(5000, Math.min(30000, Number(process.env.HYPERWATCH_IDENTITY_HELPER_TIMEOUT_MS) || 30000));
const serviceTimeoutMs = Math.max(5000, Math.min(120000, Number(process.env.HYPERWATCH_IDENTITY_HELPER_TIMEOUT_MS) || 60000));
const maxResponseBytes = 256 * 1024;
const serviceRuntime = process.env.HYPERWATCH_CORE_SERVICE === 'true';

export function normalizeCollectionIdentityRequest(input = {}, {requirePassword = false} = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Collection identity request must be an object.');
  const kind = String(input.kind || '').trim().toLowerCase();
  const account = String(input.account || '').trim();
  if (!['gmsa','service-account'].includes(kind)) throw new Error('Collection identity type must be gmsa or service-account.');
  if (!account || account.length > 256 || /[\r\n\0]/.test(account)) throw new Error('Collection identity account is invalid.');
  if (!/^[^\\\s]+\\[^\\\s]+$/.test(account) && !/^[^@\s]+@[^@\s]+$/.test(account)) {
    throw new Error('Collection identity account must use DOMAIN\\account or account@domain format.');
  }
  if (kind === 'gmsa' && !account.endsWith('$')) throw new Error('A gMSA account name must end with $.');
  if (kind === 'service-account' && account.endsWith('$')) throw new Error('Use identity type gmsa for an account name ending with $.');

  const password = String(input.password || '');
  const previousPassword = String(input.previousPassword || '');
  if (kind === 'gmsa' && password) throw new Error('gMSA configuration must not include a password.');
  if (requirePassword && kind === 'service-account' && (!password || password.length > 1024 || /[\r\n\0]/.test(password))) {
    throw new Error('A valid one-time service-account password is required.');
  }
  if (previousPassword && (previousPassword.length > 1024 || /[\r\n\0]/.test(previousPassword))) {
    throw new Error('Previous service-account password is invalid.');
  }
  return {kind, account, password, previousPassword};
}

const simulatedStatus = () => {
  const account = String(process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_ACCOUNT || process.env.USERNAME || process.env.USER || 'hyperwatch-test');
  return {
    ok:true,
    preferredKind:'gmsa',
    profile:{id:'primary',name:'Primary collection identity'},
    status:{
      taskName:'HyperWatch',
      taskConfigured:false,
      processAccount:account,
      configuredAccount:account,
      configuredKind:account.endsWith('$')?'gmsa':'service-account',
      logonType:'',
      runLevel:'',
      restartRequired:false
    }
  };
};

function runtimeAccount() {
  const stamped = String(process.env.HYPERWATCH_RUNTIME_ACCOUNT || '').trim();
  if (stamped) return stamped;
  if (process.platform !== 'win32') return String(process.env.USER || process.env.USERNAME || '');
  const user = String(process.env.USERNAME || '').trim();
  const domain = String(process.env.USERDOMAIN || '').trim();
  return domain && user ? `${domain}\\${user}` : user;
}

function withRuntimeStatus(result) {
  if (!result || typeof result !== 'object') return result;
  const processAccount = runtimeAccount();
  const processSid = String(process.env.HYPERWATCH_RUNTIME_SID || '').trim();
  if (result.status && typeof result.status === 'object') {
    const configuredSid = String(result.status.configuredSid || '').trim();
    const restartRequired = Boolean(
      result.status.taskConfigured &&
      (!processSid || !configuredSid || configuredSid.localeCompare(processSid, undefined, {sensitivity:'accent'}) !== 0)
    );
    result.status = {...result.status, processAccount, processSid, restartRequired};
    if (result.restartRequired == null) result.restartRequired = restartRequired;
  }
  return result;
}

function runPipe(mode, payload = {}) {
  const explicitTestMode = process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE === 'true';
  const explicitRealPipeTestMode = process.env.HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE === 'true';
  if ((explicitTestMode || explicitRealPipeTestMode) && process.env.NODE_ENV !== 'test') {
    throw new Error('Collection identity test mode is allowed only when NODE_ENV=test.');
  }
  if (explicitRealPipeTestMode && !explicitTestMode) {
    throw new Error('Collection identity real-pipe test mode requires HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE=true.');
  }
  const simulated = process.platform !== 'win32' || (explicitTestMode && !explicitRealPipeTestMode);
  if (simulated) {
    if (mode === 'Status') return Promise.resolve(simulatedStatus());
    if (mode === 'Validate') {
      const normalized = normalizeCollectionIdentityRequest(payload);
      return Promise.resolve({
        ok:true,kind:normalized.kind,account:normalized.account,
        credentialRequired:normalized.kind === 'service-account',
        gmsa:normalized.kind === 'gmsa' ? {checked:false,ready:null,detail:'gMSA host validation requires Windows.'} : null,
        status:simulatedStatus().status
      });
    }
    if (explicitTestMode && mode === 'Apply') {
      const normalized = normalizeCollectionIdentityRequest(payload, {requirePassword:true});
      return Promise.resolve({
        ok:true,applied:true,
        profile:{id:'primary',name:'Primary collection identity',kind:normalized.kind,account:normalized.account},
        status:{...simulatedStatus().status,configuredAccount:normalized.account,configuredKind:normalized.kind,restartRequired:true},
        restartRequired:true,note:'Test-mode collection identity update applied.'
      });
    }
    if (explicitTestMode && mode === 'Restart') return Promise.resolve({ok:true,restartScheduled:true,status:simulatedStatus().status});
    throw new Error('Collection identity changes require the Windows HyperWatch management host.');
  }

  const pipeName = String(process.env.HYPERWATCH_IDENTITY_PIPE_NAME || 'HyperWatchCollectionIdentity').trim();
  if (!/^[A-Za-z0-9._-]{1,120}$/.test(pipeName)) throw new Error('Collection identity helper pipe name is invalid.');
  const pipePath = `\\\\.\\pipe\\${pipeName}`;
  const connectRetryDelayMs = 100;
  const connectRetryWindowMs = Math.max(1000, timeoutMs - 1000);
  const readOnlyReplaySafe = mode === 'Status' || mode === 'Validate';

  return new Promise((resolve, reject) => {
    let response = '', settled = false, socket = null, retryTimer = null, mutationRequestSent = false;
    const connectStartedAt = Date.now();
    const transportError = message => {
      const indeterminate = !readOnlyReplaySafe && mutationRequestSent;
      const error = new Error(indeterminate ? `${message} The mutation request was sent; outcome is indeterminate.` : message);
      if (indeterminate) error.code = 'HYPERWATCH_IDENTITY_MUTATION_INDETERMINATE';
      return error;
    };
    const finish = (error, value) => {
      if (settled) return;
      settled = true; clearTimeout(timer); if (retryTimer) clearTimeout(retryTimer); if (socket) socket.destroy();
      if (error) reject(error); else resolve(withRuntimeStatus(value));
    };
    const connect = () => {
      if (settled) return;
      response = ''; let connected = false, requestSent = false, retryScheduled = false;
      const current = net.createConnection(pipePath); socket = current; current.setEncoding('utf8');
      current.once('connect', () => {
        connected = true; requestSent = true; if (!readOnlyReplaySafe) mutationRequestSent = true;
        current.write(JSON.stringify({mode, payload}) + '\n');
      });
      current.on('data', chunk => {
        response += chunk;
        if (Buffer.byteLength(response) > maxResponseBytes) return finish(transportError('Collection identity helper returned too much data.'));
        const newline = response.indexOf('\n'); if (newline < 0) return;
        const line = response.slice(0, newline).trim().replace(/^\uFEFF/, '');
        try {
          const value = JSON.parse(line || '{}');
          if (value?.ok !== true) {
            const detail = value?.ok === false ? String(value.error || 'Collection identity helper rejected the request.').slice(0, 1000) : 'Collection identity helper returned a result without explicit ok=true.';
            return finish(new Error(detail));
          }
          finish(null, value);
        } catch (error) { finish(transportError(`Collection identity helper returned invalid JSON: ${error.message}`)); }
      });
      const scheduleRetry = () => {
        if (settled || retryScheduled || Date.now() - connectStartedAt >= connectRetryWindowMs) return false;
        retryScheduled = true; current.removeAllListeners(); current.destroy(); if (socket === current) socket = null;
        retryTimer = setTimeout(() => { retryTimer = null; connect(); }, connectRetryDelayMs); return true;
      };
      current.once('error', error => {
        const code = String(error?.code || '');
        const transientPreConnect = !connected && !requestSent && ['ENOENT','ECONNREFUSED','EBUSY'].includes(code);
        const transientReadOnlyAfterSend = readOnlyReplaySafe && requestSent && response.length === 0 && ['ECONNRESET','EPIPE'].includes(code);
        if ((transientPreConnect || transientReadOnlyAfterSend) && scheduleRetry()) return;
        const detail = code === 'ENOENT' || code === 'ECONNREFUSED'
          ? 'Collection identity helper is unavailable. Verify the HyperWatch Identity Helper scheduled task is running.'
          : `Collection identity helper connection failed: ${error.message}`;
        finish(transportError(detail));
      });
      current.once('end', () => {
        if (settled || retryScheduled) return;
        if (readOnlyReplaySafe && requestSent && response.length === 0 && scheduleRetry()) return;
        finish(transportError('Collection identity helper closed the connection before returning a result.'));
      });
    };
    const timer = setTimeout(() => finish(transportError('Collection identity helper timed out.')), timeoutMs);
    connect();
  });
}

async function runServiceOperation(operation,payload={}){
  const response=await callHostHelperOperation(operation,payload,{timeoutMs:serviceTimeoutMs,requestLimitBytes:64*1024});
  return response.result;
}

export const getCollectionIdentityStatus = () => {
  if(!serviceRuntime)return runPipe('Status');
  // Preserve the native status fields for existing callers and provide the
  // common UI envelope, including durable pending-operation state.
  return runServiceOperation('CollectorIdentityStatus').then(status => ({...status,ok:true,status,profile:{id:'primary',name:'Primary collection identity',kind:status.configuredKind,account:status.configuredAccount}}));
};

export const restartCollectionIdentityRuntime = () =>
  serviceRuntime ? runServiceOperation('RestartCollector') : runPipe('Restart');

export async function validateCollectionIdentity(input) {
  const normalized = normalizeCollectionIdentityRequest(input);
  const result = serviceRuntime
    ? await runServiceOperation('ValidateCollectorIdentity',normalized)
    : await runPipe('Validate', normalized);
  return {...result,password:undefined,previousPassword:undefined};
}

export async function applyCollectionIdentity(input) {
  const normalized = normalizeCollectionIdentityRequest(input, {requirePassword:true});
  const result = serviceRuntime
    ? await runServiceOperation('ApplyCollectorIdentity',normalized)
    : await runPipe('Apply', normalized);
  return {...result,password:undefined,previousPassword:undefined};
}
