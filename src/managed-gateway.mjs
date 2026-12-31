// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import https from 'node:https';

export const gatewayModes = Object.freeze(['core-only', 'external-linux', 'local-wsl']);
const object = value => value && typeof value === 'object' && !Array.isArray(value);

// Protected installed configuration carries Setup intent, not a paired key or
// gateway evidence. An explicit Modify creates a new revision even for the same
// URL. DB policy is retained; an unreviewed revision can only disable launch.
export function externalGatewaySetupSelection(env = process.env, acceptedId = null) {
  const baseUrl = env.HYPERWATCH_EXTERNAL_GATEWAY_URL ?? '';
  const id = env.HYPERWATCH_EXTERNAL_GATEWAY_SELECTION ?? '';
  if (!baseUrl && !id) return null;
  if (typeof baseUrl !== 'string' || !baseUrl || baseUrl.length > 2048 ||
      /[\x00-\x20\x7f\\?#]|%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(baseUrl) ||
      typeof id !== 'string' || !/^[0-9a-f]{32}$/.test(id)) {
    throw new Error('The protected external gateway selection is invalid; repair its installed configuration.');
  }
  let configuration;
  try { configuration = normalizeGatewayConfiguration({mode:'external-linux', baseUrl}); }
  catch { throw new Error('The protected external gateway selection is invalid; repair its installed configuration.'); }
  return {id, ...configuration, pending:acceptedId !== id};
}

export function normalizeGatewayConfiguration(input = {}) {
  if (!object(input)) throw new Error('Gateway configuration must be an object.');
  if (Object.keys(input).some(key => !['mode', 'baseUrl'].includes(key))) throw new Error('Gateway configuration contains an unsupported field.');
  const mode = input.mode ?? 'core-only';
  if (!gatewayModes.includes(mode)) throw new Error('Choose monitoring only, an external Linux gateway, or a local managed WSL gateway.');
  if (mode === 'core-only') {
    if (input.baseUrl) throw new Error('Monitoring-only mode cannot have a gateway URL.');
    return {mode, baseUrl:''};
  }
  const raw = String(input.baseUrl || '').trim();
  if (!raw && mode === 'local-wsl') return {mode, baseUrl:''};
  let url;
  try { url = new URL(raw); } catch { throw new Error('Enter the gateway HTTPS URL.'); }
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash || /[\r\n\0\\]/.test(raw)) {
    throw new Error('The gateway URL must use HTTPS without credentials, query parameters or fragments.');
  }
  return {mode, baseUrl:url.toString().replace(/\/$/, '')};
}

// A receipt is bound to the exact endpoint and key. Changing either makes an old
// successful check unusable. The key itself never belongs in public status/state.
export function gatewayConfigurationIdentity(configuration, secretHex) {
  const value = normalizeGatewayConfiguration(configuration);
  if (!/^[0-9a-fA-F]{32}$/.test(String(secretHex || ''))) return null;
  return crypto.createHash('sha256').update(JSON.stringify(value)).update('\0').update(secretHex.toLowerCase()).digest('hex');
}

export function gatewayStatus({configuration, enabled = false, secretHex = '', receipt = null, now = Date.now()} = {}) {
  const config = normalizeGatewayConfiguration(configuration);
  const common = {mode:config.mode, baseUrl:config.baseUrl, available:false, guestSessionVerified:false};
  if (config.mode === 'core-only') return {...common, state:'not-selected', message:'Monitoring only; no gateway or local WSL is required.'};
  // An HTTPS receipt proves pairing, never product ownership/native WSL
  // qualification. Until the installed adapter supplies that separate proof,
  // a saved URL must not turn the local mode into an external gateway alias.
  if (config.mode === 'local-wsl') return {...common, state:'not-installed', message:'The local managed gateway has not completed installation and native qualification.'};
  if (!config.baseUrl) return {...common, state:'not-installed', message:'The local managed gateway has not completed installation.'};
  if (!/^[0-9a-fA-F]{32}$/.test(secretHex)) return {...common, state:'not-configured', message:'The gateway launch key must be paired with this installation.'};
  if (!enabled) return {...common, state:'disabled', message:'Browser RDP is disabled by the administrator.'};
  const at = Date.parse(receipt?.checkedAt);
  const current = receipt?.configurationIdentity === gatewayConfigurationIdentity(config, secretHex);
  if (!current || receipt?.status !== 'paired-authentication-verified' || !Number.isFinite(at) || at > now || now - at > 5 * 60 * 1000) {
    return {...common, state:'unverified', message:'Check gateway connectivity and key pairing before launching. Guest RDP reachability is checked separately.'};
  }
  return {...common, available:true, state:'available', checkedAt:receipt.checkedAt,
    message:'Gateway HTTPS and key pairing verified. A guest RDP session has not been verified.'};
}

function authenticationChallenge(secretHex, now) {
  if (!/^[0-9a-fA-F]{32}$/.test(String(secretHex || ''))) throw new Error('The gateway launch key is unavailable.');
  const username = 'hyperwatch-health-' + crypto.randomBytes(16).toString('hex');
  const payload = Buffer.from(JSON.stringify({username, expires:now + 20000, connections:{}}));
  const key = Buffer.from(secretHex, 'hex');
  const signature = crypto.createHmac('sha256', key).update(payload).digest();
  const cipher = crypto.createCipheriv('aes-128-cbc', key, Buffer.alloc(16));
  const data = Buffer.concat([cipher.update(Buffer.concat([signature, payload])), cipher.final()]).toString('base64');
  return {username, data};
}

// Fixed HTTPS transport: normal certificate/hostname verification, no redirects,
// no cookies, no inherited proxy credentials, and bounded time/response bytes.
function httpsExchange(url, {method, body = '', timeoutMs = 10000}) {
  return new Promise((resolve, reject) => {
    let settled = false, timer;
    const finish = (error, value) => { if (!settled) { settled = true; clearTimeout(timer); error ? reject(error) : resolve(value); } };
    const request = https.request(url, {method, agent:false, rejectUnauthorized:true,
      headers:{accept:'application/json', ...(body ? {'content-type':'application/x-www-form-urlencoded', 'content-length':Buffer.byteLength(body)} : {})}}, response => {
      const chunks = []; let bytes = 0;
      response.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > 16384) { response.destroy(); request.destroy(); finish(new Error('Gateway response exceeded its limit.')); }
        else chunks.push(chunk);
      });
      response.on('error', () => finish(new Error('Gateway response could not be read.')));
      response.on('end', () => finish(null, {status:response.statusCode, body:Buffer.concat(chunks).toString('utf8')}));
    });
    timer = setTimeout(() => { request.destroy(); finish(new Error('Gateway check timed out.')); }, timeoutMs);
    request.on('error', () => finish(new Error('Gateway HTTPS connection failed. Check the endpoint and trusted certificate.')));
    request.end(body);
  });
}

export async function testGatewayPairing({configuration, secretHex, now = Date.now(), exchange = httpsExchange} = {}) {
  const config = normalizeGatewayConfiguration(configuration);
  if (config.mode === 'core-only' || !config.baseUrl) throw new Error('Select and install a gateway before checking connectivity.');
  if (config.mode === 'local-wsl') throw new Error('The local managed gateway has not completed installation and native qualification.');
  const challenge = authenticationChallenge(secretHex, now);
  const endpoint = new URL(config.baseUrl + '/api/tokens');
  let response;
  try { response = await exchange(endpoint, {method:'POST', body:new URLSearchParams({data:challenge.data}).toString(), timeoutMs:10000}); }
  catch { throw new Error('Gateway HTTPS check failed. Verify the endpoint, certificate and matching launch key.'); }
  if (response?.status !== 200 || typeof response.body !== 'string' || Buffer.byteLength(response.body) > 16384) {
    throw new Error('The gateway did not accept the paired launch key.');
  }
  let result;
  try { result = JSON.parse(response.body); } catch { throw new Error('The gateway returned an invalid authentication response.'); }
  if (!object(result) || result.username !== challenge.username || result.dataSource !== 'json' || !/^[A-Za-z0-9_-]{16,512}$/.test(result.authToken || '')) {
    throw new Error('The gateway did not prove JSON key pairing.');
  }
  // Health credentials grant no connections. Revoke the short-lived probe token
  // before reporting success; never put it in receipts, logs, errors or the API.
  let revoked;
  try { revoked = await exchange(new URL(endpoint.href + '/' + encodeURIComponent(result.authToken)), {method:'DELETE', timeoutMs:10000}); }
  catch { throw new Error('Gateway check cleanup was not confirmed. No guest connections were granted.'); }
  if (revoked?.status !== 204) throw new Error('Gateway check cleanup was not confirmed. No guest connections were granted.');
  return {status:'paired-authentication-verified', checkedAt:new Date(now).toISOString(),
    configurationIdentity:gatewayConfigurationIdentity(config, secretHex), guestSessionVerified:false};
}
