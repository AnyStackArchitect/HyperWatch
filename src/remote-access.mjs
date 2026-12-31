// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import net from 'node:net';
import {normalizeGatewayConfiguration} from './managed-gateway.mjs';
import {isRdpCertificateFingerprint,rdpCertificateApprovalFor} from './rdp-certificate.mjs';

const defaultPolicy = Object.freeze({
  enabled:false,
  provider:'guacamole',
  baseUrl:'',
  allowOperator:true,
  tokenTtlSeconds:30,
  redirection:{
    clipboardCopy:true,
    clipboardPaste:true,
    printing:false,
    drive:false,
    audio:false,
    microphone:false
  }
});

const bool = (value, fallback = false) => value == null ? fallback : value === true;

function cleanBaseUrl(value) {
  const raw = String(value || '').trim();
  if (!raw) return '';
  let url;
  try { url = new URL(raw); } catch { throw new Error('Remote access broker URL must be a valid URL.'); }
  // WHATWG URL.hostname retains brackets around IPv6 literals in Node. Normalize
  // them before applying the loopback-only HTTP exception.
  const hostname = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const loopback = ['localhost','127.0.0.1','::1'].includes(hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new Error('Remote access broker URL must use HTTPS except for loopback testing.');
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('Remote access broker URL cannot contain credentials, query parameters, or fragments.');
  }
  return url.toString().replace(/\/$/, '');
}

export function normalizeRemoteAccessPolicy(input = {}) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('Remote access policy must be an object.');
  const provider = String(input.provider || defaultPolicy.provider).trim().toLowerCase();
  if (provider !== 'guacamole') throw new Error('Remote access provider must be guacamole.');
  const ttl = Number(input.tokenTtlSeconds ?? defaultPolicy.tokenTtlSeconds);
  if (!Number.isInteger(ttl) || ttl < 10 || ttl > 120) throw new Error('Remote access launch TTL must be between 10 and 120 seconds.');
  const redirection = input.redirection && typeof input.redirection === 'object' && !Array.isArray(input.redirection)
    ? input.redirection
    : {};
  const policy = {
    enabled: input.enabled === true,
    provider,
    baseUrl: cleanBaseUrl(input.baseUrl || ''),
    allowOperator: bool(input.allowOperator, defaultPolicy.allowOperator),
    tokenTtlSeconds: ttl,
    redirection:{
      clipboardCopy:bool(redirection.clipboardCopy, true),
      clipboardPaste:bool(redirection.clipboardPaste, true),
      printing:bool(redirection.printing, false),
      drive:bool(redirection.drive, false),
      audio:bool(redirection.audio, false),
      microphone:bool(redirection.microphone, false)
    }
  };
  if (input.gatewayMode !== undefined) {
    const gateway = normalizeGatewayConfiguration({mode:input.gatewayMode, baseUrl:policy.baseUrl});
    policy.gatewayMode = gateway.mode;
    policy.baseUrl = gateway.baseUrl;
    if (policy.enabled && gateway.mode === 'core-only') throw new Error('Monitoring-only mode cannot enable browser RDP.');
  }
  // Policy intent is separate from installed native admission. Local requests
  // can only execute through the private managed boundary, which revalidates
  // the actual worker, key, principal and current VM for every session.
  if (policy.gatewayMode==='local-wsl' && policy.baseUrl) throw new Error('The managed WSL gateway cannot use an external broker URL.');
  if (policy.enabled && policy.gatewayMode!=='local-wsl' && !policy.baseUrl) throw new Error('Enabled remote access requires a Guacamole broker URL.');
  return policy;
}

export const defaultRemoteAccessPolicy = () => normalizeRemoteAccessPolicy(defaultPolicy);

export function remoteAccessRoleAllowed(role, policy) {
  const normalized = normalizeRemoteAccessPolicy(policy || {});
  if (role === 'Admin') return true;
  if (role === 'Operator') return normalized.allowOperator === true;
  return false;
}

export function remoteAccessPolicyForRole(role, policy) {
  const normalized = normalizeRemoteAccessPolicy(policy || {});
  if (!remoteAccessRoleAllowed(role, normalized)) throw new Error('Remote access policy does not allow this HyperWatch role.');
  if (role === 'Admin') return normalized;
  // guacd writes redirected drives and print jobs to storage that all sessions
  // share. Only the local managed gateway limits it (transfer-limits.patch), so
  // lower-privileged sessions never receive either capability.
  return {
    ...normalized,
    redirection:{...normalized.redirection,printing:false,drive:false}
  };
}

function canonicalIpv6Address(address) {
  try {
    return new URL(`http://[${address}]/`).hostname.toLowerCase().replace(/^\[|\]$/g, '');
  } catch {
    return null;
  }
}

function mappedIpv4Address(address) {
  try {
    // Canonicalize both dotted and hexadecimal IPv4-mapped IPv6 spellings so
    // they pass through the same IPv4 safety checks and deduplication.
    const canonical = canonicalIpv6Address(address);
    const match = canonical?.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (!match) return null;
    const high = Number.parseInt(match[1], 16);
    const low = Number.parseInt(match[2], 16);
    return [high >>> 8, high & 0xff, low >>> 8, low & 0xff].join('.');
  } catch {
    return null;
  }
}

function usableIp(value) {
  const address = String(value || '').trim();
  const version = net.isIP(address);
  if (!version) return null;
  if (version === 4) {
    const octets = address.split('.').map(Number);
    if (octets[0] === 0 || octets[0] === 127 || (octets[0] === 169 && octets[1] === 254)) return null;
    if (octets[0] >= 224 || address === '255.255.255.255') return null;
    return address;
  }

  const mapped = mappedIpv4Address(address);
  if (mapped) return usableIp(mapped);

  const canonical = canonicalIpv6Address(address);
  if (!canonical) return null;
  if (
    canonical === '::' ||
    canonical === '::1' ||
    /^::[0-9a-f]{1,4}(?::[0-9a-f]{1,4})?$/.test(canonical) ||
    canonical.startsWith('fe8') ||
    canonical.startsWith('fe9') ||
    canonical.startsWith('fea') ||
    canonical.startsWith('feb') ||
    canonical.startsWith('ff')
  ) return null;
  return canonical;
}

export function normalizeDiscoveredRdpAddresses(values) {
  const unique = new Map();
  for (const value of Array.isArray(values) ? values : []) {
    const address = usableIp(value);
    if (address) unique.set(address.toLowerCase(), address);
  }
  return [...unique.values()];
}

export function normalizeRdpOverride(value) {
  const target = String(value || '').trim();
  if (!target) return '';
  if (target.length > 255 || /[\r\n\0\s]/.test(target)) throw new Error('Preferred RDP target is invalid.');
  if (net.isIP(target)) {
    const normalized = usableIp(target);
    if (!normalized) throw new Error('Preferred RDP target is not a usable address.');
    return normalized;
  }
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,253}[A-Za-z0-9])?$/.test(target) || target.includes('..')) {
    throw new Error('Preferred RDP target must be a DNS name or IP address.');
  }
  return target.toLowerCase();
}

export function resolveRdpReadiness(vm, {override = '', policy = defaultPolicy, certificate = null} = {}) {
  let normalizedPolicy, gatewayMode;
  try {
    normalizedPolicy = normalizeRemoteAccessPolicy(policy || {});
    gatewayMode = normalizeGatewayConfiguration({
      mode:normalizedPolicy.gatewayMode ?? (normalizedPolicy.baseUrl ? 'external-linux' : 'core-only'),
      baseUrl:normalizedPolicy.baseUrl
    }).mode;
  } catch {
    return {
      available:false,
      state:'broker-not-ready',
      target:null,
      source:null,
      reason:'Remote access policy is invalid; an Admin must correct it.'
    };
  }
  if (String(vm?.state || '').toLowerCase() !== 'running') {
    return {available:false,state:'vm-not-running',target:null,source:null,reason:'VM is not running.'};
  }
  if (!normalizedPolicy.enabled) {
    return {available:false,state:'broker-disabled',target:null,source:null,reason:'Browser RDP is not enabled.'};
  }
  let preferred;
  try {
    preferred = normalizeRdpOverride(override);
  } catch {
    return {
      available:false,
      state:'invalid-target',
      target:null,
      source:null,
      reason:'The saved preferred RDP target is invalid; an Admin must update or clear it.'
    };
  }
  const ready = (target, source) => {
    // The gateway verifies the RDP certificate. A target with no approved
    // certificate fingerprint cannot be launched (HW-21).
    const certificateFingerprint=rdpCertificateApprovalFor(certificate,target);
    if(!certificateFingerprint)return {available:false,state:'certificate-unapproved',target,source,gatewayMode,certificateFingerprint:null,
      reason:'An Admin must approve this VM\'s RDP certificate in Configure RDP target.'};
    return {
      available:true,state:'ready',target,source,reason:null,gatewayMode,certificateFingerprint,
      // The rendered launch belongs to these normalized policy inputs.
      launchPolicyFingerprint:crypto.createHash('sha256')
        .update(JSON.stringify({...normalizedPolicy,gatewayMode,certificateFingerprint})).digest('hex')
    };
  };
  if (preferred) return ready(preferred, 'override');
  // Guest-reported addresses are suggestions, never launch authority. Only an
  // Admin-saved target, or the target of an Admin certificate approval, counts.
  const approved = approvedRdpCertificateTarget(certificate);
  if (approved) return ready(approved, 'approved-certificate');
  return {
    available:false,
    state:'target-approval-required',
    target:null,
    source:null,
    reason:'An Admin must approve an RDP target for this VM in Configure RDP target.'
  };
}

// The target an Admin approved together with the VM's RDP certificate. It is
// Admin-authored state, not guest telemetry.
export function approvedRdpCertificateTarget(certificate) {
  if (!certificate || typeof certificate !== 'object' || Array.isArray(certificate) || typeof certificate.target !== 'string') return '';
  try { return normalizeRdpOverride(certificate.target); } catch { return ''; }
}

export function remoteAccessSecretFromEnv(env = process.env) {
  const secret = String(env.HYPERWATCH_GUACAMOLE_JSON_SECRET || '').trim();
  if (!secret) return '';
  if (!/^[0-9a-fA-F]{32}$/.test(secret)) throw new Error('HYPERWATCH_GUACAMOLE_JSON_SECRET must be exactly 32 hexadecimal characters.');
  return secret.toLowerCase();
}

// Drive redirection and printing use one guacd folder per issued token under
// the gateway transfer root; the managed supervisor empties it at every start.
export const gatewayTransferRoot='/var/lib/hyperwatch-gateway/transfer';
export function gatewayTransferId(username, connectionName, expires) {
  return crypto.createHash('sha256').update(`${username}\n${connectionName}\n${expires}`,'utf8').digest('hex').slice(0,32);
}

function guacamoleParameters(target, policy, certificateFingerprint, transferId) {
  return {
    hostname:target,
    port:'3389',
    security:'nla',
    'resize-method':'display-update',
    'ignore-cert':'false',
    'cert-fingerprints':certificateFingerprint,
    'disable-copy':String(!policy.redirection.clipboardCopy),
    'disable-paste':String(!policy.redirection.clipboardPaste),
    'enable-printing':String(policy.redirection.printing),
    'enable-drive':String(policy.redirection.drive),
    'disable-audio':String(!policy.redirection.audio),
    'enable-audio-input':String(policy.redirection.microphone),
    'drive-name':'HyperWatch Transfer',
    'drive-path':`${gatewayTransferRoot}/${transferId}`,
    'create-drive-path':'true',
    'printer-name':'HyperWatch PDF'
  };
}

export function buildGuacamoleJsonAuth({
  humanUser,
  clusterName,
  vmName,
  target,
  certificateFingerprint,
  policy,
  secretHex,
  now = Date.now()
}) {
  const normalized = normalizeRemoteAccessPolicy(policy || {});
  if (!normalized.enabled) throw new Error('Browser RDP is not enabled.');
  if(normalized.gatewayMode==='local-wsl')throw new Error('The managed WSL gateway requires its private native session boundary.');
  if (!isRdpCertificateFingerprint(certificateFingerprint)) throw new Error('An approved RDP certificate fingerprint is required.');
  const username = String(humanUser || '').trim();
  if (!username || username.length > 256 || /[\r\n\0]/.test(username)) throw new Error('Authenticated HyperWatch user is invalid.');
  const safeTarget = normalizeRdpOverride(target);
  if (!safeTarget) throw new Error('RDP target is required.');
  if (!/^[0-9a-fA-F]{32}$/.test(String(secretHex || ''))) throw new Error('Guacamole JSON authentication secret is not configured.');

  const expires = Number(now) + normalized.tokenTtlSeconds * 1000;
  const connectionName = ['HyperWatch', String(clusterName || '').trim(), String(vmName || '').trim()]
    .filter(Boolean).join(' - ').slice(0, 180);
  const payload = {
    username,
    expires,
    connections:{
      [connectionName]:{
        protocol:'rdp',
        parameters:guacamoleParameters(safeTarget, normalized, certificateFingerprint, gatewayTransferId(username, connectionName, expires))
      }
    }
  };
  const plaintext = Buffer.from(JSON.stringify(payload), 'utf8');
  const key = Buffer.from(String(secretHex), 'hex');
  const signature = crypto.createHmac('sha256', key).update(plaintext).digest();
  const cipher = crypto.createCipheriv('aes-128-cbc', key, Buffer.alloc(16));
  const encrypted = Buffer.concat([cipher.update(Buffer.concat([signature, plaintext])), cipher.final()]).toString('base64');
  return {data:encrypted, payload};
}

export function buildRemoteAccessLaunch({
  humanUser,
  clusterName,
  vmName,
  target,
  certificateFingerprint,
  policy,
  secretHex,
  now = Date.now()
}) {
  const normalized = normalizeRemoteAccessPolicy(policy || {});
  const {data,payload} = buildGuacamoleJsonAuth({humanUser,clusterName,vmName,target,certificateFingerprint,policy:normalized,secretHex,now});
  const url = new URL(normalized.baseUrl);
  url.searchParams.set('data', data);
  return {
    provider:'guacamole',
    launchUrl:url.toString(),
    expiresAt:new Date(payload.expires).toISOString(),
    target,
    redirection:{...normalized.redirection}
  };
}
