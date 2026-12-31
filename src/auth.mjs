// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import {spawn} from 'node:child_process';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROLE_RANK = Object.freeze({Reader: 1, Operator: 2, Admin: 3});
const LOOPBACK_BINDS = new Set(['127.0.0.1', '::1', 'localhost']);
const BRIDGE_ASSERTION_MAX_AGE_MS = 30_000;
const BRIDGE_ASSERTION_MAX_NONCES = 65_536;

const headerValue = value => Array.isArray(value) ? String(value[0] || '') : String(value || '');

export const isLoopbackAddress = value => {
  const address = String(value || '').toLowerCase();
  return address === '127.0.0.1' || address === '::1' || address === '::ffff:127.0.0.1';
};

export const isLoopbackBind = value => LOOPBACK_BINDS.has(String(value || '').toLowerCase());

export const isLoopbackHost = value => {
  const host = String(value || '').trim().toLowerCase();
  if (!host) return false;
  if (host === 'localhost' || host.startsWith('localhost:')) return true;
  if (host === '127.0.0.1' || host.startsWith('127.0.0.1:')) return true;
  if (host === '[::1]' || host.startsWith('[::1]:')) return true;
  return false;
};

export const isDirectLoopbackRequest = req =>
  isLoopbackAddress(req?.socket?.remoteAddress) &&
  isLoopbackHost(headerValue(req?.headers?.host)) &&
  !headerValue(req?.headers?.['x-forwarded-for']) &&
  !headerValue(req?.headers?.['x-hyperwatch-proxy-request']) &&
  !headerValue(req?.headers?.['x-hyperwatch-proxy-secret']);

export const roleAtLeast = (actual, required) =>
  Number(ROLE_RANK[actual] || 0) >= Number(ROLE_RANK[required] || Number.MAX_SAFE_INTEGER);

export const sameWindowsIdentity = (left, right) =>
  Boolean(String(left || '')) &&
  String(left || '').toLowerCase() === String(right || '').toLowerCase();

export const capabilitiesForRole = role => ({
  read: roleAtLeast(role, 'Reader'),
  operate: roleAtLeast(role, 'Operator'),
  admin: roleAtLeast(role, 'Admin')
});

const splitList = value => String(value || '')
  .split(';')
  .map(item => item.trim())
  .filter(Boolean);

const normalizeGroupList = value => {
  const raw = Array.isArray(value) ? value : splitList(value);
  const seen = new Set();
  const groups = [];
  for (const item of raw) {
    const group = String(item || '').trim();
    if (!group || group.length > 256 || /[\r\n\0]/.test(group)) throw new Error('AD group mappings contain an invalid group name.');
    const key = group.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      groups.push(group);
    }
  }
  if (groups.length > 64) throw new Error('A HyperWatch role cannot map more than 64 AD groups.');
  return groups;
};

export function normalizeRoleGroups(input = {}) {
  const normalized = {
    Reader: normalizeGroupList(input.Reader || []),
    Operator: normalizeGroupList(input.Operator || []),
    Admin: normalizeGroupList(input.Admin || [])
  };
  if (!normalized.Admin.length) throw new Error('At least one AD group must map to the Admin role.');
  return normalized;
}

const validateSecret = (name, value) => {
  if (!value || value.length < 32 || /replace-with|changeme|password|secret/i.test(value)) {
    throw new Error(name + ' must be at least 32 characters and must not use a placeholder/default value.');
  }
  if (value.length > 1024 || /[\r\n\0]/.test(value)) {
    throw new Error(name + ' is invalid.');
  }
};

const validateUser = (name, value) => {
  if (!value || value.length > 256 || /[\r\n\0]/.test(value)) throw new Error(name + ' is invalid.');
};

const safeEqual = (left, right) => {
  const a = Buffer.from(String(left || ''));
  const b = Buffer.from(String(right || ''));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};

// The IIS bridge sends an account name that is not plain ASCII as one UTF-8
// encoded word. Anything malformed becomes empty and is refused.
const decodeBridgeUsername = value => {
  if (!value.startsWith('=?')) return value;
  const match = /^=\?utf-8\?B\?([A-Za-z0-9+/]{4,1368}={0,2})\?=$/.exec(value);
  if (!match) return '';
  const bytes = Buffer.from(match[1], 'base64');
  if (bytes.toString('base64') !== match[1]) return '';
  try { return new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes); }
  catch { return ''; }
};

const canonicalAssertionField = value => {
  const text = String(value);
  return `${Buffer.byteLength(text, 'utf8')}:${text}`;
};

export const createBridgeAssertionSignature = (secret, {timestamp, nonce, username, userSid, role}) => {
  const payload = 'HW1' + [timestamp, nonce, username, userSid, role]
    .map(canonicalAssertionField)
    .join('');
  return crypto.createHmac('sha256', String(secret)).update(payload, 'utf8').digest('hex');
};

const parseBasic = header => {
  const value = String(header || '');
  if (!value.startsWith('Basic ')) return null;
  try {
    const decoded = Buffer.from(value.slice(6), 'base64').toString('utf8');
    const separator = decoded.indexOf(':');
    if (separator < 1) return null;
    return {user: decoded.slice(0, separator), password: decoded.slice(separator + 1)};
  } catch {
    return null;
  }
};

export function createAuthConfig(env = process.env, bind = '127.0.0.1', persistedRoleGroups = null) {
  const mode = String(env.HYPERWATCH_AUTH_MODE || 'windows-proxy').trim().toLowerCase();
  if (!['windows-proxy', 'disabled'].includes(mode)) {
    throw new Error('HYPERWATCH_AUTH_MODE must be windows-proxy or disabled.');
  }

  if (!isLoopbackBind(bind)) {
    throw new Error('HyperWatch production authentication requires the built-in listener to remain on loopback.');
  }

  const breakglassEnabled = env.HYPERWATCH_BREAKGLASS_ENABLED === 'true';
  const breakglass = {
    enabled: breakglassEnabled,
    user: String(env.HYPERWATCH_BREAKGLASS_USER || ''),
    password: String(env.HYPERWATCH_BREAKGLASS_PASSWORD || '')
  };

  if (breakglassEnabled) {
    validateUser('HYPERWATCH_BREAKGLASS_USER', breakglass.user);
    if (breakglass.password.length < 16 || breakglass.password.length > 1024 ||
        /replace-with|changeme|password/i.test(breakglass.password) || /[\r\n\0]/.test(breakglass.password)) {
      throw new Error('HYPERWATCH_BREAKGLASS_PASSWORD must be 16-1024 characters and must not use a placeholder/default value.');
    }
  }

  if (mode === 'disabled') {
    const environment = String(env.NODE_ENV || '').trim().toLowerCase();
    if (!['development', 'test'].includes(environment) || env.HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK !== 'true') {
      throw new Error('Disabled authentication requires NODE_ENV=development|test and HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK=true.');
    }
    return {
      mode,
      bind,
      groupSource: 'none',
      proxySecret: '',
      roleGroups: {Reader: [], Operator: [], Admin: []},
      cacheMs: 0,
      breakglass
    };
  }

  const proxySecret = String(env.HYPERWATCH_PROXY_SECRET || '');
  validateSecret('HYPERWATCH_PROXY_SECRET', proxySecret);

  const environment=String(env.NODE_ENV||'').trim().toLowerCase();
  const legacyAuthTest=environment==='test'&&env.HYPERWATCH_LEGACY_AUTH_TEST_MODE==='true';
  const groupSource = String(env.HYPERWATCH_GROUP_SOURCE || 'bridge-role').trim().toLowerCase();
  if (!legacyAuthTest && groupSource !== 'bridge-role') {
    throw new Error('Production HyperWatch authorization requires HYPERWATCH_GROUP_SOURCE=bridge-role.');
  }
  if (legacyAuthTest && !['ad','proxy','bridge-role'].includes(groupSource)) {
    throw new Error('Test authorization group source is invalid.');
  }
  if (groupSource === 'proxy' && !(env.NODE_ENV === 'test' && env.HYPERWATCH_AUTH_TEST_MODE === 'true')) {
    throw new Error('Proxy-supplied group membership is available only in explicit test mode.');
  }
  if (breakglassEnabled && !legacyAuthTest) {
    throw new Error('Application Basic break-glass is not supported by the HyperWatch 1.3 production bridge-role authorization model. Use local RecoverAdmin recovery.');
  }

  const roleGroups = groupSource === 'bridge-role'
    ? {Reader: [], Operator: [], Admin: []}
    : persistedRoleGroups
      ? normalizeRoleGroups(persistedRoleGroups)
      : normalizeRoleGroups({
          Reader: splitList(env.HYPERWATCH_AD_READER_GROUPS),
          Operator: splitList(env.HYPERWATCH_AD_OPERATOR_GROUPS),
          Admin: splitList(env.HYPERWATCH_AD_ADMIN_GROUPS)
        });

  const cacheSeconds = Number(env.HYPERWATCH_AUTH_CACHE_SECONDS || 60);
  if (!Number.isFinite(cacheSeconds) || cacheSeconds < 5 || cacheSeconds > 900) {
    throw new Error('HYPERWATCH_AUTH_CACHE_SECONDS must be between 5 and 900 seconds.');
  }
  const queryTimeoutMs = Number(env.HYPERWATCH_AUTH_QUERY_TIMEOUT_MS || 10000);
  if (!Number.isFinite(queryTimeoutMs) || queryTimeoutMs < 3000 || queryTimeoutMs > 30000) {
    throw new Error('HYPERWATCH_AUTH_QUERY_TIMEOUT_MS must be between 3000 and 30000 milliseconds.');
  }
  const cacheMaxUsers = Number(env.HYPERWATCH_AUTH_CACHE_MAX_USERS || 500);
  if (!Number.isInteger(cacheMaxUsers) || cacheMaxUsers < 1 || cacheMaxUsers > 5000) {
    throw new Error('HYPERWATCH_AUTH_CACHE_MAX_USERS must be an integer between 1 and 5000.');
  }
  const maxConcurrentQueries = Number(env.HYPERWATCH_AUTH_MAX_CONCURRENT_QUERIES || 4);
  if (!Number.isInteger(maxConcurrentQueries) || maxConcurrentQueries < 1 || maxConcurrentQueries > 32) {
    throw new Error('HYPERWATCH_AUTH_MAX_CONCURRENT_QUERIES must be an integer between 1 and 32.');
  }
  const maxQueuedQueries = Number(env.HYPERWATCH_AUTH_MAX_QUEUED_QUERIES || 100);
  if (!Number.isInteger(maxQueuedQueries) || maxQueuedQueries < 0 || maxQueuedQueries > 1000) {
    throw new Error('HYPERWATCH_AUTH_MAX_QUEUED_QUERIES must be an integer between 0 and 1000.');
  }

  return {
    mode,
    bind,
    groupSource,
    proxySecret,
    roleGroups,
    cacheMs: Math.round(cacheSeconds * 1000),
    queryTimeoutMs: Math.round(queryTimeoutMs),
    cacheMaxUsers,
    maxConcurrentQueries,
    maxQueuedQueries,
    breakglass
  };
}

const normalizeGroup = item => {
  if (typeof item === 'string') return {name: item, samAccountName: item, qualifiedName: '', sid: ''};
  if (!item || typeof item !== 'object') return {name: '', samAccountName: '', qualifiedName: '', sid: ''};
  return {
    name: String(item.name || ''),
    samAccountName: String(item.samAccountName || ''),
    qualifiedName: String(item.qualifiedName || ''),
    sid: String(item.sid || '')
  };
};

export function roleForGroups(groups, roleGroups) {
  const tokens = new Set();
  const qualifiedTokens = new Set();
  for (const group of groups || []) {
    const normalized = normalizeGroup(group);
    for (const value of [normalized.samAccountName, normalized.sid]) {
      if (value) tokens.add(value.toLowerCase());
    }
    if (normalized.qualifiedName) qualifiedTokens.add(normalized.qualifiedName.toLowerCase());
  }

  const mappedGroupMatches = value => {
    const mapped = String(value || '').trim().toLowerCase();
    if (!mapped) return false;
    return mapped.includes('\\') ? qualifiedTokens.has(mapped) : tokens.has(mapped);
  };

  for (const role of ['Admin', 'Operator', 'Reader']) {
    if ((roleGroups[role] || []).some(mappedGroupMatches)) return role;
  }
  return null;
}

export async function resolveWindowsAuthorizationGroups(username, env = process.env) {
  if (process.platform !== 'win32') {
    throw new Error('AD group resolution requires Windows.');
  }

  const powershell = env.HYPERWATCH_AUTH_POWERSHELL || env.HYPERWATCH_POWERSHELL || 'powershell.exe';
  const script = path.resolve(__dirname, '../scripts/Get-HyperWatchUserGroups.ps1');
  const timeoutMs = Math.min(30000, Math.max(3000, Number(env.HYPERWATCH_AUTH_QUERY_TIMEOUT_MS || 10000)));

  return await new Promise((resolve, reject) => {
    const child = spawn(powershell, [
      '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
      '-File', script, '-Identity', username
    ], {windowsHide: true, stdio: ['ignore', 'pipe', 'pipe']});

    let stdout = '';
    let stderr = '';
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(value);
    };
    const timer = setTimeout(() => {
      child.kill();
      finish(new Error('AD group resolution timed out.'));
    }, timeoutMs);

    child.stdout.on('data', chunk => {
      stdout += chunk;
      if (Buffer.byteLength(stdout) > 1024 * 1024) {
        child.kill();
        finish(new Error('AD group resolution returned too much data.'));
      }
    });
    child.stderr.on('data', chunk => {
      stderr += chunk;
      if (Buffer.byteLength(stderr) > 64 * 1024) stderr = stderr.slice(-64 * 1024);
    });
    child.once('error', error => finish(error));
    child.once('exit', code => {
      if (code !== 0) return finish(new Error('AD group resolution failed: ' + String(stderr || 'PowerShell exited ' + code).replace(/[\r\n]+/g, ' ').slice(0, 1000)));
      try {
        const parsed = JSON.parse(stdout || '{}');
        if (!Array.isArray(parsed.groups)) throw new Error('groups missing');
        finish(null, parsed.groups.map(normalizeGroup));
      } catch {
        finish(new Error('AD group resolution returned invalid JSON.'));
      }
    });
  });
}

export function createAuthenticator({
  config,
  groupResolver = resolveWindowsAuthorizationGroups,
  roleGroupProvider = () => config?.roleGroups,
  clock = () => Date.now()
} = {}) {
  if (!config) throw new Error('Authentication config is required.');
  const cache = new Map();
  const bridgeNonces = new Map();
  const inFlight = new Map();
  const queryQueue = [];
  let activeQueries = 0;

  const runLimitedQuery = task => new Promise((resolve, reject) => {
    const run = () => {
      activeQueries++;
      Promise.resolve()
        .then(task)
        .then(resolve, reject)
        .finally(() => {
          activeQueries--;
          const next = queryQueue.shift();
          if (next) next();
        });
    };

    if (activeQueries < config.maxConcurrentQueries) {
      run();
      return;
    }
    if (queryQueue.length >= config.maxQueuedQueries) {
      reject(new Error('AD group resolution is busy.'));
      return;
    }
    queryQueue.push(run);
  });

  const trimCache = now => {
    for (const [key, entry] of cache) {
      if (entry.expiresAt <= now) cache.delete(key);
    }
    while (cache.size >= config.cacheMaxUsers) {
      const oldest = cache.keys().next().value;
      if (oldest == null) break;
      cache.delete(oldest);
    }
  };

  const resolveGroups = async (req, username) => {
    if (config.groupSource === 'proxy') {
      return {groups: splitList(headerValue(req.headers['x-hyperwatch-groups'])).map(normalizeGroup), fresh: true};
    }

    const key = username.toLowerCase();
    const cached = cache.get(key);
    const now = clock();
    if (cached && cached.expiresAt > now) {
      cache.delete(key);
      cache.set(key, cached);
      return {groups: cached.groups, fresh: false};
    }
    if (cached) cache.delete(key);

    if (inFlight.has(key)) {
      return {groups: await inFlight.get(key), fresh: false};
    }

    const pending = runLimitedQuery(() => groupResolver(username));
    inFlight.set(key, pending);
    try {
      const groups = await pending;
      trimCache(clock());
      cache.set(key, {groups, expiresAt: clock() + config.cacheMs});
      return {groups, fresh: true};
    } finally {
      inFlight.delete(key);
    }
  };

  const consumeBridgeAssertion = (req, {username, userSid, role}) => {
    const token = headerValue(req.headers['x-hyperwatch-proxy-secret']);
    const parts = token.split('.');
    if (parts.length !== 4 || parts[0] !== 'v1') return false;
    const [, timestamp, nonce, signature] = parts;
    if (!/^\d{10}$/.test(timestamp) || !/^[0-9a-f]{32}$/.test(nonce) || !/^[0-9a-f]{64}$/.test(signature)) {
      return false;
    }
    const now = clock();
    const assertedAt = Number(timestamp) * 1000;
    if (!Number.isSafeInteger(assertedAt) || Math.abs(now - assertedAt) > BRIDGE_ASSERTION_MAX_AGE_MS) return false;
    const expected = createBridgeAssertionSignature(config.proxySecret, {timestamp, nonce, username, userSid, role});
    if (!safeEqual(signature, expected)) return false;

    for (const [seenNonce, expiresAt] of bridgeNonces) {
      if (expiresAt < now) bridgeNonces.delete(seenNonce);
    }
    if (bridgeNonces.has(nonce)) return false;
    if (bridgeNonces.size >= BRIDGE_ASSERTION_MAX_NONCES) return false;
    bridgeNonces.set(nonce, assertedAt + BRIDGE_ASSERTION_MAX_AGE_MS);
    return true;
  };

  return {
    clearCache() {
      cache.clear();
    },

    async authenticate(req) {
      const remoteAddress = req.socket?.remoteAddress || '';

      if (config.breakglass.enabled && isDirectLoopbackRequest(req)) {
        const basic = parseBasic(headerValue(req.headers.authorization));
        if (basic && safeEqual(basic.user, config.breakglass.user) && safeEqual(basic.password, config.breakglass.password)) {
          return {
            ok: true,
            freshAuthentication: true,
            user: {name: basic.user, role: 'Admin', authentication: 'Break-glass', authType: 'breakglass'}
          };
        }
      }

      if (config.mode === 'disabled') {
        return {
          ok: true,
          freshAuthentication: false,
          user: {name: 'Local development', role: 'Admin', authentication: 'Development', authType: 'development'}
        };
      }

      if (!isLoopbackAddress(remoteAddress)) {
        return {ok: false, status: 401, reason: 'Authentication proxy source is not trusted.'};
      }

      const usernameHeader = decodeBridgeUsername(headerValue(req.headers['x-hyperwatch-user']));
      const username = usernameHeader.trim();
      if (!username || username !== usernameHeader || username.length > 256 || /[\r\n\0]/.test(username)) {
        return {ok: false, status: 401, reason: 'Authenticated user identity is missing or invalid.'};
      }

      if (config.groupSource === 'bridge-role') {
        const roleHeader = headerValue(req.headers['x-hyperwatch-role']);
        const userSidHeader = headerValue(req.headers['x-hyperwatch-user-sid']);
        const role = roleHeader.trim();
        const userSid = userSidHeader.trim();
        if (!Object.prototype.hasOwnProperty.call(ROLE_RANK, role) ||
            role !== roleHeader || userSid !== userSidHeader ||
            !/^S-\d-(?:\d+-){1,14}\d+$/i.test(userSid) ||
            userSid.length > 184) {
          return {
            ok: false,
            status: 503,
            reason: 'Unable to resolve HyperWatch access for the authenticated account.',
            username,
            internalError: new Error('Trusted IIS authentication bridge returned invalid role or SID metadata.')
          };
        }
        if (!consumeBridgeAssertion(req, {username, userSid, role})) {
          return {ok: false, status: 401, reason: 'Authentication required.'};
        }
        return {
          ok: true,
          freshAuthentication: true,
          user: {name: username, sid: userSid, role, authentication: 'Windows', authType: 'windows'}
        };
      }

      // Legacy AD/proxy authorization exists only in explicit test mode. Keep
      // its bearer-header contract isolated from the production bridge-role path.
      if (!safeEqual(headerValue(req.headers['x-hyperwatch-proxy-secret']), config.proxySecret)) {
        return {ok: false, status: 401, reason: 'Authentication required.'};
      }

      try {
        const resolved = await resolveGroups(req, username);
        const groups = Array.isArray(resolved) ? resolved : resolved.groups;
        const fresh = Array.isArray(resolved) ? true : resolved.fresh;
        const role = roleForGroups(groups, normalizeRoleGroups(roleGroupProvider()));
        if (!role) {
          return {ok: false, status: 403, reason: 'This account is not authorized for HyperWatch.', username};
        }
        return {
          ok: true,
          freshAuthentication: fresh,
          user: {name: username, role, authentication: 'Windows', authType: 'windows'}
        };
      } catch (error) {
        return {
          ok: false,
          status: 503,
          reason: 'Unable to resolve HyperWatch access for the authenticated account.',
          username,
          internalError: error
        };
      }
    }
  };
}

export function publicIdentity(user) {
  return {
    name: user.name,
    role: user.role,
    authentication: user.authentication,
    capabilities: capabilitiesForRole(user.role)
  };
}

export function accessPolicy(method, pathname) {
  const verb = String(method || 'GET').toUpperCase();
  const pathName = String(pathname || '');

  // Cleanup/proof requests reach the private SID/cookie/origin registry even
  // after role demotion; they do not confer forwarding authority. Unknown
  // managed paths retain the generic Admin fail-closed classification.
  if (verb === 'POST' && ['/api/managed-rdp/browser','/api/managed-rdp/heartbeat','/api/managed-rdp/signoff'].includes(pathName)) {
    return {requiredRole:'Reader',action:pathName.endsWith('/signoff')?'remote-access.managed.signoff':null};
  }
  const managedSession=/^\/api\/managed-rdp\/sessions\/[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\/(end|view|renew|connect|read|write|websocket)$/.exec(pathName);
  if (managedSession && ((verb==='POST' && managedSession[1]!=='websocket') || (verb==='GET' && managedSession[1]==='websocket'))) {
    return {requiredRole:'Reader',action:managedSession[1]==='end'?'remote-access.managed.end':null};
  }
  if (verb==='POST' && pathName==='/api/managed-rdp/sessions')return {requiredRole:'Operator',action:'remote-access.managed.start'};

  if (verb === 'GET' && pathName === '/api/auth/me') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/health') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/system') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/clusters') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/targets') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/capabilities') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/alerts') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/alerts/history') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/history') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/timeline') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && pathName === '/api/maintenance') return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && /^\/api\/clusters\/[^/]+$/.test(pathName)) return {requiredRole: 'Reader', action: null};
  if (verb === 'GET' && /^\/api\/targets\/[^/]+$/.test(pathName)) return {requiredRole: 'Reader', action: null};

  if (verb === 'POST' && /^\/api\/clusters\/[^/]+\/refresh$/.test(pathName)) {
    return {requiredRole: 'Operator', action: 'cluster.refresh'};
  }
  if (verb === 'POST' && /^\/api\/targets\/[^/]+\/refresh$/.test(pathName)) {
    return {requiredRole: 'Operator', action: 'target.refresh'};
  }

  if (verb === 'POST' && /^\/api\/alerts\/[^/]+\/acknowledge$/.test(pathName)) {
    return {requiredRole: 'Operator', action: 'alert.acknowledge'};
  }
  if (verb === 'POST' && /^\/api\/alerts\/[^/]+\/notes$/.test(pathName)) {
    return {requiredRole: 'Operator', action: 'alert.note'};
  }

  if (/^\/api\/clusters\/[^/]+\/vms\/[^/]+\/rdp\/sessions$/.test(pathName) && verb === 'POST') {
    return {requiredRole: 'Operator', action: 'remote-access.start'};
  }
  if (/^\/api\/remote-access\/sessions\/[^/]+\/end$/.test(pathName) && verb === 'POST') {
    return {requiredRole: 'Operator', action: 'remote-access.end'};
  }
  if (/^\/api\/clusters\/[^/]+\/vms\/[^/]+\/rdp$/.test(pathName) && verb === 'PUT') {
    return {requiredRole: 'Admin', action: 'remote-access.target.update'};
  }
  if (/^\/api\/clusters\/[^/]+\/vms\/[^/]+\/rdp\/certificate$/.test(pathName) && verb === 'POST') {
    return {requiredRole: 'Admin', action: 'remote-access.certificate.read'};
  }
  if (/^\/api\/clusters\/[^/]+\/vms\/[^/]+\/rdp\/certificate$/.test(pathName) && verb === 'PUT') {
    return {requiredRole: 'Admin', action: 'remote-access.certificate.approve'};
  }
  if (pathName === '/api/settings/remote-access') {
    return {requiredRole: 'Admin', action: verb === 'PUT' ? 'remote-access.settings.update' : null};
  }

  if (pathName === '/api/maintenance' && verb === 'POST') {
    return {requiredRole: 'Operator', action: 'maintenance.create'};
  }
  if (/^\/api\/maintenance\/[^/]+$/.test(pathName) && verb === 'PUT') {
    return {requiredRole: 'Operator', action: 'maintenance.update'};
  }
  if (/^\/api\/maintenance\/[^/]+\/end$/.test(pathName) && verb === 'POST') {
    return {requiredRole: 'Operator', action: 'maintenance.end'};
  }

  if (pathName === '/api/targets/test' && verb === 'POST') return {requiredRole:'Admin',action:'target.test'};
  if (pathName === '/api/targets' && verb === 'POST') return {requiredRole:'Admin',action:'target.create'};
  if (/^\/api\/targets\/[^/]+$/.test(pathName) && verb === 'PUT') return {requiredRole:'Admin',action:'target.update'};
  if (/^\/api\/targets\/[^/]+$/.test(pathName) && verb === 'DELETE') return {requiredRole:'Admin',action:'target.delete'};
  if (/^\/api\/targets\/[^/]+\/test$/.test(pathName) && verb === 'POST') return {requiredRole:'Admin',action:'target.test'};
  if (/^\/api\/targets\/[^/]+\/auth$/.test(pathName) && verb === 'PUT') return {requiredRole:'Admin',action:'target.auth.update'};
  if (/^\/api\/targets\/[^/]+\/transition$/.test(pathName) && verb === 'POST') return {requiredRole:'Admin',action:'target.transition'};
  if (pathName === '/api/clusters/test' && verb === 'POST') return {requiredRole: 'Admin', action: 'cluster.test'};
  if (pathName === '/api/clusters' && verb === 'POST') return {requiredRole: 'Admin', action: 'cluster.create'};
  if (/^\/api\/clusters\/[^/]+$/.test(pathName) && verb === 'PUT') return {requiredRole: 'Admin', action: 'cluster.update'};
  if (/^\/api\/clusters\/[^/]+$/.test(pathName) && verb === 'DELETE') return {requiredRole: 'Admin', action: 'cluster.delete'};
  if (/^\/api\/clusters\/[^/]+\/test$/.test(pathName) && verb === 'POST') return {requiredRole: 'Admin', action: 'cluster.test'};
  if (/^\/api\/clusters\/[^/]+\/rediscover$/.test(pathName) && verb === 'POST') return {requiredRole: 'Admin', action: 'cluster.rediscover'};

  if (verb === 'GET' && pathName === '/api/system/export') return {requiredRole: 'Admin', action: null};
  if (verb === 'POST' && pathName === '/api/system/backup') return {requiredRole: 'Admin', action: 'system.backup'};
  if (verb === 'POST' && pathName === '/api/system/self-test') return {requiredRole: 'Admin', action: 'system.self-test'};
  if (verb === 'GET' && pathName === '/api/audit') return {requiredRole: 'Admin', action: null};
  if (verb === 'GET' && pathName === '/api/onboarding/readiness') return {requiredRole:'Admin',action:null};
  if (pathName === '/api/settings/collection-identity') {
    return {requiredRole: 'Admin', action: verb === 'PUT' ? 'collection-identity.update' : null};
  }
  if (pathName === '/api/settings/collection-identity/validate' && verb === 'POST') {
    return {requiredRole: 'Admin', action: 'collection-identity.validate'};
  }
  if (pathName === '/api/settings/collection-identity/restart' && verb === 'POST') {
    return {requiredRole: 'Admin', action: 'collection-identity.restart'};
  }
  if (pathName === '/api/settings/access') {
    return {requiredRole:'Admin',action:verb==='PUT'?'access.legacy-rejected':null};
  }
  if (pathName === '/api/settings/access/resolve' && verb === 'POST') {
    return {requiredRole:'Admin',action:'access.resolve'};
  }
  if (pathName === '/api/settings/access/members' && verb === 'POST') {
    return {requiredRole:'Admin',action:'access.member.add'};
  }
  if (pathName === '/api/settings/access/members' && verb === 'DELETE') {
    return {requiredRole:'Admin',action:'access.member.remove'};
  }
  if (pathName === '/api/settings/thresholds') {
    return {requiredRole: 'Admin', action: verb === 'PUT' ? 'thresholds.update' : null};
  }
  if (pathName === '/api/settings/notifications') {
    return {requiredRole: 'Admin', action: verb === 'PUT' ? 'notifications.update' : null};
  }
  if (pathName === '/api/settings/smtp') {
    return {requiredRole: 'Admin', action: verb === 'PUT' ? 'smtp.update' : null};
  }
  if (pathName === '/api/settings/smtp/connection-test') {
    return {requiredRole: 'Admin', action: verb === 'POST' ? 'smtp.connection-test' : null};
  }
  if (pathName === '/api/settings/smtp/preview') {
    return {requiredRole: 'Admin', action: verb === 'POST' ? 'smtp.preview' : null};
  }
  if (pathName === '/api/settings/smtp/test') {
    return {requiredRole: 'Admin', action: verb === 'POST' ? 'smtp.test' : null};
  }
  if (pathName.startsWith('/api/settings/')) {
    return {requiredRole: 'Admin', action: ['GET', 'HEAD'].includes(verb) ? null : 'settings.' + verb.toLowerCase()};
  }

  if (pathName.startsWith('/api/')) {
    // Unknown future API surfaces fail closed to Admin until explicitly classified.
    return {requiredRole: 'Admin', action: ['GET', 'HEAD'].includes(verb) ? null : 'api.' + verb.toLowerCase()};
  }

  if (['GET', 'HEAD'].includes(verb)) return {requiredRole: 'Reader', action: null};
  return {requiredRole: 'Admin', action: 'http.' + verb.toLowerCase()};
}
