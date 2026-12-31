// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import {log} from './log.mjs';
import {resolveSmtpDestination} from './smtp-policy.mjs';

const DEFAULT_TIMEOUT_MS = 10000;
// A dead address must not use the whole timeout while another one is left.
const FALLBACK_CONNECT_TIMEOUT_MS = 5000;

function assertSingleLine(value, field) {
  const text = String(value ?? '');
  if (/[\r\n]/.test(text)) throw new Error(`${field} cannot contain CR/LF characters`);
  return text;
}

function validateEnvelopeAddress(value, field) {
  const address = assertSingleLine(value, field).trim();
  if (!address || address.length > 320 || /[<>\s]/.test(address)) throw new Error(`Invalid ${field}`);
  return address;
}

function headerValue(value, field) {
  const safe = assertSingleLine(value, field);
  return /[^\x20-\x7e]|[",;<>]/.test(safe) || safe.length > 200
    ? encodedWords(safe)
    : safe;
}

// RFC 2047 limits a line with an encoded word to 76 characters, and SMTP any line to
// 998. Split on whole characters and fold between the words.
function encodedWords(text) {
  const chunks = [''];
  for (const character of text) {
    if (Buffer.byteLength(chunks.at(-1) + character) > 39) chunks.push(character);
    else chunks[chunks.length - 1] += character;
  }
  return chunks.map(chunk => `=?UTF-8?B?${Buffer.from(chunk, 'utf8').toString('base64')}?=`).join('\r\n ');
}

function base64Lines(value) {
  const encoded = Buffer.from(String(value ?? ''), 'utf8').toString('base64');
  return encoded.match(/.{1,76}/g)?.join('\r\n') || '';
}

function armTimeout(socket, timeoutMs = DEFAULT_TIMEOUT_MS) {
  socket.setTimeout(timeoutMs);
  return socket;
}

function readReply(socket) {
  return new Promise((resolve, reject) => {
    let data = '';
    const onData = chunk => {
      data += chunk.toString();
      if (Buffer.byteLength(data) > 64 * 1024) {
        cleanup();
        reject(new Error('SMTP reply exceeded 64 KB'));
        return;
      }
      const complete = data.endsWith('\n');
      const lines = data.split(/\r?\n/).filter(Boolean);
      // RFC 5321 4.2: the final line may be the code alone. A hyphen continues.
      if (complete && lines.length && /^\d{3}(?: |$)/.test(lines.at(-1))) {
        cleanup();
        resolve({code: Number(lines.at(-1).slice(0, 3)), text: data.trim()});
      }
    };
    const onError = error => {
      cleanup();
      reject(error);
    };
    const onTimeout = () => {
      cleanup();
      reject(new Error('SMTP operation timed out'));
    };
    const onClose = () => {
      cleanup();
      reject(new Error('SMTP connection closed unexpectedly'));
    };
    const cleanup = () => {
      socket.off('data', onData);
      socket.off('error', onError);
      socket.off('timeout', onTimeout);
      socket.off('close', onClose);
    };
    socket.on('data', onData);
    socket.on('error', onError);
    socket.on('timeout', onTimeout);
    socket.on('close', onClose);
  });
}

async function cmd(socket, command, expected = [250], {redactReply = false} = {}) {
  const replyPromise = readReply(socket);
  socket.write(command + '\r\n');
  const reply = await replyPromise;
  if (expected && !expected.includes(reply.code)) {
    const detail = redactReply ? 'authentication response text redacted' : reply.text;
    throw new Error(`SMTP ${reply.code}: ${detail}`);
  }
  return reply;
}

function connect(destination, port, secure, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const socket = secure
      ? tls.connect({host:destination.address, family:destination.family, port, servername:destination.tlsServername})
      : net.connect({host:destination.address, family:destination.family, port});

    armTimeout(socket, timeoutMs);

    const finish = error => {
      if (settled) return;
      settled = true;
      socket.off('connect', onConnect);
      socket.off('secureConnect', onConnect);
      socket.off('error', onError);
      socket.off('timeout', onTimeout);
      if (error) {
        socket.destroy();
        reject(error);
      } else {
        resolve(socket);
      }
    };
    const onConnect = () => finish();
    const onError = error => finish(error);
    const onTimeout = () => finish(new Error('SMTP connection timed out'));

    socket.once(secure ? 'secureConnect' : 'connect', onConnect);
    socket.once('error', onError);
    socket.once('timeout', onTimeout);
  });
}

async function connectAny(destination, port, secure, timeoutMs) {
  const addresses = [destination, ...(destination.fallbacks || [])];
  for (const [index, {address, family}] of addresses.entries()) {
    const last = index === addresses.length - 1;
    try {
      return await connect({address, family, tlsServername:destination.tlsServername}, port, secure,
        last ? timeoutMs : Math.min(timeoutMs, FALLBACK_CONNECT_TIMEOUT_MS));
    } catch (error) {
      if (last) throw error;
    }
  }
}

function dotStuff(text) {
  return String(text ?? '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n')
    .map(line => line.startsWith('.') ? '.' + line : line)
    .join('\r\n');
}

function messageBody(settings, {subject, text, html}) {
  const from = validateEnvelopeAddress(settings.from, 'SMTP from address');
  const recipients = String(settings.to || '')
    .split(/[;,]/)
    .map(value => value.trim())
    .filter(Boolean)
    .map(value => validateEnvelopeAddress(value, 'SMTP recipient'));
  if (!recipients.length) throw new Error('SMTP recipients are required');

  const safeSubject = headerValue(subject, 'SMTP subject');
  const senderName = String(settings.senderName || '').trim();
  const fromHeader = senderName
    ? `${headerValue(senderName, 'SMTP sender name')} <${from}>`
    : from;

  const headers = [
    `From: ${fromHeader}`,
    `To: ${recipients.join(',\r\n ')}`,
    `Subject: ${safeSubject}`,
    'MIME-Version: 1.0',
    `Date: ${new Date().toUTCString()}`,
    `Message-ID: <${crypto.randomUUID()}@hyperwatch.local>`
  ];

  if (!html) {
    return {
      from,
      recipients,
      body: [
        ...headers,
        'Content-Type: text/plain; charset=UTF-8',
        'Content-Transfer-Encoding: base64',
        '',
        base64Lines(text)
      ].join('\r\n')
    };
  }

  const boundary = `hyperwatch-${crypto.randomUUID()}`;
  return {
    from,
    recipients,
    body: [
      ...headers,
      `Content-Type: multipart/alternative; boundary="${boundary}"`,
      '',
      `--${boundary}`,
      'Content-Type: text/plain; charset=UTF-8',
      'Content-Transfer-Encoding: base64',
      '',
      base64Lines(text),
      `--${boundary}`,
      'Content-Type: text/html; charset=UTF-8',
      'Content-Transfer-Encoding: base64',
      '',
      base64Lines(html),
      `--${boundary}--`
    ].join('\r\n')
  };
}

function smtpAuthMode(settings) {
  const requested = settings.auth == null || settings.auth === ''
    ? (String(settings.username || '').trim() ? 'login' : 'none')
    : String(settings.auth).trim().toLowerCase();
  if (!['none','login'].includes(requested)) throw new Error('SMTP authentication mode is invalid');
  return requested;
}

async function openSession(settings) {
  const host = assertSingleLine(settings.host, 'SMTP host').trim();
  if (!host) throw new Error('SMTP host is not configured');

  const port = Number(settings.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('SMTP port is invalid');

  const security = String(settings.security || 'none').trim().toLowerCase();
  if (!['none', 'starttls', 'tls'].includes(security)) throw new Error('SMTP security mode is invalid');

  const timeoutMs = Math.max(1000, Math.min(60000, Number(settings.timeoutMs) || DEFAULT_TIMEOUT_MS));
  const auth = smtpAuthMode(settings);
  const username = assertSingleLine(settings.username || '', 'SMTP username');
  const password = String(settings.password || '');
  // A configured server may echo credentials at any protocol stage, even before
  // this connection authenticates. Never persist its reply text in that session.
  const replyPolicy = {redactReply:auth === 'login' || !!password};
  if (auth === 'login' && !username) throw new Error('SMTP username is required for LOGIN authentication');
  if (auth === 'login' && !password) throw new Error('SMTP password is required for LOGIN authentication');
  if (auth === 'login' && security === 'none') throw new Error('SMTP password authentication requires verified TLS or STARTTLS.');

  const destination = await resolveSmtpDestination({host, port});
  let socket;
  try {
    socket = await connectAny(destination, port, security === 'tls', timeoutMs);
    armTimeout(socket, timeoutMs);
    const greeting = await readReply(socket);
    if (greeting.code !== 220) throw new Error(`SMTP ${greeting.code}: ${replyPolicy.redactReply ? 'authentication response text redacted' : greeting.text}`);

    await cmd(socket, 'EHLO hyperwatch', [250], replyPolicy);

    if (security === 'starttls') {
      await cmd(socket, 'STARTTLS', [220], replyPolicy);
      const plainSocket = socket;
      socket = await new Promise((resolve, reject) => {
        const secureSocket = tls.connect({socket: plainSocket, servername: destination.tlsServername});
        armTimeout(secureSocket, timeoutMs);
        secureSocket.once('secureConnect', () => resolve(secureSocket));
        secureSocket.once('error', reject);
        secureSocket.once('timeout', () => reject(new Error('SMTP TLS negotiation timed out')));
      });
      await cmd(socket, 'EHLO hyperwatch', [250], replyPolicy);
    }

    if (auth === 'login') {
      await cmd(socket, 'AUTH LOGIN', [334], {redactReply:true});
      await cmd(socket, Buffer.from(username).toString('base64'), [334], {redactReply:true});
      await cmd(socket, Buffer.from(password).toString('base64'), [235], {redactReply:true});
    }

    return {socket, security, auth, replyPolicy};
  } catch (error) {
    if (socket && !socket.destroyed) socket.destroy();
    throw error;
  }
}

async function closeSession(socket, {strict = false, redactReply = false} = {}) {
  if (!socket || socket.destroyed) return;
  try {
    await cmd(socket, 'QUIT', [221], {redactReply});
  } catch (error) {
    if (strict) throw error;
  } finally {
    if (!socket.destroyed) socket.destroy();
  }
}

export async function testSmtpConnection(settings) {
  const session = await openSession(settings);
  try {
    await closeSession(session.socket, session.replyPolicy);
  } finally {
    if (!session.socket.destroyed) session.socket.destroy();
  }
  return {ok:true, security:session.security, auth:session.auth};
}

// One refused address must not stop the alert for everyone else. Returns the
// recipients the server accepted and refused; fails only when none is accepted.
export async function sendMail(settings, message) {
  const built = messageBody(settings, message);
  const session = await openSession(settings);
  const socket = session.socket;

  try {
    await cmd(socket, `MAIL FROM:<${built.from}>`, [250], session.replyPolicy);
    const accepted = [], refused = [];
    let refusal;
    for (const recipient of built.recipients) {
      const reply = await cmd(socket, `RCPT TO:<${recipient}>`, null);
      if (reply.code === 250 || reply.code === 251) { accepted.push(recipient); continue; }
      const detail = session.replyPolicy.redactReply ? 'authentication response text redacted' : reply.text;
      const error = new Error(`SMTP ${reply.code}: ${detail}`);
      // 421 closes the session. Any reply other than a refusal is a protocol error.
      if (reply.code === 421 || reply.code < 400 || reply.code > 599) throw error;
      refused.push(recipient);
      refusal ||= error;
    }
    if (!accepted.length) throw refusal;
    await cmd(socket, 'DATA', [354], session.replyPolicy);

    const dataReply = readReply(socket);
    socket.write(dotStuff(built.body) + '\r\n.\r\n');
    const done = await dataReply;
    if (done.code !== 250) throw new Error(`SMTP ${done.code}: ${session.replyPolicy.redactReply ? 'authentication response text redacted' : done.text}`);
    if (refused.length) {
      log.warn(`SMTP server refused ${refused.length} of ${built.recipients.length} recipients (${refused.join(', ')}); the email was sent to the others:`,
        refusal.message.replace(/\s+/g, ' ').slice(0, 500));
    }
    await closeSession(socket, session.replyPolicy);
    return {accepted, refused};
  } finally {
    if (!socket.destroyed) socket.destroy();
  }
}

export const defaultSmtp = () => ({
  enabled: false,
  host: '',
  port: 25,
  security: 'none',
  auth: 'none',
  username: '',
  password: '',
  from: '',
  to: '',
  minSeverity: 'warning',
  sendResolved: true,
  timeoutMs: DEFAULT_TIMEOUT_MS,
  senderName: 'HyperWatch',
  subjectPrefix: '[HyperWatch]',
  dashboardUrl: '',
  includeDashboardLink: true
});
