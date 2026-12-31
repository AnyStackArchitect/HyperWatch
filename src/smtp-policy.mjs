// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {lookup as lookupAddress} from 'node:dns/promises';
import net from 'node:net';
import {domainToASCII} from 'node:url';

const MAX_POLICY_BYTES = 16 * 1024;
const MAX_RELAYS = 64;
const MAX_ADDRESSES = 32;
const MAX_CONNECT_ADDRESSES = 3;

// Separate lists: a BlockList also matches IPv4 addresses against IPv4-mapped
// IPv6 rules (::ffff:0:0/96), which would mark every IPv4 relay non-public.
const nonPublicIpv4 = new net.BlockList();
const nonPublicIpv6 = new net.BlockList();
// With no host-owned allowlist, only public relays on mail ports are reachable.
const DEFAULT_MAIL_PORTS = new Set([25, 465, 587, 2525]);
const globalIpv6Addresses = new net.BlockList();
globalIpv6Addresses.addSubnet('2000::', 3, 'ipv6');
for (const [address, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4]
]) nonPublicIpv4.addSubnet(address, prefix, 'ipv4');
nonPublicIpv4.addAddress('168.63.129.16', 'ipv4');

for (const [address, prefix] of [
  ['::', 96],
  ['::ffff:0:0', 96],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['100::', 64],
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['3fff::', 20],
  ['fc00::', 7],
  ['fe80::', 10],
  ['fec0::', 10],
  ['ff00::', 8]
]) nonPublicIpv6.addSubnet(address, prefix, 'ipv6');

function policyError(message) {
  return new Error(`SMTP relay policy ${message}`);
}

function canonicalHost(value, label = 'host') {
  let host = String(value ?? '').trim();
  if (!host || host.length > 255 || /[\r\n\0]/.test(host)) throw policyError(`contains an invalid ${label}`);
  if (net.isIP(host)) return host.toLowerCase();
  if (host.endsWith('.')) host = host.slice(0, -1);
  const ascii = domainToASCII(host).toLowerCase();
  if (!ascii || ascii.length > 253 || !ascii.split('.').every(part => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))) {
    throw policyError(`contains an invalid ${label}`);
  }
  return ascii;
}

function parsePolicy(value) {
  const raw = String(value || '').trim();
  if (!raw) throw policyError('is not configured');
  if (Buffer.byteLength(raw) > MAX_POLICY_BYTES) throw policyError('is too large');
  let entries;
  try {
    entries = JSON.parse(raw);
  } catch {
    throw policyError('is not valid JSON');
  }
  if (!Array.isArray(entries) || entries.length > MAX_RELAYS) throw policyError('must be a bounded JSON array');

  const seen = new Set();
  return entries.map(entry => {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw policyError('contains an invalid relay');
    const host = canonicalHost(entry.host);
    const port = Number(entry.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw policyError('contains an invalid port');
    const key = `${host}:${port}`;
    if (seen.has(key)) throw policyError('contains a duplicate relay');
    seen.add(key);

    const configuredAddresses = entry.addresses == null ? [] : entry.addresses;
    if (!Array.isArray(configuredAddresses) || configuredAddresses.length > MAX_ADDRESSES) {
      throw policyError('contains an invalid address list');
    }
    const addresses = [...new Set(configuredAddresses.map(address => {
      const text = String(address || '').trim().toLowerCase();
      if (!net.isIP(text)) throw policyError('contains an invalid address');
      return text;
    }))];
    const tlsServername = canonicalHost(entry.tlsServername ?? host, 'TLS server name');
    return {host, port, addresses, tlsServername};
  });
}

function approvedAddressList(addresses) {
  if (!addresses.length) return null;
  const approved = new net.BlockList();
  for (const address of addresses) {
    const family = net.isIP(address);
    approved.addAddress(address, family === 4 ? 'ipv4' : 'ipv6');
  }
  return approved;
}

function recordIsApproved(record, explicitAddresses) {
  const family = Number(record?.family) || net.isIP(record?.address);
  const address = String(record?.address || '').trim().toLowerCase();
  if (![4, 6].includes(family) || net.isIP(address) !== family) return false;
  const type = family === 4 ? 'ipv4' : 'ipv6';
  if (explicitAddresses) return explicitAddresses.check(address, type);
  if (family === 6 && !globalIpv6Addresses.check(address, type)) return false;
  return !(family === 4 ? nonPublicIpv4 : nonPublicIpv6).check(address, type);
}

// Only approved addresses are returned, in resolver order, except that the
// first address of the other family is tried second. A relay with an
// unreachable IPv6 (or IPv4) address then still delivers.
function connectionOrder(records) {
  const unique = new Map();
  for (const record of records) {
    const address = String(record.address).trim().toLowerCase();
    if (!unique.has(address)) unique.set(address, {address, family:Number(record.family) || net.isIP(address)});
  }
  const ordered = [...unique.values()];
  const other = ordered.findIndex(item => item.family !== ordered[0].family);
  if (other > 1) ordered.splice(1, 0, ...ordered.splice(other, 1));
  return ordered.slice(0, MAX_CONNECT_ADDRESSES);
}

export async function resolveSmtpDestination(settings, {
  allowlist = process.env.HYPERWATCH_SMTP_ALLOWLIST,
  lookup = lookupAddress
} = {}) {
  const host = canonicalHost(settings?.host);
  const port = Number(settings?.port);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw policyError('received an invalid destination port');

  // No allowlist keeps existing deployments sending through public relays on
  // standard mail ports. Internal relays and other ports need the allowlist.
  const configured = String(allowlist ?? '').trim() !== '';
  const relay = configured
    ? parsePolicy(allowlist).find(entry => entry.host === host && entry.port === port)
    : (DEFAULT_MAIL_PORTS.has(port) ? {host, port, addresses:[], tlsServername:host} : null);
  if (!relay) {
    throw policyError(configured
      ? 'does not approve this destination. Add it to HYPERWATCH_SMTP_ALLOWLIST.'
      : 'allows only ports 25, 465, 587 and 2525 until HYPERWATCH_SMTP_ALLOWLIST is set.');
  }

  const literalFamily = net.isIP(host);
  let records;
  try {
    records = literalFamily
      ? [{address:host, family:literalFamily}]
      : await lookup(host, {all:true, verbatim:true});
  } catch {
    throw policyError('could not resolve the approved relay');
  }
  if (!Array.isArray(records) || !records.length || records.length > MAX_ADDRESSES) {
    throw policyError('could not resolve the approved relay');
  }

  const explicit = approvedAddressList(relay.addresses);
  const approved = connectionOrder(records.filter(record => recordIsApproved(record, explicit)));
  if (!approved.length) {
    throw policyError(explicit
      ? 'does not approve any resolved relay address'
      : 'does not approve any resolved relay address. Internal relays must be listed with their addresses in HYPERWATCH_SMTP_ALLOWLIST.');
  }
  const [first, ...fallbacks] = approved;
  return {...first, tlsServername:relay.tlsServername, ...(fallbacks.length ? {fallbacks} : {})};
}
