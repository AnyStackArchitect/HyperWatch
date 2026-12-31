// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const digest = /^[a-f0-9]{64}$/;
const objectId = /^[a-f0-9]{40}$/;
const roles = ['rootfs','supervisor','licenses','inventory'];
const components = ['distribution','java','tomcat','guacamole','jsonAuth','guacd','python'];
const regularObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const exactKeys = (value, names, label) => {
  if (!regularObject(value) || Object.keys(value).length !== names.length || Object.keys(value).some(name=>!names.includes(name))) {
    throw new Error(`Invalid ${label} fields.`);
  }
};
const sha = value => crypto.createHash('sha256').update(value).digest('hex');

export function validateGatewayBundleManifest(value, {sourceCommit,sourceTree} = {}) {
  exactKeys(value,['formatVersion','packageVersion','schemaVersion','sourceCommit','sourceTree','architecture','components','files'],'gateway bundle');
  if (value.formatVersion !== 1 || value.packageVersion !== '1.3.7' || value.schemaVersion !== 9 || value.architecture !== 'linux-x64') {
    throw new Error('Unsupported managed gateway bundle contract.');
  }
  if (!objectId.test(sourceCommit || '') || !objectId.test(sourceTree || '') || value.sourceCommit !== sourceCommit || value.sourceTree !== sourceTree) {
    throw new Error('Gateway bundle does not match the expected full source commit and tree.');
  }
  exactKeys(value.components,components,'gateway component');
  for (const name of components) {
    const component = value.components[name];
    exactKeys(component,['version','sourceUrl','sourceSha256'],'gateway component identity');
    if (typeof component.version !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9.+:_-]{0,79}$/.test(component.version) || !digest.test(component.sourceSha256 || '')) {
      throw new Error('Gateway dependency must have an exact version and SHA-256.');
    }
    let url;
    try { url = new URL(component.sourceUrl); } catch { throw new Error('Invalid gateway dependency source URL.'); }
    if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.search) throw new Error('Dependency sources require credential-free HTTPS.');
  }
  if (['guacamole','jsonAuth','guacd'].some(name=>value.components[name].version !== '1.6.0') ||
      !/^9\.0\.\d+$/.test(value.components.tomcat.version) || !/^17\.\d+\.\d+(?:\.\d+){0,2}(?:[+_-][\w.-]+)?$/.test(value.components.java.version) ||
      !/^3\.\d+\.\d+$/.test(value.components.python.version)) {
    throw new Error('Gateway web, JSON auth, guacd, Java, Python and Tomcat versions are incompatible with this contract.');
  }
  if (!Array.isArray(value.files) || value.files.length !== roles.length) throw new Error('Gateway bundle requires rootfs, supervisor, licenses and dependency inventory.');
  const seenRoles = new Set(), seenPaths = new Set();
  for (const entry of value.files) {
    exactKeys(entry,['role','path','bytes','sha256'],'gateway file');
    if (!roles.includes(entry.role) || seenRoles.has(entry.role)) throw new Error('Missing, duplicate or unsupported gateway file role.');
    // Flat, portable names avoid archive/platform path aliases and directory
    // traversal. The installer imports only the independently verified rootfs.
    if (typeof entry.path !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,100}\.(?:tar|py|json|txt)$/.test(entry.path) ||
        /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])\./i.test(entry.path) || seenPaths.has(entry.path.toLowerCase()) ||
        entry.path.toLowerCase() === 'managed-gateway-bundle.json') throw new Error('Invalid or colliding gateway bundle filename.');
    const extension = {rootfs:'.tar',supervisor:'.py',licenses:'.txt',inventory:'.json'}[entry.role];
    if (!entry.path.endsWith(extension) || !Number.isSafeInteger(entry.bytes) || entry.bytes <= 0 || entry.bytes > 8 * 1024 ** 3 || !digest.test(entry.sha256 || '')) {
      throw new Error('Invalid gateway payload size, type or SHA-256.');
    }
    seenRoles.add(entry.role); seenPaths.add(entry.path.toLowerCase());
  }
  return structuredClone(value);
}

async function assertAncestors(directory) {
  let current = path.resolve(directory);
  while (true) {
    const stat = await fs.lstat(current);
    if (!stat.isDirectory() || stat.isSymbolicLink()) throw new Error('Gateway bundle directory cannot traverse a link.');
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
}

async function checkedRead(filename, {maxBytes,expectedBytes,expectedSha256,collect = false}) {
  const before = await fs.lstat(filename, {bigint:true});
  if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1n || before.size > BigInt(maxBytes)) throw new Error('Gateway payload must be a bounded, regular, single-link file.');
  const handle = await fs.open(filename, 'r');
  try {
    const opened = await handle.stat({bigint:true});
    const unchanged = stat => stat.dev === before.dev && stat.ino === before.ino && stat.size === before.size &&
      stat.mtimeNs === before.mtimeNs && stat.ctimeNs === before.ctimeNs && stat.nlink === 1n && stat.isFile();
    if (!unchanged(opened)) throw new Error('Gateway bundle changed while opening it.');
    const hash = crypto.createHash('sha256'), chunks = [];
    let count = 0;
    const buffer = Buffer.alloc(256 * 1024);
    while (true) {
      const {bytesRead} = await handle.read(buffer,0,buffer.length,null);
      if (!bytesRead) break;
      count += bytesRead;
      if (count > maxBytes) throw new Error('Gateway payload exceeded its size limit.');
      const chunk = buffer.subarray(0,bytesRead);
      hash.update(chunk);
      if (collect) chunks.push(Buffer.from(chunk));
    }
    if (!unchanged(await handle.stat({bigint:true})) || !unchanged(await fs.lstat(filename,{bigint:true}))) throw new Error('Gateway bundle changed while hashing it.');
    const actual = hash.digest('hex');
    if (count !== Number(before.size) || (expectedBytes !== undefined && count !== expectedBytes) || actual !== expectedSha256) throw new Error('Gateway payload length or SHA-256 mismatch.');
    return collect ? Buffer.concat(chunks) : actual;
  } finally { await handle.close(); }
}

// Read-only preflight. The expected digest must come from independently trusted
// package/release metadata, never from this bundle itself. This is byte proof,
// not native ownership, runtime compatibility or deployment qualification.
export async function verifyGatewayBundle({directory,expectedManifestSha256,sourceCommit,sourceTree,expectedSupervisorSha256} = {}) {
  if (!digest.test(expectedManifestSha256 || '') || !digest.test(expectedSupervisorSha256 || '')) throw new Error('Independently trusted manifest and packaged supervisor SHA-256 values are required.');
  if (typeof directory !== 'string' || !path.isAbsolute(directory)) throw new Error('An absolute gateway bundle directory is required.');
  await assertAncestors(directory);
  const manifestFile = path.join(directory,'MANAGED-GATEWAY-BUNDLE.json');
  const raw = await checkedRead(manifestFile,{maxBytes:65536,expectedSha256:expectedManifestSha256,collect:true});
  let manifest;
  try { manifest = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw)); } catch { throw new Error('Gateway manifest is not valid UTF-8 JSON.'); }
  if (!raw.equals(Buffer.from(JSON.stringify(manifest,null,2)+'\n'))) throw new Error('Gateway manifest must use canonical two-space JSON and a final LF without duplicate fields.');
  manifest = validateGatewayBundleManifest(manifest,{sourceCommit,sourceTree});
  if (manifest.files.find(entry=>entry.role === 'supervisor').sha256 !== expectedSupervisorSha256) throw new Error('Gateway supervisor does not match the packaged implementation.');
  const allowed = new Set(['MANAGED-GATEWAY-BUNDLE.json',...manifest.files.map(entry=>entry.path)]);
  const entries = await fs.readdir(directory);
  if (entries.length !== allowed.size || entries.some(entry=>!allowed.has(entry))) throw new Error('Gateway bundle contains missing or unexpected files.');
  for (const entry of manifest.files) {
    await checkedRead(path.join(directory,entry.path),{maxBytes:entry.bytes,expectedBytes:entry.bytes,expectedSha256:entry.sha256});
  }
  await assertAncestors(directory);
  // Re-read the pinned manifest after all payload checks, so replacement during
  // preflight cannot combine records from different bundles into one receipt.
  await checkedRead(manifestFile,{maxBytes:65536,expectedSha256:expectedManifestSha256});
  return {kind:'managed-gateway-bundle-byte-verification',sourceCommit,sourceTree,
    manifestSha256:sha(raw),supervisorSha256:expectedSupervisorSha256,filesVerified:manifest.files.length,
    nativeQualified:false,installed:false,guestSessionVerified:false};
}
