// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';

// The file descriptor preserves the existing Windows FileShare boundary used by
// offline lifecycle maintenance. A separate SQLite EXCLUSIVE transaction provides
// real process-to-process ownership because ordinary Node read handles may coexist.
const leases = new Map();

// Observe ownership without acquiring it: delayed work from a relinquished
// runtime must never take the directory back from its replacement.
export function ownsRuntimeLease(dataDir) {
  return leases.has(path.join(path.resolve(dataDir), '.runtime-lease'));
}

function processLockPath(dataDir) {
  return path.join(dataDir, '.runtime-process-lock.db');
}

function releaseLease(file, expectedLease = null) {
  const lease = leases.get(file);
  if (!lease || (expectedLease && lease !== expectedLease)) return false;
  leases.delete(file);
  try { lease.processLock?.exec('ROLLBACK;'); } catch {}
  try { lease.processLock?.close(); } catch {}
  try { if (lease.descriptor != null) fs.closeSync(lease.descriptor); } catch {}
  return true;
}

function acquireProcessLock(dataDir) {
  const database = new DatabaseSync(processLockPath(dataDir));
  try {
    database.exec('PRAGMA busy_timeout=0;');
    // Hold an OS-backed SQLite exclusive lock for the runtime lifetime. The lock
    // is released automatically after a crash and explicitly when the owning
    // application database is closed during controlled shutdown/test teardown.
    database.exec('BEGIN EXCLUSIVE;');
    return database;
  } catch (error) {
    try { database.close(); } catch {}
    if (Number(error?.errcode) === 5 || /database is locked/i.test(String(error?.message || ''))) {
      throw new Error('Another HyperWatch runtime already owns this data directory.', {cause:error});
    }
    throw error;
  }
}

export function acquireRuntimeLease(dataDir) {
  const root = path.resolve(dataDir);
  const file = path.join(root, '.runtime-lease');
  const existing = leases.get(file);
  if (existing) return {release: existing.release};

  fs.mkdirSync(root, {recursive: true});
  let descriptor = null;
  let processLock = null;
  try {
    try { fs.closeSync(fs.openSync(file, 'wx', 0o600)); }
    catch (error) { if (error.code !== 'EEXIST') throw error; }

    if (!fs.lstatSync(file).isFile()) {
      throw new Error('Runtime lease must be a regular file.');
    }

    // Keep the offline-maintenance sharing boundary and the runtime singleton
    // boundary as separate resources so each failure mode is deterministic.
    descriptor = fs.openSync(file, 'r');
    processLock = acquireProcessLock(root);
    // Bind release to this exact acquisition. A stale handle must never be able
    // to release a later lease acquired for the same data directory.
    const lease = {descriptor, processLock, release:null};
    lease.release = () => releaseLease(file, lease);
    leases.set(file, lease);
    return {release:lease.release};
  } catch (error) {
    try { processLock?.close(); } catch {}
    try { if (descriptor != null) fs.closeSync(descriptor); } catch {}
    if (/Another HyperWatch runtime already owns/.test(String(error?.message || ''))) throw error;
    throw new Error(
      'HyperWatch could not acquire its runtime data lease. Check offline maintenance and directory permissions.',
      {cause: error}
    );
  }
}

process.once('exit', () => {
  for (const [file, lease] of [...leases.entries()]) releaseLease(file, lease);
});
