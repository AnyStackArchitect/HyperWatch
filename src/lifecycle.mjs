// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {
  COLLECTOR_VAULT_KEY_BYTES,
  COLLECTOR_VAULT_RECORD_MAX_BYTES,
  createCollectorVault,
  collectorVaultDefaultRoot
} from './collector-vault.mjs';
import {removeUnusableSnapshots} from './snapshot-validation.mjs';

export const CURRENT_SCHEMA_VERSION = 9;
export const SUPPORTED_UPGRADE_SCHEMA_VERSION = 7;
export const STEP2_SCHEMA_VERSION = 8;
export const LEGACY_UPGRADE_SCHEMA_VERSION = 6;
export const MIN_RESTORE_SCHEMA_VERSION = 6;
export const BACKUP_RESOURCE_LIMITS=Object.freeze({
  manifestBytes:1024*1024,
  configBytes:1024*1024,
  secretKeyBytes:64*1024,
  authorizationBytes:1024*1024,
  vaultKeyBytes:COLLECTOR_VAULT_KEY_BYTES,
  vaultRecordBytes:COLLECTOR_VAULT_RECORD_MAX_BYTES,
  otherFileBytes:1024*1024,
  databaseBytes:1024*1024*1024*1024,
  fileCount:10000,
  aggregateBytes:(1024+16)*1024*1024*1024
});
const SUPPORTED_UPGRADE_SCHEMA_VERSIONS = new Set([LEGACY_UPGRADE_SCHEMA_VERSION,SUPPORTED_UPGRADE_SCHEMA_VERSION,STEP2_SCHEMA_VERSION]);
const SCHEMA_APP_VERSION_COMPATIBILITY = new Map([
  [6,new Set(['0.6.0'])],
  [7,new Set(['0.7.0','0.8.0','0.9.0','1.0.0','1.0.1','1.1.0'])],
  [8,new Set(['1.2.0','1.2.1'])],
  [9,new Set(['1.3.0','1.3.5','1.3.6','1.3.7','1.3.8','1.3.9'])]
]);

// Releases whose backups can bring back a local gateway. A new release adds its
// own version and keeps the earlier ones, or their backups cannot be restored.
const GATEWAY_RECOVERY_APP_VERSIONS = new Set(['1.3.7','1.3.8','1.3.9']);

const defaultDataDir = () => process.env.HYPERWATCH_DATA_DIR || path.resolve('data');
const dbPathFor = dataDir => path.join(dataDir, 'hyperwatch.db');
const lifecycleStatePathFor = dataDir => path.join(dataDir, 'lifecycle-state.json');
const backupRootFor = dataDir => path.join(dataDir, 'backups');

const BASE_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS clusters(
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  endpoint TEXT NOT NULL UNIQUE,
  poll_interval_seconds INTEGER NOT NULL DEFAULT 60,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  last_poll_at TEXT,
  last_error TEXT,
  last_attempt_at TEXT,
  last_success_at TEXT,
  collection_profile_id TEXT NOT NULL DEFAULT 'primary',
  target_type TEXT NOT NULL DEFAULT 'cluster' CHECK(target_type IN ('cluster','standalone')),
  stable_identity TEXT,
  authentication_mode TEXT NOT NULL DEFAULT 'integrated' CHECK(authentication_mode IN ('integrated','stored')),
  credential_username TEXT,
  credential_secret_ref TEXT,
  last_diagnostics_at TEXT,
  last_diagnostics_json TEXT,
  consecutive_failures INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_clusters_endpoint_ci ON clusters(lower(endpoint));
CREATE UNIQUE INDEX IF NOT EXISTS ux_clusters_stable_identity_ci
  ON clusters(lower(stable_identity))
  WHERE stable_identity IS NOT NULL AND stable_identity<>'';
CREATE UNIQUE INDEX IF NOT EXISTS ux_clusters_credential_secret_ref
  ON clusters(credential_secret_ref)
  WHERE credential_secret_ref IS NOT NULL AND credential_secret_ref<>'';
CREATE TABLE IF NOT EXISTS snapshots(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  cluster_id TEXT NOT NULL,
  collected_at TEXT NOT NULL,
  payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_snapshots_cluster_time ON snapshots(cluster_id,collected_at DESC);
CREATE TABLE IF NOT EXISTS alerts(
  id TEXT PRIMARY KEY,
  cluster_id TEXT NOT NULL,
  cluster_name TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  resource_kind TEXT NOT NULL DEFAULT 'cluster',
  resource TEXT NOT NULL,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  first_seen_at TEXT NOT NULL,
  last_seen_at TEXT NOT NULL,
  active INTEGER NOT NULL,
  fingerprint TEXT NOT NULL UNIQUE,
  resolved_at TEXT,
  acknowledged_at TEXT,
  acknowledged_by TEXT
);
CREATE TABLE IF NOT EXISTS alert_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_key TEXT NOT NULL UNIQUE,
  fingerprint TEXT NOT NULL,
  cluster_id TEXT NOT NULL,
  cluster_name TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  resource_kind TEXT NOT NULL,
  resource TEXT NOT NULL,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  actor TEXT,
  note TEXT,
  metadata_json TEXT
);
CREATE INDEX IF NOT EXISTS ix_alert_events_time ON alert_events(occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS ix_alert_events_fingerprint ON alert_events(fingerprint,occurred_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS operational_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_key TEXT NOT NULL UNIQUE,
  cluster_id TEXT NOT NULL,
  cluster_name TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  kind TEXT NOT NULL,
  resource_kind TEXT NOT NULL,
  resource TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL,
  evidence_json TEXT
);
CREATE INDEX IF NOT EXISTS ix_operational_events_time ON operational_events(occurred_at DESC,id DESC);
CREATE INDEX IF NOT EXISTS ix_operational_events_cluster_time ON operational_events(cluster_id,occurred_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value_json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notification_state(
  fingerprint TEXT PRIMARY KEY,
  last_message TEXT NOT NULL,
  last_sent_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notification_outbox(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_key TEXT NOT NULL UNIQUE,
  cluster_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  transition_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  created_at TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt_at TEXT NOT NULL,
  last_attempt_at TEXT,
  last_error TEXT
);
CREATE INDEX IF NOT EXISTS ix_notification_outbox_due ON notification_outbox(next_attempt_at,id);
CREATE INDEX IF NOT EXISTS ix_notification_outbox_fingerprint_id ON notification_outbox(fingerprint,id);
CREATE TABLE IF NOT EXISTS maintenance_windows(
  id TEXT PRIMARY KEY,
  scope_type TEXT NOT NULL,
  cluster_id TEXT,
  cluster_name TEXT NOT NULL DEFAULT '',
  resources_json TEXT NOT NULL,
  starts_at TEXT NOT NULL,
  ends_at TEXT,
  reason TEXT NOT NULL,
  description TEXT NOT NULL,
  created_at TEXT NOT NULL,
  created_by TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  ended_at TEXT,
  ended_by TEXT
);
CREATE INDEX IF NOT EXISTS ix_maintenance_windows_time ON maintenance_windows(starts_at,ends_at,ended_at);
CREATE INDEX IF NOT EXISTS ix_maintenance_windows_cluster ON maintenance_windows(cluster_id,starts_at);
CREATE TABLE IF NOT EXISTS suppressed_notifications(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_key TEXT NOT NULL UNIQUE,
  cluster_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  transition_type TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  suppressed_at TEXT NOT NULL,
  maintenance_window_ids_json TEXT NOT NULL,
  maintenance_windows_json TEXT NOT NULL DEFAULT '[]',
  released_at TEXT,
  release_action TEXT
);
CREATE INDEX IF NOT EXISTS ix_suppressed_notifications_time ON suppressed_notifications(suppressed_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS audit_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  occurred_at TEXT NOT NULL,
  event_type TEXT NOT NULL,
  actor TEXT,
  role TEXT,
  auth_type TEXT,
  action TEXT,
  method TEXT,
  path TEXT,
  outcome TEXT NOT NULL,
  status_code INTEGER,
  remote_address TEXT,
  details_json TEXT
);
CREATE INDEX IF NOT EXISTS ix_audit_events_time ON audit_events(occurred_at DESC,id DESC);
CREATE TABLE IF NOT EXISTS remote_access_sessions(
  id TEXT PRIMARY KEY,
  actor TEXT NOT NULL,
  role TEXT NOT NULL,
  cluster_id TEXT NOT NULL,
  cluster_name TEXT NOT NULL,
  vm_id TEXT NOT NULL,
  vm_name TEXT NOT NULL,
  target TEXT NOT NULL,
  provider TEXT NOT NULL,
  state TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  failure TEXT
);
CREATE INDEX IF NOT EXISTS ix_remote_access_sessions_time ON remote_access_sessions(started_at DESC,id DESC);
`;

const migrationTableSql = `
CREATE TABLE IF NOT EXISTS schema_migrations(
  version INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL,
  app_version TEXT NOT NULL,
  description TEXT NOT NULL
);
`;

const quoteSqlString = value => String(value).replace(/'/g, "''");
const safeNow = () => new Date().toISOString();
const safeStamp = () => safeNow().replace(/[:.]/g, '-');
const ensureDir = value => fs.mkdirSync(value, {recursive:true});
function fileHash(file,{maxBytes=Number.MAX_SAFE_INTEGER,label='file'}={}) {
  const digest=crypto.createHash('sha256');
  const chunk=Buffer.allocUnsafe(256 * 1024);
  const fd=fs.openSync(file,'r');
  try {
    const stat=fs.fstatSync(fd);
    if (!Number.isSafeInteger(stat.size) || stat.size < 0 || stat.size > maxBytes) {
      throw new Error(`Backup ${label} payload exceeds the ${maxBytes}-byte limit.`);
    }
    let total=0;
    let count;
    while ((count=fs.readSync(fd,chunk,0,chunk.length,null)) > 0) {
      total+=count;
      if (total > maxBytes) throw new Error(`Backup ${label} payload exceeds the ${maxBytes}-byte limit.`);
      digest.update(chunk.subarray(0,count));
    }
    return digest.digest('hex');
  } finally {
    fs.closeSync(fd);
  }
}

const sameResolvedPath = (left,right) => {
  const a=path.resolve(left);
  const b=path.resolve(right);
  return process.platform === 'win32' ? a.toLowerCase() === b.toLowerCase() : a === b;
};

function lstatIfPresent(value) {
  try {
    return fs.lstatSync(value);
  } catch (error) {
    if (error?.code === 'ENOENT') return null;
    throw error;
  }
}

function assertNoRedirectedExistingPath(value,label) {
  const full=path.resolve(value);
  const root=path.parse(full).root;
  const relative=path.relative(root,full);
  let current=root;
  for (const segment of relative.split(path.sep).filter(Boolean)) {
    current=path.join(current,segment);
    const stat=lstatIfPresent(current);
    if (!stat) break;
    if (stat.isSymbolicLink()) {
      throw new Error(`${label} cannot traverse a symbolic link or junction: ${current}`);
    }
    if (process.platform !== 'win32') {
      const real=fs.realpathSync.native ? fs.realpathSync.native(current) : fs.realpathSync(current);
      if (!sameResolvedPath(current,real)) {
        throw new Error(`${label} cannot traverse a redirected filesystem path: ${current}`);
      }
    }
  }
  return full;
}

function ensureSafeManagedDir(value,label) {
  const full=assertNoRedirectedExistingPath(value,label);
  ensureDir(full);
  assertNoRedirectedExistingPath(full,label);
  return full;
}

function assertManagedRegularFileIfPresent(value,label) {
  const full=assertNoRedirectedExistingPath(value,label);
  const stat=lstatIfPresent(full);
  if (!stat) return full;
  if (!stat.isFile() || stat.isSymbolicLink() || Number(stat.nlink || 0) > 1) {
    throw new Error(`${label} must be a single-link regular non-redirected file.`);
  }
  if (process.platform !== 'win32') {
    const real=fs.realpathSync.native ? fs.realpathSync.native(full) : fs.realpathSync(full);
    if (!sameResolvedPath(full,real)) {
      throw new Error(`${label} cannot be a redirected filesystem file.`);
    }
  }
  return full;
}

function removeManagedFileIfPresent(value,label) {
  const full=assertManagedRegularFileIfPresent(value,label);
  if (!fs.existsSync(full)) return false;
  fs.rmSync(full,{force:true});
  if (fs.existsSync(full)) {
    throw new Error(`${label} could not be removed.`);
  }
  return true;
}

function assertManagedDatabaseArtifacts(databasePath,label='HyperWatch database') {
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    assertManagedRegularFileIfPresent(databasePath+suffix,`${label}${suffix}`);
  }
  return databasePath;
}

function quickCheck(db) {
  const rows = db.prepare('PRAGMA quick_check').all();
  const values = rows.map(row => String(Object.values(row)[0] ?? ''));
  if (!values.length || values.some(value => value.toLowerCase() !== 'ok')) {
    throw new Error('HyperWatch SQLite integrity check failed: ' + values.join('; '));
  }
  return {ok:true,result:'ok'};
}

function userVersion(db) {
  const row = db.prepare('PRAGMA user_version').get();
  return Number(row?.user_version ?? Object.values(row || {})[0] ?? 0);
}

function tableNames(db) {
  return new Set(db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(row => String(row.name)));
}

function columns(db, table) {
  return new Set(db.prepare(`PRAGMA table_info(${table})`).all().map(row => String(row.name)));
}

function isEmptyDatabase(db) {
  return tableNames(db).size === 0;
}

function looksLikeLegacy06(db) {
  const tables = tableNames(db);
  for (const table of ['clusters','snapshots','alerts','alert_events','operational_events','settings','notification_state','notification_outbox','maintenance_windows','suppressed_notifications','audit_events','remote_access_sessions']) {
    if (!tables.has(table)) return false;
  }
  const alertColumns = columns(db,'alerts');
  const clusterColumns = columns(db,'clusters');
  const maintenanceColumns = columns(db,'maintenance_windows');
  const suppressedColumns = columns(db,'suppressed_notifications');
  return ['resource_kind','resolved_at','acknowledged_at','acknowledged_by'].every(value => alertColumns.has(value)) &&
    ['last_attempt_at','last_success_at','collection_profile_id','last_diagnostics_at','last_diagnostics_json','consecutive_failures'].every(value => clusterColumns.has(value)) &&
    !clusterColumns.has('target_type') && !clusterColumns.has('stable_identity') &&
    !clusterColumns.has('authentication_mode') && !clusterColumns.has('credential_username') && !clusterColumns.has('credential_secret_ref') &&
    ['cluster_name','ended_at','ended_by'].every(value => maintenanceColumns.has(value)) &&
    ['maintenance_windows_json','released_at','release_action'].every(value => suppressedColumns.has(value));
}

function looksLikeSchema7(db) {
  const tables = tableNames(db);
  for (const table of ['clusters','snapshots','alerts','alert_events','operational_events','settings','notification_state','notification_outbox','maintenance_windows','suppressed_notifications','audit_events','remote_access_sessions','schema_migrations']) {
    if (!tables.has(table)) return false;
  }
  const clusterColumns=columns(db,'clusters');
  return ['last_attempt_at','last_success_at','collection_profile_id','last_diagnostics_at','last_diagnostics_json','consecutive_failures'].every(value => clusterColumns.has(value)) &&
    !clusterColumns.has('target_type') && !clusterColumns.has('stable_identity') &&
    !clusterColumns.has('authentication_mode') && !clusterColumns.has('credential_username') && !clusterColumns.has('credential_secret_ref');
}

function looksLikeSchema8(db) {
  const tables = tableNames(db);
  for (const table of ['clusters','snapshots','alerts','alert_events','operational_events','settings','notification_state','notification_outbox','maintenance_windows','suppressed_notifications','audit_events','remote_access_sessions','schema_migrations']) {
    if (!tables.has(table)) return false;
  }
  const clusterColumns=columns(db,'clusters');
  return ['last_attempt_at','last_success_at','collection_profile_id','last_diagnostics_at','last_diagnostics_json','consecutive_failures','target_type','stable_identity'].every(value => clusterColumns.has(value)) &&
    !clusterColumns.has('authentication_mode') && !clusterColumns.has('credential_username') && !clusterColumns.has('credential_secret_ref');
}

function addEnvironmentTargetColumns(db) {
  const clusterColumns=columns(db,'clusters');
  if (!clusterColumns.has('target_type')) {
    db.exec("ALTER TABLE clusters ADD COLUMN target_type TEXT NOT NULL DEFAULT 'cluster' CHECK(target_type IN ('cluster','standalone'));");
  }
  if (!clusterColumns.has('stable_identity')) {
    db.exec('ALTER TABLE clusters ADD COLUMN stable_identity TEXT;');
  }
  db.exec("UPDATE clusters SET target_type='cluster' WHERE target_type IS NULL OR target_type='';");
  db.exec("CREATE UNIQUE INDEX IF NOT EXISTS ux_clusters_stable_identity_ci ON clusters(lower(stable_identity)) WHERE stable_identity IS NOT NULL AND stable_identity<>'';");
}

function addTargetAuthenticationColumns(db) {
  const clusterColumns=columns(db,'clusters');
  if (!clusterColumns.has('authentication_mode')) {
    db.exec("ALTER TABLE clusters ADD COLUMN authentication_mode TEXT NOT NULL DEFAULT 'integrated' CHECK(authentication_mode IN ('integrated','stored'));");
  }
  if (!clusterColumns.has('credential_username')) {
    db.exec('ALTER TABLE clusters ADD COLUMN credential_username TEXT;');
  }
  if (!clusterColumns.has('credential_secret_ref')) {
    db.exec('ALTER TABLE clusters ADD COLUMN credential_secret_ref TEXT;');
  }
  db.exec("UPDATE clusters SET authentication_mode='integrated', credential_username=NULL, credential_secret_ref=NULL WHERE authentication_mode IS NULL OR authentication_mode='';");
  db.exec("CREATE UNIQUE INDEX IF NOT EXISTS ux_clusters_credential_secret_ref ON clusters(credential_secret_ref) WHERE credential_secret_ref IS NOT NULL AND credential_secret_ref<>'';");
}

export function readSchemaStatus(db) {
  const rawVersion = userVersion(db);
  let version = rawVersion;
  let source = 'pragma';
  if (rawVersion === 0 && !isEmptyDatabase(db) && looksLikeLegacy06(db)) {
    version = LEGACY_UPGRADE_SCHEMA_VERSION;
    source = 'legacy-0.6-detection';
  }
  let appVersion=null;
  if (version > 0 && tableNames(db).has('schema_migrations')) {
    try {
      const row=db.prepare('SELECT app_version FROM schema_migrations WHERE version=? ORDER BY rowid DESC LIMIT 1').get(version);
      appVersion=row?.app_version ? String(row.app_version) : null;
    } catch {}
  }
  return {
    current:version,
    rawVersion,
    appVersion,
    target:CURRENT_SCHEMA_VERSION,
    source,
    migrationRequired:version !== CURRENT_SCHEMA_VERSION,
    supported:version === CURRENT_SCHEMA_VERSION || SUPPORTED_UPGRADE_SCHEMA_VERSIONS.has(version) || (version === 0 && isEmptyDatabase(db)),
    newerThanSupported:version > CURRENT_SCHEMA_VERSION
  };
}

export function initializeNewDatabase(db, {appVersion='1.3.9'} = {}) {
  if (!isEmptyDatabase(db)) throw new Error('Refusing clean schema initialization on a non-empty database.');
  db.exec('BEGIN IMMEDIATE;');
  try {
    db.exec(BASE_SCHEMA_SQL);
    db.exec(migrationTableSql);
    db.prepare('INSERT INTO schema_migrations(version,applied_at,app_version,description) VALUES(?,?,?,?)')
      .run(CURRENT_SCHEMA_VERSION,safeNow(),appVersion,'HyperWatch 1.3 target authentication clean-install schema');
    db.exec(`PRAGMA user_version=${CURRENT_SCHEMA_VERSION};`);
    db.exec('COMMIT;');
  } catch (error) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw error;
  }
  quickCheck(db);
  return readSchemaStatus(db);
}

export function assertRuntimeSchema(db) {
  const status = readSchemaStatus(db);
  if (status.newerThanSupported) {
    throw new Error(`HyperWatch database schema ${status.current} is newer than this application supports (${CURRENT_SCHEMA_VERSION}). Downgrade is blocked.`);
  }
  if (status.current !== CURRENT_SCHEMA_VERSION) {
    throw new Error(`HyperWatch database schema ${status.current || 'unversioned'} requires lifecycle preparation before runtime startup.`);
  }
  quickCheck(db);
  return status;
}

function readLifecycleState(dataDir = defaultDataDir()) {
  const safeDataDir=assertNoRedirectedExistingPath(dataDir,'HyperWatch lifecycle data directory');
  const file = assertManagedRegularFileIfPresent(lifecycleStatePathFor(safeDataDir),'HyperWatch lifecycle state file');
  if (!fs.existsSync(file)) return {};
  try {
    const parsed=JSON.parse(fs.readFileSync(file,'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {stateReadError:'Lifecycle state file is invalid.'};
  }
}

const lifecycleRenameRetryMs=[10,20,40,80,100,150];
// A restored database is larger, so a scanner holds it longer.
const restoreRenameRetryMs=[...lifecycleRenameRetryMs,300,500,800];

function renameWithRetry(temp,file,label,retryMs) {
  // Windows file scanners can briefly lock a file that was just written. Keep
  // the replace atomic, bounded and fail-closed; never fall back to copying.
  for(let attempt=0;;attempt++) {
    // Re-prove both paths before every retry, including after a sharing error.
    assertManagedRegularFileIfPresent(temp,`${label} temporary file`);
    assertManagedRegularFileIfPresent(file,label);
    try {
      fs.renameSync(temp,file);
      return;
    } catch(error) {
      if(!['EPERM','EACCES','EBUSY'].includes(error?.code) || attempt>=retryMs.length) throw error;
      // No async conversion of the installer/lifecycle API; worst case 2 seconds.
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,retryMs[attempt]);
    }
  }
}

function writeLifecycleState(dataDir, patch) {
  const safeDataDir=ensureSafeManagedDir(dataDir,'HyperWatch lifecycle data directory');
  const file=assertManagedRegularFileIfPresent(lifecycleStatePathFor(safeDataDir),'HyperWatch lifecycle state file');
  const current=readLifecycleState(safeDataDir);
  const next={...current,...patch,updatedAt:safeNow()};
  const temp=`${file}.${crypto.randomUUID()}.tmp`;
  try {
    fs.writeFileSync(temp,JSON.stringify(next,null,2),{encoding:'utf8',mode:0o600,flag:'wx'});
    renameWithRetry(temp,file,'HyperWatch lifecycle state file',lifecycleRenameRetryMs);
  } finally {
    try { fs.rmSync(temp,{force:true}); } catch {}
  }
  return next;
}

// Why a failed restore left the services disabled. A later restore that is
// refused or rolled back changes lastRestore, but not this. It stays until a
// restore succeeds or Setup has HyperWatch running again.
function restoreHold(restoreId,cause,error) {
  return {restoreId,at:safeNow(),cause,error:String(error).slice(0,1000)};
}

function configPathDefault() {
  return process.env.HYPERWATCH_CONFIG_PATH || path.resolve('config','hyperwatch.env.ps1');
}

function encryptedSecretsPresent(db) {
  try {
    const row=db.prepare("SELECT value_json FROM settings WHERE key='smtp'").get();
    if (!row?.value_json) return false;
    const parsed=JSON.parse(row.value_json);
    return Boolean(parsed?.passwordEnc);
  } catch {
    return true;
  }
}

function assertRegularPayloadFile(file,label) {
  const full=assertNoRedirectedExistingPath(file,`Backup ${label} payload`);
  if (!fs.existsSync(full)) throw new Error(`Backup ${label} payload is missing.`);
  const stat=fs.lstatSync(full);
  if (!stat.isFile() || stat.isSymbolicLink() || Number(stat.nlink || 0) > 1) {
    throw new Error(`Backup ${label} payload must be a single-link regular non-redirected file.`);
  }
  return full;
}

function backupFileLimit(relativePath) {
  const relative=String(relativePath).split(path.sep).join('/').toLowerCase();
  if (relative==='manifest.json') return {label:'manifest',maxBytes:BACKUP_RESOURCE_LIMITS.manifestBytes};
  if (relative==='hyperwatch.db') return {label:'database',maxBytes:BACKUP_RESOURCE_LIMITS.databaseBytes};
  if (relative==='hyperwatch.env.ps1') return {label:'config',maxBytes:BACKUP_RESOURCE_LIMITS.configBytes};
  if (relative==='.secret-key') return {label:'secretKey',maxBytes:BACKUP_RESOURCE_LIMITS.secretKeyBytes};
  if (relative==='authorization-recovery.json') return {label:'authorization recovery metadata',maxBytes:BACKUP_RESOURCE_LIMITS.authorizationBytes};
  if (relative==='collector-vault/vault.key') return {label:'Collector vault key',maxBytes:BACKUP_RESOURCE_LIMITS.vaultKeyBytes};
  if (relative.startsWith('collector-vault/secrets/')) return {label:'Collector vault secret',maxBytes:BACKUP_RESOURCE_LIMITS.vaultRecordBytes};
  return {label:'undeclared file',maxBytes:BACKUP_RESOURCE_LIMITS.otherFileBytes};
}

function assertBoundedBackupTree(backupDir) {
  const root=assertNoRedirectedExistingPath(backupDir,'Backup directory');
  if (!fs.existsSync(root)) throw new Error('Backup directory is missing.');
  const rootStat=fs.lstatSync(root);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) throw new Error('Backup root must be a regular non-redirected directory.');
  const allowedDirectories=new Set(['collector-vault','collector-vault/secrets']);
  const pending=[{directory:root,relative:''}];
  let fileCount=0,aggregateBytes=0;
  while (pending.length) {
    const {directory,relative}=pending.pop();
    const handle=fs.opendirSync(directory);
    try {
      let entry;
      while ((entry=handle.readSync())!==null) {
        const childRelative=relative ? path.join(relative,entry.name) : entry.name;
        const child=path.join(directory,entry.name);
        const stat=fs.lstatSync(child);
        if (stat.isSymbolicLink()) throw new Error(`Backup entry must not be a symbolic link: ${childRelative}`);
        if (stat.isDirectory()) {
          const normalized=childRelative.split(path.sep).join('/').toLowerCase();
          if (!allowedDirectories.has(normalized)) throw new Error(`Backup contains an unsupported directory: ${childRelative}`);
          pending.push({directory:child,relative:childRelative});
          continue;
        }
        if (!stat.isFile() || Number(stat.nlink||0)!==1) throw new Error(`Backup entry must be a single-link regular file: ${childRelative}`);
        fileCount++;
        if (fileCount>BACKUP_RESOURCE_LIMITS.fileCount) throw new Error(`Backup exceeds the ${BACKUP_RESOURCE_LIMITS.fileCount}-file limit.`);
        const {label,maxBytes}=backupFileLimit(childRelative);
        if (!Number.isSafeInteger(stat.size) || stat.size<0 || stat.size>maxBytes) {
          throw new Error(`Backup ${label} payload exceeds the ${maxBytes}-byte limit.`);
        }
        aggregateBytes+=stat.size;
        if (!Number.isSafeInteger(aggregateBytes) || aggregateBytes>BACKUP_RESOURCE_LIMITS.aggregateBytes) {
          throw new Error(`Backup exceeds the ${BACKUP_RESOURCE_LIMITS.aggregateBytes}-byte aggregate limit.`);
        }
      }
    } finally { handle.closeSync(); }
  }
  return {root,fileCount,aggregateBytes};
}

function readBoundedBackupFile(file,label,maxBytes,encoding=null) {
  const safe=assertRegularPayloadFile(file,label);
  const fd=fs.openSync(safe,'r');
  try {
    const stat=fs.fstatSync(fd);
    if (!stat.isFile() || Number(stat.nlink||0)!==1 || !Number.isSafeInteger(stat.size) || stat.size<0 || stat.size>maxBytes) {
      throw new Error(`Backup ${label} payload exceeds the ${maxBytes}-byte limit.`);
    }
    const buffer=Buffer.allocUnsafe(maxBytes+1);
    let total=0,count=0;
    while (total<buffer.length && (count=fs.readSync(fd,buffer,total,buffer.length-total,null))>0) total+=count;
    if (total>maxBytes || fs.readSync(fd,Buffer.allocUnsafe(1),0,1,null)>0) {
      throw new Error(`Backup ${label} payload exceeds the ${maxBytes}-byte limit.`);
    }
    const value=buffer.subarray(0,total);
    return encoding ? value.toString(encoding) : Buffer.from(value);
  } finally { fs.closeSync(fd); }
}

function assertSafeMutableTarget(file,label) {
  const full=assertNoRedirectedExistingPath(file,label);
  if (!fs.existsSync(full)) return full;
  const stat=fs.lstatSync(full);
  if (!stat.isFile() || stat.isSymbolicLink() || Number(stat.nlink || 0) > 1) {
    throw new Error(`${label} must be a single-link regular file before lifecycle mutation.`);
  }
  // Windows can legitimately canonicalize the same local path through an 8.3 or
  // equivalent filesystem alias. Redirects are already rejected segment-by-segment
  // above via lstat(); reserve realpath identity comparison for platforms where it is
  // stable and does not false-reject normal Windows targets.
  if (process.platform !== 'win32') {
    const real=fs.realpathSync.native ? fs.realpathSync.native(full) : fs.realpathSync(full);
    if (!sameResolvedPath(full,real)) {
      throw new Error(`${label} cannot be a redirected lifecycle mutation target.`);
    }
  }
  return full;
}

function copyOptional(source,destination) {
  if (!source) return false;
  const safeSource=assertNoRedirectedExistingPath(source,'Backup source payload');
  if (!fs.existsSync(safeSource)) return false;
  const stat=fs.lstatSync(safeSource);
  if (!stat.isFile() || stat.isSymbolicLink() || Number(stat.nlink || 0) > 1) throw new Error('Backup source payload must be a single-link regular non-redirected file.');
  fs.copyFileSync(safeSource,destination);
  try { fs.chmodSync(destination,0o600); } catch {}
  return true;
}

function configLiteralValue(configFile,name) {
  if (!configFile || !fs.existsSync(configFile)) return null;
  try {
    const escaped=String(name).replace(/[.*+?^\${}()|[\]\\]/g,'\\$&');
    const assignment=new RegExp('^\\s*\\$env:'+escaped+'\\s*=','i');
    const valuePattern=new RegExp("^\\s*\\$env:"+escaped+"\\s*=\\s*'((?:''|[^'])*)'\\s*(?:#.*)?$",'i');
    const assignmentLines=readBoundedBackupFile(configFile,'config',BACKUP_RESOURCE_LIMITS.configBytes,'utf8')
      .split(/\r?\n/)
      .filter(line=>assignment.test(line));
    const effectiveLine=assignmentLines.at(-1) || '';
    const match=effectiveLine.match(valuePattern);
    return match ? match[1].replace(/''/g,"'") : null;
  } catch {
    return null;
  }
}

function configLiteralSecretKey(configFile) {
  return configLiteralValue(configFile,'HYPERWATCH_SECRET_KEY');
}
function assertSafeBackupConfig(configFile) {
  const text=readBoundedBackupFile(configFile,'config',BACKUP_RESOURCE_LIMITS.configBytes,'utf8').replace(/^\uFEFF/,'');
  const seen=new Set();
  const lines=text.split(/\r?\n/);
  for (let index=0; index<lines.length; index++) {
    const raw=lines[index];
    const trimmed=raw.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match=raw.match(/^\s*\$env:([A-Za-z_][A-Za-z0-9_]*)\s*=\s*'((?:''|[^'])*)'\s*(?:#.*)?$/);
    if (!match) {
      throw new Error(`Backup config line ${index+1} is not a safe literal environment assignment.`);
    }
    const name=match[1].toUpperCase();
    if (!(name === 'PORT' || name === 'NODE_ENV' || /^HYPERWATCH_[A-Z0-9_]+$/.test(name))) {
      throw new Error(`Backup config line ${index+1} uses unsupported environment variable ${match[1]}.`);
    }
    if (seen.has(name)) {
      throw new Error(`Backup config contains duplicate active assignment for ${name}.`);
    }
    seen.add(name);
  }
  return true;
}

const managedGatewayRecoveryMaterial='fresh managed gateway provisioning from a verified installed Windows package and source-matched Linux bundle; regenerated owner, distribution and runtime keys';
const storedWinRmRecoveryMaterial='WinRM HTTPS certificate and hostname trust for restored stored-credential endpoints';
function gatewayRecoveryIntent(configFile) {
  if(!configFile || !fs.existsSync(configFile))return null;
  assertSafeBackupConfig(configFile);
  const mode=configLiteralValue(configFile,'HYPERWATCH_GATEWAY_MODE')??'CoreOnly';
  const digest=configLiteralValue(configFile,'HYPERWATCH_GATEWAY_BUNDLE_SHA256');
  const startup=configLiteralValue(configFile,'HYPERWATCH_GATEWAY_STARTUP');
  if(mode==='CoreOnly' && digest===null && startup===null)return null;
  if(mode!=='LocalManagedWsl' || !/^[0-9a-f]{64}$/.test(digest??'') || !['install','open'].includes(startup)) {
    throw new Error('Backup gateway selection is incomplete or maintenance is in progress.');
  }
  const origin=configLiteralValue(configFile,'HYPERWATCH_PUBLIC_ORIGIN');
  let url;try{url=new URL(origin);}catch{throw new Error('Backup managed gateway origin is invalid.');}
  if(url.protocol!=='https:' || origin!=='https://'+url.hostname || url.hostname==='localhost' ||
     !/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(url.hostname) || url.hostname.includes('..'))throw new Error('Backup managed gateway origin is invalid.');
  return {formatVersion:1,mode:'LocalManagedWsl',strategy:'fresh-native-provisioning',bundleManifestSha256:digest,
    publicOrigin:origin,ephemeralStateIncluded:false,nativeCredentialsRestorable:false};
}
function validateGatewayRecoveryDeclaration(root,manifest,configFile) {
  const derived=gatewayRecoveryIntent(configFile),declared=manifest.gatewayRecovery;
  if(declared!==undefined){
    if(derived===null || declared===null || typeof declared!=='object' || Array.isArray(declared) ||
       Object.keys(declared).length!==Object.keys(derived).length || Object.keys(derived).some(key=>declared[key]!==derived[key]))throw new Error('Backup gateway recovery declaration does not match the hashed literal configuration.');
  }
  if(derived){
    if(!GATEWAY_RECOVERY_APP_VERSIONS.has(manifest.appVersion) || manifest.schemaVersion!==9)throw new Error(`Managed gateway recovery requires a schema-9 application backup of version ${[...GATEWAY_RECOVERY_APP_VERSIONS].join(', ').replace(/, ([^,]*)$/,' or $1')}.`);
    if(Object.keys(manifest.files??{}).some(name=>!['database','secretKey','config'].includes(name)))throw new Error('Backup cannot declare managed gateway ephemeral payloads.');
    const allowed=new Set(['manifest.json',...Object.values(manifest.files).map(entry=>entry.name)]);
    if(manifest.collectorVault)allowed.add('collector-vault');
    if(manifest.authorizationRecovery)allowed.add('authorization-recovery.json');
    if(fs.readdirSync(root).some(name=>!allowed.has(name)))throw new Error('Backup contains undeclared managed gateway or other payloads.');
  }
  return derived;
}

function encryptedSecretTokens(db) {
  const row=db.prepare("SELECT value_json FROM settings WHERE key='smtp'").get();
  if (!row?.value_json) return [];
  let parsed;
  try { parsed=JSON.parse(row.value_json); }
  catch { throw new Error('Backup encrypted SMTP state is invalid JSON and cannot be recovery-validated.'); }
  return parsed?.passwordEnc ? [String(parsed.passwordEnc)] : [];
}

function secretKeyDecryptsTokens(key,tokens) {
  if (!tokens.length) return true;
  if (!Buffer.isBuffer(key) || key.length !== 32) return false;
  try {
    for (const token of tokens) {
      const buffer=Buffer.from(token,'base64');
      if (buffer.length < 29) return false;
      const iv=buffer.subarray(0,12);
      const tag=buffer.subarray(12,28);
      const ciphertext=buffer.subarray(28);
      const decipher=crypto.createDecipheriv('aes-256-gcm',key,iv);
      decipher.setAuthTag(tag);
      Buffer.concat([decipher.update(ciphertext),decipher.final()]);
    }
    return true;
  } catch {
    return false;
  }
}


function validateAuthorizationRecoveryFile(file) {
  const safe=assertRegularPayloadFile(file,'authorization recovery metadata');
  let value;
  try { value=JSON.parse(readBoundedBackupFile(safe,'authorization recovery metadata',BACKUP_RESOURCE_LIMITS.authorizationBytes,'utf8').replace(/^\uFEFF/,'')); }
  catch(error) {
    if (String(error?.message||'').includes('exceeds')) throw error;
    throw new Error('Authorization recovery metadata is invalid JSON.');
  }
  if (Number(value?.formatVersion)!==1 || !Array.isArray(value.groups) || value.groups.length!==3) {
    throw new Error('Authorization recovery metadata has an unsupported shape.');
  }
  const roles=new Set();
  for (const group of value.groups) {
    const role=String(group?.role||'');
    const sid=String(group?.sid||'');
    const name=String(group?.name||group?.lockedName||'');
    if (!['Admin','Operator','Reader'].includes(role) || roles.has(role) ||
        !/^S-\d-(?:\d+-){1,14}\d+$/i.test(sid) || !name || name.length>256 || /[\r\n\0]/.test(name)) {
      throw new Error('Authorization recovery metadata contains an invalid local role group record.');
    }
    roles.add(role);
  }
  if (Array.isArray(value.removedRoles) && value.removedRoles.length) {
    throw new Error('Authorization recovery metadata shows an incomplete local role-group removal state.');
  }
  return {ok:true,groupCount:3};
}

function copyAuthorizationRecoveryMetadata(backupDir,configFile) {
  const groupSource=String(configLiteralValue(configFile,'HYPERWATCH_GROUP_SOURCE')||'ad').trim().toLowerCase();
  if (groupSource!=='bridge-role') return null;
  const source=String(process.env.HYPERWATCH_ACCESS_GROUP_STATE_PATH||'').trim();
  if (!source) throw new Error('Bridge-role backup requires the protected HyperWatch access-group ownership ledger.');
  const safeSource=assertManagedRegularFileIfPresent(source,'HyperWatch access-group ownership ledger');
  if (!fs.existsSync(safeSource)) throw new Error('Bridge-role backup access-group ownership ledger is missing.');
  validateAuthorizationRecoveryFile(safeSource);
  const destination=path.join(backupDir,'authorization-recovery.json');
  fs.copyFileSync(safeSource,destination,fs.constants.COPYFILE_EXCL);
  try { fs.chmodSync(destination,0o600); } catch {}
  validateAuthorizationRecoveryFile(destination);
  return {
    name:'authorization-recovery.json',
    sha256:fileHash(destination),
    restorePolicy:'evidence-only-host-bootstrap'
  };
}

function validateDeclaredAuthorizationRecovery(root,manifest,configFile) {
  const groupSource=String(configLiteralValue(configFile,'HYPERWATCH_GROUP_SOURCE')||'ad').trim().toLowerCase();
  const declared=manifest.authorizationRecovery;
  const file=path.join(root,'authorization-recovery.json');
  if (groupSource==='bridge-role') {
    if (!declared) throw new Error('Backup omits bridge-role authorization recovery metadata.');
    if (declared.name!=='authorization-recovery.json' || !declared.sha256 ||
        declared.restorePolicy!=='evidence-only-host-bootstrap') {
      throw new Error('Backup authorization recovery declaration is invalid.');
    }
    const safe=assertRegularPayloadFile(file,'authorization recovery metadata');
    if (fileHash(safe,{maxBytes:BACKUP_RESOURCE_LIMITS.authorizationBytes,label:'authorization recovery metadata'})!==declared.sha256) throw new Error('Backup authorization recovery hash does not match the manifest.');
    return validateAuthorizationRecoveryFile(safe);
  }
  if (declared || fs.existsSync(file)) throw new Error('Backup contains authorization recovery metadata for a non bridge-role configuration.');
  return {ok:true,groupCount:0};
}

function storedCredentialBindings(db) {
  const schema=readSchemaStatus(db);
  if (schema.current < CURRENT_SCHEMA_VERSION) return [];
  const rows=db.prepare(`
    SELECT id,endpoint,credential_username,credential_secret_ref
      FROM clusters
     WHERE authentication_mode='stored'
     ORDER BY id
  `).all();
  return rows.map(row=>{
    const targetId=String(row.id||'').trim();
    const endpoint=String(row.endpoint||'').trim().toLowerCase();
    const username=String(row.credential_username||'').trim();
    const secretRef=String(row.credential_secret_ref||'').trim();
    if (!targetId || !endpoint || !username || !secretRef) {
      throw new Error('Stored target authentication metadata is incomplete and cannot be recovery-validated.');
    }
    return {targetId,endpoint,username,secretRef};
  });
}

function validateCollectorVaultSnapshot(vaultRoot,bindings) {
  const root=assertNoRedirectedExistingPath(vaultRoot,'Collector vault backup payload');
  const vault=createCollectorVault({root});
  const status=vault.status();
  const expected=new Map(bindings.map(binding=>[binding.secretRef,binding]));
  const observed=new Map(status.secrets.map(secret=>[String(secret.secretRef),secret]));
  if (observed.size !== status.secrets.length) throw new Error('Collector vault backup contains duplicate secret references.');
  if (observed.size !== expected.size) throw new Error('Collector vault secret count does not match stored target references.');
  for (const [secretRef,binding] of expected) {
    const secret=observed.get(secretRef);
    if (!secret) throw new Error(`Collector vault is missing stored target secret ${secretRef}.`);
    if (String(secret.targetId)!==binding.targetId ||
        String(secret.endpoint||'').toLowerCase()!==binding.endpoint ||
        String(secret.username)!==binding.username) {
      throw new Error(`Collector vault binding does not match database target ${binding.targetId}.`);
    }
  }
  return {ok:true,formatVersion:status.formatVersion,secretCount:status.secretCount};
}

function copyCollectorVaultSnapshot(destinationRoot,bindings) {
  const sourceRoot=collectorVaultDefaultRoot();
  if (!fs.existsSync(sourceRoot)) {
    if (bindings.length) throw new Error('Collector vault is missing while stored target credentials are referenced.');
    return null;
  }
  const sourceVault=createCollectorVault({root:sourceRoot});
  const status=sourceVault.status();
  const expected=new Map(bindings.map(binding=>[binding.secretRef,binding]));
  const observed=new Map(status.secrets.map(secret=>[String(secret.secretRef),secret]));
  if (observed.size !== expected.size) throw new Error('Collector vault contains secrets that do not match stored target references.');
  for (const [secretRef,binding] of expected) {
    const secret=observed.get(secretRef);
    if (!secret ||
        String(secret.targetId)!==binding.targetId ||
        String(secret.endpoint||'').toLowerCase()!==binding.endpoint ||
        String(secret.username)!==binding.username) {
      throw new Error(`Collector vault binding does not match database target ${binding.targetId}.`);
    }
  }

  const destination=path.join(destinationRoot,'collector-vault');
  const secretsDestination=path.join(destination,'secrets');
  ensureSafeManagedDir(destination,'Collector vault backup directory');
  ensureSafeManagedDir(secretsDestination,'Collector vault backup secrets directory');
  const keySource=assertManagedRegularFileIfPresent(path.join(sourceRoot,'vault.key'),'Collector vault key');
  if (!fs.existsSync(keySource)) throw new Error('Collector vault key is missing.');
  const keyDestination=path.join(destination,'vault.key');
  fs.copyFileSync(keySource,keyDestination,fs.constants.COPYFILE_EXCL);
  try { fs.chmodSync(keyDestination,0o600); } catch {}
  const secrets=[];
  for (const secret of status.secrets) {
    const name=`${secret.secretRef}.json`;
    const source=assertManagedRegularFileIfPresent(path.join(sourceRoot,'secrets',name),'Collector vault secret');
    if (!fs.existsSync(source)) throw new Error(`Collector vault secret payload is missing: ${name}`);
    const target=path.join(secretsDestination,name);
    fs.copyFileSync(source,target,fs.constants.COPYFILE_EXCL);
    try { fs.chmodSync(target,0o600); } catch {}
    secrets.push({name,sha256:fileHash(target)});
  }
  validateCollectorVaultSnapshot(destination,bindings);
  return {
    root:'collector-vault',
    key:{name:'vault.key',sha256:fileHash(keyDestination)},
    secrets
  };
}

function validateDeclaredCollectorVault(root,manifest,bindings) {
  const declared=manifest.collectorVault;
  if (!declared) {
    if (bindings.length) throw new Error('Backup omits Collector vault material required by stored target credentials.');
    return {present:false,ok:true,secretCount:0};
  }
  if (declared.root !== 'collector-vault') throw new Error('Backup Collector vault root is invalid.');
  if (declared.key?.name !== 'vault.key' || !declared.key?.sha256) throw new Error('Backup Collector vault key declaration is invalid.');
  if (!Array.isArray(declared.secrets)) throw new Error('Backup Collector vault secret declaration is invalid.');
  const vaultRoot=path.join(root,'collector-vault');
  const key=assertRegularPayloadFile(path.join(vaultRoot,'vault.key'),'Collector vault key');
  if (fileHash(key,{maxBytes:BACKUP_RESOURCE_LIMITS.vaultKeyBytes,label:'Collector vault key'})!==declared.key.sha256) throw new Error('Backup Collector vault key hash does not match the manifest.');
  const declaredNames=new Set();
  for (const entry of declared.secrets) {
    if (!entry?.name || !entry?.sha256 || !/^[0-9a-f-]{36}\.json$/i.test(entry.name)) throw new Error('Backup Collector vault secret declaration is invalid.');
    if (declaredNames.has(entry.name.toLowerCase())) throw new Error('Backup Collector vault secret declaration contains duplicates.');
    declaredNames.add(entry.name.toLowerCase());
    const file=assertRegularPayloadFile(path.join(vaultRoot,'secrets',entry.name),'Collector vault secret');
    if (fileHash(file,{maxBytes:BACKUP_RESOURCE_LIMITS.vaultRecordBytes,label:'Collector vault secret'})!==entry.sha256) throw new Error(`Backup Collector vault secret hash does not match the manifest: ${entry.name}`);
  }
  const secretDir=path.join(vaultRoot,'secrets');
  if (!fs.existsSync(secretDir) || !fs.lstatSync(secretDir).isDirectory() || fs.lstatSync(secretDir).isSymbolicLink()) {
    throw new Error('Backup Collector vault secrets directory is invalid.');
  }
  const actualNames=fs.readdirSync(secretDir).map(name=>name.toLowerCase()).sort();
  const expectedNames=[...declaredNames].sort();
  if (actualNames.length!==expectedNames.length || actualNames.some((name,index)=>name!==expectedNames[index])) {
    throw new Error('Backup Collector vault contains undeclared or missing secret payloads.');
  }
  const status=validateCollectorVaultSnapshot(vaultRoot,bindings);
  return {present:true,...status};
}



function applyValidatedCollectorVaultPayload(payloadRoot,payloadValidation,targetVaultRoot) {
  const manifest=payloadValidation?.manifest;
  const targetRoot=path.resolve(targetVaultRoot);
  const declared=manifest.collectorVault;
  if (!fs.existsSync(targetRoot)) {
    if (declared) throw new Error('Collector vault restore target is missing. Rebuild the 1.3 service/bootstrap boundary before restore.');
    return;
  }
  const targetVault=createCollectorVault({root:targetRoot});
  const before=targetVault.status();
  const sourceBindings=[];
  const databasePath=path.join(payloadRoot,'hyperwatch.db');
  const sourceDb=new DatabaseSync(databasePath,{readOnly:true});
  try {
    quickCheck(sourceDb);
    sourceBindings.push(...storedCredentialBindings(sourceDb));
  } finally { sourceDb.close(); }

  // A format-1 backup never holds stored credentials. Credentials left from the
  // replaced database would make every later backup and restore fail.
  if (!declared) {
    if (sourceBindings.length) throw new Error('Validated backup unexpectedly omits Collector vault material for stored credentials.');
    for (const secret of before.secrets) {
      removeManagedFileIfPresent(path.join(targetRoot,'secrets',`${secret.secretRef}.json`),'Collector vault restore stale secret');
    }
    const after=createCollectorVault({root:targetRoot}).status();
    if (after.secretCount!==0) throw new Error('Collector vault could not be reconciled to the restored database.');
    return;
  }

  const sourceVault=path.join(payloadRoot,'collector-vault');
  validateDeclaredCollectorVault(payloadRoot,manifest,sourceBindings);
  const stage=path.join(targetRoot,`.restore-stage-${crypto.randomBytes(8).toString('hex')}`);
  ensureSafeManagedDir(stage,'Collector vault restore staging directory');
  ensureSafeManagedDir(path.join(stage,'secrets'),'Collector vault restore staging secrets directory');
  try {
    const sourceKey=assertRegularPayloadFile(path.join(sourceVault,'vault.key'),'Collector vault restore key');
    const stageKey=path.join(stage,'vault.key');
    fs.copyFileSync(sourceKey,stageKey,fs.constants.COPYFILE_EXCL);
    try { fs.chmodSync(stageKey,0o600); } catch {}
    for (const entry of declared.secrets) {
      const source=assertRegularPayloadFile(path.join(sourceVault,'secrets',entry.name),'Collector vault restore secret');
      const target=path.join(stage,'secrets',entry.name);
      fs.copyFileSync(source,target,fs.constants.COPYFILE_EXCL);
      try { fs.chmodSync(target,0o600); } catch {}
    }
    validateCollectorVaultSnapshot(stage,sourceBindings);

    for (const secret of before.secrets) {
      removeManagedFileIfPresent(path.join(targetRoot,'secrets',`${secret.secretRef}.json`),'Collector vault restore replaced secret');
    }
    const targetKey=path.join(targetRoot,'vault.key');
    assertSafeMutableTarget(targetKey,'Collector vault restore key target');
    fs.copyFileSync(stageKey,targetKey);
    try { fs.chmodSync(targetKey,0o600); } catch {}
    for (const entry of declared.secrets) {
      const source=path.join(stage,'secrets',entry.name);
      const target=path.join(targetRoot,'secrets',entry.name);
      assertSafeMutableTarget(target,'Collector vault restore secret target');
      fs.copyFileSync(source,target);
      try { fs.chmodSync(target,0o600); } catch {}
    }
    validateCollectorVaultSnapshot(targetRoot,sourceBindings);
  } finally {
    try { fs.rmSync(stage,{recursive:true,force:true}); } catch {}
  }
}

export function validateBackup(backupDir, {maxSchemaVersion=CURRENT_SCHEMA_VERSION} = {}) {
  const {root}=assertBoundedBackupTree(path.resolve(backupDir));
  const manifestPath=path.join(root,'manifest.json');
  assertRegularPayloadFile(manifestPath,'manifest');
  let manifest;
  try { manifest=JSON.parse(readBoundedBackupFile(manifestPath,'manifest',BACKUP_RESOURCE_LIMITS.manifestBytes,'utf8')); }
  catch(error) {
    if (String(error?.message||'').includes('exceeds')) throw error;
    throw new Error('Backup manifest is invalid JSON.');
  }
  const formatVersion=Number(manifest?.formatVersion);
  if (![1,2].includes(formatVersion)) throw new Error('Backup format version is unsupported.');
  const databaseEntry=manifest.files?.database;
  if (!databaseEntry?.name || !databaseEntry?.sha256) throw new Error('Backup manifest does not identify a database payload.');
  if (databaseEntry.name !== 'hyperwatch.db') throw new Error('Backup manifest database payload name must be hyperwatch.db.');
  const databasePath=assertRegularPayloadFile(path.join(root,'hyperwatch.db'),'database');
  if (fileHash(databasePath,{maxBytes:BACKUP_RESOURCE_LIMITS.databaseBytes,label:'database'}) !== databaseEntry.sha256) throw new Error('Backup database hash does not match the manifest.');
  const expectedOptionalNames={secretKey:'.secret-key',config:'hyperwatch.env.ps1'};
  for (const key of ['secretKey','config']) {
    const entry=manifest.files?.[key];
    const expectedName=expectedOptionalNames[key];
    const canonicalFile=path.join(root,expectedName);
    const payloadPresent=fs.existsSync(canonicalFile);
    if (!entry) {
      if (payloadPresent) throw new Error(`Backup ${key} payload exists but is not declared in the manifest.`);
      continue;
    }
    if (entry.name !== expectedName) throw new Error(`Backup manifest ${key} payload name must be ${expectedName}.`);
    const file=assertRegularPayloadFile(canonicalFile,key);
    const maxBytes=key==='config'?BACKUP_RESOURCE_LIMITS.configBytes:BACKUP_RESOURCE_LIMITS.secretKeyBytes;
    if (fileHash(file,{maxBytes,label:key}) !== entry.sha256) throw new Error(`Backup ${key} hash does not match the manifest.`);
    if (key === 'config') assertSafeBackupConfig(file);
  }
  const db=new DatabaseSync(databasePath,{readOnly:true});
  let schema;
  let actualEncryptedSecrets=false;
  let protectedTokens=[];
  let remoteAccessEnabled=false;
  let storedBindings=[];
  try {
    quickCheck(db);
    schema=readSchemaStatus(db);
    protectedTokens=encryptedSecretTokens(db);
    actualEncryptedSecrets=protectedTokens.length > 0;
    storedBindings=storedCredentialBindings(db);
    try {
      const row=db.prepare("SELECT value_json FROM settings WHERE key='remote-access-policy'").get();
      if (row?.value_json) remoteAccessEnabled=JSON.parse(row.value_json)?.enabled === true;
    } catch {
      remoteAccessEnabled=true;
    }
  } finally {
    db.close();
  }
  if (schema.current < MIN_RESTORE_SCHEMA_VERSION || schema.current > maxSchemaVersion) {
    throw new Error(`Backup schema ${schema.current} is not supported for restore by this build.`);
  }
  if (manifest.schemaVersion !== schema.current) throw new Error('Backup manifest schema version does not match the database.');
  const compatibleAppVersions=SCHEMA_APP_VERSION_COMPATIBILITY.get(schema.current);
  const backupAppVersion=String(manifest.appVersion || '');
  if (!compatibleAppVersions || !compatibleAppVersions.has(backupAppVersion)) {
    const expected=compatibleAppVersions ? [...compatibleAppVersions].join(' or ') : 'a supported version';
    throw new Error(`Backup application version ${backupAppVersion || 'missing'} is not compatible with schema ${schema.current}; expected ${expected}.`);
  }

  if (formatVersion === 1 && storedBindings.length) {
    throw new Error('Backup format 1 cannot restore schema-9 stored target credentials because Collector vault material is absent.');
  }
  const vaultValidation=formatVersion === 2
    ? validateDeclaredCollectorVault(root,manifest,storedBindings)
    : {present:false,ok:storedBindings.length===0,secretCount:0};
  if (formatVersion === 2) {
    if (Number(manifest.storedCredentialCount ?? -1) !== storedBindings.length) {
      throw new Error('Backup manifest stored-credential count does not match the database.');
    }
    if (Boolean(manifest.collectorVaultPresent) !== Boolean(vaultValidation.present)) {
      throw new Error('Backup manifest Collector vault presence claim does not match the payload.');
    }
  }

  const configEntry=manifest.files?.config;
  const secretEntry=manifest.files?.secretKey;
  const configFile=configEntry?.name ? path.join(root,path.basename(configEntry.name)) : null;
  const secretFile=secretEntry?.name ? path.join(root,path.basename(secretEntry.name)) : null;
  const configCaptured=Boolean(configFile && fs.existsSync(configFile));
  const localSecretCaptured=Boolean(secretFile && fs.existsSync(secretFile));
  const externalSecretValue=configCaptured ? configLiteralSecretKey(configFile) : null;
  const authorizationValidation=formatVersion===2
    ? validateDeclaredAuthorizationRecovery(root,manifest,configFile)
    : {ok:true,groupCount:0};
  const gatewayRecovery=validateGatewayRecoveryDeclaration(root,manifest,configFile);
  let protectedStateRecoverable=!actualEncryptedSecrets;
  if (actualEncryptedSecrets) {
    let candidateKey=null;
    if (localSecretCaptured) {
      try { candidateKey=readBoundedBackupFile(secretFile,'secretKey',BACKUP_RESOURCE_LIMITS.secretKeyBytes); } catch {}
    }
    else if (externalSecretValue != null) {
      candidateKey=crypto.createHash('sha256').update(externalSecretValue).digest();
    }
    protectedStateRecoverable=secretKeyDecryptsTokens(candidateKey,protectedTokens);
  }
  const derivedSameHostRollbackReady=configCaptured && protectedStateRecoverable && vaultValidation.ok && authorizationValidation.ok;

  if (Boolean(manifest.encryptedSecretsPresent) !== actualEncryptedSecrets) {
    throw new Error('Backup manifest encrypted-secret state does not match the database payload.');
  }
  if (Boolean(manifest.sameHostRollbackReady) !== derivedSameHostRollbackReady ||
      Boolean(manifest.applicationStateComplete) !== derivedSameHostRollbackReady) {
    throw new Error('Backup manifest recovery-readiness claim does not match the validated payload.');
  }

  const mandatoryExternalMaterial=[
    'managed runtime service identity registration and gMSA host authorization or service-account credential',
    'IIS HTTPS binding and TLS certificate/private key for production publishing'
  ];
  if (remoteAccessEnabled && !gatewayRecovery) {
    mandatoryExternalMaterial.push('Apache Guacamole broker configuration and the matching Guacamole JSON authentication secret');
  }
  if(gatewayRecovery && manifest.gatewayRecovery!==undefined)mandatoryExternalMaterial.push(managedGatewayRecoveryMaterial);
  if (formatVersion===2 && String(configLiteralValue(configFile,'HYPERWATCH_GROUP_SOURCE')||'ad').trim().toLowerCase()==='bridge-role') {
    mandatoryExternalMaterial.push('local HyperWatch role groups and IIS bridge authorization mapping for the restore host');
  }
  const declaredExternalMaterial=Array.isArray(manifest.requiredExternalMaterial) ? manifest.requiredExternalMaterial.map(value=>String(value)) : [];
  for (const required of mandatoryExternalMaterial) {
    if (!declaredExternalMaterial.includes(required)) {
      throw new Error('Backup manifest omits required external host/bootstrap recovery material.');
    }
  }
  if (manifest.completeForRestore !== false) {
    throw new Error('Backup cannot claim complete host recovery because service identity and IIS/TLS bootstrap material are external.');
  }

  const sameHostRollbackReady=derivedSameHostRollbackReady;
  const winRmRecoveryTargets=[...new Set(storedBindings.map(binding=>binding.endpoint))].sort();
  return {
    ok:true,
    completeForRestore:false,
    sameHostRollbackReady,
    gatewayRecovery,
    requiredExternalMaterial:[...new Set([...declaredExternalMaterial,...(gatewayRecovery?[managedGatewayRecoveryMaterial]:[]),
      ...(winRmRecoveryTargets.length?[storedWinRmRecoveryMaterial]:[])])],
    winRmRecoveryTargets,
    manifest,
    schema,
    warning:sameHostRollbackReady
      ? 'Backup contains application state required for same-host rollback but still requires external host/bootstrap material for a complete host rebuild.'
      : 'Backup is valid but is missing application secret/config material and external host/bootstrap material required for recovery.'
  };
}

export function createBackup({
  dataDir=defaultDataDir(),
  configPath=configPathDefault(),
  appVersion='1.3.9',
  reason='manual',
  backupRoot=null
} = {}) {
  const root=assertNoRedirectedExistingPath(dataDir,'HyperWatch data directory');
  const databasePath=assertManagedDatabaseArtifacts(dbPathFor(root));
  if (!fs.existsSync(databasePath)) throw new Error('HyperWatch database does not exist.');
  const selectedBackupRoot=backupRoot
    ? assertNoRedirectedExistingPath(backupRoot,'HyperWatch backup root')
    : backupRootFor(root);
  const managedBackupRoot=ensureSafeManagedDir(selectedBackupRoot,'HyperWatch backup root');
  const backupDir=path.join(managedBackupRoot,`hyperwatch-${safeStamp()}-${crypto.randomBytes(4).toString('hex')}`);
  fs.mkdirSync(backupDir,{mode:0o700});
  let result;
  try {
    assertNoRedirectedExistingPath(backupDir,'HyperWatch backup directory');
    result=writeBackupPayload({root,databasePath,configPath,reason,appVersion,backupDir});
  } catch (error) {
    assertNoRedirectedExistingPath(backupDir,'HyperWatch backup directory');
    fs.rmSync(backupDir,{recursive:true,force:true});
    throw error;
  }
  const {manifest,validation}=result;
  writeLifecycleState(root,{
    lastBackup:{
      at:manifest.createdAt,
      path:backupDir,
      reason:manifest.reason,
      schemaVersion:manifest.schemaVersion,
      completeForRestore:manifest.completeForRestore,
      sameHostRollbackReady:manifest.sameHostRollbackReady,
      requiredExternalMaterial:manifest.requiredExternalMaterial,
      validation:'passed'
    }
  });
  return {backupDir,manifest,validation};
}

function writeBackupPayload({root,databasePath,configPath,reason,appVersion,backupDir}) {

  const source=new DatabaseSync(databasePath);
  let schema;
  let hasEncryptedSecrets=false;
  let remoteAccessEnabled=false;
  let storedBindings=[];
  try {
    source.exec('PRAGMA busy_timeout=5000;');
    quickCheck(source);
    schema=readSchemaStatus(source);
    if (schema.newerThanSupported) throw new Error(`Cannot back up unsupported newer schema ${schema.current}.`);
    hasEncryptedSecrets=encryptedSecretsPresent(source);
    storedBindings=storedCredentialBindings(source);
    try {
      const row=source.prepare("SELECT value_json FROM settings WHERE key='remote-access-policy'").get();
      if (row?.value_json) remoteAccessEnabled=JSON.parse(row.value_json)?.enabled === true;
    } catch {
      remoteAccessEnabled=true;
    }
    const destination=path.join(backupDir,'hyperwatch.db');
    source.exec(`VACUUM INTO '${quoteSqlString(destination)}';`);
  } finally {
    source.close();
  }

  const formatVersion=schema.current >= CURRENT_SCHEMA_VERSION ? 2 : 1;
  let collectorVault=null;
  if (formatVersion === 2) {
    collectorVault=copyCollectorVaultSnapshot(backupDir,storedBindings);
  }

  const externalSecretConfigured=Boolean(process.env.HYPERWATCH_SECRET_KEY);
  const secretSource=path.join(root,'.secret-key');
  const secretCopied=!externalSecretConfigured && copyOptional(secretSource,path.join(backupDir,'.secret-key'));
  const configCopied=copyOptional(configPath,path.join(backupDir,'hyperwatch.env.ps1'));
  const gatewayRecovery=gatewayRecoveryIntent(configCopied?path.join(backupDir,'hyperwatch.env.ps1'):null);
  let authorizationRecovery=null;
  if (formatVersion===2 && configCopied) {
    authorizationRecovery=copyAuthorizationRecoveryMetadata(backupDir,path.join(backupDir,'hyperwatch.env.ps1'));
  }
  let configCapturesExternalSecret=false;
  if (configCopied && externalSecretConfigured) {
    try {
      const assignmentLines=fs.readFileSync(configPath,'utf8')
        .split(/\r?\n/)
        .filter(line=>/^\s*\$env:HYPERWATCH_SECRET_KEY\s*=/.test(line));
      const effectiveLine=assignmentLines.at(-1) || '';
      const match=effectiveLine.match(/^\s*\$env:HYPERWATCH_SECRET_KEY\s*=\s*'((?:''|[^'])*)'\s*(?:#.*)?$/);
      const configuredValue=match ? match[1].replace(/''/g,"'") : null;
      configCapturesExternalSecret=configuredValue === process.env.HYPERWATCH_SECRET_KEY;
    } catch {}
  }
  const applicationStateRequirements=[];
  if (hasEncryptedSecrets) {
    if (externalSecretConfigured && !configCapturesExternalSecret) {
      applicationStateRequirements.push('HYPERWATCH_SECRET_KEY value from the host environment/configuration');
    }
    else if (!externalSecretConfigured && !secretCopied) {
      applicationStateRequirements.push('secret key required to decrypt stored credentials');
    }
  }
  if (!configCopied) applicationStateRequirements.push('host configuration / bootstrap environment');
  const hostSpecificRequirements=[
    'managed runtime service identity registration and gMSA host authorization or service-account credential',
    'IIS HTTPS binding and TLS certificate/private key for production publishing'
  ];
  if (!gatewayRecovery && (remoteAccessEnabled || Boolean(process.env.HYPERWATCH_GUACAMOLE_JSON_SECRET))) {
    hostSpecificRequirements.push('Apache Guacamole broker configuration and the matching Guacamole JSON authentication secret');
  }
  if(gatewayRecovery)hostSpecificRequirements.push(managedGatewayRecoveryMaterial);
  if(storedBindings.length)hostSpecificRequirements.push(storedWinRmRecoveryMaterial);
  if (formatVersion===2 && configCopied &&
      String(configLiteralValue(path.join(backupDir,'hyperwatch.env.ps1'),'HYPERWATCH_GROUP_SOURCE')||'ad').trim().toLowerCase()==='bridge-role') {
    hostSpecificRequirements.push('local HyperWatch role groups and IIS bridge authorization mapping for the restore host');
  }
  const requiredExternalMaterial=[...applicationStateRequirements,...hostSpecificRequirements];
  const vaultStateRecoverable=formatVersion===1 || storedBindings.length===0 || Boolean(collectorVault);
  const sameHostRollbackReady=applicationStateRequirements.length===0 && vaultStateRecoverable;

  const files={
    database:{name:'hyperwatch.db',sha256:fileHash(path.join(backupDir,'hyperwatch.db'))}
  };
  if (secretCopied) files.secretKey={name:'.secret-key',sha256:fileHash(path.join(backupDir,'.secret-key'))};
  if (configCopied) files.config={name:'hyperwatch.env.ps1',sha256:fileHash(path.join(backupDir,'hyperwatch.env.ps1'))};

  const manifest={
    formatVersion,
    createdAt:safeNow(),
    reason:String(reason || 'manual').slice(0,100),
    appVersion,
    schemaVersion:schema.current,
    completeForRestore:false,
    sameHostRollbackReady,
    applicationStateComplete:sameHostRollbackReady,
    encryptedSecretsPresent:hasEncryptedSecrets,
    storedCredentialCount:formatVersion===2 ? storedBindings.length : undefined,
    collectorVaultPresent:formatVersion===2 ? Boolean(collectorVault) : undefined,
    collectorVault:formatVersion===2 ? collectorVault : undefined,
    authorizationRecovery:formatVersion===2 ? authorizationRecovery : undefined,
    gatewayRecovery:gatewayRecovery??undefined,
    secretMaterial:externalSecretConfigured
      ? (configCapturesExternalSecret ? 'included-config-key' : 'external-environment-key')
      : secretCopied ? 'included-file-key' : hasEncryptedSecrets ? 'missing' : 'not-required-yet',
    requiredExternalMaterial,
    files
  };
  fs.writeFileSync(path.join(backupDir,'manifest.json'),JSON.stringify(manifest,null,2),{encoding:'utf8',mode:0o600});
  if (process.env.HYPERWATCH_TEST_CORRUPT_BACKUP_BEFORE_VALIDATE === 'true') {
    if (process.env.HYPERWATCH_INSTALL_TEST_MODE !== 'true' || process.env.NODE_ENV !== 'test') throw new Error('Backup corruption injection is allowed only in explicit install test mode with NODE_ENV=test.');
    fs.appendFileSync(path.join(backupDir,'hyperwatch.db'),'corrupt-after-manifest');
  }
  return {manifest,validation:validateBackup(backupDir)};
}

export function migrateDatabase(db, {fromVersion,appVersion='1.3.9'} = {}) {
  if (process.env.HYPERWATCH_TEST_FAIL_MIGRATION === 'true') {
    if (process.env.HYPERWATCH_INSTALL_TEST_MODE !== 'true' || process.env.NODE_ENV !== 'test') throw new Error('Migration failure injection is allowed only in explicit install test mode with NODE_ENV=test.');
    throw new Error('Injected migration failure for regression validation.');
  }
  if (!SUPPORTED_UPGRADE_SCHEMA_VERSIONS.has(fromVersion)) {
    throw new Error(`No supported migration path from schema ${fromVersion} to ${CURRENT_SCHEMA_VERSION}.`);
  }
  if (fromVersion === LEGACY_UPGRADE_SCHEMA_VERSION && !looksLikeLegacy06(db)) {
    throw new Error('Database does not match the supported HyperWatch 0.6 schema.');
  }
  if (fromVersion === SUPPORTED_UPGRADE_SCHEMA_VERSION && !looksLikeSchema7(db)) {
    throw new Error('Database does not match the supported HyperWatch schema 7 baseline.');
  }
  if (fromVersion === STEP2_SCHEMA_VERSION && !looksLikeSchema8(db)) {
    throw new Error('Database does not match the supported HyperWatch schema 8 baseline.');
  }
  db.exec('BEGIN IMMEDIATE;');
  try {
    db.exec(migrationTableSql);
    db.exec('CREATE UNIQUE INDEX IF NOT EXISTS ux_clusters_endpoint_ci ON clusters(lower(endpoint));');
    if (fromVersion <= SUPPORTED_UPGRADE_SCHEMA_VERSION) addEnvironmentTargetColumns(db);
    addTargetAuthenticationColumns(db);
    db.prepare('INSERT OR REPLACE INTO schema_migrations(version,applied_at,app_version,description) VALUES(?,?,?,?)')
      .run(CURRENT_SCHEMA_VERSION,safeNow(),appVersion,`schema ${fromVersion} to HyperWatch 1.3 target authentication model`);
    db.exec(`PRAGMA user_version=${CURRENT_SCHEMA_VERSION};`);
    db.exec('COMMIT;');
  } catch (error) {
    try { db.exec('ROLLBACK;'); } catch {}
    throw error;
  }
  quickCheck(db);
  return readSchemaStatus(db);
}

export function prepareLifecycle({
  dataDir=defaultDataDir(),
  configPath=configPathDefault(),
  appVersion='1.3.9'
} = {}) {
  const root=ensureSafeManagedDir(dataDir,'HyperWatch lifecycle data directory');
  const databasePath=assertManagedDatabaseArtifacts(dbPathFor(root));
  const existed=fs.existsSync(databasePath) && fs.statSync(databasePath).size>0;

  if (!existed) {
    const db=new DatabaseSync(databasePath);
    try {
      db.exec('PRAGMA journal_mode=WAL;');
      db.exec('PRAGMA busy_timeout=5000;');
      const schema=initializeNewDatabase(db,{appVersion});
      writeLifecycleState(root,{lastMigration:{at:safeNow(),from:0,to:CURRENT_SCHEMA_VERSION,status:'clean-install'}});
      return {databasePath,schema,migrated:false,backup:null,cleanInstall:true};
    } finally {
      db.close();
    }
  }

  const probe=new DatabaseSync(databasePath);
  let schema;
  try {
    probe.exec('PRAGMA busy_timeout=5000;');
    quickCheck(probe);
    schema=readSchemaStatus(probe);
  } finally {
    probe.close();
  }

  if (schema.newerThanSupported) {
    throw new Error(`HyperWatch database schema ${schema.current} is newer than this application supports (${CURRENT_SCHEMA_VERSION}). Downgrade is blocked.`);
  }
  if (!schema.supported) {
    throw new Error(`HyperWatch database schema ${schema.current || 'unversioned'} is not a supported upgrade source. Supported lifecycle sources are schema ${[...SUPPORTED_UPGRADE_SCHEMA_VERSIONS].sort((a,b)=>a-b).join(', ')}.`);
  }
  if (schema.current === CURRENT_SCHEMA_VERSION) {
    return {databasePath,schema,migrated:false,backup:null,cleanInstall:false};
  }

  const backupSourceAppVersion=schema.current === LEGACY_UPGRADE_SCHEMA_VERSION ? '0.6.0' : schema.appVersion;
  if (!backupSourceAppVersion) {
    throw new Error(`HyperWatch database schema ${schema.current} does not record its installed application version; safe rollback provenance cannot be established.`);
  }
  const backup=createBackup({dataDir:root,configPath,appVersion:backupSourceAppVersion,reason:`pre-upgrade-schema-${schema.current}-to-${CURRENT_SCHEMA_VERSION}`});
  if (!backup.validation?.ok) throw new Error('Pre-upgrade backup validation failed.');
  if (backup.validation.sameHostRollbackReady !== true) {
    throw new Error('Pre-upgrade backup is not sufficient for same-host rollback. Preserve the application configuration and encryption material before migration.');
  }

  const db=new DatabaseSync(databasePath);
  try {
    db.exec('PRAGMA busy_timeout=5000;');
    const migratedSchema=migrateDatabase(db,{fromVersion:schema.current,appVersion});
    writeLifecycleState(root,{
      lastMigration:{
        at:safeNow(),
        from:schema.current,
        to:migratedSchema.current,
        status:'succeeded',
        backupPath:backup.backupDir
      }
    });
    return {databasePath,schema:migratedSchema,migrated:true,backup:backup.backupDir,cleanInstall:false};
  } catch (error) {
    writeLifecycleState(root,{
      lastMigration:{at:safeNow(),from:schema.current,to:CURRENT_SCHEMA_VERSION,status:'failed',error:String(error?.message || error),backupPath:backup.backupDir}
    });
    throw error;
  } finally {
    db.close();
  }
}

export function restoreBackup({
  backupDir,
  requestedSource=backupDir,
  dataDir=defaultDataDir(),
  configPath=configPathDefault(),
  appVersion='1.3.9',
  allowExternalBootstrap=false
} = {}) {
  if (process.env.HYPERWATCH_ALLOW_OFFLINE_RESTORE !== 'true') {
    throw new Error('Offline restore is blocked unless HYPERWATCH_ALLOW_OFFLINE_RESTORE=true. Stop the HyperWatch runtime first.');
  }
  const sourceRoot=path.resolve(backupDir);
  const requestedSourceRoot=path.resolve(requestedSource);
  const restoreId=crypto.randomUUID();
  let validation=null;
  // Nothing has been replaced yet, so record that the target is unchanged. The
  // record must not hide the reason the restore was refused.
  const recordPreApplyFailure=error => {
    try {
      writeLifecycleState(dataDir,{
        lastRestore:{
          restoreId,
          at:safeNow(),
          source:requestedSourceRoot,
          snapshotSource:sourceRoot,
          sourceSchema:validation?.schema?.current ?? null,
          completeForRestore:validation?.completeForRestore ?? null,
          externalBootstrapConfirmed:allowExternalBootstrap === true,
          rollbackBackupPath:null,
          status:'failed-pre-apply',
          error:String(error?.message || error).slice(0,1000)
        }
      });
    } catch {}
  };
  try {
    validation=validateBackup(sourceRoot);
    if (validation.sameHostRollbackReady !== true) {
      throw new Error('Backup is missing application configuration or secret material required for restore.');
    }
    if (validation.completeForRestore !== true && allowExternalBootstrap !== true) {
      throw new Error('Backup requires external host/bootstrap material. Rebuild the managed runtime identity and IIS/TLS publishing boundary, then explicitly allow the restore.');
    }
  } catch(error) {
    recordPreApplyFailure(error);
    throw error;
  }

  const root=assertNoRedirectedExistingPath(dataDir,'HyperWatch restore data directory');
  const rootExisted=fs.existsSync(root);
  ensureSafeManagedDir(root,'HyperWatch restore data directory');
  const targetDatabase=dbPathFor(root);
  const targetSecret=path.join(root,'.secret-key');
  const targetCollectorVault=collectorVaultDefaultRoot();
  assertSafeMutableTarget(targetDatabase,'Restore database target');
  assertSafeMutableTarget(targetSecret,'Restore secret target');
  assertSafeMutableTarget(configPath,'Restore configuration target');
  const targetExists=fs.existsSync(targetDatabase) && fs.statSync(targetDatabase).size > 0;
  const priorConfig=fs.existsSync(configPath) ? fs.readFileSync(configPath) : null;
  const priorSecret=fs.existsSync(targetSecret) ? fs.readFileSync(targetSecret) : null;
  let cleanTargetVaultKey=null;
  let rollback=null;
  // For example, a full disk stops here. HyperWatch can then start again.
  try {
    if (!targetExists && fs.existsSync(targetCollectorVault)) {
      const cleanVault=createCollectorVault({root:targetCollectorVault});
      const cleanStatus=cleanVault.status();
      if (cleanStatus.secretCount!==0) {
        throw new Error('Clean-host restore refuses a pre-existing Collector vault that already contains credentials.');
      }
      cleanTargetVaultKey=fs.readFileSync(path.join(targetCollectorVault,'vault.key'));
    }
    if (targetExists) rollback=createBackup({dataDir:root,configPath,appVersion,reason:'pre-restore-rollback'});
    if (rollback && rollback.validation?.sameHostRollbackReady !== true) {
      throw new Error('Existing target state cannot be restored safely because its pre-restore rollback backup is not application-state complete.');
    }
  } catch(error) {
    recordPreApplyFailure(error);
    throw error;
  }
  const applyPayload = (payloadRoot,payloadValidation) => {
    const validatedFiles=payloadValidation?.manifest?.files || {};
    const replacements=[
      {key:'database',source:path.join(payloadRoot,'hyperwatch.db'),target:targetDatabase}
    ];
    if (validatedFiles.secretKey) replacements.push({key:'secretKey',source:path.join(payloadRoot,'.secret-key'),target:targetSecret});
    if (validatedFiles.config) replacements.push({key:'config',source:path.join(payloadRoot,'hyperwatch.env.ps1'),target:configPath});

    for (const {key,source,target} of replacements) {
      const entry=validatedFiles[key];
      if (!entry?.sha256) throw new Error(`Validated restore manifest is missing the ${key} payload hash.`);
      if (!fs.existsSync(source)) {
        throw new Error('Restore payload is incomplete: '+path.basename(source));
      }
      assertRegularPayloadFile(source,path.basename(source));
      if (fileHash(source) !== entry.sha256) {
        throw new Error(`Restore ${key} payload changed after validation.`);
      }
      const targetDir=ensureSafeManagedDir(path.dirname(target),'HyperWatch restore target directory');
      const safeTarget=path.join(targetDir,path.basename(target));
      if (!sameResolvedPath(safeTarget,target)) {
        throw new Error(`Restore ${key} target escaped its validated directory.`);
      }
      const temp=path.join(targetDir,`.${path.basename(target)}.restore-${crypto.randomBytes(8).toString('hex')}.tmp`);
      fs.copyFileSync(source,temp,fs.constants.COPYFILE_EXCL);
      try {
        assertRegularPayloadFile(temp,`${key} temporary copy`);
        if (fileHash(temp) !== entry.sha256) {
          throw new Error(`Restore ${key} payload copy does not match the validated manifest.`);
        }
        try { fs.chmodSync(temp,0o600); } catch {}
        renameWithRetry(temp,safeTarget,`HyperWatch restore ${key} target`,restoreRenameRetryMs);
      } finally {
        try { fs.rmSync(temp,{force:true}); } catch {}
      }
    }
    for (const suffix of ['-wal','-shm']) {
      removeManagedFileIfPresent(targetDatabase+suffix,`Restore database${suffix}`);
    }
    applyValidatedCollectorVaultPayload(payloadRoot,payloadValidation,targetCollectorVault);
  };

  try {
    applyPayload(sourceRoot,validation);
    if (process.env.HYPERWATCH_TEST_FAIL_RESTORE_AFTER_APPLY === 'true') {
      if (process.env.HYPERWATCH_INSTALL_TEST_MODE !== 'true' || process.env.NODE_ENV !== 'test') throw new Error('Restore failure injection is allowed only in explicit install test mode with NODE_ENV=test.');
      throw new Error('Injected restore failure after payload apply for regression validation.');
    }
    const prepared=prepareLifecycle({dataDir:root,configPath,appVersion});
    const restored=new DatabaseSync(targetDatabase);
    let removedSnapshots;
    try { removedSnapshots=removeUnusableSnapshots(restored); } finally { restored.close(); }
    writeLifecycleState(root,{
      lastRestore:{
        restoreId,
        at:safeNow(),
        source:requestedSourceRoot,
        snapshotSource:sourceRoot,
        sourceSchema:validation.schema.current,
        completeForRestore:validation.completeForRestore,
        externalBootstrapConfirmed:allowExternalBootstrap === true,
        rollbackBackupPath:rollback?.backupDir || null,
        removedSnapshots,
        status:'succeeded'
      },
      restoreHold:null
    });
    return {validation,prepared,rollbackBackupPath:rollback?.backupDir || null,removedSnapshots,restoreId};
  } catch (error) {
    let rollbackError=null;
    try {
      if (rollback?.backupDir) {
        applyPayload(rollback.backupDir,rollback.validation);

        // Rollback must restore absence as well as content. A failed restore may
        // introduce a local secret-key file into a target that never had one; if
        // the rollback manifest did not capture that file, leaving it behind is
        // not the prior application state.
        if (!rollback.validation?.manifest?.files?.secretKey && fs.existsSync(targetSecret)) {
          assertSafeMutableTarget(targetSecret,'Restore rollback secret target');
          fs.rmSync(targetSecret,{force:true});
        }

        const check=new DatabaseSync(targetDatabase,{readOnly:true});
        try {
          quickCheck(check);
          assertRuntimeSchema(check);
        } finally { check.close(); }
      } else {
        // The initial restore proof is not enough for rollback mutation. Re-prove
        // every target because a directory/file can be swapped for a redirect or
        // hard link while the failed restore is in progress.
        removeManagedFileIfPresent(targetDatabase,'Restore rollback database target');
        for (const suffix of ['-wal','-shm']) {
          removeManagedFileIfPresent(targetDatabase+suffix,`Restore rollback database${suffix}`);
        }

        const rollbackSecret=assertSafeMutableTarget(targetSecret,'Restore rollback secret target');
        if (priorSecret) {
          ensureSafeManagedDir(path.dirname(rollbackSecret),'Restore rollback secret directory');
          assertSafeMutableTarget(rollbackSecret,'Restore rollback secret target');
          fs.writeFileSync(rollbackSecret,priorSecret,{mode:0o600});
        } else {
          removeManagedFileIfPresent(rollbackSecret,'Restore rollback secret target');
        }

        if (fs.existsSync(targetCollectorVault)) {
          const currentVault=createCollectorVault({root:targetCollectorVault});
          const currentStatus=currentVault.status();
          for (const secret of currentStatus.secrets) {
            removeManagedFileIfPresent(path.join(targetCollectorVault,'secrets',`${secret.secretRef}.json`),'Restore rollback Collector vault secret');
          }
          if (cleanTargetVaultKey) {
            const keyTarget=path.join(targetCollectorVault,'vault.key');
            assertSafeMutableTarget(keyTarget,'Restore rollback Collector vault key');
            fs.writeFileSync(keyTarget,cleanTargetVaultKey,{mode:0o600});
          }
          const rolledVault=createCollectorVault({root:targetCollectorVault}).status();
          if (rolledVault.secretCount!==0) throw new Error('Restore rollback could not return the clean-host Collector vault to empty state.');
        }

        if (priorConfig) {
          const configDir=ensureSafeManagedDir(path.dirname(configPath),'Restore rollback configuration directory');
          const rollbackConfig=path.join(configDir,path.basename(configPath));
          if (!sameResolvedPath(rollbackConfig,configPath)) {
            throw new Error('Restore rollback configuration target escaped its validated directory.');
          }
          assertSafeMutableTarget(rollbackConfig,'Restore rollback configuration target');
          fs.writeFileSync(rollbackConfig,priorConfig,{mode:0o600});
        } else {
          removeManagedFileIfPresent(configPath,'Restore rollback configuration target');
        }

        if (!rootExisted) {
          const rollbackRoot=assertNoRedirectedExistingPath(root,'Restore rollback data directory');
          const rootStat=lstatIfPresent(rollbackRoot);
          if (rootStat && (!rootStat.isDirectory() || rootStat.isSymbolicLink())) {
            throw new Error('Restore rollback data directory is no longer a safe directory.');
          }
          try {
            const remaining=fs.readdirSync(rollbackRoot);
            if (!remaining.length) fs.rmdirSync(rollbackRoot);
          } catch {}
        }
      }
    } catch (rollbackFailure) {
      rollbackError=String(rollbackFailure?.message || rollbackFailure);
    }
    writeLifecycleState(root,{
      lastRestore:{
        restoreId,
        at:safeNow(),
        source:requestedSourceRoot,
        snapshotSource:sourceRoot,
        sourceSchema:validation.schema.current,
        completeForRestore:validation.completeForRestore,
        externalBootstrapConfirmed:allowExternalBootstrap === true,
        rollbackBackupPath:rollback?.backupDir || null,
        status:rollbackError ? 'rollback-failed' : 'failed-rolled-back',
        error:String(error?.message || error).slice(0,1000),
        rollbackError
      },
      ...(rollbackError ? {restoreHold:restoreHold(restoreId,'rollback',rollbackError)} : {})
    });
    if (rollbackError) {
      throw new Error(`Restore failed and rollback could not be proven: ${rollbackError}. Original restore error: ${String(error?.message || error)}`);
    }
    throw error;
  }
}

export function markRestoreValidationFailed({
  backupDir,
  restoreId,
  dataDir=defaultDataDir(),
  error='Post-restore validation failed.'
} = {}) {
  if (!backupDir) throw new Error('backupDir is required to record restore validation failure.');
  if (!restoreId || typeof restoreId !== 'string') throw new Error('restoreId is required to record restore validation failure.');
  const root=assertNoRedirectedExistingPath(dataDir,'HyperWatch lifecycle data directory');
  const state=readLifecycleState(root);
  const last=state.lastRestore;
  if (!last || last.status !== 'succeeded') {
    throw new Error('Restore validation failure can be recorded only for the latest succeeded restore.');
  }
  const expectedSource=path.resolve(backupDir);
  const recordedSources=[last.snapshotSource,last.source].filter(Boolean).map(value=>path.resolve(value));
  if (!recordedSources.includes(expectedSource)) {
    throw new Error('Restore validation failure source does not match the latest succeeded restore.');
  }
  if (last.restoreId !== restoreId) {
    throw new Error('Restore validation failure attempt does not match the latest succeeded restore.');
  }
  const message=String(error || 'Post-restore validation failed.').slice(0,1000);
  const updated={
    ...last,
    status:'failed-post-restore-validation',
    validationFailedAt:safeNow(),
    error:message
  };
  // Without its host settings the restored application must not be started.
  const cause=message.startsWith('Host reconciliation failed') ? 'host-settings' : 'validation';
  return writeLifecycleState(root,{lastRestore:updated,restoreHold:restoreHold(restoreId,cause,message)}).lastRestore;
}

export function clearRestoreHold({dataDir=defaultDataDir()} = {}) {
  const root=assertNoRedirectedExistingPath(dataDir,'HyperWatch lifecycle data directory');
  const state=readLifecycleState(root);
  // HyperWatch 1.3.7 recorded only the last restore.
  const held=Object.hasOwn(state,'restoreHold') ? state.restoreHold !== null
    : state.lastRestore?.status === 'failed-post-restore-validation';
  if (held) writeLifecycleState(root,{restoreHold:null});
  return {cleared:held};
}

// The integrity check reads the whole database. That takes minutes when it is
// large, so Core asks for it only in another process (readCheckedLifecycleStatus).
export function lifecycleStatus(dataDir=defaultDataDir(),{checkIntegrity=true}={}) {
  const root=assertNoRedirectedExistingPath(dataDir,'HyperWatch lifecycle data directory');
  const databasePath=assertManagedDatabaseArtifacts(dbPathFor(root));
  let schema={current:null,target:CURRENT_SCHEMA_VERSION,migrationRequired:null,supported:false,newerThanSupported:false};
  let database={ok:false,result:'Database not found'};
  if (fs.existsSync(databasePath)) {
    try {
      const db=new DatabaseSync(databasePath,{readOnly:true});
      try {
        if (checkIntegrity) quickCheck(db);
        schema=readSchemaStatus(db);
        database={ok:true,result:'ready'};
      } finally { db.close(); }
    } catch (error) {
      database={ok:false,result:String(error?.message || error)};
    }
  }
  return {
    dataDir:root,
    databasePath,
    database,
    schema,
    lifecycle:readLifecycleState(root)
  };
}
