// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {asciiJson} from '../src/ascii-json.mjs';
import {clearRestoreHold, createBackup, lifecycleStatus, markRestoreValidationFailed, prepareLifecycle, restoreBackup, validateBackup} from '../src/lifecycle.mjs';
import {assertSupportedNodeVersion} from '../src/runtime-version.mjs';

assertSupportedNodeVersion();

const __dirname=path.dirname(fileURLToPath(import.meta.url));
const packageJson=JSON.parse(fs.readFileSync(path.resolve(__dirname,'../package.json'),'utf8'));
const [command,...args]=process.argv.slice(2);

const print=value=>process.stdout.write(asciiJson(value)+'\n');

try {
  if (command === 'status') {
    print(lifecycleStatus());
  } else if (command === 'prepare') {
    print(prepareLifecycle({appVersion:packageJson.version}));
  } else if (command === 'backup') {
    const reason=args[0] || 'cli';
    const backupAppVersion=String(args[1] || packageJson.version);
    const backupRoot=args[2] ? path.resolve(String(args[2])) : null;
    if (!/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/.test(backupAppVersion)) {
      throw new Error('backup app version is invalid.');
    }
    const result=createBackup({appVersion:backupAppVersion,reason,backupRoot});
    print({
      backupDir:result.backupDir,
      manifest:result.manifest,
      validation:{ok:result.validation.ok,completeForRestore:result.validation.completeForRestore,sameHostRollbackReady:result.validation.sameHostRollbackReady,warning:result.validation.warning}
    });
  } else if (command === 'validate-backup') {
    if (!args[0]) throw new Error('validate-backup requires a backup directory.');
    const result=validateBackup(args[0]);
    print({
      ok:result.ok,
      completeForRestore:result.completeForRestore,
      sameHostRollbackReady:result.sameHostRollbackReady,
      gatewayRecovery:result.gatewayRecovery,
      requiredExternalMaterial:result.requiredExternalMaterial,
      winRmRecoveryTargets:result.winRmRecoveryTargets,
      warning:result.warning,
      schema:result.schema,
      manifest:result.manifest
    });
  } else if (command === 'restore') {
    if (!args[0]) throw new Error('restore requires a backup directory.');
    print(restoreBackup({
      backupDir:args[0],
      requestedSource:args[1] || args[0],
      appVersion:packageJson.version,
      allowExternalBootstrap:process.env.HYPERWATCH_EXTERNAL_BOOTSTRAP_READY==='true'
    }));
  } else if (command === 'mark-restore-validation-failed') {
    if (!args[0] || !args[1]) throw new Error('mark-restore-validation-failed requires a backup directory and restore ID.');
    print(markRestoreValidationFailed({backupDir:args[0],restoreId:args[1],error:args[2] || 'Post-restore validation failed.'}));
  } else if (command === 'clear-restore-hold') {
    print(clearRestoreHold());
  } else {
    throw new Error('Usage: node scripts/hyperwatch-lifecycle.mjs <status|prepare|backup [reason] [app-version] [backup-root]|validate-backup <dir>|restore <snapshot-dir> [requested-source]|mark-restore-validation-failed <dir> <restore-id> [error]|clear-restore-hold>');
  }
} catch (error) {
  process.stderr.write(String(error?.message || error)+'\n');
  process.exitCode=1;
}
