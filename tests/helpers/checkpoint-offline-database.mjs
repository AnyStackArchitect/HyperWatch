// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import { existsSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

const filePath = process.argv[2];
if (!filePath || !existsSync(filePath)) {
  throw new Error('Offline WAL checkpoint requires an existing fixture database path.');
}
const database = new DatabaseSync(filePath);
try {
  const state = database.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get();
  if (!state || state.busy !== 0) {
    throw new Error(`Offline WAL checkpoint did not complete: ${JSON.stringify(state)}`);
  }
} finally {
  database.close();
}
