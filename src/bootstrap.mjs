// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {log} from './log.mjs';

try {
  await import('./server.mjs');
} catch (error) {
  log.error('HyperWatch startup failed:', error);
  process.exitCode = 1;
}
