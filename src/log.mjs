// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs';
import path from 'node:path';

const dataDir = process.env.HYPERWATCH_DATA_DIR || path.resolve('data');
const logDir = process.env.HYPERWATCH_LOG_DIR || path.join(dataDir, 'logs');
const logPath = path.join(logDir, 'hyperwatch.log');
const maxBytes = Math.max(1024 * 1024, Math.min(100 * 1024 * 1024, Number(process.env.HYPERWATCH_LOG_MAX_BYTES) || 5 * 1024 * 1024));
const keepFiles = Math.max(1, Math.min(10, Math.trunc(Number(process.env.HYPERWATCH_LOG_KEEP_FILES) || 5)));

function ensureDir() {
  fs.mkdirSync(logDir, {recursive:true});
}

function rotateIfNeeded() {
  try {
    if (!fs.existsSync(logPath) || fs.statSync(logPath).size < maxBytes) return;
    const oldest = `${logPath}.${keepFiles}`;
    if (fs.existsSync(oldest)) fs.rmSync(oldest, {force:true});
    for (let index = keepFiles - 1; index >= 1; index--) {
      const from = `${logPath}.${index}`;
      const to = `${logPath}.${index + 1}`;
      if (fs.existsSync(from)) fs.renameSync(from, to);
    }
    if (fs.existsSync(logPath)) fs.renameSync(logPath, `${logPath}.1`);
  } catch {
    // Logging must never take down the monitoring service.
  }
}

function serialize(value) {
  if (value instanceof Error) return value.stack || value.message;
  if (typeof value === 'string') return value;
  try { return JSON.stringify(value); } catch { return String(value); }
}

function write(level, args) {
  const line = `${new Date().toISOString()} ${level.toUpperCase()} ${args.map(serialize).join(' ')}\n`;
  try {
    ensureDir();
    rotateIfNeeded();
    fs.appendFileSync(logPath, line, 'utf8');
  } catch {
    // Console output remains as the fallback.
  }
  const sink = level === 'error' ? console.error : level === 'warn' ? console.warn : console.log;
  sink(...args);
}

export const log = {
  info: (...args) => write('info', args),
  warn: (...args) => write('warn', args),
  error: (...args) => write('error', args)
};

export const logFilePath = () => logPath;
