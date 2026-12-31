// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,stat} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

test('application logger writes and rotates retained files without failing when retention is full', async () => {
  const temp=await mkdtemp(path.join(os.tmpdir(),'hyperwatch-log-'));
  const originalLog=console.log;
  const originalError=console.error;
  process.env.HYPERWATCH_DATA_DIR=temp;
  process.env.HYPERWATCH_LOG_MAX_BYTES=String(1024*1024);
  process.env.HYPERWATCH_LOG_KEEP_FILES='2';
  console.log=()=>{};
  console.error=()=>{};
  try {
    const {log,logFilePath}=await import(`../src/log.mjs?rotation=${Date.now()}`);
    const payload='x'.repeat(1024*1024+1024);
    log.info(payload);
    log.info(payload);
    log.info(payload);
    const current=logFilePath();
    await stat(current);
    await stat(current+'.1');
    await stat(current+'.2');
    await assert.rejects(stat(current+'.3'));
  } finally {
    console.log=originalLog;
    console.error=originalError;
    delete process.env.HYPERWATCH_LOG_MAX_BYTES;
    delete process.env.HYPERWATCH_LOG_KEEP_FILES;
    await rm(temp,{recursive:true,force:true,maxRetries:5,retryDelay:100});
  }
});
