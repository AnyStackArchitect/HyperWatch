// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Synthetic, repeatable evidence against real SQLite, trend workers and HTTP routes.
// With no arguments both retained-history workloads run in fresh child processes.
// These are review-test budgets, not production latency or capacity guarantees.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import net from 'node:net';
import {spawn, spawnSync, execFileSync} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';

const root = fileURLToPath(new URL('..', import.meta.url));
const script = fileURLToPath(import.meta.url);
const args = process.argv.slice(2);
let days;
if (args.length) {
  if (args.length !== 2 || args[0] !== '--days' || !['7', '30'].includes(args[1])) {
    console.error('Usage: node tests/review-history-benchmark.mjs [--days 7|30]');
    process.exit(1); // Reject before creating a fixture, database, server or child.
  }
  days = Number(args[1]);
}
const gitRead = (...args) => execFileSync(
  'git',
  ['-c', `safe.directory=${root}`, ...args],
  {cwd: root, encoding: 'utf8'}
);
const identity = () => ({
  // Self-hosted runners can legitimately retain a workspace owned by the runner service identity.
  // Scope Git's ownership exception to this exact checked-out root for read-only identity checks.
  commit: gitRead('rev-parse', 'HEAD').trim(),
  tree: gitRead('rev-parse', 'HEAD^{tree}').trim(),
  dirty: Boolean(gitRead('status', '--porcelain').trim())
});
const budgets = Object.freeze({
  startupMs: 30000, trendMs: 10000, historyMs: 10000, healthMaxMs: 2000,
  maxObservedTimerGapMs: 2000, mainHeapGrowthBytes: 128 * 1024 ** 2
});
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));

if (days === undefined) {
  const before = identity();
  const report = {kind: 'synthetic-retained-history-full-gate', ...before,
    node: process.version, platform: process.platform, budgets, workloads: [], verdict: 'FAIL'};
  for (const count of [7, 30]) {
    const child = spawnSync(process.execPath, [script, '--days', String(count)], {
      cwd: root, encoding: 'utf8', timeout: 180000, maxBuffer: 4 * 1024 ** 2, windowsHide: true
    });
    let result;
    try { result = JSON.parse(child.stdout || ''); }
    catch { result = {days: count, verdict: 'FAIL', error: 'Workload did not emit valid JSON evidence.'}; }
    if (child.error || child.status !== 0 || result.verdict !== 'PASS' || result.days !== count ||
        result.commit !== before.commit || result.tree !== before.tree || result.dirty !== before.dirty) {
      result.verdict = 'FAIL';
      result.executionError = child.error?.message || ('Workload exit code: ' + child.status);
      result.stderr = (child.stderr || '').slice(-8000);
    }
    report.workloads.push(result);
  }
  const after = identity();
  report.candidateUnchanged = JSON.stringify(before) === JSON.stringify(after);
  report.verdict = report.candidateUnchanged && report.workloads.length === 2 &&
    report.workloads.every(item => item.verdict === 'PASS') ? 'PASS' : 'FAIL';
  console.log(JSON.stringify(report, null, 2));
  process.exitCode = report.verdict === 'PASS' ? 0 : 1;
} else {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hw-history-benchmark-'));
  process.env.HYPERWATCH_DATA_DIR = dir;
  let db, child, appError, timer;
  let logs = '';
  const report = {kind: 'synthetic-production-worker-and-history-HTTP', ...identity(),
    node: process.version, platform: process.platform, days, budgets, verdict: 'FAIL',
    notProven: ['Real Hyper-V collection', 'Windows/IIS/AD acceptance', 'Production latency SLA', 'Server-process peak heap']};
  try {
    ({db} = await import('../src/db.mjs'));
    const {enrichTrendsAsync} = await import('../src/trends.mjs');
    const {capacityModel} = await import('../src/health.mjs');
    const samples = days * 288, vmCount = 1024, csvCount = 24, hostCount = 16, GiB = 1024 ** 3;
    const now = Date.now();
    const nodes = Array.from({length: hostCount}, (_, i) => ({name: 'N' + i, state: 'Up',
      logicalProcessorCount: 64, cpuPercent: 25, memoryTotalBytes: 128 * GiB, memoryFreeBytes: 64 * GiB}));
    const vms = Array.from({length: vmCount}, (_, i) => ({
      id: '00000000-0000-4000-8000-' + String(i).padStart(12, '0'), name: 'APP-' + i,
      host: 'N' + (i % hostCount), state: 'Running', cpuPercent: 10, memoryAssignedBytes: GiB,
      memoryStartupBytes: GiB, checkpointCount: 0, checkpointStatusKnown: true,
      storageStatusKnown: true, guestNetworkStatusKnown: true, ipAddresses: [], metadata: 'x'.repeat(80)
    }));
    const capacity = capacityModel(nodes, vms, {vmInventoryComplete: true, vmInventoryExpectedCount: vmCount});
    db.prepare('INSERT INTO clusters(id,name,endpoint,poll_interval_seconds,enabled,created_at) VALUES(?,?,?,?,?,?)')
      .run('benchmark', 'Synthetic load', 'benchmark.example.test', 300, 0, new Date(now).toISOString());
    const insert = db.prepare('INSERT INTO snapshots(cluster_id,collected_at,payload_json) VALUES(?,?,?)');
    let sourceBytes = 0;
    const seedStart = performance.now();
    db.exec('BEGIN');
    for (let i = 0; i < samples; i++) {
      const at = new Date(now - (samples - i) * 300000).toISOString();
      const csvs = Array.from({length: csvCount}, (_, n) => ({name: 'CSV-' + n, sizeBytes: 2048 * GiB,
        freeBytes: (1500 + n) * GiB - i / 288 * (n + 1) * 10 * 1024 ** 2,
        usedPercent: 25, latencyMs: 1, readIops: 5, writeIops: 5}));
      const payload = JSON.stringify({clusterId: 'benchmark', clusterName: 'Synthetic load', collectedAt: at,
        health: {score: 100}, nodes, csvs, vms, capacity, cau: null});
      sourceBytes += Buffer.byteLength(payload);
      insert.run('benchmark', at, payload);
    }
    db.exec('COMMIT');
    db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    Object.assign(report, {samples, vmCount, csvCount, hostCount, sourceBytes,
      databaseBytes: fs.statSync(path.join(dir, 'hyperwatch.db')).size, seedMs: performance.now() - seedStart});
    const csvs = Array.from({length: csvCount}, (_, n) => ({name: 'CSV-' + n, sizeBytes: 2048 * GiB, freeBytes: 1400 * GiB}));
    let ticks = 0, maxGap = 0, previous = performance.now();
    const beforeHeap = process.memoryUsage().heapUsed;
    let peakHeap = beforeHeap;
    timer = setInterval(() => {
      const next = performance.now();
      maxGap = Math.max(maxGap, next - previous); previous = next; ticks++;
      peakHeap = Math.max(peakHeap, process.memoryUsage().heapUsed);
    }, 5);
    const trendStart = performance.now();
    const trend = await enrichTrendsAsync('benchmark', csvs, vms.map(({id, host}) => ({id, host})));
    report.trendMs = performance.now() - trendStart;
    clearInterval(timer); timer = null;
    peakHeap = Math.max(peakHeap, process.memoryUsage().heapUsed);
    Object.assign(report, {eventLoopTicksDuringWorker: ticks, maxObservedTimerGapMs: maxGap,
      mainHeapGrowthBytes: Math.max(0, peakHeap - beforeHeap)});
    assert.equal(trend.historyReadFailures, 0);
    assert.ok(ticks > 0, 'Event loop must progress during production trend work.');
    for (const [n, row] of csvs.entries()) {
      assert.ok(Math.abs(row.forecastGrowthBytesPerDay - (n + 1) * 10 * 1024 ** 2) < 10, 'Known growth answer: ' + row.name);
      assert.ok(row.forecastSampleCount <= 129);
    }

    // The benchmark now hands ownership of the fixture to a real HyperWatch
    // server process. Close the seeding connection first so the runtime singleton
    // lease models an actual process handoff instead of two live owners.
    db.close();
    db = null;

    const listener = net.createServer();
    listener.listen(0, '127.0.0.1'); await once(listener, 'listening');
    const port = listener.address().port; await new Promise(resolve => listener.close(resolve));
    child = spawn(process.execPath, ['src/bootstrap.mjs'], {cwd: root, env: {
      ...process.env, NODE_ENV: 'test', PORT: String(port), HYPERWATCH_BIND: '127.0.0.1',
      HYPERWATCH_LOG_DIR: path.join(dir, 'logs'), HYPERWATCH_COLLECTOR_MODE: 'mock',
      HYPERWATCH_SEED_DEMO: 'false', HYPERWATCH_AUTH_MODE: 'disabled', HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK: 'true'
    }, stdio: ['ignore', 'pipe', 'pipe']});
    child.on('error', error => {appError = error;});
    child.stdout.on('data', chunk => {logs = (logs + chunk).slice(-12000);});
    child.stderr.on('data', chunk => {logs = (logs + chunk).slice(-12000);});
    const base = 'http://127.0.0.1:' + port;
    const startupStart = performance.now();
    const request = async (route, timeoutMs = 15000) => {
      const started = performance.now();
      const response = await fetch(base + route, {signal: AbortSignal.timeout(timeoutMs)});
      const text = await response.text();
      assert.equal(response.status, 200, route + ': ' + text.slice(0, 1000));
      return {ms: performance.now() - started, data: JSON.parse(text)};
    };
    // Runtime startup intentionally validates the entire retained database before
    // binding HTTP. Measure that separately from steady-state worker/API budgets.
    let ready = false;
    while (performance.now() - startupStart < budgets.startupMs) {
      if (appError || child.exitCode !== null || child.signalCode !== null) throw new Error('Server failed to start: ' + (appError?.message || logs));
      try { await request('/api/health', 1000); ready = true; break; } catch { await pause(40); }
    }
    report.startupMs = performance.now() - startupStart;
    assert.ok(ready, 'Server readiness: ' + logs);
    let historyPending = true;
    const healthTimes = [];
    const probes = (async () => {
      while (historyPending) { healthTimes.push((await request('/api/health')).ms); await pause(15); }
    })();
    // Observe failures immediately, then propagate them after the history request settles.
    let probeError;
    const observedProbes = probes.catch(error => {probeError = error;});
    let history;
    try { history = await request('/api/history?clusterId=benchmark&range=' + days + 'd'); }
    finally { historyPending = false; await observedProbes; }
    if (probeError) throw probeError;
    assert.ok(history.data.sampledPoints > 0 && history.data.sampledPoints <= 512);
    assert.equal(history.data.csvs.length, csvCount);
    assert.ok(history.data.historyLimited, 'Full inventory size must trigger explicit byte-budget sampling.');
    assert.ok(!JSON.stringify(history.data).includes('metadata'), 'Unrelated VM metadata must not enter public history.');
    assert.ok(healthTimes.length > 0, 'Health must be requested concurrently, not only after history.');
    const sorted = [...healthTimes].sort((a, b) => a - b);
    Object.assign(report, {historyMs: history.ms, historySamples: history.data.sampledPoints,
      historyOmitted: history.data.omittedSamples, forecastSamples: csvs[0].forecastSampleCount,
      healthRequestsDuringHistory: healthTimes.length, healthMaxMs: Math.max(...healthTimes),
      healthP95Ms: sorted[Math.floor((sorted.length - 1) * 0.95)]});
    for (const [metric, limit] of Object.entries(budgets)) {
      assert.ok(Number.isFinite(report[metric]) && report[metric] < limit,
        metric + ' exceeded its fixed review budget: ' + report[metric] + ' >= ' + limit);
    }
    report.verdict = 'PASS';
  } catch (error) {
    report.error = String(error.stack || error); report.appLog = logs; process.exitCode = 1;
  } finally {
    if (timer) clearInterval(timer);
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      const exited = once(child, 'exit'); child.kill('SIGTERM');
      await Promise.race([exited, pause(3000)]);
      if (child.exitCode === null && child.signalCode === null) child.kill('SIGKILL');
      await exited;
    }
    try { db?.close(); }
    finally { fs.rmSync(dir, {recursive: true, force: true, maxRetries: 10, retryDelay: 100}); }
    console.log(JSON.stringify(report, null, 2));
  }
}
