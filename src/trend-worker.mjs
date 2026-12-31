// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {parentPort,workerData} from 'node:worker_threads';
import {DatabaseSync} from 'node:sqlite';
import {readTrendHistory} from './trend-query.mjs';
import {computeTrendEnrichment} from './trend-calculations.mjs';
import {readOperatorHistory} from './history-query.mjs';
import {buildHistoryFromSnapshots,normalizeHistoryRange} from './history-calculations.mjs';
const db=new DatabaseSync(workerData.databasePath,{readOnly:true});
try {
 if(workerData.kind==='operator-history') {
  const config=normalizeHistoryRange(workerData.range);
  const result=readOperatorHistory(db,workerData.clusterId,new Date(workerData.now-config.hours*3600000).toISOString(),config.bucketSeconds,new Date(workerData.now).toISOString());
  const {snapshots,...coverage}=result;
  parentPort.postMessage({...buildHistoryFromSnapshots(snapshots,{range:config.key}),...coverage});
 } else if(workerData.kind==='trends') {
  parentPort.postMessage(computeTrendEnrichment(readTrendHistory(db,workerData.clusterId,workerData.now),workerData.csvs,workerData.vms,workerData.now));
 } else {throw new Error('Unsupported history worker operation');}
} finally {db.close();}
