// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import path from 'node:path';
import {db} from './db.mjs';
import {readOperatorHistory} from './history-query.mjs';
import {runHistoryJob} from './history-job.mjs';
import {buildHistoryFromSnapshots,normalizeHistoryRange} from './history-calculations.mjs';
export {buildHistoryFromSnapshots,normalizeHistoryRange} from './history-calculations.mjs';

// The synchronous form remains for internal callers and deterministic tests.
// HTTP uses the bounded worker below; it does not hydrate history on the server loop.
export function getClusterHistory(clusterId,range='24h',now=Date.now()){
 const config=normalizeHistoryRange(range);
 const result=readOperatorHistory(db,clusterId,new Date(now-config.hours*3600000).toISOString(),config.bucketSeconds,new Date(now).toISOString());
 const {snapshots,...coverage}=result;
 return {...buildHistoryFromSnapshots(snapshots,{range:config.key}),...coverage};
}
export async function getClusterHistoryAsync(clusterId,range='24h',now=Date.now()){
 const config=normalizeHistoryRange(range);
 return runHistoryJob({kind:'operator-history',databasePath:path.join(process.env.HYPERWATCH_DATA_DIR||path.resolve('data'),'hyperwatch.db'),clusterId,range:config.key,now});
}
