// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {db} from './db.mjs';
import {readTrendHistory} from './trend-query.mjs';
import {computeTrendEnrichment} from './trend-calculations.mjs';
export {robustCapacityForecast} from './trend-calculations.mjs';
export {enrichTrendsAsync} from './trends-async.mjs';
export function enrichTrends(clusterId,csvs,vms){return computeTrendEnrichment(readTrendHistory(db,clusterId),csvs,vms);}
