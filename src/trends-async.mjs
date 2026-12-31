// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import path from 'node:path';
import {runHistoryJob} from './history-job.mjs';
import {computeTrendEnrichment} from './trend-calculations.mjs';

export async function enrichTrendsAsync(clusterId,csvs,vms){
 const now=Date.now();
 const workerData={databasePath:path.join(process.env.HYPERWATCH_DATA_DIR||path.resolve('data'),'hyperwatch.db'),clusterId,now,
  csvs:csvs.map(({name,sizeBytes,freeBytes})=>({name,sizeBytes,freeBytes})),vms:vms.map(({id,host})=>({id,host}))};
 const unavailable=()=>computeTrendEnrichment({csvHistory:[],moveHistory:[],historyReadFailures:1,historyLimited:true},workerData.csvs,workerData.vms,now);
 let result;
 try{result=await runHistoryJob({...workerData,kind:'trends'});}
 catch{result=unavailable();}
 result.csvs.forEach((row,i)=>Object.assign(csvs[i],row));
 result.vms.forEach((row,i)=>Object.assign(vms[i],row));
 return{historyReadFailures:result.historyReadFailures,historyLimited:result.historyLimited};
}
