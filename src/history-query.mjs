// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Operator history never needs VM inventory. Keep it in SQLite, project only
// plotted telemetry, and disclose every sample omitted by the work budget.
const MAX_POINTS=512;
const MAX_ROW_BYTES=8*1024*1024;
const MAX_READ_BYTES=32*1024*1024;
const MAX_PROJECTED_BYTES=16*1024*1024;
const evenly=(rows,count)=>rows.length<=count?rows:Array.from({length:count},(_,i)=>rows[Math.round(i*(rows.length-1)/(count-1))]);

export function readOperatorHistory(db,clusterId,sinceIso,bucketSeconds=300,untilIso=new Date().toISOString()) {
 const bucket=Math.max(1,Number(bucketSeconds)||300);
 const rows=db.prepare(`SELECT id,collected_at FROM (
   SELECT id,collected_at,
     ROW_NUMBER() OVER (
       PARTITION BY CAST(CAST(strftime('%s',collected_at) AS INTEGER)/? AS INTEGER)
       ORDER BY collected_at DESC,id DESC
     ) AS sample_rank
   FROM snapshots WHERE cluster_id=? AND collected_at>=? AND collected_at<=?
 ) WHERE sample_rank=1 ORDER BY collected_at DESC LIMIT 4097`).all(bucket,clusterId,sinceIso,untilIso).reverse();
 // Select metadata before touching retained payloads; the window must not read every VM inventory.
 const size=db.prepare('SELECT length(CAST(payload_json AS BLOB)) AS bytes FROM snapshots WHERE id=?');
 let selected=evenly(rows,MAX_POINTS).map(row=>({...row,bytes:Number(size.get(row.id)?.bytes ?? Infinity)}));
 let corruptSamples=0;
 const within=selected.filter(row=>row.bytes<=MAX_ROW_BYTES);
 const oversized=selected.length-within.length;
 selected=within;
 while(selected.length>2&&selected.reduce((sum,row)=>sum+row.bytes,0)>MAX_READ_BYTES) {
   selected=evenly(selected,Math.max(2,Math.floor(selected.length/2)));
 }
 const projection=db.prepare(`SELECT json_object(
   'clusterId',cluster_id,'collectedAt',collected_at,
   'clusterName',json_extract(payload_json,'$.clusterName'),
   'targetType',json_extract(payload_json,'$.targetType'),
   'health',json_extract(payload_json,'$.health'),
   'capacity',json_extract(payload_json,'$.capacity'),
   'placement',json_extract(payload_json,'$.placement'),
   'nodes',json_extract(payload_json,'$.nodes'),
   'csvs',json_extract(payload_json,'$.csvs'),
   'cau',json_extract(payload_json,'$.cau')
 ) AS payload FROM snapshots WHERE id=? AND json_valid(payload_json) AND json_type(payload_json)='object'`);
 const snapshots=[];
 let projectedBytes=0,omittedForOutput=0;
 for(const row of selected) {
   try {
     const text=projection.get(row.id)?.payload;
     if(typeof text!=='string')throw new Error('Invalid historical snapshot');
     const bytes=Buffer.byteLength(text);
     if(projectedBytes+bytes>MAX_PROJECTED_BYTES){omittedForOutput++;continue;}
     const snapshot=JSON.parse(text);
     if(snapshot.nodes!=null&&!Array.isArray(snapshot.nodes))throw new Error('Invalid historical host inventory');
     if(snapshot.csvs!=null&&!Array.isArray(snapshot.csvs))throw new Error('Invalid historical CSV inventory');
     projectedBytes+=bytes;snapshots.push(snapshot);
   } catch {corruptSamples++;}
 }
 const omittedSamples=rows.length-selected.length+omittedForOutput;
 return {snapshots,corruptSamples,totalSamples:rows.length,limited:omittedSamples>0||rows.length===4097,historyLimited:omittedSamples>0||rows.length===4097,
   omittedSamples,oversizedSamples:oversized,projectedBytes,
   limitation:omittedSamples>0||rows.length===4097?'History was sampled or omitted to stay within the explicit point and byte budget.':null};
}
