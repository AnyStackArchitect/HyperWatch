// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Return only fields consumed by trends; full historical inventories never enter JS.
const evenly=(rows,count)=>rows.length<=count?rows:Array.from({length:count},(_,i)=>rows[Math.round(i*(rows.length-1)/(count-1))]);
export function readTrendHistory(db,clusterId,now=Date.now()){
 let historyReadFailures=0,historyLimited=false;
 const coverage={};
 const configured=db.prepare('SELECT poll_interval_seconds FROM clusters WHERE id=?').get(clusterId)?.poll_interval_seconds;
 const interval=Number(configured);
 const pollIntervalSeconds=Number.isFinite(interval)&&interval>=30&&interval<=3600?interval:60;
 const read=(days,limit,kind)=>{
  const priorFailures=historyReadFailures;
  const rows=db.prepare(`SELECT id,collected_at FROM snapshots WHERE cluster_id=? AND collected_at>=? AND collected_at<=?
    ORDER BY collected_at DESC,id DESC LIMIT 20161`).all(clusterId,new Date(now-days*86400000).toISOString(),new Date(now).toISOString()).reverse();
  // Select only indexed metadata before reading payload sizes.
  const size=db.prepare('SELECT octet_length(payload_json) AS bytes FROM snapshots WHERE id=?');
  let selected=evenly(rows,limit).map(row=>({...row,bytes:Number(size.get(row.id)?.bytes ?? Infinity)}));
  const within=selected.filter(row=>row.bytes<=8*1024*1024);
  if(within.length!==selected.length)historyReadFailures++;
  selected=within;
  while(selected.length>2&&selected.reduce((sum,row)=>sum+row.bytes,0)>32*1024*1024)selected=evenly(selected,Math.max(2,Math.floor(selected.length/2)));
  historyLimited ||= selected.length<rows.length;
  // json_extract converts JSON booleans to SQL integers. Reject them before
  // projection so the forecast cannot mistake false/true for measured 0/1.
  const telemetry=field=>`CASE WHEN json_type(j.value,'$.${field}') IN ('true','false') THEN NULL ELSE json_extract(j.value,'$.${field}') END`;
  const fields=kind==='csvs'
    ? `json_object('name',json_extract(j.value,'$.name'),'sizeBytes',${telemetry('sizeBytes')},'freeBytes',${telemetry('freeBytes')})`
    : "json_object('id',json_extract(j.value,'$.id'),'host',json_extract(j.value,'$.host'))";
  const statement=db.prepare(`SELECT json_group_array(${fields}) AS items FROM snapshots s,json_each(s.payload_json,'$.${kind}') j WHERE s.id=?`);
  const result=[];
  for(const row of selected){
   try{const items=JSON.parse(statement.get(row.id).items);if(!Array.isArray(items))throw Error('Malformed projection');result.push({collectedAt:row.collected_at,[kind]:items});}
   catch{historyReadFailures++;}
  }
  coverage[kind]={limited:selected.length<rows.length,readFailures:historyReadFailures-priorFailures,times:rows.map(row=>Date.parse(row.collected_at))};
  return result;
 };
 const csvHistory=read(7,129,'csvs');
 // A day of 30-second polls is 2,880 rows. The margin covers manual refreshes,
 // because a skipped observation could hide a move. Byte limits still apply.
 const moveHistory=read(1,5761,'vms');
 return{csvHistory,moveHistory,historyReadFailures,historyLimited,pollIntervalSeconds,expectedMoveIntervalSeconds:pollIntervalSeconds,
  csvHistoryLimited:coverage.csvs.limited,moveHistoryLimited:coverage.vms.limited,movePollTimes:coverage.vms.times,
  csvHistoryReadFailures:coverage.csvs.readFailures,moveHistoryReadFailures:coverage.vms.readFailures};
}
