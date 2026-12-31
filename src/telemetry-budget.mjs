// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// A monitored host controls the size of its own telemetry. These limits bound what
// one environment can keep in the database, so a compromised host cannot fill the
// management server's disk. Budgets are per environment: a noisy host can only
// evict its own history.
const MIB=1024*1024;
const DAY=86400000;
// The setting can lower the limit of one environment, but never raise it.
const MAX_SNAPSHOT_BUDGET_MIB=2048;
const configured=Number(process.env.HYPERWATCH_SNAPSHOT_BUDGET_MIB);

export const SNAPSHOT_RETENTION_DAYS=30;
export const SNAPSHOT_BUDGET_BYTES=(Number.isFinite(configured)&&configured>0
  ? Math.max(64,Math.min(MAX_SNAPSHOT_BUDGET_MIB,Math.round(configured)))
  : MAX_SNAPSHOT_BUDGET_MIB)*MIB;
// Matches the Collector IPC response limit. Core adds retained alerts to the payload.
export const MAX_SNAPSHOT_BYTES=24*MIB;
export const MAX_ACTIVE_ALERTS=20000;
export const MAX_CLOSED_ALERTS=10000;
export const MAX_PENDING_NOTIFICATIONS=10000;
const MAX_ALERT_IDENTITY_CHARS=2048;
const MAX_ALERT_MESSAGE_CHARS=8000;
// One pass runs on the Core thread inside the poll transaction, so bound its work.
const PASS_BYTES=256*MIB;

function limitError(message){
  const error=new Error(message);
  error.code='HYPERWATCH_TELEMETRY_LIMIT';
  return error;
}

export function assertActiveAlertCount(count){
  if(count>MAX_ACTIVE_ALERTS)throw limitError(
    `HyperWatch rejected this poll: ${count} active alerts exceed the limit of ${MAX_ACTIVE_ALERTS} for one environment.`);
}

export function boundedAlerts(alerts){
  const list=Array.isArray(alerts)?alerts:[];
  assertActiveAlertCount(list.length);
  return list.map(alert=>{
    for(const field of ['fingerprint','resource','title','category','severity','resourceKind']){
      if(String(alert?.[field] ?? '').length>MAX_ALERT_IDENTITY_CHARS)throw limitError(
        `HyperWatch rejected this poll: an alert ${field} exceeds ${MAX_ALERT_IDENTITY_CHARS} characters.`);
    }
    // Identity fields cannot be shortened without merging alerts. Message text can.
    return typeof alert?.message==='string'&&alert.message.length>MAX_ALERT_MESSAGE_CHARS
      ? {...alert,message:alert.message.slice(0,MAX_ALERT_MESSAGE_CHARS-1)+'…'}
      : alert;
  });
}

export function serializeSnapshot(snapshot){
  const json=JSON.stringify(snapshot);
  const bytes=Buffer.byteLength(json);
  if(bytes>MAX_SNAPSHOT_BYTES)throw limitError(
    `HyperWatch rejected this poll: the snapshot is ${(bytes/MIB).toFixed(1)} MiB and the limit is ${MAX_SNAPSHOT_BYTES/MIB} MiB.`);
  return {json,bytes};
}

// Keep what the charts and trends read: every sample for 24 hours, 5-minute samples
// for 7 days, hourly samples after that. Remove extra samples first, then the oldest.
export function snapshotEvictionOrder(rows,now){
  const redundant=[],remaining=[],seen=new Set();
  for(let i=rows.length-1;i>=0;i--){
    const at=Date.parse(rows[i].collected_at);
    const age=now-at;
    const seconds=age>7*DAY?3600:age>DAY?300:0;
    const bucket=seconds?seconds+':'+Math.floor(at/1000/seconds):null;
    if(bucket&&seen.has(bucket))redundant.push(rows[i]);
    else{if(bucket)seen.add(bucket);remaining.push(rows[i]);}
  }
  // The newest sample is the current state and is never evicted.
  return [...redundant.reverse(),...remaining.slice(1).reverse()];
}

const totals=new WeakMap();
const totalsFor=db=>{
  if(!totals.has(db))totals.set(db,new Map());
  return totals.get(db);
};

export const forgetSnapshotTotal=(db,clusterId)=>totalsFor(db).delete(clusterId);

// Call inside the transaction that inserted the snapshot. Run the returned commit()
// only after COMMIT, so a rollback leaves the cached total correct. Without a new
// snapshot, set expire to false, because every sample there is may be older than the
// retention time, and pass the id of the current one in keep.
export function enforceSnapshotBudget(db,clusterId,insertedBytes,{now=Date.now(),budgetBytes=SNAPSHOT_BUDGET_BYTES,passBytes=PASS_BYTES,expire=true,keep=null}={}){
  const cache=totalsFor(db);
  const expired=!expire?0:db.prepare('DELETE FROM snapshots WHERE cluster_id=? AND collected_at<? RETURNING octet_length(payload_json) AS bytes')
    .all(clusterId,new Date(now-SNAPSHOT_RETENTION_DAYS*DAY).toISOString())
    .reduce((sum,row)=>sum+Number(row.bytes),0);
  let total=cache.has(clusterId)
    ? cache.get(clusterId)+insertedBytes-expired
    : Number(db.prepare('SELECT COALESCE(SUM(octet_length(payload_json)),0) AS bytes FROM snapshots WHERE cluster_id=?').get(clusterId).bytes);
  let evicted=0;
  if(total>budgetBytes){
    const rows=db.prepare('SELECT id,collected_at,octet_length(payload_json) AS bytes FROM snapshots WHERE cluster_id=? ORDER BY collected_at,id').all(clusterId);
    total=rows.reduce((sum,row)=>sum+Number(row.bytes),0);
    // Stop below the budget so a steady environment does not rescan on every poll.
    // Always free more than was inserted, so an oversized database converges.
    const excess=total-Math.floor(budgetBytes*0.9);
    const goal=total>budgetBytes?Math.min(excess,Math.max(passBytes,insertedBytes*2)):0;
    const remove=db.prepare('DELETE FROM snapshots WHERE id=?');
    let freed=0;
    for(const row of goal>0?snapshotEvictionOrder(rows,now):[]){
      if(freed>=goal)break;
      if(row.id===keep)continue;
      remove.run(row.id);
      freed+=Number(row.bytes);evicted++;
    }
    total-=freed;
  }
  return {evicted,totalBytes:total,commit:()=>cache.set(clusterId,total)};
}

// Closed alerts are kept until the per-environment limit. An alert that still has a
// queued email stays, because delivery reads its receipt.
export function pruneClosedAlerts(db,clusterId,limit=MAX_CLOSED_ALERTS){
  const rows=db.prepare(`SELECT fingerprint FROM alerts WHERE cluster_id=? AND active=0
    ORDER BY last_seen_at DESC,fingerprint LIMIT -1 OFFSET ?`).all(clusterId,limit);
  if(!rows.length)return 0;
  const queued=db.prepare('SELECT 1 FROM notification_outbox WHERE fingerprint=? LIMIT 1');
  const terminal=db.prepare('DELETE FROM settings WHERE key=?');
  const receipt=db.prepare('DELETE FROM notification_state WHERE fingerprint=?');
  const remove=db.prepare('DELETE FROM alerts WHERE fingerprint=? AND active=0');
  let removed=0;
  for(const {fingerprint} of rows){
    if(queued.get(fingerprint))continue;
    terminal.run('alert-terminal:'+fingerprint);
    receipt.run(fingerprint);
    removed+=Number(remove.run(fingerprint).changes||0);
  }
  return removed;
}

export function pruneHeldNotifications(db,clusterId,limit=MAX_PENDING_NOTIFICATIONS){
  return Number(db.prepare(`DELETE FROM suppressed_notifications WHERE id IN (
    SELECT id FROM suppressed_notifications WHERE cluster_id=? AND released_at IS NULL
    ORDER BY id DESC LIMIT -1 OFFSET ?)`).run(clusterId,limit).changes||0);
}
