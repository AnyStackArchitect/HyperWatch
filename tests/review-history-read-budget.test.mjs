// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Real SQLite queries with an observed payload view. Metadata-only reads do not
// invoke the observer; selecting a payload records its stable row identity.
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readOperatorHistory} from '../src/history-query.mjs';
import {readTrendHistory} from '../src/trend-query.mjs';

function fixture() {
 const db=new DatabaseSync(':memory:');
 const seen=new Set();
 db.function('observe_payload',(id,payload)=>{seen.add(id);return payload;});
 db.exec(`
  CREATE TABLE retained (id INTEGER PRIMARY KEY,cluster_id TEXT,collected_at TEXT,payload_json TEXT);
  CREATE INDEX retained_cluster_time ON retained(cluster_id,collected_at DESC);
  CREATE VIEW snapshots AS SELECT id,cluster_id,collected_at,observe_payload(id,payload_json) AS payload_json FROM retained;
  CREATE TABLE clusters(id TEXT PRIMARY KEY,poll_interval_seconds INTEGER);
  INSERT INTO clusters VALUES('fixture',300);
 `);
 const at=Date.parse('2026-09-29T12:00:00Z');
 const insert=db.prepare('INSERT INTO retained VALUES(?,?,?,?)');
 db.exec('BEGIN');
 for(let i=0;i<8640;i++) {
  const collectedAt=new Date(at-(8640-i)*300000).toISOString();
  insert.run(i+1,'fixture',collectedAt,JSON.stringify({
   clusterName:'Fixture',health:{score:80},nodes:[],
   csvs:[{name:'CSV1',sizeBytes:100000,freeBytes:90000-i}],
   vms:[{id:'vm1',host:'N1'}]
  }));
 }
 db.exec('COMMIT');
 return {db,seen,at};
}

test('HW-07 30-day operator sampling reads only selected payloads, not every retained VM inventory',()=>{
 const {db,seen,at}=fixture();
 try {
  const result=readOperatorHistory(db,'fixture',new Date(at-30*86400000).toISOString(),7200,new Date(at).toISOString());
  assert.equal(result.totalSamples,360);
  assert.equal(result.snapshots.length,360);
  assert.equal(result.corruptSamples,0);
  assert.equal(result.limited,false);
  assert.ok(seen.size<=512,'payload rows must remain inside the 512-point admission budget');
  assert.equal(seen.size,result.snapshots.length);
  assert.equal(result.snapshots[0].collectedAt,new Date(at-(8640-23)*300000).toISOString());
  assert.equal(result.snapshots.at(-1).collectedAt,new Date(at-300000).toISOString());
  assert.ok(result.snapshots.every(row=>row.health.score===80&&!Object.hasOwn(row,'vms')));
 } finally {db.close();}
});

test('HW-07 trend sampling touches bounded selected payloads while retaining CSV and VM observation truth',()=>{
 const {db,seen,at}=fixture();
 try {
  const result=readTrendHistory(db,'fixture',at);
  assert.equal(result.csvHistory.length,129);
  assert.equal(result.moveHistory.length,288);
  assert.equal(result.historyReadFailures,0);
  assert.equal(result.csvHistoryLimited,true);
  assert.equal(result.moveHistoryLimited,false);
  assert.equal(result.pollIntervalSeconds,300);
  assert.ok(seen.size<=129+288,'unselected retained payloads must not be read during metadata sampling');
  assert.equal(result.csvHistory[0].csvs[0].freeBytes,90000-(8640-2016));
  assert.equal(result.csvHistory.at(-1).csvs[0].freeBytes,90000-8639);
  assert.ok(result.moveHistory.every(row=>row.vms[0].id==='vm1'&&row.vms[0].host==='N1'));
 } finally {db.close();}
});
