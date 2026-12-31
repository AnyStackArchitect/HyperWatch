// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
const [install,data]=process.argv.slice(2);
process.env.HYPERWATCH_DATA_DIR=data;
delete process.env.HYPERWATCH_SECRET_KEY;
const db=new DatabaseSync(path.join(data,'hyperwatch.db'),{readOnly:true});
try{
  const stored=JSON.parse(db.prepare("SELECT value_json FROM settings WHERE key='smtp'").get().value_json);
  const {unprotect}=await import(pathToFileURL(path.join(install,'src','secrets.mjs')));
  // Both values are synthetic fixtures. Never print recovered secret material.
  assert.ok(unprotect(stored.passwordEnc)==='recovery-secret','Restored encrypted credential differs');
  console.log(JSON.stringify({ok:true,encryptedCredentialRecovered:true}));
}finally{db.close();}
