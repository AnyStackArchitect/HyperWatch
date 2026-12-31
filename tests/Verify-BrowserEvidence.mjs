// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {readFileSync} from 'node:fs';
import {resolveSourceProvenance,verifyBrowserReport} from './browser/source-provenance.mjs';
try{
  const [file,commit,runId,attempt,root]=process.argv.slice(2);
  const source=resolveSourceProvenance(root);
  if(source.commit!==commit || source.dirty)throw new Error('Independent browser checkout identity mismatch or dirty source');
  const report=JSON.parse(readFileSync(file,'utf8').replace(/^\uFEFF/,''));
  console.log(JSON.stringify(verifyBrowserReport(report,commit,source.tree,runId,attempt)));
}catch(error){console.error(error.message);process.exitCode=1;}
