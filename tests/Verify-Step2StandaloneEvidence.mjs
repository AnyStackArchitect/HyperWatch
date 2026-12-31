// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {readFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const stages=['hostEvidence','diagnostics','snapshot','semantics'];

export async function verifyStandaloneEvidence(resultPath,expectedCommit,expectedTree){
  if(!resultPath||!/^[a-f\d]{40}$/i.test(expectedCommit||'')||!/^[a-f\d]{40}$/i.test(expectedTree||'')){
    throw new Error('Standalone evidence requires a result path and exact source commit/tree.');
  }
  let report;
  try{report=JSON.parse((await readFile(resultPath,'utf8')).replace(/^\uFEFF/,''));}
  catch(error){throw new Error('Standalone evidence missing or invalid JSON: '+error.message);}
  if(!report||typeof report!=='object'||Array.isArray(report)){
    throw new Error('Standalone evidence must be a result object.');
  }
  if(report.candidate!==expectedCommit.toLowerCase()||report.tree!==expectedTree.toLowerCase()){
    throw new Error('Standalone evidence candidate/tree identity mismatch.');
  }
  if(Object.hasOwn(report,'error')){
    throw new Error('Standalone evidence reported a failure: '+String(report.error).slice(0,300));
  }
  if(report.candidateUnchanged!==true){
    throw new Error('Standalone evidence did not prove an unchanged candidate.');
  }
  for(const stage of stages){
    if(report[stage]?.state!=='PASS'){
      throw new Error('Standalone evidence '+stage+' is not PASS (reported '+String(report[stage]?.state)+').');
    }
  }
  return report;
}

if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  verifyStandaloneEvidence(...process.argv.slice(2))
    .then(()=>{process.stdout.write('Exact-source standalone host, diagnostics, snapshot and semantics proof PASS.\n');})
    .catch(error=>{process.stderr.write(error.message+'\n');process.exitCode=1;});
}
