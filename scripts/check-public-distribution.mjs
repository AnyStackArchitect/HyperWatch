// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

export async function checkPublicDistribution(files, {pythonPath=process.env.HYPERWATCH_PUBLIC_POLICY_PYTHON || (process.platform==='win32'?'python.exe':'python3')}={}) {
  const directory=await fs.mkdtemp(path.join(os.tmpdir(),'hw-public-policy-'));
  try {
    const inventory=path.join(directory,'paths.json');
    await fs.writeFile(inventory,JSON.stringify(files));
    const script=fileURLToPath(new URL('./check-public-distribution.py',import.meta.url));
    const raw=execFileSync(pythonPath,['-I','-B',script,'--paths-json',inventory],{encoding:'utf8',timeout:900000,maxBuffer:1024*1024,windowsHide:true});
    const result=JSON.parse(raw);
    if(result.status!=='PASS_REVIEWED_PUBLIC_CONTAINER_POLICY')throw new Error('Public distribution inspection did not pass');
    return result;
  } catch(error) {
    let reason=error.code==='ETIMEDOUT'?'Public distribution inspection did not finish in time':'Public distribution inspection failed or was unavailable';
    try{reason=JSON.parse(String(error.stdout)).reason || reason;}catch{}
    throw new Error(reason);
  } finally {await fs.rm(directory,{recursive:true,force:true});}
}
if(process.argv[1] && path.resolve(process.argv[1])===fileURLToPath(import.meta.url)){
  try {
    const args=process.argv.slice(2);
    const files=args[0]==='--paths-json'?JSON.parse((await fs.readFile(args[1],'utf8')).replace(/^\uFEFF/,'')):args;
    console.log(JSON.stringify(await checkPublicDistribution(files)));
  } catch(error) {console.error(JSON.stringify({status:'BLOCKED_PUBLIC_DISTRIBUTION',reason:error.message}));process.exitCode=2;}
}
