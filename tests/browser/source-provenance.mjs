// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {execFileSync} from 'node:child_process';
import {realpathSync} from 'node:fs';

export const fullObjectId=/^[a-f0-9]{40}$/;

// Trust only the explicitly selected checkout, for this invocation. No persisted
// safe.directory setting, wildcard trust, shell interpolation or stderr suppression.
export function resolveSourceProvenance(root,{env=process.env,git=execFileSync}={}){
  const diagnostics=[];
  try{
    const checkout=realpathSync(root);
    const read=(args)=>{
      try{
        const value=git('git',['-c',`safe.directory=${checkout}`,'-C',checkout,...args],{encoding:'utf8',env,stdio:['ignore','pipe','pipe']}).trim();
        diagnostics.push({args,stdout:value});
        return value;
      }catch(error){
        diagnostics.push({args,status:error.status,message:error.message,stdout:String(error.stdout||''),stderr:String(error.stderr||'')});
        throw error;
      }
    };
    const commit=read(['rev-parse','--verify','HEAD^{commit}']);
    const tree=read(['rev-parse','--verify',`${commit}^{tree}`]);
    if(!fullObjectId.test(commit)||!fullObjectId.test(tree))throw new Error('Malformed Git commit or tree identity');
    if(read(['rev-parse','--verify','HEAD^{tree}'])!==tree || read(['rev-parse','--verify','HEAD^{commit}'])!==commit)throw new Error('Checkout identity changed during discovery');
    if(env.GITHUB_ACTIONS==='true' || env.GITHUB_SHA){
      if(!fullObjectId.test(env.GITHUB_SHA||'') || env.GITHUB_SHA!==commit)throw new Error('Checkout commit does not match full GITHUB_SHA');
    }
    const dirty=read(['status','--porcelain','--untracked-files=normal'])!=='';
    return {commit,tree,dirty,provenance:{status:'PASS',diagnostics},runId:env.GITHUB_RUN_ID||null,attempt:env.GITHUB_RUN_ATTEMPT||null};
  }catch(error){
    const blocked=new Error(`BLOCKED: Source provenance cannot be established: ${error.message}`);
    blocked.provenance={status:'BLOCKED',diagnostics,error:String(error.stack||error)};
    throw blocked;
  }
}

export function verifyBrowserReport(report,commit,tree,runId,attempt){
  if(!fullObjectId.test(commit||'')||!fullObjectId.test(tree||''))throw new Error('Expected browser identity must be full commit/tree');
  if(report.verdict!=='PASS' || report.provenance?.status!=='PASS' || report.dirty!==false)throw new Error('Browser provenance or verdict is incomplete, dirty or not PASS');
  if(report.commit!==commit || report.tree!==tree)throw new Error('Browser commit/tree mismatch');
  if(report.after?.commit!==commit || report.after?.tree!==tree || report.after?.dirty!==false)throw new Error('Browser final provenance missing or mismatched');
  if(report.runId!==runId || report.attempt!==attempt)throw new Error('Browser workflow run/attempt mismatch');
  if(!Array.isArray(report.cases)||!report.cases.length||report.cases.some(item=>item.status!=='PASS'))throw new Error('Browser cases are incomplete or not PASS');
  return {commit,tree,runId,attempt};
}
