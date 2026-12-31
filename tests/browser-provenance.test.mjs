// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {execFileSync,spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,readFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {resolveSourceProvenance,verifyBrowserReport} from './browser/source-provenance.mjs';

function fixture(){
  const root=mkdtempSync(join(tmpdir(),'hw-source-'));
  const git=(...args)=>execFileSync('git',['-C',root,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
  git('init');writeFileSync(join(root,'fixture.txt'),'source');git('add','.');
  git('-c','user.name=Fixture','-c','user.email=fixture@example.invalid','commit','-m','fixture');
  return {root,commit:git('rev-parse','HEAD'),tree:git('rev-parse','HEAD^{tree}')};
}
test('real Git ownership refusal is recovered with invocation-only checkout trust',()=>{
  const f=fixture();
  const env={...process.env,GIT_TEST_ASSUME_DIFFERENT_OWNER:'1',GITHUB_ACTIONS:'true',GITHUB_SHA:f.commit};
  try{
    assert.throws(()=>execFileSync('git',['-C',f.root,'rev-parse','HEAD'],{env,stdio:['ignore','pipe','pipe']}),error=>/dubious ownership/.test(String(error.stderr)));
    const result=resolveSourceProvenance(f.root,{env});
    assert.equal(result.commit,f.commit);assert.equal(result.tree,f.tree);assert.equal(result.dirty,false);
    assert.equal(result.provenance.status,'PASS');
    assert.throws(()=>execFileSync('git',['-C',f.root,'rev-parse','HEAD'],{env,stdio:['ignore','pipe','pipe']}),error=>/dubious ownership/.test(String(error.stderr)));
  }finally{rmSync(f.root,{recursive:true,force:true});}
});
test('unverifiable, malformed, inconsistent and mismatched provenance is BLOCKED with diagnostics',()=>{
  const f=fixture();
  try{
    for(const sha of ['', 'short', 'a'.repeat(40)])assert.throws(()=>resolveSourceProvenance(f.root,{env:{...process.env,GITHUB_ACTIONS:'true',GITHUB_SHA:sha}}),/BLOCKED.*GITHUB_SHA/);
    for(const values of [[''],['abc'],[f.commit,'z'.repeat(40)],[f.commit,f.tree,'b'.repeat(40)]]){
      assert.throws(()=>resolveSourceProvenance(f.root,{env:{},git:()=>values.shift()||''}),/BLOCKED/);
    }
    assert.throws(()=>resolveSourceProvenance(f.root,{git:()=>{const e=new Error('ownership trust refused');e.status=128;e.stderr='fatal: detected dubious ownership';throw e;}}),error=>error.provenance.diagnostics[0].stderr.includes('dubious ownership'));
  }finally{rmSync(f.root,{recursive:true,force:true});}
});
test('browser harness serializes BLOCKED and exits nonzero before startup on provenance failure',()=>{
  const root=mkdtempSync(join(tmpdir(),'hw-no-git-')),output=mkdtempSync(join(tmpdir(),'hw-report-'));
  try{
    const run=spawnSync(process.execPath,[resolve('tests/browser/review.mjs'),'--root',root,'--output',output],{env:{...process.env,GITHUB_ACTIONS:'true',GITHUB_SHA:'a'.repeat(40)},encoding:'utf8'});
    assert.equal(run.status,2);
    const report=JSON.parse(readFileSync(join(output,'results.json'),'utf8'));
    assert.equal(report.verdict,'BLOCKED');assert.equal(report.provenance.status,'BLOCKED');
    assert.match(report.provenance.diagnostics[0].stderr,/not a git repository/);assert.deepEqual(report.cases,[]);
  }finally{rmSync(root,{recursive:true,force:true});rmSync(output,{recursive:true,force:true});}
});
test('independent browser reconciliation rejects stale or missing source and failed cases',()=>{
  const commit='a'.repeat(40),tree='b'.repeat(40);
  const report={verdict:'PASS',provenance:{status:'PASS'},commit,tree,after:{commit,tree,dirty:false},runId:'42',attempt:'1',dirty:false,cases:[{status:'PASS'}]};
  assert.equal(verifyBrowserReport(report,commit,tree,'42','1').commit,commit);
  for(const [key,value] of [['commit',undefined],['tree','short'],['commit','c'.repeat(40)],['tree','c'.repeat(40)],['runId','41'],['attempt','2'],['provenance',{}],['after',undefined],['after',{commit,tree:'c'.repeat(40),dirty:false}],['dirty',true],['cases',[]],['cases',[{status:'FAIL'}]],['verdict','BLOCKED']]){
    assert.throws(()=>verifyBrowserReport({...report,[key]:value},commit,tree,'42','1'));
  }
  assert.throws(()=>verifyBrowserReport(report,'short',tree,'42','1'));
});

test('independent verifier CLI discovers its own tree despite real Git ownership refusal',()=>{
  const f=fixture(),output=mkdtempSync(join(tmpdir(),'hw-cli-report-'));
  const file=join(output,'results.json');
  const report={verdict:'PASS',provenance:{status:'PASS'},...f,after:{commit:f.commit,tree:f.tree,dirty:false},runId:'42',attempt:'1',dirty:false,cases:[{status:'PASS'}]};
  const env={...process.env,GIT_TEST_ASSUME_DIFFERENT_OWNER:'1',GITHUB_ACTIONS:'true',GITHUB_SHA:f.commit};
  const run=()=>spawnSync(process.execPath,[resolve('tests/Verify-BrowserEvidence.mjs'),file,f.commit,'42','1',f.root],{env,encoding:'utf8'});
  try{
    writeFileSync(file,JSON.stringify(report));
    assert.throws(()=>execFileSync('git',['-C',f.root,'rev-parse','HEAD^{tree}'],{env,stdio:['ignore','pipe','pipe']}),error=>/dubious ownership/.test(String(error.stderr)));
    const positive=run();assert.equal(positive.status,0,positive.stderr);assert.equal(JSON.parse(positive.stdout).tree,f.tree);
    writeFileSync(file,JSON.stringify({...report,tree:'a'.repeat(40)}));assert.equal(run().status,1);
    env.GITHUB_SHA='b'.repeat(40);writeFileSync(file,JSON.stringify(report));assert.equal(run().status,1);
  }finally{rmSync(f.root,{recursive:true,force:true});rmSync(output,{recursive:true,force:true});}
});
