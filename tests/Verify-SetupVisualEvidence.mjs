// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {readFile,readdir} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';

export function verifyPhysicalDpi(proof,nativeDpi=0){
  assert.ok([0,96,120,144].includes(nativeDpi),'Unsupported requested physical DPI');
  if(nativeDpi){
    assert.equal(proof.scalingMethod,'physical-windows-display','Approved native DPI policy required');
    assert.deepEqual(proof.nativeQualifiedDpis,[nativeDpi],'Only requested measured DPI is qualified');
    assert.deepEqual(proof.nativeUnqualifiedDpis,[96,120,144].filter(dpi=>dpi!==nativeDpi),'Other DPI values must be disclosed as unqualified');
    assert.equal(proof.results?.length,1,'Exactly one requested native scale required');
    assert.equal(proof.results[0].label,String(nativeDpi*100/96),'Requested native scale mismatch');
  }else{
  assert.equal(proof.scalingMethod,'native-144-with-application-layout-diagnostics','Approved native DPI policy required');
  assert.deepEqual(proof.nativeQualifiedDpis,[144],'Only native 144 DPI is qualified');
  assert.deepEqual(proof.nativeUnqualifiedDpis,[96,120],'Native 96/120 DPI must be disclosed as unqualified');
  assert.equal(proof.displayConfigurationChanged,false,'Capture must not change shared display configuration');
  assert.equal(proof.results?.length,3,'All three image coverage scenarios required');
  assert.deepEqual(proof.results.map(result=>result.label).sort(),['100','125','150']);
  }
  assert.equal(proof.displayConfigurationChanged,false,'Capture must not change shared display configuration');
  for(const result of proof.results){
    const expectedDpi=nativeDpi||144;
    const qualified=!!nativeDpi||result.label==='150';
    assert.equal(result.nativeQualified,qualified,'Diagnostic captures cannot claim native DPI qualification');
    assert.equal(result.scalingMethod,qualified?'physical-windows-display':'application-control-scale','Native and diagnostic capture scope mismatch');
    assert.equal(result.applicationScale,!nativeDpi&&result.label==='125'?1.25:1,'Native 144 DPI and other native captures cannot use application scaling');
    assert.equal(result.windowDpi,expectedDpi,'GetDpiForWindow mismatch');
    assert.equal(result.monitorDpi,expectedDpi,'Effective monitor DPI mismatch');
    assert.equal(result.sessionId>0&&result.userInteractive===true&&result.desktopUnlocked===true,true,'Unlocked interactive desktop required for each DPI capture');
    assert.ok(typeof result.runner==='string'&&result.runner.length>0,'Runner identity required');
    assert.ok(Number.isInteger(result.displayWidth)&&result.displayWidth>=1366&&Number.isInteger(result.displayHeight)&&result.displayHeight>=768,'Physical display dimensions required');
    assert.equal(result.status,'PASS','Physical DPI capture must pass');
    assert.ok(typeof result.monitorDevice==='string'&&result.monitorDevice.length>0,'Native monitor identity required');
  }
}

export function verifyPhysicalImage(entry,key,identity,proof,nativeDpi=0){
  for(const name of ['commit','tree','runId','attempt'])assert.equal(entry[name],identity[name],`Image ${name} mismatch: ${key}`);
  const scale=key.match(/setup-(?:1366x768-)?(100|125|150)-/)?.[1];
  assert.ok(scale,'Unrecognized image scale');
  const result=proof.results.find(value=>value.label===scale);
  const dpi=entry.dpi;
  assert.ok(dpi,'Per-image physical DPI metadata required');
  const expected=nativeDpi||144;
  for(const field of ['windowDpi','monitorDpi','afterWindowDpi','afterMonitorDpi'])assert.equal(dpi[field],expected,`Per-image ${field} mismatch: ${key}`);
  assert.equal(dpi.windowAwareness,2,'Per-monitor-aware installer HWND required');
  assert.equal(dpi.nativeQualified,!!nativeDpi||scale==='150','Image cannot claim unqualified native DPI');
  assert.equal(dpi.scalingMethod,nativeDpi||scale==='150'?'physical-windows-display':'application-control-scale','Image native/diagnostic scope mismatch');
  assert.equal(dpi.applicationScale,!nativeDpi&&scale==='125'?1.25:1,'Native image cannot be application scaled');
  assert.equal(dpi.name,key,'DPI measurement filename mismatch');
  assert.equal(dpi.desktopUnlocked,true,'Capture desktop must be unlocked');
  assert.equal(dpi.userInteractive,true,'Interactive capture required');
  assert.equal(dpi.status,'PASS','Capture measurement must pass');
  for(const field of ['sessionId','runner'])assert.equal(dpi[field],identity[field],`Image ${field} mismatch`);
  for(const field of ['monitorDevice','displayWidth','displayHeight'])assert.equal(dpi[field],result[field],`Image ${field} mismatch`);
  const measurement=result.dpiMeasurements?.find(value=>value.name===key);
  assert.deepEqual(dpi,measurement,'Image metadata does not match native capture measurements');
}

export function requiredVisualImages(scales=['100','125','150']){
  const pages={install:['welcome','monitoring','installation','web-access','initial-administrator','system-check','review','progress','complete'],modify:['welcome','monitoring','web-access','system-check','review','progress','complete'],repair:['welcome','system-check','review','progress','complete'],uninstall:['welcome','review','progress','complete']};
  return scales.flatMap(scale=>[`setup-${scale}-`,`setup-1366x768-${scale}-`].flatMap(prefix=>[
    ...Object.entries(pages).flatMap(([action,names])=>names.map(page=>`${prefix}${action}-${page}.png`)),
    `${prefix}install-result-failure.png`,`${prefix}install-result-restart-required.png`
  ]));
}

export async function verifyVisualEvidence(directory,commit,tree,runId,attempt,requestedNativeDpi=0){
  const nativeDpi=Number(requestedNativeDpi);
  assert.ok([0,96,120,144].includes(nativeDpi),'Unsupported requested physical DPI');
  const scales=nativeDpi?[String(nativeDpi*100/96)]:['100','125','150'];
  const expectedImages=54*scales.length;
  const json=async name=>JSON.parse((await readFile(join(directory,name),'utf8')).replace(/^\uFEFF/,''));
  const identity=await json('identity.json');
  assert.match(commit||'',/^[a-f0-9]{40}$/,'Full expected commit required');
  assert.match(tree||'',/^[a-f0-9]{40}$/,'Full expected tree required');
  assert.equal(identity.commit,commit,'Visual commit mismatch');
  assert.equal(identity.tree,tree,'Visual tree mismatch');
  assert.equal(identity.runId,runId,'Visual workflow run mismatch');
  assert.equal(identity.attempt,attempt,'Visual workflow attempt mismatch');
  assert.ok(identity.sessionId>0 && identity.userInteractive===true,'Native interactive desktop evidence required');
  const proof=await json('visual-proof.json');
  verifyPhysicalDpi(proof,nativeDpi);
  assert.equal(proof.verdict,'PASS');
  assert.equal(proof.captureMode,'interactive-desktop-pixels','Real desktop pixels required');
  assert.deepEqual(proof.errors,[]);
  assert.deepEqual(proof.requiredScales,scales.map(Number));
  assert.equal(proof.constrainedViewport,'1366x768');
  const index=await json('screenshot-index.json');
  assert.equal(index.length,expectedImages,`All ${expectedImages} image digests required`);
  assert.equal(new Set(index.map(entry=>entry.name)).size,expectedImages,'Duplicate screenshot names');
  const images=(await readdir(directory)).filter(name=>name.endsWith('.png'));
  assert.deepEqual([...images].sort(),requiredVisualImages(scales).sort(),'Required wizard page inventory mismatch');
  const declared=proof.results.flatMap(result=>{
    assert.deepEqual(result.errors,[]);
    assert.equal(result.pages?.length,54,'Every physical scale must declare 54 images');
    assert.ok(result.pages.every(name=>name.startsWith(`setup-${result.label}-`)||name.startsWith(`setup-1366x768-${result.label}-`)),'Screenshot scale does not match measured DPI');
    return result.pages;
  });
  assert.equal(declared.length,expectedImages,'Manifest must declare every screenshot');
  assert.deepEqual([...declared].sort(),[...images].sort(),'Manifest image inventory mismatch');
  assert.deepEqual(index.map(entry=>entry.name).sort(),[...images].sort(),'Digest inventory mismatch');
  for(const scale of scales){
    for(const prefix of [`setup-${scale}-`,`setup-1366x768-${scale}-`]){
      assert.equal(images.filter(name=>name.startsWith(prefix)).length,27,`Missing images for ${prefix}`);
      for(const action of ['install','modify','repair','uninstall']){
        assert.ok(images.some(name=>name.startsWith(`${prefix}${action}-`)),`Missing ${action} workflow`);
      }
      for(const state of ['failure','restart-required']) assert.ok(images.includes(`${prefix}install-result-${state}.png`));
    }
  }
  for(const entry of index){
    verifyPhysicalImage(entry,entry.name,identity,proof,nativeDpi);
    assert.match(entry.sha256||'',/^[a-f0-9]{64}$/,'Malformed image digest');
    const bytes=await readFile(join(directory,entry.name));
    assert.equal(createHash('sha256').update(bytes).digest('hex'),entry.sha256,`Image digest mismatch: ${entry.name}`);
    assert.equal(bytes.subarray(0,8).toString('hex'),'89504e470d0a1a0a',`Invalid PNG: ${entry.name}`);
    const width=bytes.readUInt32BE(16),height=bytes.readUInt32BE(20);
    assert.ok(width>=800 && height>=600,`Undersized image: ${entry.name}`);
    if(entry.name.startsWith('setup-1366x768-')){
      assert.equal(width,1366);assert.equal(height,768);
    }
  }
  const logIndex=await json('expanded-log-index.json');
  const expectedLogs=scales.flatMap(scale=>['install','modify','repair','uninstall'].map(action=>`setup-${scale}-${action}-progress.png`)).sort();
  assert.deepEqual(logIndex.map(entry=>entry.name).sort(),expectedLogs,'All expanded log captures required');
  for(const entry of logIndex){
    verifyPhysicalImage(entry,'expanded-logs/'+entry.name,identity,proof,nativeDpi);
    assert.match(entry.sha256||'',/^[a-f0-9]{64}$/,'Malformed expanded log digest');
    const bytes=await readFile(join(directory,'expanded-logs',entry.name));
    assert.equal(createHash('sha256').update(bytes).digest('hex'),entry.sha256,`Expanded log digest mismatch: ${entry.name}`);
  }
  {
    const scrollIndex=await json('below-fold-index.json');
    assert.equal(new Set(scrollIndex.map(entry=>entry.name)).size,scrollIndex.length,'Duplicate scrolled screenshots');
    for(const entry of scrollIndex){
      verifyPhysicalImage(entry,'below-fold/'+entry.name,identity,proof,nativeDpi);
      assert.match(entry.sha256||'',/^[a-f0-9]{64}$/,'Malformed scrolled image digest');
      assert.ok(images.includes(entry.name),'Scrolled screenshot must belong to a required wizard page');
      const bytes=await readFile(join(directory,'below-fold',entry.name));
      assert.equal(createHash('sha256').update(bytes).digest('hex'),entry.sha256,`Scrolled image digest mismatch: ${entry.name}`);
    }
    const required=proof.results.flatMap(value=>value.dpiMeasurements||[]).filter(value=>value.name.startsWith('below-fold/')).map(value=>value.name.slice('below-fold/'.length)).sort();
    assert.deepEqual(scrollIndex.map(value=>value.name).sort(),required,'Missing below-fold capture metadata or frames');
    const measurements=proof.results.flatMap(value=>value.dpiMeasurements||[]).map(value=>value.name);
    const expected=[...images,...logIndex.map(value=>'expanded-logs/'+value.name),...scrollIndex.map(value=>'below-fold/'+value.name)];
    assert.deepEqual(measurements.sort(),expected.sort(),'Native measurement inventory mismatch');
  }
  return {commit,tree,images:images.length};
}

if(process.argv[1] && import.meta.url===pathToFileURL(resolve(process.argv[1])).href){
  try{console.log(JSON.stringify(await verifyVisualEvidence(...process.argv.slice(2))));}
  catch(error){console.error(error.message);process.exitCode=1;}
}
