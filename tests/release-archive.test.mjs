// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test,{after,before} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {execFile} from 'node:child_process';
import {crc32,deflateRawSync} from 'node:zlib';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';

const skip=process.platform!=='win32',powershell=path.join(process.env.SystemRoot||'','System32/WindowsPowerShell/v1.0/powershell.exe');
const sha256=bytes=>createHash('sha256').update(bytes).digest('hex');
const work=fs.mkdtempSync(path.join(os.tmpdir(),'hw-release-archive-')),temp=path.join(work,'temp');
fs.mkdirSync(temp);
after(()=>fs.rmSync(work,{recursive:true,force:true}));

// Writes a ZIP by hand, so an entry can claim anything.
function zip(entries,{tail='',count,comment=0}={}){
  const locals=[],central=[];let offset=0;
  for(const entry of entries){
    const name=Buffer.from(entry.name,'latin1'),data=Buffer.from(entry.data??''),method=entry.method??8,
      packed=entry.packed??(method===8?deflateRawSync(data):data),size=entry.size??data.length,packedSize=entry.packedSize??packed.length;
    const inner=Buffer.from(entry.localName??entry.name,'latin1'),local=Buffer.alloc(30);local.writeUInt32LE(0x04034b50,0);local.writeUInt16LE(20,4);local.writeUInt16LE(entry.flags??0,6);local.writeUInt16LE(entry.localMethod??method,8);
    if(!entry.streamed){local.writeUInt32LE(crc32(data),14);local.writeUInt32LE(packedSize,18);local.writeUInt32LE(entry.localSize??size,22);}local.writeUInt16LE(entry.localExtra?.length??0,28);local.writeUInt16LE(inner.length,26);
    const header=Buffer.alloc(46);header.writeUInt32LE(0x02014b50,0);header.writeUInt16LE(20,4);header.writeUInt16LE(20,6);header.writeUInt16LE(entry.flags??0,8);
    header.writeUInt32LE(crc32(data),16);header.writeUInt16LE(method,10);header.writeUInt32LE(packedSize,20);header.writeUInt32LE(size,24);header.writeUInt16LE(name.length,28);
    header.writeUInt32LE((entry.attributes??0)>>>0,38);header.writeUInt32LE(entry.offset??offset,42);
    const localExtra=Buffer.from(entry.localExtra??''),extra=Buffer.from(entry.extra??'');header.writeUInt16LE(extra.length,30);
    locals.push(local,inner,localExtra,packed);central.push(header,name,extra);offset+=30+inner.length+localExtra.length+packed.length;
  }
  const directory=Buffer.concat(central),end=Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50,0);end.writeUInt16LE(count??entries.length,8);end.writeUInt16LE(count??entries.length,10);
  end.writeUInt32LE(directory.length,12);end.writeUInt32LE(offset,16);end.writeUInt16LE(comment,20);
  return Buffer.concat([...locals,directory,end,Buffer.from(tail)]);
}
const pwsh=(process.env.PATH||'').split(';').map(folder=>path.join(folder,'pwsh.exe')).find(file=>fs.existsSync(file));
const run=(script,args,shell=powershell)=>new Promise(resolve=>execFile(shell,['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',script,...args],
  {encoding:'utf8',timeout:120000,windowsHide:true,maxBuffer:1<<24,env:{...(shell===powershell?windowsPowerShellEnvironment(process.env,powershell):process.env),TEMP:temp,TMP:temp}},
  (error,stdout,stderr)=>resolve({status:error?error.code??-1:0,stdout,stderr:stderr.replace(/\s+/g,' ')})));

const a={name:'a.txt',data:'first'},noise=Buffer.concat(Array.from({length:12500},(_,i)=>createHash('sha256').update(String(i)).digest()));
const cases=[
  ['ordinary',[a,{name:'docs/'},{name:'docs/b.txt',data:'second',attributes:0x20},{name:'docs/deep/c.txt',data:'',method:0}],{},''],
  ['backslash separators',[a,{name:'docs\\b.txt',data:'second'}],{},''],
  ['streamed sizes flag',[{...a,flags:0x808}],{},''],
  ['streamed sizes',[{...a,flags:8,streamed:true}],{},''],
  ['no local sizes without the flag',[{...a,streamed:true}],{},/two different descriptions/],
  ['too many entries',[a,{name:'b.txt'},{name:'c.txt'}],{MaxEntries:2},/more than 2/],
  ['one file too large',[a],{MaxEntryBytes:4},/a file expands to more than 4 bytes/],
  ['too large together',[a,{name:'b.txt',data:'other'}],{MaxTotalBytes:9},/it expands to more than 9 bytes/],
  ['compression bomb',[{name:'zeros.bin',data:Buffer.alloc(5e6)}],{},/compressed more than 100:1/],
  ['archive too large',[a],{MaxArchiveBytes:50},/larger than 50 bytes/],
  ['directory too large',[a],{MaxDirectoryBytes:20},/directory is too large/],
  ['path too long',[{name:'x'.repeat(121)}],{},/longer than 120/],
  ['path too deep',[{name:'a/'.repeat(10)+'b'}],{},/more than 10 levels/],
  ['no free space',[a],{ReserveBytes:2**60},/Not enough free disk space/],
  ['out of time',[a],{MaxDuration:0},/within the time limit/],
  ['parent traversal',[{name:'../a.txt',data:'x'}],{},/not safe on Windows/],
  ['inner traversal',[{name:'docs/../../a.txt',data:'x'}],{},/not safe on Windows/],
  ['backslash traversal',[{name:'docs\\..\\..\\a.txt',data:'x'}],{},/not safe on Windows/],
  ['absolute path',[{name:'/a.txt',data:'x'}],{},/not safe on Windows/],
  ['network path',[{name:'\\\\host\\share\\a.txt',data:'x'}],{},/not safe on Windows/],
  ['drive path',[{name:'C:/a.txt',data:'x'}],{},/unsafe character/],
  ['alternate stream',[{name:'a.txt:hidden',data:'x'}],{},/unsafe character/],
  ['short-name alias',[{name:'PACKAG~1.JSO',data:'x'}],{},/unsafe character/],
  ['control character',[{name:'a\u0001.txt',data:'x'}],{},/unsafe character/],
  ['non-ASCII name',[{name:'\u00e9.txt',data:'x'}],{},/unsafe character/],
  ['empty name',[{name:'',data:'x'}],{},/empty/],
  ['trailing dot',[{name:'a.txt.',data:'x'}],{},/not safe on Windows/],
  ['trailing space',[{name:'docs /a.txt',data:'x'}],{},/not safe on Windows/],
  ['device name',[{name:'docs/nul.txt',data:'x'}],{},/device name/],
  ['duplicate',[a,a],{},/same path/],
  ['case collision',[a,{name:'A.TXT',data:'x'}],{},/same path/],
  ['directory case collision',[{name:'docs/a',data:'x'},{name:'Docs/b',data:'x'}],{},/collide/],
  ['file is also a directory',[{name:'docs',data:'x'},{name:'docs/b',data:'x'}],{},/collide/],
  ['directory is also a file',[{name:'docs/b',data:'x'},{name:'DOCS',data:'x'}],{},/collide/],
  ['symbolic link',[{...a,attributes:0xa1ff0000}],{},/a link, a device or ambiguous/],
  ['reparse attribute',[{...a,attributes:0x400}],{},/a link, a device or ambiguous/],
  ['directory attribute on a file',[{...a,attributes:0x10}],{},/a link, a device or ambiguous/],
  ['stored with two sizes',[{...a,method:0,size:4}],{},/inconsistent sizes/],
  ['encrypted',[{...a,flags:1}],{},/unsupported ZIP feature/],
  ['unknown compression',[{...a,method:12}],{},/unsupported ZIP feature/],
  ['directory with content',[{name:'docs/',data:'x'}],{},/directory entry has content/],
  ['not a ZIP',Buffer.from('Checksum mismatch fixture'),{},/not a ZIP archive/],
  ['empty file',Buffer.alloc(0),{},/not a ZIP archive/],
  ['no entries',[],{},/no entries/],
  ['truncated',zip([a]).subarray(0,-5),{},/not a ZIP archive/],
  ['data after the archive',zip([a],{tail:'more'}),{},/not a ZIP archive/],
  ['wrong count',zip([a],{count:2}),{},/entry count is wrong/],
  ['same data twice',[a,{...a,offset:0}],{},/entries overlap/],
  ['shared start',[a,{name:'b.txt',data:'x',offset:0}],{},/entries overlap/],
  ['overlapping entries',[{...a,packedSize:30},{name:'b.txt',data:'x'}],{},/entries overlap/],
  ['data runs into the directory',[a,{name:'b.txt',data:'x',packedSize:90}],{},/entries overlap/],
  ['another name in the local header',[{...a,localName:'b.txt'}],{},/two different descriptions/],
  ['another size in the local header',[{...a,localSize:3}],{},/two different descriptions/],
  ['a streamed entry with another local size',[{...a,flags:8,localSize:3}],{},/two different descriptions/],
  ['an extra field in the directory',[{...a,extra:'up\0\0'}],{},/two different descriptions/],
  ['an extra field in the local header',[{...a,localExtra:'up\0\0'}],{},/two different descriptions/],
  ['another method in the local header',[{...a,localMethod:0}],{},/two different descriptions/],
  // These were admitted, so extraction had begun when the content broke its word.
  ['larger than declared',[a,{name:'b.bin',data:noise,size:300000}],{},/larger than declared/,true],
  ['smaller than declared',[a,{name:'b.bin',data:noise,size:500000}],{},/smaller than declared/,true],
  ['damaged content',[a,{name:'b.bin',data:noise,packed:Buffer.concat([deflateRawSync(noise).subarray(0,-2000),Buffer.alloc(2000,0xff)])}],{},/is damaged/,true],
  ['broken compression',[a,{name:'b.bin',data:noise,packed:Buffer.concat([deflateRawSync(noise).subarray(0,200000),Buffer.alloc(200000,0xff)])}],{},/./,true]
].map(([name,content,limits,expected,partial=false],index)=>({name,limits,expected,partial,file:index+'.zip',bytes:Buffer.isBuffer(content)?content:zip(content)}));

let result;
before(async()=>{
  if(skip)return;
  for(const {file,bytes} of cases)fs.writeFileSync(path.join(work,file),bytes);
  fs.writeFileSync(path.join(work,'cases.json'),JSON.stringify(cases.map(({name,file,limits})=>({name,file,limits}))));
  const output=await run('tests/release-archive.ps1',['-WorkPath',work]);
  assert.equal(output.status,0,output.stderr);
  result=JSON.parse(output.stdout);
});

test('release archives are admitted before anything is written and leave nothing behind',{skip},()=>{
  assert.equal(result.archives.length,cases.length);
  for(const [index,{name,expected,partial}] of cases.entries()){
    const actual=result.archives[index];
    assert.equal(actual.name,name);assert.equal(actual.removed,true,name);
    if(expected===''){assert.equal(actual.error,'',name);continue;}
    assert.match(actual.error,expected,name);
    if(name!=='out of time')assert.equal(actual.partial>0,partial,name+' partial output');
  }
  assert.deepEqual(result.archives[0].content,{'a.txt':sha256('first'),'docs/b.txt':sha256('second'),'docs/deep/c.txt':sha256('')});
  assert.deepEqual(result.archives[1].content,{'a.txt':sha256('first'),'docs/b.txt':sha256('second')});
});

test('verification staging is private, pinned and removed',{skip},()=>{
  const {staging}=result;
  assert.equal(staging.protected,true);assert.equal(staging.strangers,0);
  for(const name of ['rename','delete','overwrite','remove','createNew'])assert.notEqual(staging[name],'',name);
  assert.equal(staging.copy,sha256('original'));
  assert.match(staging.size,/larger than 4 bytes/);assert.match(staging.time,/within the time limit/);assert.notEqual(staging.used,'');
  assert.match(staging.space,/Not enough free disk space/);
  assert.match(staging.cleanup,/could not be removed/);assert.equal(staging.cleanupNamesPath,true);assert.equal(staging.removed,true);
  assert.match(staging.junction,/is a link/);assert.equal(staging.junctionLeft,0);assert.match(staging.junctionSource,/not a plain file/);
  assert.match(staging.swapped,/could not be removed/);assert.equal(staging.swappedKept,true);
  assert.match(staging.foreign,/it was replaced/);assert.equal(staging.foreignKept,true);
  assert.equal(staging.nested,true);assert.equal(staging.nestedRemoved,true);
});

// The release verifier with a validator that acts as the attacker would.
const flow=async(name,{shell,args=[],entries=[{name:'PACKAGE-MANIFEST.json',data:'{}'}],validator='exit 0',release={}}={})=>{
  const root=path.join(work,'flow-'+name),scripts=path.join(root,'scripts'),file='HyperWatch-9.9.9-windows.zip',source=path.join(root,file),bytes=zip(entries);
  fs.mkdirSync(scripts,{recursive:true});
  for(const script of ['Test-HyperWatchRelease.ps1','HyperWatch.ReleaseArchive.psm1','HyperWatch.ProtectedState.psm1'])fs.copyFileSync(path.join('scripts',script),path.join(scripts,script));
  fs.writeFileSync(path.join(scripts,'Test-HyperWatchPackage.ps1'),
    'param($PackagePath,$StagingParent,$ExpectedPackageSha256,$ExpectedPackageManifestSha256,$ExpectedVersion,$ExpectedSourceCommit)\n$source='+"'"+source.replaceAll("'","''")+"'\n"+validator);
  fs.writeFileSync(source,bytes);
  const manifest=path.join(root,'release.json');
  fs.writeFileSync(manifest,JSON.stringify({formatVersion:1,packageVersion:'9.9.9',sourceCommit:'a'.repeat(40),packageFile:file,packageSha256:sha256(bytes),
    packageManifestSha256:sha256(entries[0].data),...release}));
  return {...await run(path.join(scripts,'Test-HyperWatchRelease.ps1'),['-PackagePath',source,'-ReleaseManifestPath',manifest,...args],shell),bytes,manifest};
};

test('a release replaced during verification does not change what is validated or reported',{skip},async()=>{
  const {status,stdout,stderr,bytes,manifest}=await flow('replaced',{validator:`
$blocked=0
[IO.File]::WriteAllText($source,'replaced')
foreach($attack in {[IO.File]::WriteAllText($PackagePath,'replaced')},{[IO.File]::Delete($PackagePath)},{[IO.File]::Move($PackagePath,$PackagePath+'.old')},{[IO.Directory]::Move((Split-Path $PackagePath),(Split-Path $PackagePath)+'.old')}){
  try{& $attack}catch{$blocked++}
}
[pscustomobject]@{path=$PackagePath;blocked=$blocked;digest=(Get-FileHash -LiteralPath $PackagePath).Hash.ToLowerInvariant();expected=$ExpectedPackageSha256;inner=$ExpectedPackageManifestSha256}|ConvertTo-Json -Compress`});
  assert.equal(status,0,stderr);
  const [seen,reported]=stdout.trim().split(/\r?\n/).map(line=>JSON.parse(line)),digest=sha256(bytes);
  assert.equal(seen.blocked,4);assert.equal(seen.digest,digest);assert.equal(seen.expected,digest);assert.equal(seen.inner,sha256('{}'));
  assert.equal(fs.existsSync(path.dirname(seen.path)),false);
  assert.deepEqual([reported.ok,reported.packageFile,reported.packageBytes,reported.packageSha256,reported.packageManifestSha256,reported.releaseManifestSha256],
    [true,'HyperWatch-9.9.9-windows.zip',bytes.length,digest,sha256('{}'),sha256(fs.readFileSync(manifest))]);
});

test('a release that fails any check is refused and its staging removed',{skip},async()=>{
  const refused=[
    ['digest',{release:{packageSha256:'0'.repeat(64)}},/Release package SHA-256 does not match/],
    ['inner',{release:{packageManifestSha256:'0'.repeat(64)}},/Embedded PACKAGE-MANIFEST\.json SHA-256/],
    ['inner-missing',{entries:[{name:'other.json',data:'{}'}]},/Expected one root PACKAGE-MANIFEST\.json/],
    ['unsafe',{entries:[{name:'PACKAGE-MANIFEST.json',data:'{}'},{name:'../evil.ps1',data:'x'}]},/Release archive refused/],
    ['file-name',{release:{packageFile:'other.zip'}},/packageFile other\.zip does not match/],
    ['commit',{args:['-ExpectedSourceCommit','b'.repeat(40)]},/does not match expected/],
    ['invalid',{validator:'[void][IO.Directory]::CreateDirectory("$StagingParent\\package\\docs");[Console]::Out.WriteLine($PackagePath);exit 1'},/Internal package validation failed/]
  ];
  const results=await Promise.all(refused.map(([name,options])=>flow(name,options)));
  for(const [index,[name,,expected]] of refused.entries()){
    assert.notEqual(results[index].status,0,name);assert.match(results[index].stderr,expected,name);assert.doesNotMatch(results[index].stdout,/"ok":true/,name);
  }
  assert.equal(fs.existsSync(path.dirname(results.at(-1).stdout.trim())),false);
  // Elevated runs stage below ProgramData instead, where other tests can work too.
  assert.deepEqual(fs.readdirSync(temp).filter(name=>name.startsWith('HyperWatch-Verify-')),[]);
});

test('the package validator checks authenticated digests on the bytes it extracts',{skip},async()=>{
  const manifest='{"formatVersion":2}',file=path.join(work,'boundary.zip'),folder=path.join(work,'boundary'),bytes=zip([{name:'PACKAGE-MANIFEST.json',data:manifest}]);
  fs.writeFileSync(file,bytes);fs.mkdirSync(folder);fs.writeFileSync(path.join(folder,'PACKAGE-MANIFEST.json'),manifest);
  const declare=(name,text)=>{const target=path.join(work,name);fs.mkdirSync(target);fs.writeFileSync(path.join(target,'PACKAGE-MANIFEST.json'),text);return target;};
  const listed=files=>JSON.stringify({formatVersion:1,packageVersion:'9.9.9',sourceCommit:'a'.repeat(40),files}),
    large=declare('large',' '.repeat(2**21+1)),many=declare('many',listed(Array(2001).fill({path:'a',sha256:'0'.repeat(64)}))),
    unsafe=['./a','docs//a','docs/','docs/a.','docs /a','../a','LONGNA~1/a'].map((name,index)=>declare('unsafe-'+index,listed([{path:name,sha256:'0'.repeat(64)}])));
  const validate=(target,...args)=>run('scripts/Test-HyperWatchPackage.ps1',['-PackagePath',target,...args]),wrong='0'.repeat(64);
  const results=await Promise.all([
    validate(file,'-ExpectedPackageSha256',wrong),
    validate(file,'-ExpectedPackageSha256',sha256(bytes),'-ExpectedPackageManifestSha256',wrong),
    // Both digests hold here, so the check after them is the one that refuses.
    validate(file,'-ExpectedPackageSha256',sha256(bytes),'-ExpectedPackageManifestSha256',sha256(manifest)),
    validate(folder,'-ExpectedPackageManifestSha256',wrong),
    validate(folder,'-ExpectedPackageSha256',wrong),
    validate(large),validate(many),...unsafe.map(target=>validate(target))
  ]);
  for(const [index,expected] of [/archive SHA-256 does not match/,/PACKAGE-MANIFEST\.json SHA-256 does not match/,/manifest format is unsupported/,/PACKAGE-MANIFEST\.json SHA-256 does not match/,/applies only to a \.zip/,/json is too large/i,/lists too many files/,...unsafe.map(()=>/Unsafe manifest path/)].entries()){
    assert.notEqual(results[index].status,0);assert.match(results[index].stderr,expected);
  }
  assert.deepEqual(fs.readdirSync(temp).filter(name=>name.startsWith('HyperWatch-Verify-')),[]);
});

test('verification started in PowerShell 7 runs in Windows PowerShell',{skip:skip||!pwsh&&'PowerShell 7 is not installed'},async()=>{
  const {status,stdout,stderr}=await flow('pwsh',{shell:pwsh,validator:'$PSVersionTable.PSEdition'});
  assert.equal(status,0,stderr);assert.match(stdout,/^Desktop\r?\n/);assert.match(stdout,/"ok":true/);
  assert.notEqual((await flow('pwsh-refused',{shell:pwsh,release:{packageSha256:'0'.repeat(64)}})).status,0);
  // A caller in the same PowerShell must not continue after a refusal.
  const caller=path.join(work,'caller.ps1');fs.writeFileSync(caller,"param($Script,$Package)\ntry{& $Script -PackagePath $Package;'continued'}catch{'refused'}");
  const file=path.join(work,'pwsh.zip');fs.writeFileSync(file,zip([{name:'PACKAGE-MANIFEST.json',data:'{"formatVersion":2}'}]));
  assert.match((await run('scripts/Test-HyperWatchPackage.ps1',['-PackagePath',file],pwsh)).stderr,/manifest format is unsupported/);
  assert.match((await run(caller,['-Script',path.resolve('scripts/Test-HyperWatchPackage.ps1'),'-Package',file],pwsh)).stdout,/^refused/m);
  assert.match((await run(caller,['-Script',path.resolve('scripts/Test-HyperWatchPackage.ps1'),'-Package',file])).stdout,/^refused/m);
});
