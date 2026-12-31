# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Compose a candidate bundle from an independently retained Linux build.

No recompilation or relabeling of binary origin is claimed. Require unchanged
complete Linux input closure and byte-verified original build outputs. The
manifest identifies composition; inventory retains actual Linux build identity.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess

CLOSURE_ROOT='verification/gateway-build/'
SUPERVISOR='src/gateway-linux-supervisor.py'
# The gateway image, its supervisor and its stored records carry the version of
# the protocol they speak. It stays the same while the Linux inputs stay the same,
# also when a later HyperWatch release has a new package version.
PROTOCOL_VERSION='1.3.7'
ROLES={'rootfs':'hyperwatch-gateway-rootfs.tar','supervisor':'gateway-supervisor.py','licenses':'THIRD-PARTY-NOTICES.txt','inventory':'dependency-inventory.json'}


def digest(p):
    with p.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def git(repo,*args):
    env=dict(os.environ)
    for key in ['GIT_DIR','GIT_WORK_TREE','GIT_COMMON_DIR','GIT_INDEX_FILE','GIT_OBJECT_DIRECTORY','GIT_ALTERNATE_OBJECT_DIRECTORIES','GIT_NAMESPACE','GIT_SHALLOW_FILE','GIT_GRAFT_FILE']:env.pop(key,None)
    executable=Path(os.environ.get('ProgramW6432') or os.environ['ProgramFiles'])/'Git/cmd/git.exe' if os.name=='nt' else 'git'
    return subprocess.check_output([str(executable),'--no-replace-objects','-C',str(repo),*args],env=env,timeout=60)


def closure(repo,commit):
    rows={}
    for item in git(repo,'ls-tree','-rz',commit).split(b'\0'):
        if not item:continue
        metadata,name=item.split(b'\t',1);name=name.decode('utf-8')
        if name!=SUPERVISOR and not name.startswith(CLOSURE_ROOT):continue
        mode,kind,oid=metadata.decode().split()
        if kind!='blob' or mode not in ('100644','100755'):raise ValueError('Linux source closure has an unreviewed object mode')
        data=git(repo,'cat-file','blob',oid)
        rows[name]={'mode':mode,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)}
    if SUPERVISOR not in rows or not any(n.startswith(CLOSURE_ROOT) for n in rows):raise ValueError('Incomplete Linux input closure')
    return rows


def compose(repo,base,receipt,expected_manifest,output):
    if output.exists():raise ValueError('Use a fresh composition output')
    if git(repo,'status','--porcelain').strip():raise ValueError('Freeze a clean candidate source first')
    target=git(repo,'rev-parse','HEAD').decode().strip();tree=git(repo,'rev-parse','HEAD^{tree}').decode().strip()
    manifest_path=base/'MANAGED-GATEWAY-BUNDLE.json'
    if digest(manifest_path)!=expected_manifest:raise ValueError('Original retained manifest changed')
    manifest=json.loads(manifest_path.read_text(encoding='utf-8'))
    original=manifest['sourceCommit'];original_tree=manifest['sourceTree']
    if git(repo,'rev-parse',original+'^{tree}').decode().strip()!=original_tree:raise ValueError('Original Linux source tree not present')
    record=json.loads(receipt.read_text(encoding='utf-8-sig'))
    if record['status']!='BUILT_LINUX_SMOKE_PASS_NATIVE_UNQUALIFIED' or record['sourceCommit']!=original or record['sourceTree']!=original_tree or record['manifestSha256']!=expected_manifest or record['nativeQualified'] or record['installed'] or record['guestSessionVerified']:raise ValueError('Actual retained Linux build receipt required')
    if manifest['packageVersion']!=PROTOCOL_VERSION:raise ValueError('Composition cannot change the Linux protocol version')
    before=closure(repo,original);after=closure(repo,target)
    if before!=after:raise ValueError('Linux build inputs changed; perform a new actual Linux build')
    rows=manifest['files']
    if len(rows)!=4 or {x['role']:x['path'] for x in rows}!=ROLES:raise ValueError('Unexpected Linux bundle roles')
    for row in rows:
        p=base/row['path']
        if p.is_symlink() or not p.is_file() or p.stat().st_size!=row['bytes'] or digest(p)!=row['sha256']:raise ValueError('Original Linux payload changed')
    inventory=json.loads((base/ROLES['inventory']).read_text(encoding='utf-8'))
    if inventory['sourceCommit']!=original or inventory['sourceTree']!=original_tree or 'composition' in inventory:raise ValueError('Use the actual original Linux build, not a derived chain')
    if before[SUPERVISOR]['sha256']!=next(x['sha256'] for x in rows if x['role']=='supervisor'):raise ValueError('Supervisor source does not equal retained payload')
    inventory['composition']={'kind':'VERIFIED_UNCHANGED_LINUX_INPUTS_METADATA_COMPOSITION','sourceCommit':target,'sourceTree':tree,'originalLinuxBuildCommit':original,'originalLinuxBuildTree':original_tree,'originalManifestSha256':expected_manifest,'originalBuildReceiptSha256':digest(receipt),'linuxRecompiled':False,'verifiedLinuxSourceInputs':before,'scope':'Rootfs, supervisor and licenses are unchanged original build bytes. New composition/inventory hashes are not a fresh Linux build or installed qualification.'}
    output.mkdir(parents=True)
    for role,name in ROLES.items():
        if role!='inventory':shutil.copyfile(base/name,output/name)
    (output/ROLES['inventory']).write_text(json.dumps(inventory,indent=2)+'\n',encoding='utf-8',newline='\n')
    manifest['sourceCommit']=target;manifest['sourceTree']=tree
    for row in rows:
        p=output/row['path'];row['bytes']=p.stat().st_size;row['sha256']=digest(p)
    (output/'MANAGED-GATEWAY-BUNDLE.json').write_text(json.dumps(manifest,indent=2)+'\n',encoding='utf-8',newline='\n')
    return {'status':'COMPOSED_UNCHANGED_LINUX_BYTES_NOT_RECOMPILED','compositionCommit':target,'compositionTree':tree,'actualLinuxBuildCommit':original,'actualLinuxBuildTree':original_tree,'manifestSha256':digest(output/'MANAGED-GATEWAY-BUNDLE.json'),'sourceInputsCompared':len(before),'files':rows}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['source','base-bundle','build-receipt','output']:parser.add_argument('--'+name,type=Path,required=True)
    parser.add_argument('--expected-manifest-sha256',required=True)
    a=parser.parse_args();print(json.dumps(compose(a.source,a.base_bundle,a.build_receipt,a.expected_manifest_sha256,a.output)))