# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Acquire and build real Linux bytes in an explicitly admitted Linux builder.

Outputs are build evidence, never Windows/native or release qualification.
"""
import argparse
import base64
import hashlib
import hmac
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import time
import urllib.request

HERE=pathlib.Path(__file__).resolve().parent
REPO=HERE.parents[1]
def digest(path):
    with open(path,'rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()

def run(*args,**kwargs):
    return subprocess.check_output(list(args),text=True,**kwargs).strip()

def canonical(path,value):
    path.write_text(json.dumps(value,indent=2,ensure_ascii=False)+'\n',encoding='utf-8',newline='\n')

def download(url,path,expected=None):
    if not url.startswith('https://'):
        raise RuntimeError('HTTPS acquisition required')
    with urllib.request.urlopen(url,timeout=180) as response,open(path,'xb') as output:
        total=0
        while chunk:=response.read(1024*1024):
            total+=len(chunk)
            if total>300*1024*1024:
                raise RuntimeError('Oversized upstream download')
            output.write(chunk)
    if not total or (expected is not None and digest(path)!=expected):
        raise RuntimeError('Upstream checksum mismatch: '+path.name)

import importlib.util
_policy_spec=importlib.util.spec_from_file_location("hyperwatch_tls_image_policy",HERE/"tls_image_policy.py")
TLS_POLICY=importlib.util.module_from_spec(_policy_spec)
_policy_spec.loader.exec_module(TLS_POLICY)
inspect_tls=TLS_POLICY.inspect_tls

def inspect_rootfs(path,supervisor_hash):
    critical=['opt/hyperwatch-gateway/java/bin/java','opt/hyperwatch-gateway/guacamole/sbin/guacd',
              'opt/hyperwatch-gateway/gateway-supervisor.py','opt/hyperwatch-gateway/gateway-initialize-tls']
    with tarfile.open(path,'r:') as archive:
        entries={}
        for member in archive:
            name=member.name.removeprefix('./').rstrip('/')
            if name.startswith('/') or '..' in pathlib.PurePosixPath(name).parts or name in entries:
                raise RuntimeError('Unsafe or duplicate rootfs member: '+name)
            if member.isdev() or member.isfifo() or member.mode & 0o6000:
                raise RuntimeError('Unexpected privileged/special rootfs entry: '+name)
            if member.pax_headers.get('SCHILY.xattr.security.capability'):
                raise RuntimeError('Unexpected file capability: '+name)
            entries[name]=member
        for name in critical:
            member=entries[name]
            if not member.isfile() or member.uid!=0 or member.mode & 0o022:
                raise RuntimeError('Untrusted executable: '+name)
            for parent in pathlib.PurePosixPath(name).parents:
                if str(parent)=='.':
                    continue
                ancestor=entries[str(parent)]
                if not ancestor.isdir() or ancestor.uid!=0 or ancestor.mode & 0o022:
                    raise RuntimeError('Untrusted executable ancestor')
            data=archive.extractfile(member).read()
            if name.endswith('.py'):
                if hashlib.sha256(data).hexdigest()!=supervisor_hash:
                    raise RuntimeError('Supervisor changed in rootfs')
            elif data[:6]!=b'\x7fELF\x02\x01' or data[18:20]!=b'\x3e\x00':
                raise RuntimeError('Not a real x86-64 ELF executable')
        protected=['opt/hyperwatch-gateway/gateway-supervisor.py',
                   'opt/hyperwatch-gateway/tomcat/bin/bootstrap.jar','opt/hyperwatch-gateway/tomcat/bin/tomcat-juli.jar',
                   'opt/hyperwatch-gateway/tomcat/lib/catalina.jar','opt/hyperwatch-gateway/tomcat/lib/hyperwatch-admission.jar',
                   'opt/hyperwatch-gateway/hyperwatch-bootstrap.jar','var/lib/hyperwatch-gateway/tomcat/conf/logging.properties',
                   'var/lib/hyperwatch-gateway/tomcat/conf/server.xml','etc/hyperwatch-gateway/guacamole/guacamole.properties']
        for name in protected:
            member=entries[name]
            if not member.isfile() or member.uid!=0 or member.gid!=10001 or not member.mode & 0o040 or member.mode & 0o022:
                raise RuntimeError('Runtime cannot safely read protected application file: '+name)
            for parent in pathlib.PurePosixPath(name).parents:
                if str(parent)=='.':
                    continue
                info=entries[str(parent)]
                accessible=bool(info.mode & 0o001) or (info.gid==10001 and bool(info.mode & 0o010))
                if not info.isdir() or info.uid!=0 or info.mode & 0o022 or not accessible:
                    raise RuntimeError('Runtime cannot safely traverse protected application directory')
        baseline=archive.extractfile(entries['etc/hyperwatch-gateway/guacamole/guacamole.properties']).read(4097)
        if baseline!=b'guacd-hostname: 127.0.0.1\nguacd-port: 4822\nguacd-ssl: true\n':
            raise RuntimeError('Unexpected initialized or modified gateway properties')
        forbidden=['etc/hyperwatch-gateway/tls','etc/hyperwatch-gateway/.initialize-state','etc/hyperwatch-gateway/installation.json','root/.ssh','root/.aws','root/.docker','etc/machine-id','var/lib/dbus/machine-id']
        if any(name.startswith('etc/hyperwatch-gateway/') and any(part.startswith('.initialize-') for part in pathlib.PurePosixPath(name).parts) for name in entries):
            raise RuntimeError('Unexpected initialization state in rootfs')
        if any(any(name==bad or name.startswith(bad+'/') for bad in forbidden) for name in entries):
            raise RuntimeError('Unexpected installation/host state in rootfs')
        inspect_tls(archive,entries,HERE/"tls")
        return len(entries)

def execution_context(argv, *, repo=REPO, environ=None, system=None):
    """Admit clean exact source; local receipts never impersonate GitHub jobs."""
    env=os.environ if environ is None else environ
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--local',action='store_true')
    parser.add_argument('--expected-commit')
    parser.add_argument('--expected-tree')
    parser.add_argument('--output-root',type=pathlib.Path)
    args=parser.parse_args(argv)
    if (sys.platform if system is None else system)!='linux':
        raise RuntimeError('An admitted Linux builder is required')
    if args.local:
        if env.get('GITHUB_ACTIONS') or any(env.get(k) for k in ('GITHUB_RUN_ID','GITHUB_SHA','GITHUB_JOB')):
            raise RuntimeError('Local build cannot contain GitHub execution identity')
        if not args.expected_commit or not args.expected_tree or not args.output_root:
            raise RuntimeError('Local build requires explicit commit, tree and fresh output root')
        origin=run('git','remote','get-url','origin',cwd=repo)
        if origin not in ('https://github.com/AnyStackArchitect/HyperWatch.git','https://github.com/AnyStackArchitect/HyperWatch','git@github.com:AnyStackArchitect/HyperWatch.git'):
            raise RuntimeError('Unexpected source repository')
        out=args.output_root
        if not out.is_absolute() or out.exists() or out.is_symlink() or not out.parent.is_dir():
            raise RuntimeError('Local output must be a fresh absolute path with an existing parent')
        out=out.resolve()
        resolved_repo=repo.resolve()
        if out==resolved_repo or resolved_repo in out.parents:
            raise RuntimeError('Local output must be outside source')
        expected_head,expected_tree=args.expected_commit,args.expected_tree
        identity=dict(executionKind='LOCAL_LINUX',host=platform.node(),processUid=os.getuid(),githubExecution=False)
    else:
        if args.expected_commit or args.expected_tree or args.output_root:
            raise RuntimeError('Local admission arguments require --local')
        if env.get('GITHUB_ACTIONS')!='true' or env.get('GITHUB_REPOSITORY')!='AnyStackArchitect/HyperWatch':
            raise RuntimeError('Only the dedicated ephemeral GitHub Linux build or explicit local admission is allowed')
        expected_head,expected_tree=env['GITHUB_SHA'],None
        out=pathlib.Path(env['RUNNER_TEMP'])/'hyperwatch-gateway-build'
        identity=dict(executionKind='GITHUB_LINUX',runId=env['GITHUB_RUN_ID'],runAttempt=env['GITHUB_RUN_ATTEMPT'],job=env['GITHUB_JOB'],runnerName=env['RUNNER_NAME'],runnerOs=env['RUNNER_OS'],runnerArch=env['RUNNER_ARCH'])
    head=run('git','rev-parse','HEAD',cwd=repo)
    tree=run('git','rev-parse','HEAD^{tree}',cwd=repo)
    if not re.fullmatch('[0-9a-f]{40}',head) or not re.fullmatch('[0-9a-f]{40}',tree) or head!=expected_head or (expected_tree is not None and tree!=expected_tree) or run('git','status','--porcelain',cwd=repo):
        raise RuntimeError('Unverifiable or dirty source')
    return head,tree,out,identity

def main(argv=None):
    head,tree,out,identity=execution_context(sys.argv[1:] if argv is None else argv)
    out.mkdir()
    evidence=out/'evidence'; evidence.mkdir()
    context=out/'context'; context.mkdir()
    bundle=out/'bundle'; bundle.mkdir()
    lock=json.loads((HERE/'upstream-lock.json').read_text())
    canonical(evidence/'upstream-lock.json',lock)
    keyhome=out/'keyring'; keyhome.mkdir(mode=0o700)
    for entry in lock['keys']:
        path=evidence/entry['name']
        download(entry['url'],path,entry['sha256'])
        subprocess.run(['gpg','--homedir',str(keyhome),'--batch','--no-autostart','--import',str(path)],check=True)
    for entry in lock['artifacts']:
        path=context/entry['name']
        download(entry['url'],path,entry['sha256'])
        signature=evidence/(entry['name']+'.asc')
        download(entry['url']+'.asc',signature)
        result=subprocess.run(['gpg','--homedir',str(keyhome),'--batch','--no-autostart','--no-auto-key-retrieve','--status-fd','1','--verify',str(signature),str(path)],capture_output=True,text=True)
        (evidence/(entry['name']+'.signature.log')).write_text(result.stdout+result.stderr)
        fingerprints=re.findall(r'\[GNUPG:\] VALIDSIG ([0-9A-F]{40}) ',result.stdout)
        if result.returncode or fingerprints!=[entry['signer']] or any(x in result.stdout for x in ('BADSIG','ERRSIG','REVKEYSIG','EXPKEYSIG')):
            raise RuntimeError('Untrusted upstream signature: '+entry['name'])
    for name in ('Dockerfile','apt-evidence.py','assemble.py','compile-tls.py','compile-smoke-probe.py','upstream-lock.json','rdp-compat.patch','transfer-limits.patch','clipboard-reports.patch'):
        shutil.copyfile(HERE/name,context/name)
    shutil.copytree(HERE/'tls',context/'tls')
    shutil.copytree(HERE/'tls-smoke',context/'tls-smoke')
    shutil.copytree(HERE/'transfer-smoke',context/'transfer-smoke')
    shutil.copyfile(REPO/'src/gateway-linux-supervisor.py',context/'gateway-supervisor.py')
    supervisor_hash=digest(context/'gateway-supervisor.py')
    image='hyperwatch-gateway:'+head
    subprocess.run(['docker','build','--platform','linux/amd64','--progress','plain','--build-arg','BASE_IMAGE='+lock['ubuntuImage'],'--tag',image,str(context)],check=True)
    (evidence/'image-inspect.json').write_text(run('docker','image','inspect',image)+'\n')
    container=run('docker','create',image)
    try:
        subprocess.run(['docker','cp',container+':/usr/share/hyperwatch-build',str(evidence/'linux-build')],check=True)
        subprocess.run(['docker','export','--output',str(bundle/'hyperwatch-gateway-rootfs.tar'),container],check=True)
    finally:
        subprocess.run(['docker','rm',container],check=True)
    count=inspect_rootfs(bundle/'hyperwatch-gateway-rootfs.tar',supervisor_hash)
    # Test fixture is a separate disposable image. Never export its owner/key data.
    fixture={'formatVersion':1,'packageVersion':'1.3.7','schemaVersion':9,'installationId':'12345678-1234-4234-8234-123456789abc','sourceCommit':head,'sourceTree':tree,'bundleSha256':'b'*64,'windowsOwnerSid':'S-1-5-21-100-200-300-1001','runUid':10001,'runGid':10001}
    testcontext=out/'smoke-context'; testcontext.mkdir()
    # Source-only probe export from the cached JDK stage. Neither this test
    # class nor synthetic private initialization data enters exported rootfs.
    probeout=out/'smoke-probe';probeout.mkdir()
    subprocess.run(['docker','build','--platform','linux/amd64','--progress','plain','--build-arg','BASE_IMAGE='+lock['ubuntuImage'],
        '--target','smoke-artifact','--output','type=local,dest='+str(probeout),str(context)],check=True)
    if sorted(path.name for path in probeout.iterdir())!=['TLS-SMOKE-PROBE.json','tls-smoke-probe.jar']:
        raise RuntimeError('Unexpected smoke-only compiler export')
    shutil.copyfile(probeout/'tls-smoke-probe.jar',testcontext/'tls-smoke-probe.jar')
    shutil.copyfile(probeout/'TLS-SMOKE-PROBE.json',evidence/'TLS-SMOKE-PROBE.json')
    initialization=dict(operation='initialize',installation=fixture,operationId='33333333-3333-4333-8333-333333333333',keyGeneration='44444444-4444-4444-8444-444444444444',nonce='d'*64,secretKey='0123456789abcdef0123456789abcdef')
    (testcontext/'initialization.json').write_text(json.dumps(initialization,sort_keys=True,separators=(',',':'))+'\n')
    def token(expires):
        payload=json.dumps(dict(username='hyperwatch-offline-smoke',expires=expires,connections={}),separators=(',',':')).encode()
        key=bytes.fromhex('0123456789abcdef0123456789abcdef')
        encrypted=subprocess.check_output(['openssl','enc','-aes-128-cbc','-K',key.hex(),'-iv','00'*16],input=hmac.digest(key,payload,'sha256')+payload)
        return base64.b64encode(encrypted).decode()
    canonical(testcontext/'tokens.json',dict(valid=token(int(time.time()*1000)+1800000),expired=token(1)))
    shutil.copyfile(HERE/'smoke.py',testcontext/'smoke.py')
    shutil.copyfile(HERE/'network-proof.py',testcontext/'network-proof.py')
    # Real pipe input exercises the production selector; epoll cannot poll a regular file.
    (testcontext/'Dockerfile').write_text('FROM '+image+'\nUSER 0:0\nCOPY initialization.json /initialization.json\nSHELL ["/bin/bash","-o","pipefail","-c"]\nRUN cat /initialization.json | /usr/bin/python3 -I -B /opt/hyperwatch-gateway/gateway-supervisor.py --initialize && rm /initialization.json\nCOPY smoke.py network-proof.py tokens.json tls-smoke-probe.jar /\nRUN chmod 644 /smoke.py /network-proof.py /tokens.json /tls-smoke-probe.jar\nUSER 10001:10001\nENTRYPOINT ["/usr/bin/python3","-I","-B","/smoke.py"]\n')
    subprocess.run(['docker','build','--network','none','--tag',image+'-smoke',str(testcontext)],check=True)
    smoke=run('docker','run','--rm','--network','none','--cap-drop','ALL','--security-opt','no-new-privileges',image+'-smoke')
    report=json.loads(smoke)
    if report.get('status')!='PASS' or report.get('rdpPreconnectReachedTransport') is not True:
        raise RuntimeError('Linux smoke failed')
    canonical(evidence/'linux-smoke.json',report)
    versions=report['versions']
    freerdp=next(entry for entry in lock['artifacts'] if entry['name'].startswith('freerdp-'))
    if versions.get('freerdp')!=freerdp['version']:
        raise RuntimeError('guacd used a different FreeRDP version from the verified source')
    runtime=evidence/'linux-build/runtime'
    debs=json.loads((runtime/'downloaded-debs.json').read_text())
    def package_component(package,version):
        item=next(x for x in debs if x['package']==package)
        return dict(version=version,sourceUrl=item['sourceUrl'],sourceSha256=item['sha256'])
    components={'distribution':dict(version='Ubuntu-24.04',sourceUrl=lock['ubuntuManifestUrl'],sourceSha256=lock['ubuntuImage'].split('sha256:')[1]),
                'java':package_component('openjdk-17-jre-headless',versions['java']),
                'python':package_component('python3.12-minimal',versions['python'])}
    for component,index in [('guacd',0),('guacamole',1),('jsonAuth',2),('tomcat',3)]:
        item=lock['artifacts'][index]
        components[component]=dict(version=item['version'],sourceUrl=item['url'],sourceSha256=item['sha256'])
    inventory={'formatVersion':1,'sourceCommit':head,'sourceTree':tree,'upstream':lock,'runtimePackages':(runtime/'packages.tsv').read_text(),'runtimeDebs':debs,'linuxSmoke':report,'rootfsEntries':count,
               'evidenceFiles':[dict(path=str(p.relative_to(evidence)).replace('\\','/'),sha256=digest(p),bytes=p.stat().st_size) for p in sorted(evidence.rglob('*')) if p.is_file()],
               'freerdp':freerdp,'nativeQualified':False,'installed':False,'guestSessionVerified':False}
    canonical(bundle/'dependency-inventory.json',inventory)
    shutil.copyfile(context/'gateway-supervisor.py',bundle/'gateway-supervisor.py')
    notices=[]
    notice_index=json.loads((evidence/'linux-build/notice-index.json').read_text())
    for path in sorted((evidence/'linux-build/notices').rglob('*')):
        if path.is_file():
            notices.append('\n===== '+notice_index[path.name]+' =====\n'+path.read_text(errors='strict'))
    for name in ('guacd-LICENSE','guacd-NOTICE'):
        notices.append('\n===== '+name+' =====\n'+(evidence/'linux-build'/name).read_text())
    (bundle/'THIRD-PARTY-NOTICES.txt').write_text(''.join(notices),encoding='utf-8')
    files=[]
    for role,name in [('rootfs','hyperwatch-gateway-rootfs.tar'),('supervisor','gateway-supervisor.py'),('licenses','THIRD-PARTY-NOTICES.txt'),('inventory','dependency-inventory.json')]:
        path=bundle/name; files.append(dict(role=role,path=name,bytes=path.stat().st_size,sha256=digest(path)))
    manifest=dict(formatVersion=1,packageVersion='1.3.7',schemaVersion=9,sourceCommit=head,sourceTree=tree,architecture='linux-x64',components=components,files=files)
    canonical(bundle/'MANAGED-GATEWAY-BUNDLE.json',manifest)
    receipt=dict(status='BUILT_LINUX_SMOKE_PASS_NATIVE_UNQUALIFIED',sourceCommit=head,sourceTree=tree,**identity,manifestSha256=digest(bundle/'MANAGED-GATEWAY-BUNDLE.json'),supervisorSha256=supervisor_hash,files=files,nativeQualified=False,installed=False,guestSessionVerified=False)
    canonical(evidence/'BUILD-RECEIPT.json',receipt)
    print(json.dumps(receipt,indent=2))

if __name__=='__main__':
    main()
