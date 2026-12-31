# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Ephemeral Linux builder only. Compile exact TLS inputs; never execute helper."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_jar(destination, classes, names):
    # Deliberately no generated MANIFEST, duplicate holder, test class or JDK.
    with zipfile.ZipFile(destination, 'x', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as output:
        for name in names:
            value=zipfile.ZipInfo('hyperwatch/gateway/'+name, date_time=(1980,1,1,0,0,0))
            value.create_system=3
            value.external_attr=0o100644<<16
            value.compress_type=zipfile.ZIP_DEFLATED
            output.writestr(value,(classes/'hyperwatch/gateway'/name).read_bytes())


def main():
    if sys.platform!='linux' or os.geteuid()!=0 or len(sys.argv)!=1:
        raise RuntimeError('Dedicated ephemeral Linux compilation only')
    base=Path('/build/tls');output=Path('/build/tls-output');output.mkdir()
    runtime=Path('/opt/hyperwatch-gateway')
    archive=Path('/build/apache-tomcat-9.0.125.tar.gz')
    if digest(archive)!='cdde875a3114caf1138dd24c83cc97e7c4a45d23e6954d71b538fb4607f211e0':
        raise RuntimeError('Pinned Tomcat compiler classpath mismatch')
    classpath=output/'tomcat';classpath.mkdir()
    with tarfile.open(archive)as source:
        for member in source:
            name=member.name
            prefix='apache-tomcat-9.0.125/'
            if not name.startswith(prefix):
                raise RuntimeError('Unexpected signed compiler archive root')
            relative=name[len(prefix):]
            if relative.startswith('lib/') and relative.endswith('.jar'):
                if not member.isfile() or '/'in relative[4:] or member.size>16*1024*1024:
                    raise RuntimeError('Unexpected compiler classpath member')
                target=classpath/Path(relative).name
                if target.exists():raise RuntimeError('Duplicate compiler classpath member')
                target.write_bytes(source.extractfile(member).read())
    classes=output/'classes';classes.mkdir()
    sources=[base/name for name in ('TlsBootstrap.java','WebAdmission.java','EngineValve.java')]
    javac=subprocess.run(['javac','--release','17','-Xlint:all','-Werror','-classpath',str(classpath/'*'),
                           '-d',str(classes),*[str(path)for path in sources]],capture_output=True,text=True)
    (output/'javac.log').write_text(javac.stdout+javac.stderr)
    if javac.returncode:raise RuntimeError('Mandatory private TLS Java compilation failed')
    bootstrap=('TlsBootstrap.class','TlsBootstrap$ExactServer.class','TlsBootstrap$Material.class',
               'TlsBootstrap$ProtocolFactory.class','WebAdmission.class')
    valve=('EngineValve.class',)
    actual=sorted(path.relative_to(classes).as_posix()for path in classes.rglob('*')if path.is_file())
    if actual!=sorted('hyperwatch/gateway/'+name for name in bootstrap+valve):
        raise RuntimeError('Unexpected production TLS class inventory')
    write_jar(output/'hyperwatch-bootstrap.jar',classes,bootstrap)
    write_jar(output/'hyperwatch-admission.jar',classes,valve)
    compiler=['cc','-std=c11','-Wall','-Wextra','-Werror','-O2','-D_FORTIFY_SOURCE=3',
              '-fstack-protector-strong','-fPIE','-pie','-Wl,-z,relro,-z,now',
              '-I'+str(base),str(base/'gateway-initialize-tls.c'),'-lcrypto',
              '-o',str(runtime/'gateway-initialize-tls')]
    build=subprocess.run(compiler,capture_output=True,text=True)
    (output/'cc.log').write_text(build.stdout+build.stderr)
    if build.returncode:raise RuntimeError('Mandatory finite TLS initializer compilation failed')
    (runtime/'gateway-initialize-tls').chmod(0o700)
    receipt=dict(formatVersion=1,packageVersion='1.3.7',schemaVersion=9,
        scope='EPHEMERAL_LINUX_COMPILATION_ONLY',helperExecuted=False,privateTlsMaterialCreated=False,
        compilerCommand=compiler,javacVersion=subprocess.check_output(['javac','-version'],text=True).strip(),
        ccVersion=subprocess.check_output(['cc','--version'],text=True).splitlines()[0],
        sources={path.name:digest(path)for path in sorted(base.iterdir())if path.is_file()},
        outputs={path.name:digest(path)for path in (output/'hyperwatch-bootstrap.jar',
                 output/'hyperwatch-admission.jar',runtime/'gateway-initialize-tls')},productionClasses=actual)
    (output/'TLS-COMPILATION.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')


if __name__=='__main__':
    main()
