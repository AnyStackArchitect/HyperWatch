# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Image-only filesystem assembly; no owner, installation secret or daemon."""
import os
import hashlib
import json
import pathlib
import shutil
import subprocess
import tarfile
import zipfile

root = pathlib.Path('/opt/hyperwatch-gateway')
base = pathlib.Path('/var/lib/hyperwatch-gateway/tomcat')
home = pathlib.Path('/etc/hyperwatch-gateway/guacamole')
with tarfile.open('/build/apache-tomcat-9.0.125.tar.gz') as archive:
    archive.extractall('/build/tomcat', filter='data')
shutil.move('/build/tomcat/apache-tomcat-9.0.125',root/'tomcat')
shutil.copyfile('/build/hyperwatch-bootstrap.jar',root/'hyperwatch-bootstrap.jar')
shutil.copyfile('/build/hyperwatch-admission.jar',root/'tomcat/lib/hyperwatch-admission.jar')
# Dereference package links so the supervisor's fixed executable is a regular
# single-link root-owned file. Retain the distro copyright in the notices.
shutil.copytree('/usr/lib/jvm/java-17-openjdk-amd64',root/'java',symlinks=False)
base.mkdir(parents=True)
shutil.copytree(root/'tomcat/conf',base/'conf')
for name in ('logs','temp','work'):
    path=base/name
    path.mkdir()
    os.chown(path,10001,10001)
    path.chmod(0o700)
(base/'webapps').mkdir()
with zipfile.ZipFile('/build/guacamole-1.6.0.war') as war:
    # Zip is independently pinned and signature verified before build.
    war.extractall(base/'webapps/guacamole')
with tarfile.open('/build/guacamole-auth-json-1.6.0.tar.gz') as archive:
    archive.extractall('/build/json',filter='data')
(home/'extensions').mkdir(parents=True)
jar=next(pathlib.Path('/build/json').rglob('guacamole-auth-json-1.6.0.jar'))
# Guacamole 1.6.0 brings older Jackson and Logback libraries with known faults.
# Replace them with the versions that the Guacamole project itself has moved to.
# These files are independently pinned and signature verified before build.
newer={'jackson-annotations-2.19.0.jar':'jackson-annotations-2.22.jar',
       'jackson-core-2.19.0.jar':'jackson-core-2.22.3.jar',
       'jackson-databind-2.19.0.jar':'jackson-databind-2.22.3.jar',
       'jackson-module-jaxb-annotations-2.19.0.jar':'jackson-module-jaxb-annotations-2.22.3.jar',
       'logback-classic-1.3.15.jar':'logback-classic-1.3.16.jar',
       'logback-core-1.3.15.jar':'logback-core-1.3.16.jar'}
libraries=base/'webapps/guacamole/WEB-INF/lib'
for old,new in newer.items():
    (libraries/old).unlink()
    shutil.copyfile('/build/'+new,libraries/new)
with zipfile.ZipFile(jar) as source,zipfile.ZipFile(home/'extensions'/jar.name,'x') as target:
    for entry in source.infolist():
        name=newer.get(entry.filename,entry.filename)
        data=source.read(entry) if name==entry.filename else pathlib.Path('/build/'+name).read_bytes()
        copy=zipfile.ZipInfo(name,entry.date_time)
        copy.compress_type=entry.compress_type
        copy.external_attr=entry.external_attr
        target.writestr(copy,data)
    present=[pathlib.PurePosixPath(name).name for name in target.namelist()]
if sorted(name for name in present if name.startswith(('jackson-','logback-')))!=sorted(name for name in newer.values() if name.startswith(('jackson-annotations-','jackson-core-','jackson-databind-'))):
    raise RuntimeError('Unexpected Jackson or Logback library in the JSON extension')
if sorted(path.name for path in libraries.iterdir() if path.name.startswith(('jackson-','logback-')))!=sorted(newer.values()):
    raise RuntimeError('Unexpected Jackson or Logback library in the web application')
(home/'guacamole.properties').write_text('guacd-hostname: 127.0.0.1\nguacd-port: 4822\nguacd-ssl: true\n')
# No shutdown TCP port, public listener, examples, manager or writable apps.
(base/'conf/server.xml').write_text('''<?xml version="1.0" encoding="UTF-8"?>
<Server port="-1"><Service name="Catalina">
<Connector address="127.0.0.1" port="8080" protocol="org.apache.coyote.http11.Http11NioProtocol"
 SSLEnabled="true" scheme="https" secure="true" sslImplementationName="org.apache.tomcat.util.net.jsse.JSSEImplementation"
 connectionTimeout="5000" maxThreads="32" maxConnections="64" acceptCount="8">
 <SSLHostConfig protocols="TLSv1.2,TLSv1.3">
  <Certificate certificateKeystoreFile="/etc/hyperwatch-gateway/tls/web-server.p12"
   certificateKeystorePasswordFile="/etc/hyperwatch-gateway/tls/web-password"
   certificateKeystoreType="PKCS12" certificateKeyAlias="web-server" />
 </SSLHostConfig>
</Connector>
<Engine name="Catalina" defaultHost="localhost"><Valve className="hyperwatch.gateway.EngineValve" /><Host name="localhost" appBase="webapps" unpackWARs="false" autoDeploy="false" deployOnStartup="true" /></Engine>
</Service></Server>
''')
shutil.rmtree(root/'tomcat/webapps')
(root/'tomcat/webapps').mkdir()
pathlib.Path('/etc/ld.so.conf.d/hyperwatch-gateway.conf').write_text(str(root/'guacamole/lib')+'\n')
subprocess.run(['groupadd','--gid','10001','hyperwatch-gateway'],check=True)
subprocess.run(['useradd','--uid','10001','--gid','10001','--home-dir','/var/lib/hyperwatch-gateway','--no-create-home','--shell','/usr/sbin/nologin','hyperwatch-gateway'],check=True)
pathlib.Path('/etc/wsl.conf').write_text('[automount]\nenabled=false\n[interop]\nenabled=false\nappendWindowsPath=false\n[user]\ndefault=hyperwatch-gateway\n')
# Root remains password-locked. There is no owner account/credential in this image.
for tree in (root,base/'conf',base/'webapps',home):
    for path in (tree,*tree.rglob('*')):
        if path.is_symlink():
            continue
        os.chown(path,0,0)
        path.chmod(path.stat().st_mode & ~0o022)
# Apache's tar deliberately ships JARs as0640 and conf as0600. The dedicated
# runtime group must be able to read them without owning or modifying them.
for tree in (root/'tomcat',base/'conf',base/'webapps',home):
    for path in (tree,*tree.rglob('*')):
        if path.is_symlink():
            raise RuntimeError('Unexpected link in protected application files')
        executable=bool(path.stat().st_mode & 0o100)
        os.chown(path,0,10001)
        path.chmod(0o750 if path.is_dir() or executable else 0o640)
os.chown(root/'hyperwatch-bootstrap.jar',0,10001)
(root/'hyperwatch-bootstrap.jar').chmod(0o640)
# COPY preserves the context's mode, including 0600 under a private build umask.
# Python runs as the dedicated runtime identity and must read its fixed script.
os.chown(root/'gateway-supervisor.py',0,10001)
(root/'gateway-supervisor.py').chmod(0o640)
(root/'gateway-initialize-tls').chmod(0o700)
# Per-session drive/printing folders (guacd drive-path); the supervisor empties
# it at every start. Only the runtime identity can reach it.
transfer=pathlib.Path('/var/lib/hyperwatch-gateway/transfer')
transfer.mkdir()
os.chown(transfer,10001,10001)
transfer.chmod(0o700)
notices=pathlib.Path('/usr/share/hyperwatch-build/notices')
notices.mkdir()
notice_index={}
def notice(name,data):
    filename=hashlib.sha256(name.encode()).hexdigest()+'.txt'
    (notices/filename).write_bytes(data)
    notice_index[filename]=name
for folder in (root/'tomcat',base/'webapps',pathlib.Path('/build/json'),pathlib.Path('/usr/share/doc')):
    for path in folder.rglob('*'):
        if path.is_file() and path.name.lower() in ('copyright','license','notice','license.txt','notice.txt'):
            notice(str(path),path.read_bytes())
for folder in (base/'webapps',home/'extensions'):
    for path in folder.rglob('*.jar'):
        with zipfile.ZipFile(path) as jar:
            for name in jar.namelist():
                if pathlib.PurePosixPath(name).name.lower().startswith(('license','notice')) and not name.endswith('/'):
                    notice(str(path)+'!/'+name,jar.read(name))
notice('HyperWatch modified Apache Guacamole library disclosure',('HyperWatch replaces libraries inside the Apache Guacamole 1.6.0 web application and its JSON authentication extension. The replacements are unchanged releases from Maven Central: '+', '.join(old.removesuffix('.jar')+' by '+new.removesuffix('.jar') for old,new in newer.items())+'. Jackson is licensed under the Apache License 2.0, Logback under the GNU Lesser General Public License 2.1 or the Eclipse Public License 1.0. Nothing else in the two files is changed.\n').encode())
notice('HyperWatch modified Apache Guacamole TLS disclosure',b'HyperWatch 1.3.7 modifies Apache Guacamole 1.6.0 guacd/libguac to require per-install exact-leaf mutual TLS with bounded accepted-connection deadlines and fork-safe descriptor custody. Original Apache licenses/notices are retained; the exact modification patch and HyperWatch source hashes are under /usr/share/hyperwatch-build/tls. Added HyperWatch Java admission/bootstrap and finite root initialization source are AGPL-3.0-only licensed as recorded in their source headers.\n')
pathlib.Path('/usr/share/hyperwatch-build/notice-index.json').write_text(json.dumps(notice_index,indent=2)+'\n')
