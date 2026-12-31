# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Disposable Linux-only compatibility test. Never copied into exported rootfs."""
import json
import ctypes
import importlib.util
import itertools
import os
import pathlib
import queue
import re
import signal
import socket
import subprocess
import sys
import threading
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


def parse_java17_version_banner(stdout, stderr):
    if stdout or len(stderr) > 4096:
        raise RuntimeError('Unexpected Java 17 version output')
    lines = stderr.splitlines()
    banners = [line for line in lines if re.search(r'\bversion(?:\s|$)', line)]
    if not lines or len(banners) != 1 or banners[0] != lines[0]:
        raise RuntimeError('Missing or ambiguous Java 17 version banner')
    match = re.fullmatch(r'(?:openjdk|java) version "(17\.[0-9]+\.[0-9]+(?:\.[0-9]+){0,2}(?:[+_-][A-Za-z0-9_.-]+)?)"(?: [^\r\n]*)?', banners[0])
    if not match:
        raise RuntimeError('Unsupported Java 17 version banner')
    return match.group(1)


ROOT='/opt/hyperwatch-gateway'
assert os.getuid()==10001 and os.getgid()==10001
installation=json.loads(pathlib.Path('/etc/hyperwatch-gateway/installation.json').read_text())
tokens=json.loads(pathlib.Path('/tokens.json').read_text())
for path in (ROOT+'/tomcat/bin/bootstrap.jar',ROOT+'/tomcat/bin/tomcat-juli.jar',ROOT+'/tomcat/lib/catalina.jar',
             '/var/lib/hyperwatch-gateway/tomcat/conf/logging.properties','/var/lib/hyperwatch-gateway/tomcat/conf/server.xml'):
    info=os.stat(path)
    assert info.st_uid==0 and info.st_gid==10001 and not info.st_mode & 0o022
    assert os.access(path,os.R_OK) and not os.access(path,os.W_OK),path
java_result=subprocess.run([ROOT+'/java/bin/java','-version'],capture_output=True,text=True)
assert java_result.returncode==0,(java_result.stdout,java_result.stderr)
version=parse_java17_version_banner(java_result.stdout,java_result.stderr)
guacd=subprocess.run([ROOT+'/guacamole/sbin/guacd','-v'],capture_output=True,text=True)
assert guacd.returncode==0,(guacd.stdout,guacd.stderr)
assert '1.6.0' in guacd.stdout+guacd.stderr
# guacd's FreeRDP channel plugins carry drive/printer redirection, audio output
# and microphone input. FreeRDP loads them from its addin directory at runtime.
rdp_plugins=[ROOT+'/freerdp/lib/freerdp3/libguac-common-svc-client.so',ROOT+'/freerdp/lib/freerdp3/libguacai-client.so']
assert all(os.path.isfile(path) for path in rdp_plugins),'guacd FreeRDP channel plugins are missing'
assert os.access('/usr/bin/gs',os.X_OK),'Ghostscript is required for browser RDP printing'
# libguac-client-rdp.so stays last: the FreeRDP linkage check below reads its ldd output.
for path in [ROOT+'/java/bin/java',ROOT+'/guacamole/sbin/guacd',*rdp_plugins,ROOT+'/guacamole/lib/libguac-client-rdp.so']:
    result=subprocess.run(['ldd',path],capture_output=True,text=True,check=True)
    assert 'not found' not in result.stdout+result.stderr,(path,result.stdout,result.stderr)
rdp_linkage = dict(re.findall(r'^\s*(lib(?:freerdp(?:-client)?|winpr)3\.so\.3) => (\S+)',
                              result.stdout, re.MULTILINE))
assert 'libfreerdp3.so.3' in rdp_linkage and 'libwinpr3.so.3' in rdp_linkage, rdp_linkage
assert all(path.startswith(ROOT+'/freerdp/lib/') for path in rdp_linkage.values()), rdp_linkage
rdp_library = ctypes.CDLL(rdp_linkage['libfreerdp3.so.3'])
rdp_library.freerdp_get_version_string.restype = ctypes.c_char_p
freerdp_version = rdp_library.freerdp_get_version_string().decode('ascii')
# Disposable network-none Linux smoke image only; never exported or installed.
# All TLS keys here came from that disposable image's actual finite first-init.
import ssl
from http.client import HTTPSConnection
import hashlib
import contextlib
import struct

tls_home=pathlib.Path('/etc/hyperwatch-gateway/tls')
web_der=(tls_home/'web-server.der').read_bytes()
guacd_der=(tls_home/'guacd-server.der').read_bytes()
web_pin=hashlib.sha256(web_der).hexdigest()
admission_value=None
client_fixture=tempfile.TemporaryDirectory(prefix='hyperwatch-synthetic-tls-')
client_root=pathlib.Path(client_fixture.name)
client_root.chmod(0o700)
password=bytearray((tls_home/'client-password').read_bytes())
try:
    assert len(password)==65 and password[-1]==10
    decoded=subprocess.run(['/usr/bin/openssl','pkcs12','-in',str(tls_home/'guacd-client.p12'),
        '-nodes','-passin','stdin','-out',str(client_root/'client.pem')],input=password,
        stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=5,
        env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','HOME':'/nonexistent'})
    assert decoded.returncode==0,'Disposable client PKCS12 extraction failed'
finally:
    for index in range(len(password)):password[index]=0
(client_root/'client.pem').chmod(0o600)
# A different disposable identity proves that ordinary/self-signed TLS trust is
# insufficient. No account/domain/lab credential is created by this fixture.
wrong=subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','ec',
    '-pkeyopt','ec_paramgen_curve:P-256','-nodes','-subj','/CN=HyperWatch-Wrong-Smoke-Fixture',
    '-days','1','-addext','basicConstraints=critical,CA:FALSE','-addext','extendedKeyUsage=clientAuth',
    '-keyout',str(client_root/'wrong.key'),'-out',str(client_root/'wrong.crt')],
    stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=5,
    env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','HOME':'/nonexistent'})
assert wrong.returncode==0,'Disposable foreign TLS fixture generation failed'


def tls_context(certificate):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    context.maximum_version=ssl.TLSVersion.TLSv1_3
    context.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(certificate))
    # Default CERT_REQUIRED and hostname verification remain mandatory.
    assert context.verify_mode==ssl.CERT_REQUIRED and context.check_hostname
    return context


def http(path,fields=None,method=None,*,admitted=True,credential=None,duplicate=False,expected_pin=None):
    data=None if fields is None else urllib.parse.urlencode(fields).encode()
    connection=HTTPSConnection('127.0.0.1',8080,timeout=3,context=tls_context(web_der))
    try:
        connection.connect()
        peer=connection.sock.getpeercert(binary_form=True)
        assert peer==web_der and hashlib.sha256(peer).hexdigest()==(web_pin if expected_pin is None else expected_pin), 'Exact web TLS pin failed before HTTP'
        headers={}
        if data is not None:headers['Content-Type']='application/x-www-form-urlencoded'
        if admitted:
            assert admission_value is not None
            headers['X-HyperWatch-Gateway-Admission']=admission_value if credential is None else credential
            if duplicate:headers['x-hyperwatch-gateway-admission']=headers['X-HyperWatch-Gateway-Admission']
        connection.request(method or ('POST'if data is not None else'GET'),'/guacamole/'+path,body=data,headers=headers)
        response=connection.getresponse()
        return response.status,response.read(65536)
    finally:
        connection.close()


@contextlib.contextmanager
def guacd_socket(identity='correct'):
    context=tls_context(guacd_der)
    if identity=='correct':context.load_cert_chain(str(client_root/'client.pem'))
    elif identity=='foreign':context.load_cert_chain(str(client_root/'wrong.crt'),str(client_root/'wrong.key'))
    raw=socket.create_connection(('127.0.0.1',4822),timeout=3)
    try:
        with context.wrap_socket(raw,server_hostname='127.0.0.1')as connection:
            assert connection.getpeercert(binary_form=True)==guacd_der
            yield connection
    finally:
        raw.close()


def accepted_server_ports(raw,ports):
    # Disposable Linux test metadata only. A matching nonzero inode shows a
    # kernel-attached server socket, not the C registry's pending counter or
    # process ownership/stop authority. No observed PID becomes an authority.
    assert type(raw)is bytes and len(raw)<=1048576,'Pending socket metadata exceeded its bound'
    assert 1<=len(ports)<=8 and len(set(ports))==len(ports)
    assert all(type(port)is int and 0<port<=65535 for port in ports)
    remotes={'0100007F:'+format(port,'04X'):port for port in ports}
    result=set()
    for line in raw.decode('ascii').splitlines()[1:]:
        fields=line.split()
        assert len(fields)>=10,'Malformed pending socket metadata'
        if fields[1]!='0100007F:12D6' or fields[2]not in remotes:continue
        if fields[3]!='01':continue
        assert re.fullmatch('[0-9]+',fields[9]),'Foreign or malformed pending socket'
        if int(fields[9])==0:continue
        assert fields[7]=='10001','Foreign or malformed pending socket'
        port=remotes[fields[2]]
        assert port not in result,'Duplicate pending socket metadata'
        result.add(port)
    return result


def pending_present(connections):
    ports=[]
    for connection in connections:
        address,port=connection.getsockname()
        assert address=='127.0.0.1','Pending client left fixed loopback'
        ports.append(port)
    with open('/proc/net/tcp','rb')as stream:
        raw=stream.read(1048577)
    return accepted_server_ports(raw,ports)==set(ports)


def open_pending():
    # The same original one-second budget covers connect AND observed kernel
    # attachment; no queue-sized burst or renewed timeout masks lost clients.
    started=time.monotonic()
    connection=socket.create_connection(('127.0.0.1',4822),timeout=1)
    try:
        while True:
            assert time.monotonic()-started<1,'Pending socket was not accepted within its original budget'
            present=pending_present([connection])
            assert time.monotonic()-started<1,'Pending socket acceptance readback was late'
            if present:return connection
            time.sleep(0.005)
    except BaseException:
        connection.close()
        raise


def parse_rdp_instruction(raw):
    # Test-only bounded ASCII RDP argument names, with actual Guacamole length
    # framing. A prefix containing "args" is not a complete instruction.
    assert len(raw)<=65536,'RDP instruction exceeded test bound'
    cursor=0;elements=[]
    while True:
        dot=raw.find(b'.',cursor)
        if dot<0:
            assert len(raw)-cursor<=5 and all(48<=byte<=57 for byte in raw[cursor:]),'Malformed RDP length'
            return None
        digits=raw[cursor:dot]
        assert 1<=len(digits)<=5 and all(48<=byte<=57 for byte in digits),'Malformed RDP length'
        length=int(digits);assert length<=65535,'RDP field exceeded test bound'
        end=dot+1+length
        if end>=len(raw):return None
        elements.append(bytes(raw[dot+1:end]).decode('ascii'))
        assert raw[end]in (44,59),'Malformed RDP delimiter'
        cursor=end+1
        if raw[end]==59:
            assert cursor==len(raw),'Unexpected data after RDP instruction'
            return elements


def read_rdp_args(connection):
    started=time.monotonic();raw=bytearray()
    while True:
        remaining=3-(time.monotonic()-started)
        assert remaining>0,'Complete RDP args exceeded original three-second read bound'
        connection.settimeout(remaining)
        chunk=connection.recv(min(8192,65537-len(raw)))
        assert chunk,'RDP args ended before complete instruction'
        raw.extend(chunk)
        result=parse_rdp_instruction(raw)
        assert time.monotonic()-started<3,'RDP args read returned late'
        if result is not None:
            assert result[0]=='args' and 'hostname'in result[1:],'Actual mutually authenticated RDP plugin did not load'
            return result


def check_rdp_preconnect_transport():
    # A disposable loopback TCP sink is deliberately not an RDP server. This
    # exercises the actual plugin's PreConnect with the packaged FreeRDP. The
    # previous GDI/cache ordering crashed before a single transport byte. No
    # authentication, certificate bypass, or guest/session PASS is involved.
    observed=queue.Queue()
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(6)
        port=listener.getsockname()[1]
        def receive():
            try:
                with listener.accept()[0] as peer:
                    peer.settimeout(2)
                    observed.put(peer.recv(256))
            except (OSError,TimeoutError) as error:
                observed.put(error)
        thread=threading.Thread(target=receive,daemon=True);thread.start()
        try:
            with guacd_socket() as connection:
                connection.sendall(b'6.select,3.rdp;')
                args=read_rdp_args(connection)
                parameters={'hostname':'127.0.0.1','port':str(port),'security':'nla',
                            'ignore-cert':'false','enable-drive':'false','enable-printing':'false'}
                def send(parts):
                    connection.sendall((','.join(str(len(value))+'.'+value for value in parts)+';').encode('ascii'))
                for frame in (['size','1024','768','96'],['audio'],['video'],['image','image/png']):
                    send(frame)
                send(['connect']+['VERSION_1_5_0' if name.startswith('VERSION_') else parameters.get(name,'') for name in args[1:]])
                request=observed.get(timeout=8)
                assert isinstance(request,bytes) and len(request)>=11 and request[:2]==b'\x03\x00', \
                    'Actual RDP plugin failed before its first TPKT transport request (possible PreConnect crash)'
        finally:
            thread.join(timeout=7)
            assert not thread.is_alive(),'Disposable RDP transport sink did not stop'


def check_guacd_mutual_tls():
    # Plaintext and either missing/foreign client leaf cannot reach RDP select.
    for identity in ('plaintext','anonymous','foreign'):
        reached=False
        try:
            if identity=='plaintext':
                with socket.create_connection(('127.0.0.1',4822),timeout=3)as connection:
                    connection.sendall(b'6.select,3.rdp;');reached=b'4.args'in connection.recv(65536)
            else:
                with guacd_socket(identity)as connection:
                    connection.sendall(b'6.select,3.rdp;');reached=b'4.args'in connection.recv(65536)
        except (ssl.SSLError,ConnectionError,TimeoutError,OSError):
            pass
        assert not reached,'Guacd accepted an unauthenticated/foreign client'
    # Nine accepted TCP clients cannot create nine unbounded SSL workers.
    pending=[]
    try:
        started=time.monotonic()
        for _ in range(8):pending.append(open_pending())
        assert pending_present(pending) and time.monotonic()<started+5,'Eight pending clients were not simultaneously present before expiry'
        with socket.create_connection(('127.0.0.1',4822),timeout=1)as ninth:
            ninth.settimeout(1.5)
            try:assert ninth.recv(1)==b'','Ninth pending handshake was retained'
            except ConnectionResetError:pass
        end=started+6.5
        for connection in pending:
            connection.settimeout(max(0.01,end-time.monotonic()))
            try:assert connection.recv(1)==b'','Silent TLS client survived original deadline'
            except ConnectionResetError:pass
        assert time.monotonic()<end,'Pending TLS cleanup exceeded accepted-time bound'
    finally:
        for connection in pending:connection.close()
    with guacd_socket()as connection:
        connection.sendall(b'6.select,3.rdp;')
        read_rdp_args(connection)
    # Keep a real RDP process alive (select -> create_proc/fork -> RDP args)
    # while other pending handshakes reach their original accepted deadlines.
    # Leaking those descriptors into the child would prevent peer EOF here.
    pending=[]
    try:
        started=time.monotonic()
        for _ in range(3):pending.append(open_pending())
        with guacd_socket()as active:
            active.sendall(b'6.select,3.rdp;')
            read_rdp_args(active)
            assert pending_present(pending) and time.monotonic()<started+5,'Pending clients expired before the authenticated fork frontier'
            end=started+6.5
            for connection in pending:
                connection.settimeout(max(0.01,end-time.monotonic()))
                try:assert connection.recv(1)==b'','Fork retained an expired pending TLS descriptor'
                except ConnectionResetError:pass
            assert time.monotonic()<end,'Fork inherited pending handshake ownership'
    finally:
        for connection in pending:connection.close()


def bind_actual_worker_admission(frame,session):
    for name in ('installationId','sourceCommit','sourceTree','bundleSha256','windowsOwnerSid'):
        assert frame[name]==installation[name],'Worker source binding drift'
    assert frame['session']==session and frame['webCertificateSha256']==web_pin
    spec=importlib.util.spec_from_file_location('exact_smoke_supervisor',ROOT+'/gateway-supervisor.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    window=module.StartupWindow(time.monotonic(),time.monotonic)
    material=module.RuntimeMaterial(installation,session)
    try:
        material.acquire(window.check)
        value=material.admission(window.check)
        assert material.web_pin==frame['webCertificateSha256']
        result=value.hex()
        window.check()
        return result
    finally:
        material.close()


def run_actual_java_guacamole(session,wrong_server=False):
    # The test JAR overrides only the final Tomcat Bootstrap entry; actual
    # production TlsBootstrap/private frame/default SSL context and the signed
    # WAR's actual SSLGuacamoleSocket run unchanged in the same JVM.
    spec=importlib.util.spec_from_file_location('java_probe_source',ROOT+'/gateway-supervisor.py')
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    window=module.StartupWindow(time.monotonic(),time.monotonic)
    material=module.RuntimeMaterial(installation,session)
    packet=module.Packet()
    altered=None
    try:
        material.acquire(window.check)
        admission=material.admission(window.check)
        packet.build(material,window.check,admission)
        frame=packet.data
        if wrong_server:
            # Test-only corrupt server identity: still a valid self-signed
            # serverAuth certificate, but not the actual guacd leaf.
            offset=8
            for _ in range(2):offset+=4+struct.unpack_from('>I',frame,offset)[0]
            old_size=struct.unpack_from('>I',frame,offset)[0]
            altered=bytearray(len(frame)-old_size+len(web_der))
            altered[:offset]=memoryview(frame)[:offset]
            struct.pack_into('>I',altered,offset,len(web_der))
            altered[offset+4:offset+4+len(web_der)]=web_der
            altered[offset+4+len(web_der):]=memoryview(frame)[offset+4+old_size:]
            frame=altered
        window.check()
        classpath='/tls-smoke-probe.jar:'+ROOT+'/hyperwatch-bootstrap.jar:/var/lib/hyperwatch-gateway/tomcat/webapps/guacamole/WEB-INF/lib/*'
        try:
            result=subprocess.run([ROOT+'/java/bin/java','-classpath',classpath,'hyperwatch.gateway.TlsBootstrap'],
                input=frame,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=8,
                env={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','HOME':'/nonexistent'},cwd='/')
        except subprocess.TimeoutExpired as error:
            # Fixed test-only stage markers; never emit the private stdin frame,
            # arbitrary Java output, certificate, key, token or admission bytes.
            stages=[line.decode('ascii') for line in (error.stderr or b'').splitlines()
                    if line in (b'SMOKE_TLS_STAGE_CONNECT',b'SMOKE_TLS_STAGE_WRITE_SELECT',
                                b'SMOKE_TLS_STAGE_READ_ARGS',b'SMOKE_TLS_STAGE_COMPLETE',
                                b'SMOKE_TLS_DIAG_READER_EMPTY',b'SMOKE_TLS_DIAG_READER_PARTIAL',
                                b'SMOKE_TLS_DIAG_UNAVAILABLE',b'SMOKE_TLS_DIAG_PROTOCOL_TLS12',b'SMOKE_TLS_DIAG_PROTOCOL_TLS13',
                                b'SMOKE_TLS_STAGE_READ_RETURNED',b'SMOKE_TLS_STAGE_CLOSE_BEGIN',b'SMOKE_TLS_STAGE_CLOSE_RETURNED')]
            print('Synthetic Java TLS probe timed out at fixed stages: '+json.dumps(stages[:12]),file=sys.stderr)
            raise
        window.check()
        if wrong_server:
            assert result.returncode!=0 and b'PASS_REAL_JAVA'not in result.stdout,'Java accepted foreign guacd server pin'
            assert b'HW_GATEWAY_TLS_BOOTSTRAP_REJECTED'in result.stderr,'Java negative path did not reject through production bootstrap'
        else:
            expected=b'PASS_REAL_JAVA_GUACAMOLE_DEFAULT_CONTEXT_TLS_RDP_SELECT'
            if result.returncode!=0 or result.stdout.strip()!=expected:
                allowed={b'SMOKE_TLS_STAGE_CONNECT',b'SMOKE_TLS_STAGE_WRITE_SELECT',b'SMOKE_TLS_STAGE_READ_ARGS',
                    b'SMOKE_TLS_STAGE_READ_RETURNED',b'SMOKE_TLS_STAGE_CLOSE_BEGIN',b'SMOKE_TLS_STAGE_CLOSE_RETURNED',
                    b'SMOKE_TLS_STAGE_COMPLETE',b'SMOKE_TLS_DIAG_READER_EMPTY',b'SMOKE_TLS_DIAG_READER_PARTIAL',
                    b'SMOKE_TLS_DIAG_UNAVAILABLE',b'SMOKE_TLS_DIAG_PROTOCOL_TLS12',b'SMOKE_TLS_DIAG_PROTOCOL_TLS13',
                    b'HW_GATEWAY_TLS_BOOTSTRAP_REJECTED'}
                stages=[line.decode('ascii') for line in result.stderr.splitlines() if line in allowed]
                print('Synthetic Java TLS probe rejected: '+json.dumps(dict(exitCode=result.returncode,
                    stdoutBytes=len(result.stdout),stdoutPassLastLine=bool(result.stdout.splitlines() and result.stdout.splitlines()[-1]==expected),
                    stages=stages[:13])),file=sys.stderr)
            assert result.returncode==0 and result.stdout.strip()==expected, 'Actual Java Guacamole TLS/RDP select failed'
    finally:
        packet.wipe()
        if altered is not None:
            for index in range(len(altered)):altered[index]=0
        material.close()


def no_owned_children():
    for path in pathlib.Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            exe=os.readlink(path/'exe')
        except (FileNotFoundError,PermissionError):
            continue
        assert not exe.startswith(ROOT+'/java/') and not exe.startswith(ROOT+'/guacamole/'), 'Gateway process survived shutdown'

def check_listeners():
    spec=importlib.util.spec_from_file_location('network_proof','/network-proof.py')
    module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
    module.validate_listeners(pathlib.Path('/proc/net/tcp').read_text(),pathlib.Path('/proc/net/tcp6').read_text(),require_ipv4_web=True)

def custody_snapshot():
    # Fixed public metadata only, in the disposable test image. No file bytes,
    # hashes, paths from input, credentials or private TLS material are logged.
    fields=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
    paths=['/','/etc','/etc/hyperwatch-gateway','/etc/hyperwatch-gateway/tls','/etc/hyperwatch-gateway/guacamole']
    paths += ['/etc/hyperwatch-gateway/tls/'+name for name in
              ('guacd-client.p12','client-password','guacd-server.der','guacd-server.key','guacd-client.der',
               'web-server.p12','web-password','web-server.der')]
    paths += ['/etc/hyperwatch-gateway/installation.json','/etc/hyperwatch-gateway/.initialize-state',
              '/etc/hyperwatch-gateway/guacamole/guacamole.properties']
    result={}
    for path in paths:
        info=os.stat(path,follow_symlinks=False)
        result[path]={field:getattr(info,field) for field in fields}
    return result


results=[]
prior_admission=None
for mode in ('stop','eof','lease-expiry'):
    custody_before=custody_snapshot()
    process=subprocess.Popen(['/usr/bin/python3','-I','-B',ROOT+'/gateway-supervisor.py'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    frames=queue.Queue()
    def read():
        for line in process.stdout:
            frames.put(json.loads(line))
    reader=threading.Thread(target=read,daemon=True); reader.start()
    stop=threading.Event()
    sequence=[0]
    session={'stop':'a','eof':'b','lease-expiry':'c'}[mode]*64
    def send(value):
        process.stdin.write(json.dumps(value)+'\n'); process.stdin.flush()
    def heartbeat():
        while not stop.wait(1):
            sequence[0]+=1
            try:
                send(dict(operation='heartbeat',session=session,sequence=sequence[0]))
            except (BrokenPipeError,ValueError):
                return
    try:
        send(dict(operation='start',session=session,**{key:installation[key] for key in ('installationId','sourceCommit','sourceTree','bundleSha256','windowsOwnerSid')}))
        frame=frames.get(timeout=10)
        assert frame['state']=='running-unverified',frame
        assert frame['gatewayVerified'] is False and frame['guestSessionVerified'] is False
        admission_value=bind_actual_worker_admission(frame,session)
        heart=threading.Thread(target=heartbeat,daemon=True); heart.start()
        if mode!='stop':
            deadline=time.monotonic()+90
            while True:
                assert process.poll() is None,'Supervisor exited during restart readiness'
                try:
                    status,body=http('')
                    if status==200 and b'guacamole' in body.lower():break
                except (urllib.error.URLError,TimeoutError,ConnectionError,ssl.SSLError):pass
                if time.monotonic()>deadline:raise RuntimeError('Restarted web application did not become ready')
                time.sleep(1)
            assert prior_admission is not None and prior_admission!=admission_value
            status,_=http('',credential=prior_admission)
            assert status==403,'Previous worker admission survived restart'
        if mode=='stop':
            deadline=time.monotonic()+90
            while True:
                assert process.poll() is None,'Supervisor exited during readiness'
                try:
                    status,body=http('')
                    if status==200 and b'guacamole' in body.lower():
                        break
                except (urllib.error.URLError,TimeoutError,ConnectionError,ssl.SSLError):
                    pass
                if time.monotonic()>deadline:
                    raise RuntimeError('Actual Guacamole web application did not become ready')
                time.sleep(1)
            check_listeners()
            check_guacd_mutual_tls()
            check_rdp_preconnect_transport()
            check_listeners()
            run_actual_java_guacamole(session)
            run_actual_java_guacamole(session,wrong_server=True)
            for path in ('','api/tokens','websocket-tunnel','tunnel','api/session/data/json/connections'):
                status,_=http(path,admitted=False)
                assert status==403,'Missing private admission was accepted'
            for malformed in ('0'*64,'A'+admission_value[1:],admission_value+', '+admission_value):
                status,_=http('',credential=malformed)
                assert status==403,'Invalid private admission was accepted'
            status,_=http('',duplicate=True)
            assert status==403,'Duplicate private admission was accepted'
            try:
                http('',expected_pin='0'*64)
                raise RuntimeError('Wrong web pin was accepted')
            except AssertionError as error:
                assert str(error)=='Exact web TLS pin failed before HTTP'
            status,body=http('api/tokens',dict(data=tokens['valid']))
            assert status==200,(status,body[:200])
            auth=json.loads(body)
            assert auth['username']=='hyperwatch-offline-smoke' and auth['dataSource']=='json'
            status,_=http('api/session/data/json/connections?token='+urllib.parse.quote(auth['authToken'],safe=''),admitted=False)
            assert status==403,'A known Guacamole auth token bypassed private admission'
            status,_=http('api/tokens/'+urllib.parse.quote(auth['authToken'],safe=''),method='DELETE')
            assert status in (200,204)
            for token in (tokens['expired'],'invalid'):
                status,_=http('api/tokens',dict(data=token))
                assert status in (400,401,403),'Invalid/expired JSON auth accepted'
        else:
            time.sleep(2)
        stop.set(); heart.join(timeout=3)
        if mode=='stop':
            sequence[0]+=1
            send(dict(operation='stop',session=session,sequence=sequence[0]))
        elif mode=='eof':
            process.stdin.close()
        code=process.wait(timeout=18)
        reader.join(timeout=3)
        observed=[]
        while not frames.empty():
            observed.append(frames.get()['state'])
        expected={'stop':'stopped','eof':'owner-pipe-closed','lease-expiry':'owner-lease-expired'}[mode]
        assert expected in observed,(mode,code,observed)
        assert code==(0 if mode=='stop' else 2),(mode,code)
        no_owned_children()
        results.append(dict(case=mode,status='PASS',terminalState=expected))
        prior_admission=admission_value
    finally:
        stop.set()
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=3)
        if sys.exc_info()[0] is not None:
            # Only this isolated synthetic test image is read here. Production
            # supervisor output/credential redaction remains unchanged.
            reader.join(timeout=3)
            states=[]
            while not frames.empty():
                states.append(frames.get()['state'])
            print('Synthetic smoke supervisor exit/states: '+json.dumps([process.returncode,states]),file=sys.stderr)
            custody_after=custody_snapshot()
            changes={path:{field:[value,custody_after[path][field]] for field,value in facts.items()
                           if value!=custody_after[path][field]} for path,facts in custody_before.items()}
            print('Synthetic fixed custody metadata changes: '+json.dumps({path:fields for path,fields in changes.items() if fields},sort_keys=True),file=sys.stderr)
            print(process.stderr.read(8192),file=sys.stderr)
            for log in itertools.islice(pathlib.Path('/var/lib/hyperwatch-gateway/tomcat/logs').glob('*.log'),4):
                # Four files, 32KiB each, no full-file read or symlink traversal.
                fd=os.open(log,os.O_RDONLY|os.O_NOFOLLOW)
                with os.fdopen(fd,'rb') as stream:
                    stream.seek(max(0,os.fstat(stream.fileno()).st_size-32768))
                    tail=stream.read(32768).decode('utf-8',errors='replace')
                print(log.name+':\n'+tail,file=sys.stderr)
            # The production supervisor intentionally discards child stderr.
            # Diagnose each exact fixed command separately, in this synthetic
            # container only, after the supervisor has stopped its children.
            spec=importlib.util.spec_from_file_location('fixed_supervisor',ROOT+'/gateway-supervisor.py')
            module=importlib.util.module_from_spec(spec); spec.loader.exec_module(module)
            for command in module.commands():
                with tempfile.TemporaryFile() as output:
                    probe=subprocess.Popen(command,env=module.environment(),cwd='/',stdin=subprocess.DEVNULL,stdout=output,stderr=output,start_new_session=True)
                    try:
                        time.sleep(3)
                    finally:
                        # Never reap the leader before both group signals, so
                        # a recycled PID cannot become a diagnostic kill target.
                        for number in (signal.SIGTERM,signal.SIGKILL):
                            try:
                                os.killpg(probe.pid,number)
                            except ProcessLookupError:
                                pass
                            if number==signal.SIGTERM:
                                time.sleep(1)
                        code=probe.wait(timeout=3)
                    output.seek(max(0,os.fstat(output.fileno()).st_size-16384))
                    print(command[0]+' diagnostic exit '+str(code)+':\n'+output.read(16384).decode('utf-8',errors='replace'),file=sys.stderr)

client_fixture.cleanup()
print(json.dumps(dict(status='PASS',scope='DISPOSABLE_LINUX_CONTAINER_ONLY',versions=dict(java=version,python=sys.version.split()[0],guacd='1.6.0',freerdp=freerdp_version),cases=results,
                     webApplication=True,jsonAuthentication=True,rdpPluginLoaded=True,rdpPreconnectReachedTransport=True,guacdMutualTls=True,webTlsExactPin=True,privateEngineAdmission=True,pendingHandshakeLimit=8,pendingHandshakeDeadlineMilliseconds=5000,nativeQualified=False,guestSessionVerified=False)))
