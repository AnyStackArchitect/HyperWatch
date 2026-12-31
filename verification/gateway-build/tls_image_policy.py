# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Data-only checks of mandatory compiled TLS bytes; never executes image code."""
import hashlib
import io
import json
from pathlib import Path
import struct
import zipfile
import zlib
import xml.etree.ElementTree as ET

BOOTSTRAP=('TlsBootstrap.class','TlsBootstrap$ExactServer.class','TlsBootstrap$Material.class',
           'TlsBootstrap$ProtocolFactory.class','WebAdmission.class')
VALVE=('EngineValve.class',)
SOURCES=('TlsBootstrap.java','WebAdmission.java','EngineValve.java','gateway-initialize-tls.c',
         'gateway-tls-deadline.h','tls-initialize-effects.h','tls-initialize-journal.h',
         'hyperwatch-guacd-mutual-tls.patch')


def check_jar(raw, expected):
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        if archive.comment:
            raise RuntimeError('Unexpected TLS JAR archive comment')
        entries=archive.infolist()
        if sorted(info.filename for info in entries)!=sorted('hyperwatch/gateway/'+name for name in expected):
            raise RuntimeError('Unexpected TLS JAR class inventory')
        extents=[]
        for info in entries:
            if (info.file_size<8 or info.file_size>65536 or info.flag_bits!=0
                    or info.compress_type!=zipfile.ZIP_DEFLATED or info.extra
                    or info.compress_size<1 or info.compress_size>131072):
                raise RuntimeError('Unexpected TLS JAR class member')
            offset=info.header_offset
            if offset<0 or offset+30>archive.start_dir:
                raise RuntimeError('Invalid TLS JAR local header extent')
            header=struct.unpack_from('<IHHHHHIIIHH',raw,offset)
            signature,version,flags,method,mtime,mdate,crc,compressed,expanded,name_size,extra_size=header
            del version,mtime,mdate
            start=offset+30+name_size+extra_size
            end=start+compressed
            if (signature!=0x04034b50 or flags!=0 or method!=info.compress_type
                    or crc!=info.CRC or compressed!=info.compress_size or expanded!=info.file_size
                    or extra_size!=0 or start>archive.start_dir or end>archive.start_dir
                    or raw[offset+30:offset+30+name_size]!=info.filename.encode('ascii')
                    or any(offset<old_end and old_start<end for old_start,old_end in extents)):
                raise RuntimeError('Inconsistent TLS JAR local/central metadata')
            extents.append((offset,end))
            decoder=zlib.decompressobj(-15)
            # ZipExtFile truncates to the declared size and can hide expansion.
            # Inspect the actual stream with an independent fixed output cap.
            code=decoder.decompress(raw[start:end],65537)
            if (len(code)!=info.file_size or not decoder.eof or decoder.unconsumed_tail
                    or decoder.unused_data or zlib.crc32(code)!=info.CRC):
                raise RuntimeError('TLS JAR actual expansion/integrity mismatch')
            if code[:4]!=b'\xca\xfe\xba\xbe' or code[6:8]!=b'\0=':
                raise RuntimeError('TLS JAR is not Java17 class code')
        ordered=sorted(extents)
        if (not ordered or ordered[0][0]!=0 or ordered[-1][1]!=archive.start_dir
                or any(before[1]!=after[0] for before,after in zip(ordered,ordered[1:]))):
            raise RuntimeError('Unexpected TLS JAR hidden data extent')


def check_server_xml(raw):
    if (not isinstance(raw,bytes) or not raw or len(raw)>16384 or b'\0'in raw
            or any(value>=128 for value in raw)
            or b'<!DOCTYPE'in raw.upper() or b'<!ENTITY'in raw.upper()):
        raise RuntimeError('TLS server declarations are forbidden')
    root=ET.fromstring(raw)
    if root.tag!='Server' or root.attrib!={'port':'-1'} or len(root)!=1:
        raise RuntimeError('Unexpected TLS server shape')
    service=root[0]
    if service.tag!='Service' or service.attrib!={'name':'Catalina'} or [node.tag for node in service]!=['Connector','Engine']:
        raise RuntimeError('Unexpected TLS service shape')
    connector,engine=service
    expected=dict(address='127.0.0.1',port='8080',protocol='org.apache.coyote.http11.Http11NioProtocol',
        SSLEnabled='true',scheme='https',secure='true',
        sslImplementationName='org.apache.tomcat.util.net.jsse.JSSEImplementation',
        connectionTimeout='5000',maxThreads='32',maxConnections='64',acceptCount='8')
    if connector.attrib!=expected or len(connector)!=1:
        raise RuntimeError('TLS connector policy mismatch')
    host=connector[0]
    if host.tag!='SSLHostConfig' or host.attrib!={'protocols':'TLSv1.2,TLSv1.3'} or len(host)!=1:
        raise RuntimeError('TLS protocol policy mismatch')
    certificate=host[0]
    if certificate.tag!='Certificate' or len(certificate) or certificate.attrib!={
        'certificateKeystoreFile':'/etc/hyperwatch-gateway/tls/web-server.p12',
        'certificateKeystorePasswordFile':'/etc/hyperwatch-gateway/tls/web-password',
        'certificateKeystoreType':'PKCS12','certificateKeyAlias':'web-server'}:
        raise RuntimeError('TLS certificate policy mismatch')
    if engine.attrib!={'name':'Catalina','defaultHost':'localhost'} or [node.tag for node in engine]!=['Valve','Host']:
        raise RuntimeError('TLS Engine admission shape mismatch')
    if engine[0].attrib!={'className':'hyperwatch.gateway.EngineValve'} or len(engine[0]):
        raise RuntimeError('TLS first Engine admission mismatch')
    if engine[1].attrib!={'name':'localhost','appBase':'webapps','unpackWARs':'false',
                        'autoDeploy':'false','deployOnStartup':'true'} or len(engine[1]):
        raise RuntimeError('Unexpected TLS host behavior')


def inspect_tls(archive, entries, source_root):
    forbidden={'tls-smoke','tls-smoke-probe.jar','TLS-SMOKE-PROBE.json','compile-smoke-probe.py'}
    if any(any(part in forbidden for part in Path(name).as_posix().split('/')) for name in entries):
        raise RuntimeError('Unexpected disposable test fixture in rootfs')
    def unique(items):
        result={}
        for name,value in items:
            if name in result:raise RuntimeError('Duplicate TLS compilation receipt field')
            result[name]=value
        return result
    def read(name, maximum):
        entry=entries[name]
        if not entry.isfile() or entry.uid!=0 or entry.size<1 or entry.size>maximum or entry.mode&0o022:
            raise RuntimeError('Untrusted TLS build evidence/file')
        return archive.extractfile(entry).read(maximum+1)
    prefix='usr/share/hyperwatch-build/tls/'
    receipt=json.loads(read(prefix+'TLS-COMPILATION.json',32768),object_pairs_hook=unique)
    if (receipt.get('formatVersion')!=1 or type(receipt.get('formatVersion'))is not int
        or receipt.get('packageVersion')!='1.3.7' or receipt.get('schemaVersion')!=9
        or type(receipt.get('schemaVersion'))is not int or receipt.get('helperExecuted')is not False
        or receipt.get('privateTlsMaterialCreated')is not False
        or receipt.get('scope')!='EPHEMERAL_LINUX_COMPILATION_ONLY'):
        raise RuntimeError('TLS compilation receipt scope mismatch')
    expected_sources={name:hashlib.sha256((Path(source_root)/name).read_bytes()).hexdigest()for name in SOURCES}
    retained={name for name,entry in entries.items() if name.startswith(prefix+'source/') and not entry.isdir()}
    expected_paths={prefix+'source/'+name for name in SOURCES}
    missing=expected_paths-retained
    if missing:
        raise KeyError('Missing mandatory TLS retained source: '+sorted(missing)[0])
    if retained!=expected_paths:
        raise RuntimeError('Unexpected TLS retained source inventory')
    if receipt.get('sources')!=expected_sources:
        raise RuntimeError('TLS compilation source inventory mismatch')
    for name,digest in expected_sources.items():
        if hashlib.sha256(read(prefix+'source/'+name,262144)).hexdigest()!=digest:
            raise RuntimeError('TLS retained source bytes mismatch')
    expected_classes=sorted('hyperwatch/gateway/'+name for name in BOOTSTRAP+VALVE)
    if receipt.get('productionClasses')!=expected_classes:
        raise RuntimeError('TLS compiled class inventory mismatch')
    paths={'hyperwatch-bootstrap.jar':'opt/hyperwatch-gateway/hyperwatch-bootstrap.jar',
        'hyperwatch-admission.jar':'opt/hyperwatch-gateway/tomcat/lib/hyperwatch-admission.jar',
        'gateway-initialize-tls':'opt/hyperwatch-gateway/gateway-initialize-tls'}
    actual={name:read(path,1048576)for name,path in paths.items()}
    if receipt.get('outputs')!={name:hashlib.sha256(raw).hexdigest()for name,raw in actual.items()}:
        raise RuntimeError('TLS compiled output digest mismatch')
    if entries[paths['gateway-initialize-tls']].mode!=0o700 or entries[paths['gateway-initialize-tls']].gid!=0:
        raise RuntimeError('TLS root helper execution permissions mismatch')
    check_jar(actual['hyperwatch-bootstrap.jar'],BOOTSTRAP)
    check_jar(actual['hyperwatch-admission.jar'],VALVE)
    check_server_xml(read('var/lib/hyperwatch-gateway/tomcat/conf/server.xml',16384))
    return {'compiledTlsSourceFiles':len(expected_sources),'compiledTlsClasses':len(expected_classes)}
