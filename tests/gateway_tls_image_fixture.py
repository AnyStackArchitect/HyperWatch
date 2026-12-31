# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Synthetic archive structure only; never a compiled/qualified Linux image."""
import ast
import hashlib
import io
import json
from pathlib import PurePosixPath
import tarfile
import zipfile


def extend_tls_fixture(entries, build):
    def add(name, data, mode=0o644, gid=0):
        for parent in PurePosixPath(name).parents:
            if str(parent)=='.'or str(parent)in entries:
                continue
            info=tarfile.TarInfo(str(parent));info.type=tarfile.DIRTYPE;info.mode=0o755
            entries[info.name]=(info,b'')
        info=tarfile.TarInfo(name);info.mode=mode;info.gid=gid;info.size=len(data)
        entries[name]=(info,data)

    def jar(names):
        output=io.BytesIO()
        with zipfile.ZipFile(output,'w',compression=zipfile.ZIP_DEFLATED)as archive:
            for name in names:
                archive.writestr('hyperwatch/gateway/'+name,b'\xca\xfe\xba\xbe\0\0\0='+b'SYNTHETIC-STRUCTURE-ONLY')
        return output.getvalue()

    policy=build.TLS_POLICY
    baseline=b'guacd-hostname: 127.0.0.1\nguacd-port: 4822\nguacd-ssl: true\n'
    add('etc/hyperwatch-gateway/guacamole/guacamole.properties',baseline,0o640,10001)
    assembly=ast.parse((build.HERE/'assemble.py').read_text())
    xml=[node.args[0].value for node in ast.walk(assembly)if isinstance(node,ast.Call)
         and isinstance(node.func,ast.Attribute)and node.func.attr=='write_text'and node.args
         and isinstance(node.args[0],ast.Constant)and isinstance(node.args[0].value,str)
         and node.args[0].value.startswith('<?xml')]
    if len(xml)!=1:
        raise AssertionError('Exactly one fixed source XML configuration required')
    add('var/lib/hyperwatch-gateway/tomcat/conf/server.xml',xml[0].encode(),0o640,10001)
    artifacts={'hyperwatch-bootstrap.jar':jar(policy.BOOTSTRAP),
        'hyperwatch-admission.jar':jar(policy.VALVE),
        'gateway-initialize-tls':b'\x7fELF\x02\x01'+b'\0'*12+b'\x3e\0'+b'SYNTHETIC-ELF-STRUCTURE-ONLY'}
    add('opt/hyperwatch-gateway/hyperwatch-bootstrap.jar',artifacts['hyperwatch-bootstrap.jar'],0o640,10001)
    add('opt/hyperwatch-gateway/tomcat/lib/hyperwatch-admission.jar',artifacts['hyperwatch-admission.jar'],0o640,10001)
    add('opt/hyperwatch-gateway/gateway-initialize-tls',artifacts['gateway-initialize-tls'],0o700)
    prefix='usr/share/hyperwatch-build/tls/'
    for name in policy.SOURCES:
        add(prefix+'source/'+name,(build.HERE/'tls'/name).read_bytes())
    receipt=dict(formatVersion=1,packageVersion='1.3.7',schemaVersion=9,
        scope='EPHEMERAL_LINUX_COMPILATION_ONLY',helperExecuted=False,privateTlsMaterialCreated=False,
        sources={name:hashlib.sha256((build.HERE/'tls'/name).read_bytes()).hexdigest()for name in policy.SOURCES},
        outputs={name:hashlib.sha256(raw).hexdigest()for name,raw in artifacts.items()},
        productionClasses=sorted('hyperwatch/gateway/'+name for name in policy.BOOTSTRAP+policy.VALVE))
    add(prefix+'TLS-COMPILATION.json',(json.dumps(receipt,sort_keys=True)+'\n').encode())
