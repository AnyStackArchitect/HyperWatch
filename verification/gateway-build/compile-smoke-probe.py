# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Compile a separate disposable smoke JAR; never copy it to exported rootfs."""
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import zipfile


def private_select_source(source):
    start=source.index('static int hw_tls_buffered_select(')
    end=source.index('\n}\n',start)+3
    if source.count('socket->select_handler=hw_tls_buffered_select;')!=1:
        raise RuntimeError('Private TLS select assignment missing or duplicated')
    return source[start:end]


def test_private_select(actual,scaffold,output,compiler='cc'):
    wrapper=private_select_source(actual.read_text())
    fixture=scaffold.read_text()
    if fixture.count('/* ACTUAL_PRIVATE_SELECT_WRAPPER */')!=1:
        raise RuntimeError('Private TLS select regression scaffold mismatch')
    combined=output/'select-policy.c'
    combined.write_text(fixture.replace('/* ACTUAL_PRIVATE_SELECT_WRAPPER */',wrapper))
    binary=output/('select-policy.exe' if sys.platform=='win32' else 'select-policy')
    subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-O2',str(combined),'-o',str(binary)],check=True)
    result=subprocess.check_output([str(binary)],text=True,timeout=5).strip()
    if result!='PASS_PRIVATE_TLS_BUFFERED_SELECT_POLICY_53':
        raise RuntimeError('Private TLS select regression failed: '+result)
    return dict(verdict=result,scope='PURE_FAKE_SSL_PID_AND_FD_WAIT_ONLY',
        actualWrapperSha256=hashlib.sha256(wrapper.encode()).hexdigest(),
        scaffoldSha256=hashlib.sha256(scaffold.read_bytes()).hexdigest(),
        binarySha256=hashlib.sha256(binary.read_bytes()).hexdigest())


def test_private_ipc_eof(actual,scaffold,output,compiler='cc'):
    source=actual.read_text();start=source.index('static void* guacd_connection_write_thread(void* data) {')
    end=source.index('\n}\n',start)+3;function=source[start:end]
    if function.count('shutdown(params->fd,SHUT_WR)')!=1 or 'goto hw_tls_input_ended;' not in function:
        raise RuntimeError('Private IPC EOF ownership policy missing')
    fixture=scaffold.read_text();marker='/* ACTUAL_PRIVATE_IPC_EOF_WRITER */'
    if fixture.count(marker)!=1:raise RuntimeError('Private IPC EOF scaffold mismatch')
    combined=output/'ipc-eof-policy.c';combined.write_text(fixture.replace(marker,function))
    binary=output/('ipc-eof-policy.exe' if sys.platform=='win32' else 'ipc-eof-policy')
    subprocess.run([compiler,'-std=c11','-Wall','-Wextra','-Werror','-O2',str(combined),'-o',str(binary)],check=True)
    result=subprocess.check_output([str(binary)],text=True,timeout=5).strip()
    if not result.startswith('PASS_PRIVATE_IPC_EOF_POLICY_') or not result.removeprefix('PASS_PRIVATE_IPC_EOF_POLICY_').isdigit():
        raise RuntimeError('Private IPC EOF regression failed: '+result)
    checks=int(result.removeprefix('PASS_PRIVATE_IPC_EOF_POLICY_'))
    if checks!=2028:raise RuntimeError('Private IPC EOF coverage incomplete')
    return dict(verdict=result,checks=checks,scope='PURE_FAKE_PARSER_TLS_IPC_AND_FATAL_EXIT_ONLY',
        actualWriterSha256=hashlib.sha256(function.encode()).hexdigest(),
        scaffoldSha256=hashlib.sha256(scaffold.read_bytes()).hexdigest(),binarySha256=hashlib.sha256(binary.read_bytes()).hexdigest())


def main():
    if sys.platform!='linux' or os.geteuid()!=0 or len(sys.argv)!=1:
        raise RuntimeError('Ephemeral Linux smoke compiler only')
    source=Path('/build/tls-smoke/Bootstrap.java')
    war=Path('/build/guacamole-1.6.0.war')
    lock=json.loads(Path('/build/upstream-lock.json').read_text())
    expected=next(value['sha256']for value in lock['artifacts']if value['name']=='guacamole-1.6.0.war')
    if hashlib.sha256(war.read_bytes()).hexdigest()!=expected:
        raise RuntimeError('Pinned smoke Java dependency mismatch')
    output=Path('/build/tls-smoke-output');output.mkdir()
    select_policy=test_private_select(Path('/build/guacamole-server-1.6.0/src/libguac/socket-ssl.c'),
                                      Path('/build/tls-smoke/select-policy.c'),output)
    ipc_eof_policy=test_private_ipc_eof(Path('/build/guacamole-server-1.6.0/src/guacd/connection.c'),
                                      Path('/build/tls-smoke/ipc-eof-policy.c'),output)
    libs=output/'libs';libs.mkdir()
    with zipfile.ZipFile(war)as archive:
        for info in archive.infolist():
            prefix='WEB-INF/lib/'
            if not info.filename.startswith(prefix)or not info.filename.endswith('.jar'):
                continue
            name=info.filename[len(prefix):]
            if '/'in name or not name or info.file_size>16*1024*1024 or (libs/name).exists():
                raise RuntimeError('Unexpected smoke Java classpath member')
            (libs/name).write_bytes(archive.read(info))
    classes=output/'classes';classes.mkdir()
    subprocess.run(['javac','--release','17','-Xlint:all','-Werror','-classpath',
                    str(libs/'*')+':/build/tls-output/hyperwatch-bootstrap.jar',
                    '-d',str(classes),str(source)],check=True)
    entry='org/apache/catalina/startup/Bootstrap.class'
    if sorted(path.relative_to(classes).as_posix()for path in classes.rglob('*')if path.is_file())!=[entry]:
        raise RuntimeError('Unexpected smoke fixture class output')
    with zipfile.ZipFile(output/'tls-smoke-probe.jar','x',compression=zipfile.ZIP_DEFLATED,compresslevel=9)as archive:
        info=zipfile.ZipInfo(entry,date_time=(1980,1,1,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
        info.create_system=3;info.external_attr=0o100644<<16
        archive.writestr(info,(classes/entry).read_bytes())
    receipt=dict(scope='DISPOSABLE_TEST_JAR_ONLY',sourceSha256=hashlib.sha256(source.read_bytes()).hexdigest(),
        jarSha256=hashlib.sha256((output/'tls-smoke-probe.jar').read_bytes()).hexdigest(),
        guacamoleWarSha256=expected,exportedIntoRootfs=False,probeExecuted=False,privateSelectPolicy=select_policy,privateIpcEofPolicy=ipc_eof_policy)
    (output/'TLS-SMOKE-PROBE.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')


if __name__=='__main__':main()
