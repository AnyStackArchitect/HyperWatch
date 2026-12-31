# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Archive inspection regressions. Fixtures are not a qualified Linux image."""
import ast
import hashlib
import importlib.util
import io
import json
import pathlib
import re
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

source=pathlib.Path(__file__).resolve().parents[1]/'verification/gateway-build/build.py'
spec=importlib.util.spec_from_file_location('gateway_build',source)
build=importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)
network_spec=importlib.util.spec_from_file_location('network_proof',source.parent/'network-proof.py')
network=importlib.util.module_from_spec(network_spec)
network_spec.loader.exec_module(network)

_fixture_spec=importlib.util.spec_from_file_location('gateway_tls_image_fixture',pathlib.Path(__file__).with_name('gateway_tls_image_fixture.py'))
_tls_fixture=importlib.util.module_from_spec(_fixture_spec)
_fixture_spec.loader.exec_module(_tls_fixture)

_policy_cases_spec=importlib.util.spec_from_file_location('gateway_tls_policy_cases',pathlib.Path(__file__).with_name('gateway_tls_policy_cases.py'))
_policy_cases=importlib.util.module_from_spec(_policy_cases_spec)
_policy_cases_spec.loader.exec_module(_policy_cases)
TlsPolicyTests=_policy_cases.PolicyTests


class JavaVersionBanner(unittest.TestCase):
    def test_production_smoke_preserves_security_versions_and_rejects_ambiguous_output(self):
        tree = ast.parse((source.parent/'smoke.py').read_text())
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == 'parse_java17_version_banner']
        self.assertEqual(len(functions), 1)
        namespace = {'re': re}
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(source.parent/'smoke.py'), 'exec'), namespace)
        parse = namespace['parse_java17_version_banner']
        for version in ('17.0.16', '17.0.20.1', '17.0.20.1+1', '17.0.21.0.3', '17.0.21.0.3+1'):
            with self.subTest(version=version):
                banner = f'openjdk version "{version}" 2026-10-24\nOpenJDK Runtime Environment (build {version}+1-Ubuntu)\n'
                self.assertEqual(parse('', banner), version)
        for stdout, stderr in (
            ('', ''), ('', 'openjdk 17.0.21.0.3\n'),
            ('', 'openjdk version "21.0.1"\n'),
            ('', 'openjdk version "17.0.21.0.3.1"\n'),
            ('', 'openjdk version "17.0.21."\n'),
            ('', 'openjdk version "17.0.21"\njava version "21.0.1"\n'),
            ('unexpected', 'openjdk version "17.0.21"\n'),
            ('', 'unexpected prefix\nopenjdk version "17.0.21"\n'),
            ('', 'x' * 4097)
        ):
            with self.subTest(stdout=stdout, stderr=stderr[:80]), self.assertRaises(RuntimeError):
                parse(stdout, stderr)


class BuildAdmission(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.root=pathlib.Path(temp.name);self.repo=self.root/'source';self.repo.mkdir()
        def git(*args):return subprocess.check_output(['git','-C',str(self.repo),*args],text=True).strip()
        self.git=git
        git('init','-q');git('config','user.name','Local qualification fixture');git('config','user.email','fixture@example.invalid')
        git('config','core.autocrlf','false')
        (self.repo/'source.txt').write_text('source\n')
        git('add','source.txt');git('commit','-qm','fixture')
        git('remote','add','origin','https://github.com/AnyStackArchitect/HyperWatch.git')
        self.head=git('rev-parse','HEAD');self.tree=git('rev-parse','HEAD^{tree}')
        self.out=self.root/'output'
        self.args=['--local','--expected-commit',self.head,'--expected-tree',self.tree,'--output-root',str(self.out)]

    def context(self,args=None,env=None,system='linux'):
        with patch.object(build.os,'getuid',return_value=1234,create=True):
            return build.execution_context(self.args if args is None else args,repo=self.repo,environ={} if env is None else env,system=system)

    def test_local_clean_source_has_explicit_local_receipt_and_no_side_effects(self):
        head,tree,out,identity=self.context()
        self.assertEqual((head,tree,out),(self.head,self.tree,self.out.resolve()))
        self.assertEqual(identity['executionKind'],'LOCAL_LINUX')
        self.assertFalse(identity['githubExecution'])
        self.assertNotIn('runId',identity)
        self.assertFalse(self.out.exists())

    def test_local_rejects_wrong_commit_tree_and_dirty_source(self):
        for flag in ('--expected-commit','--expected-tree'):
            args=self.args.copy();args[args.index(flag)+1]='f'*40
            with self.subTest(flag=flag),self.assertRaisesRegex(RuntimeError,'Unverifiable'):
                self.context(args)
        (self.repo/'source.txt').write_text('changed\n')
        with self.assertRaisesRegex(RuntimeError,'dirty'):self.context()

    def test_local_cannot_claim_github_or_another_repository(self):
        for key in ('GITHUB_ACTIONS','GITHUB_RUN_ID','GITHUB_SHA','GITHUB_JOB'):
            with self.subTest(key=key),self.assertRaisesRegex(RuntimeError,'GitHub execution identity'):
                self.context(env={key:'present'})
        self.git('remote','set-url','origin','https://github.com/example/another.git')
        with self.assertRaisesRegex(RuntimeError,'Unexpected source'):self.context()

    def test_local_requires_complete_admission_and_external_fresh_output(self):
        with self.assertRaisesRegex(RuntimeError,'explicit commit'):self.context(['--local'])
        for path in (self.root,self.repo/'new-output',pathlib.Path('relative-output'),self.root/'missing'/'out'):
            args=self.args.copy();args[-1]=str(path)
            with self.subTest(path=path),self.assertRaisesRegex(RuntimeError,'output|outside source'):
                self.context(args)
        with self.assertRaisesRegex(RuntimeError,'Linux'):self.context(system='win32')

    def test_hosted_admission_keeps_existing_source_and_identity_checks(self):
        env=dict(GITHUB_ACTIONS='true',GITHUB_REPOSITORY='AnyStackArchitect/HyperWatch',GITHUB_SHA=self.head,RUNNER_TEMP=str(self.root),GITHUB_RUN_ID='42',GITHUB_RUN_ATTEMPT='1',GITHUB_JOB='build',RUNNER_NAME='hosted',RUNNER_OS='Linux',RUNNER_ARCH='X64')
        head,tree,out,identity=self.context([],env)
        self.assertEqual((head,tree),(self.head,self.tree))
        self.assertEqual(identity['executionKind'],'GITHUB_LINUX');self.assertEqual(identity['runId'],'42')
        with self.assertRaisesRegex(RuntimeError,'dedicated ephemeral'):self.context([])
        with self.assertRaisesRegex(RuntimeError,'require --local'):self.context(self.args[1:],env)
        env['GITHUB_SHA']='a'*40
        with self.assertRaisesRegex(RuntimeError,'Unverifiable'):self.context([],env)

class ListenerInspection(unittest.TestCase):
    def rows(self,*items):
        return 'sl local_address rem_address st\n'+''.join('0: '+item+' 00000000:0000 0A\n' for item in items)

    def test_ipv4_and_mapped_ipv6_loopback(self):
        result=network.validate_listeners(self.rows('0100007F:12D6'),self.rows('0000000000000000FFFF00000100007F:1F90'))
        self.assertEqual(set(result),{4822,8080})

    def test_native_ipv6_loopback(self):
        result=network.validate_listeners(self.rows('0100007F:12D6'),self.rows('00000000000000000000000001000000:1F90'))
        self.assertEqual(result[8080],'::1')

    def test_windows_web_forwarding_requires_actual_ipv4_socket(self):
        result=network.validate_listeners(self.rows('0100007F:12D6','0100007F:1F90'),self.rows(),require_ipv4_web=True)
        self.assertEqual(result[8080],'127.0.0.1')
        for address in ('0000000000000000FFFF00000100007F','00000000000000000000000001000000'):
            with self.subTest(address=address),self.assertRaisesRegex(RuntimeError,'requires an IPv4 socket'):
                network.validate_listeners(self.rows('0100007F:12D6'),self.rows(address+':1F90'),require_ipv4_web=True)

    def test_rejects_ipv6_wildcard(self):
        with self.assertRaisesRegex(RuntimeError,'Unexpected'):
            network.validate_listeners(self.rows('0100007F:12D6'),self.rows('00000000000000000000000000000000:1F90'))

    def test_rejects_extra_or_duplicate_exposure(self):
        for ipv6 in ('00000000000000000000000001000000:0035','00000000000000000000000001000000:1F90'):
            with self.subTest(ipv6=ipv6),self.assertRaisesRegex(RuntimeError,'Unexpected'):
                network.validate_listeners(self.rows('0100007F:12D6','0100007F:1F90'),self.rows(ipv6))

class RootfsInspection(unittest.TestCase):
    def fixture(self,mutate=None):
        supervisor=b'# synthetic supervisor\n'
        elf=b'\x7fELF\x02\x01'+b'\0'*12+b'\x3e\x00'+b'\0'*30
        entries={}
        for name,data in [('opt/hyperwatch-gateway/java/bin/java',elf),('opt/hyperwatch-gateway/guacamole/sbin/guacd',elf),('opt/hyperwatch-gateway/gateway-supervisor.py',supervisor)]:
            for parent in pathlib.PurePosixPath(name).parents:
                if str(parent)=='.':
                    continue
                info=tarfile.TarInfo(str(parent)); info.type=tarfile.DIRTYPE; info.mode=0o755
                entries[str(parent)]=(info,b'')
            info=tarfile.TarInfo(name); info.mode=0o755; info.size=len(data)
            if name.endswith('gateway-supervisor.py'):
                info.mode=0o640;info.gid=10001
            entries[name]=(info,data)
        for name in ['opt/hyperwatch-gateway/tomcat/bin/bootstrap.jar','opt/hyperwatch-gateway/tomcat/bin/tomcat-juli.jar',
                     'opt/hyperwatch-gateway/tomcat/lib/catalina.jar','var/lib/hyperwatch-gateway/tomcat/conf/logging.properties',
                     'var/lib/hyperwatch-gateway/tomcat/conf/server.xml','etc/hyperwatch-gateway/guacamole/guacamole.properties']:
            for parent in pathlib.PurePosixPath(name).parents:
                if str(parent)=='.' or str(parent) in entries:
                    continue
                info=tarfile.TarInfo(str(parent)); info.type=tarfile.DIRTYPE; info.mode=0o750; info.gid=10001
                entries[str(parent)]=(info,b'')
            info=tarfile.TarInfo(name); info.mode=0o640; info.gid=10001
            entries[name]=(info,b'guacd-hostname: 127.0.0.1\nguacd-port: 4822\n' if name.endswith('guacamole.properties') else b'')
            info.size=len(entries[name][1])
        _tls_fixture.extend_tls_fixture(entries,build)
        if mutate:
            mutate(entries)
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path=pathlib.Path(temp.name)/'rootfs.tar'
        with tarfile.open(path,'w') as archive:
            for info,data in entries.values():
                archive.addfile(info,io.BytesIO(data) if info.isfile() else None)
        return path,hashlib.sha256(supervisor).hexdigest()

    def test_structural_positive_is_only_archive_proof(self):
        path,sha=self.fixture()
        self.assertGreater(build.inspect_rootfs(path,sha),3)

    def test_rejects_initialized_or_modified_properties(self):
        def change(entries):
            name='etc/hyperwatch-gateway/guacamole/guacamole.properties'
            info,data=entries[name];entries[name]=(info,b'json-secret-key: '+b'x'*(len(data)-17))
        path,sha=self.fixture(change)
        with self.assertRaisesRegex(RuntimeError,'properties'):
            build.inspect_rootfs(path,sha)

    def test_rejects_initialization_markers_and_secret_staging(self):
        for name in ['etc/hyperwatch-gateway/.initialize-state','etc/hyperwatch-gateway/guacamole/.initialize-44444444-4444-4444-8444-444444444444.properties']:
            def change(entries):
                info=tarfile.TarInfo(name);info.mode=0o600;entries[name]=(info,b'')
            path,sha=self.fixture(change)
            with self.subTest(name=name),self.assertRaisesRegex(RuntimeError,'initialization'):
                build.inspect_rootfs(path,sha)

    def test_rejects_bad_elf(self):
        def change(entries):
            info,data=entries['opt/hyperwatch-gateway/java/bin/java']
            entries[info.name]=(info,b'MZ'+data[2:])
        path,sha=self.fixture(change)
        with self.assertRaisesRegex(RuntimeError,'ELF'):
            build.inspect_rootfs(path,sha)

    def test_rejects_symlink_executable(self):
        def change(entries):
            info,_=entries['opt/hyperwatch-gateway/java/bin/java']; info.type=tarfile.SYMTYPE; info.linkname='/usr/bin/java'; info.size=0
        path,sha=self.fixture(change)
        with self.assertRaisesRegex(RuntimeError,'executable'):
            build.inspect_rootfs(path,sha)

    def test_rejects_writable_ancestry(self):
        path,sha=self.fixture(lambda entries:setattr(entries['opt/hyperwatch-gateway'][0],'mode',0o777))
        with self.assertRaisesRegex(RuntimeError,'ancestor'):
            build.inspect_rootfs(path,sha)

    def test_rejects_supervisor_mismatch(self):
        path,_=self.fixture()
        with self.assertRaisesRegex(RuntimeError,'Supervisor'):
            build.inspect_rootfs(path,'0'*64)

    def test_rejects_root_only_supervisor(self):
        def mutate(entries):
            entries['opt/hyperwatch-gateway/gateway-supervisor.py'][0].mode=0o600
        path,sha=self.fixture(mutate)
        with self.assertRaisesRegex(RuntimeError,'Runtime cannot safely read'):
            build.inspect_rootfs(path,sha)

    def test_rejects_supervisor_with_wrong_read_group(self):
        def mutate(entries):
            entries['opt/hyperwatch-gateway/gateway-supervisor.py'][0].gid=0
        path,sha=self.fixture(mutate)
        with self.assertRaisesRegex(RuntimeError,'Runtime cannot safely read'):
            build.inspect_rootfs(path,sha)

    def test_rejects_writable_supervisor(self):
        def mutate(entries):
            entries['opt/hyperwatch-gateway/gateway-supervisor.py'][0].mode=0o660
        path,sha=self.fixture(mutate)
        with self.assertRaisesRegex(RuntimeError,'Untrusted executable'):
            build.inspect_rootfs(path,sha)

    def test_rejects_nontraversable_supervisor_parent(self):
        def mutate(entries):
            info=entries['opt/hyperwatch-gateway'][0];info.mode=0o700;info.gid=0
        path,sha=self.fixture(mutate)
        with self.assertRaisesRegex(RuntimeError,'Runtime cannot safely traverse'):
            build.inspect_rootfs(path,sha)

    def test_rejects_root_only_tomcat_jars(self):
        path,sha=self.fixture(lambda entries:setattr(entries['opt/hyperwatch-gateway/tomcat/bin/bootstrap.jar'][0],'gid',0))
        with self.assertRaisesRegex(RuntimeError,'safely read'):
            build.inspect_rootfs(path,sha)

    def test_rejects_unreadable_tomcat_configuration(self):
        path,sha=self.fixture(lambda entries:setattr(entries['var/lib/hyperwatch-gateway/tomcat/conf/logging.properties'][0],'mode',0o600))
        with self.assertRaisesRegex(RuntimeError,'safely read'):
            build.inspect_rootfs(path,sha)

    def test_rejects_per_installation_state(self):
        def change(entries):
            info=tarfile.TarInfo('etc/hyperwatch-gateway/installation.json'); entries[info.name]=(info,b'')
        path,sha=self.fixture(change)
        with self.assertRaisesRegex(RuntimeError,'state'):
            build.inspect_rootfs(path,sha)

    def test_rejects_setuid(self):
        path,sha=self.fixture(lambda entries:setattr(entries['opt/hyperwatch-gateway/java/bin/java'][0],'mode',0o4755))
        with self.assertRaisesRegex(RuntimeError,'privileged'):
            build.inspect_rootfs(path,sha)

    def test_rejects_setgid_directory(self):
        path,sha=self.fixture(lambda entries:setattr(entries['opt'][0],'mode',0o2755))
        with self.assertRaisesRegex(RuntimeError,'privileged'):
            build.inspect_rootfs(path,sha)

    def test_rejects_traversal(self):
        def change(entries):
            info=tarfile.TarInfo('../host'); entries[info.name]=(info,b'')
        path,sha=self.fixture(change)
        with self.assertRaisesRegex(RuntimeError,'Unsafe'):
            build.inspect_rootfs(path,sha)


    def test_each_missing_tls_required_file_rejected(self):
        for name in ('opt/hyperwatch-gateway/gateway-initialize-tls',
                     'opt/hyperwatch-gateway/hyperwatch-bootstrap.jar',
                     'opt/hyperwatch-gateway/tomcat/lib/hyperwatch-admission.jar',
                     'usr/share/hyperwatch-build/tls/TLS-COMPILATION.json',
                     *('usr/share/hyperwatch-build/tls/source/'+name for name in build.TLS_POLICY.SOURCES)):
            path,sha=self.fixture(lambda entries:entries.pop(name))
            with self.subTest(name=name),self.assertRaises(KeyError):build.inspect_rootfs(path,sha)


    def test_seeded_tls_material_never_accepted_as_generic_rootfs(self):
        for name in ('etc/hyperwatch-gateway/tls','etc/hyperwatch-gateway/tls/client-password'):
            def mutate(entries):
                info=tarfile.TarInfo(name);entries[name]=(info,b'')
            path,sha=self.fixture(mutate)
            with self.subTest(name=name),self.assertRaisesRegex(RuntimeError,'state'):build.inspect_rootfs(path,sha)


    def test_disposable_probe_and_unexpected_retained_source_never_exported(self):
        for name in ('tls-smoke-probe.jar','opt/hyperwatch-gateway/TLS-SMOKE-PROBE.json',
                     'usr/share/hyperwatch-build/tls/source/Bootstrap.java'):
            def mutate(entries):
                info=tarfile.TarInfo(name);info.mode=0o644;entries[name]=(info,b'')
            path,sha=self.fixture(mutate)
            with self.subTest(name=name),self.assertRaises(RuntimeError):build.inspect_rootfs(path,sha)


    def test_compilation_receipt_and_real_embedded_source_or_output_drift_rejected(self):
        for key in ('sources','outputs','productionClasses','helperExecuted','privateTlsMaterialCreated','schemaVersion'):
            def mutate(entries):
                name='usr/share/hyperwatch-build/tls/TLS-COMPILATION.json';info,raw=entries[name]
                value=json.loads(raw);value[key]=True if key in ('helperExecuted','privateTlsMaterialCreated')else None
                raw=json.dumps(value).encode();info.size=len(raw);entries[name]=(info,raw)
            path,sha=self.fixture(mutate)
            with self.subTest(key=key),self.assertRaises(RuntimeError):build.inspect_rootfs(path,sha)
        for name in ('opt/hyperwatch-gateway/hyperwatch-bootstrap.jar',
                     'usr/share/hyperwatch-build/tls/source/gateway-initialize-tls.c'):
            def mutate(entries):
                info,raw=entries[name];raw=b'CORRUPTED'+raw;info.size=len(raw);entries[name]=(info,raw)
            path,sha=self.fixture(mutate)
            with self.subTest(name=name),self.assertRaisesRegex(RuntimeError,'mismatch'):build.inspect_rootfs(path,sha)


class DisposableCustodyDiagnostics(unittest.TestCase):
    def pending_parser(self):
        import ast
        import re
        tree=ast.parse((source.parent/'smoke.py').read_text())
        node=next(item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name=='accepted_server_ports')
        scope={'re':re}
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<actual-pending-socket-parser>','exec'),scope)
        return scope['accepted_server_ports']

    def test_pending_barrier_requires_unique_kernel_attached_fixed_loopback_rows(self):
        parse=self.pending_parser()
        def row(port,inode='42',uid='10001',state='01'):
            return ('0: 0100007F:12D6 0100007F:'+format(port,'04X')+' '+state+' 0:0 0:0 0 '+uid+' 0 '+inode+'\n').encode()
        header=b'sl local remote state queues timer retries uid timeout inode\n'
        self.assertEqual(parse(header+row(40000)+row(40001),[40000,40001]),{40000,40001})
        self.assertEqual(parse(header+row(40000,'0')+row(40001,state='08'),[40000,40001]),set())
        # Actual WSL provider: an established connection has UID0/inode0
        # before accept; the same tuple becomes UID10001/nonzero afterward.
        self.assertEqual(parse(header+row(40000,inode='0',uid='0'),[40000]),set())
        self.assertEqual(parse(header+row(40000,inode='9234',uid='10001'),[40000]),{40000})
        for bad in (header+row(40000)*2,header+row(40000,uid='0'),header+row(40000,uid='10002'),
                    header+row(40000,inode='oops'),header+row(40000,inode='-1'),
                    b'x'*1048577,header+b'short\n',header+b'\xff'):
            with self.subTest(raw=bad[:60]),self.assertRaises((AssertionError,UnicodeDecodeError)):parse(bad,[40000])
        for bad_ports in ([],[40000]*2,[0],[65536],[True],list(range(1,10))):
            with self.subTest(ports=bad_ports),self.assertRaises(AssertionError):parse(header,bad_ports)

    def test_pending_acceptance_uses_original_connect_budget_and_closes_failed_owned_socket(self):
        import ast
        import re
        import types
        tree=ast.parse((source.parent/'smoke.py').read_text())
        nodes=[item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name in
               ('accepted_server_ports','pending_present','open_pending')]
        for mode in ('success','not-yet','connect-late','read-late','foreign','malformed','never-accepted','read-error'):
            with self.subTest(mode=mode):
                now=[0.0];calls=[];closed=[];reads=[]
                connection=types.SimpleNamespace(getsockname=lambda:('10.0.0.1' if mode=='foreign' else '127.0.0.1',40000),
                                                 close=lambda:closed.append(1))
                def connect(endpoint,*,timeout):
                    self.assertEqual(endpoint,('127.0.0.1',4822));self.assertEqual(timeout,1);calls.append(1)
                    if mode=='connect-late':now[0]=1
                    return connection
                class Stream:
                    def __enter__(self):return self
                    def __exit__(self,*unused):pass
                    def read(self,count):
                        self_test.assertEqual(count,1048577);reads.append(1)
                        if mode=='read-late':now[0]=1
                        if mode=='read-error':raise OSError('SYNTHETIC-PROC-ERROR')
                        if mode=='malformed':return b'header\nshort\n'
                        inode='0' if mode=='never-accepted' or (mode=='not-yet' and len(reads)==1) else '42'
                        uid='0' if inode=='0' else '10001'
                        return ('header\n0: 0100007F:12D6 0100007F:9C40 01 0:0 0:0 0 '+uid+' 0 '+inode+'\n').encode()
                self_test=self
                def open_fixed(path,access):
                    self.assertEqual((path,access),('/proc/net/tcp','rb'));return Stream()
                def sleep(delay):now[0]+=delay
                scope={'re':re,'open':open_fixed,'socket':types.SimpleNamespace(create_connection=connect),
                       'time':types.SimpleNamespace(monotonic=lambda:now[0],sleep=sleep)}
                exec(compile(ast.Module(body=nodes,type_ignores=[]),'<actual-pending-original-budget>','exec'),scope)
                if mode in ('success','not-yet'):
                    self.assertIs(scope['open_pending'](),connection);self.assertEqual(closed,[])
                else:
                    with self.assertRaises((AssertionError,OSError)):scope['open_pending']()
                    self.assertEqual(closed,[1])
                self.assertEqual(calls,[1]);self.assertLessEqual(len(reads),201)
                if mode=='connect-late':self.assertEqual(reads,[])

    def test_complete_rdp_instruction_rejects_prefix_only_and_malformed_framing(self):
        import ast
        tree=ast.parse((source.parent/'smoke.py').read_text())
        node=next(item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name=='parse_rdp_instruction')
        scope={};exec(compile(ast.Module(body=[node],type_ignores=[]),'<actual-rdp-instruction-framing>','exec'),scope)
        parse=scope['parse_rdp_instruction'];valid=b'4.args,8.hostname,4.port;'
        self.assertEqual(parse(valid),['args','hostname','port'])
        for index in range(len(valid)):
            with self.subTest(prefix=index):self.assertIsNone(parse(valid[:index]))
        self.assertEqual(parse(b'4.args,0.;'),['args',''])
        for bad in (b'x',b'123456',b'.',b'1.x!',b'4.args;extra',b'4.args,1.\xff;',b'99999.x',b'x'*65537):
            with self.subTest(bad=bad[:30]),self.assertRaises((AssertionError,UnicodeDecodeError)):parse(bad)

    def test_complete_rdp_read_keeps_original_deadline_and_rejects_eof_or_wrong_opcode(self):
        import ast
        import types
        tree=ast.parse((source.parent/'smoke.py').read_text())
        nodes=[item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name in ('parse_rdp_instruction','read_rdp_args')]
        for mode in ('fragmented','eof','wrong-opcode','late','overflow','io-error'):
            with self.subTest(mode=mode):
                now=[0.0];timeouts=[];reads=[]
                chunks=[b'4.ar',b'gs,8.host',b'name;'] if mode=='fragmented' else [
                    b'' if mode=='eof' else b'5.error,8.hostname;' if mode=='wrong-opcode' else b'x'*8192 if mode=='overflow' else b'4.args,8.hostname;']
                def recv(count):
                    self.assertGreater(count,0);self.assertLessEqual(count,8192);reads.append(count)
                    if mode=='io-error':raise OSError('SYNTHETIC-READ-ERROR')
                    if mode=='late':now[0]=3
                    else:now[0]+=0.1
                    return chunks.pop(0)
                scope={'time':types.SimpleNamespace(monotonic=lambda:now[0])}
                exec(compile(ast.Module(body=nodes,type_ignores=[]),'<actual-rdp-original-budget>','exec'),scope)
                connection=types.SimpleNamespace(settimeout=lambda value:timeouts.append(value),recv=recv)
                if mode=='fragmented':scope['read_rdp_args'](connection);self.assertEqual(len(reads),3)
                else:
                    with self.assertRaises((AssertionError,OSError)):scope['read_rdp_args'](connection)
                self.assertTrue(timeouts);self.assertTrue(all(0<value<=3 for value in timeouts))
                self.assertTrue(all(a>b for a,b in zip(timeouts,timeouts[1:])))


    def test_metadata_snapshot_has_fixed_paths_and_never_reads_file_bytes(self):
        import ast
        import types
        tree=ast.parse((source.parent/'smoke.py').read_text())
        node=next(item for item in tree.body if isinstance(item,ast.FunctionDef) and item.name=='custody_snapshot')
        calls=[]
        fields=('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
        def fake_stat(path,*,follow_symlinks):
            self.assertFalse(follow_symlinks);calls.append(path)
            return types.SimpleNamespace(**{name:index for index,name in enumerate(fields)})
        scope={'os':types.SimpleNamespace(stat=fake_stat)}
        exec(compile(ast.Module(body=[node],type_ignores=[]),'<actual-smoke-metadata-only>','exec'),scope)
        result=scope['custody_snapshot']()
        self.assertEqual(len(result),16);self.assertEqual(calls,list(result))
        self.assertEqual(set(result),{'/','/etc','/etc/hyperwatch-gateway','/etc/hyperwatch-gateway/tls',
            '/etc/hyperwatch-gateway/guacamole','/etc/hyperwatch-gateway/installation.json',
            '/etc/hyperwatch-gateway/.initialize-state','/etc/hyperwatch-gateway/guacamole/guacamole.properties',
            *('/etc/hyperwatch-gateway/tls/'+name for name in ('guacd-client.p12','client-password','guacd-server.der',
                'guacd-server.key','guacd-client.der','web-server.p12','web-password','web-server.der'))})
        for row in result.values():self.assertEqual(row,{name:index for index,name in enumerate(fields)})


if __name__=='__main__':
    unittest.main()
