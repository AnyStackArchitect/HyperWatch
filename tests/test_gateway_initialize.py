# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""First-initialization policy and real native algorithm against explicit POSIX fakes.

No Linux filesystem, WSL, process, key generation or platform operation executes.
"""
import copy
import errno
import hashlib
import hmac
import importlib.util
import json
import pathlib
import stat
import types
import unittest
from unittest.mock import patch

SPEC=importlib.util.spec_from_file_location('initialization_supervisor',pathlib.Path(__file__).resolve().parents[1]/'src/gateway-linux-supervisor.py')
gateway=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(gateway)

def payload():
    return dict(operation='initialize',operationId='33333333-3333-4333-8333-333333333333',keyGeneration='44444444-4444-4444-8444-444444444444',nonce='d'*64,secretKey='0123456789abcdef0123456789abcdef',
                installation=dict(formatVersion=1,packageVersion='1.3.7',schemaVersion=9,installationId='22222222-2222-4222-8222-222222222222',sourceCommit='a'*40,sourceTree='b'*40,bundleSha256='c'*64,windowsOwnerSid='S-1-5-21-1001-2002-3003-1004',runUid=10001,runGid=10001))

class Node:
    def __init__(self,identity,directory=False,data=b'',uid=0,gid=0,mode=None):
        self.identity=identity;self.data=bytearray(data);self.uid=uid;self.gid=gid;self.links=1;self.changed=1;self.acl=[]
        self.mode=(stat.S_IFDIR|0o755) if directory else (stat.S_IFREG|0o640)
        if mode is not None:self.mode=(self.mode&~0o7777)|mode
    def info(self):
        return types.SimpleNamespace(st_dev=1,st_ino=self.identity,st_size=len(self.data),st_mtime_ns=self.changed,st_ctime_ns=self.changed,st_uid=self.uid,st_gid=self.gid,st_nlink=self.links,st_mode=self.mode)

class PosixFake:
    O_RDONLY=0;O_WRONLY=1;O_RDWR=2;O_CREAT=64;O_EXCL=128;O_DIRECTORY=65536;O_NOFOLLOW=131072;O_NONBLOCK=2048;O_CLOEXEC=524288;SEEK_SET=0
    def __init__(self):
        self.nodes={};self.fds={};self.nextfd=10;self.events=[];self.fault=None;self.fault_at=None;self.counter=0
        for path in ['/','/etc','/etc/hyperwatch-gateway','/etc/hyperwatch-gateway/guacamole']:self.nodes[path]=Node(len(self.nodes)+1,True)
        self.nodes['/etc/hyperwatch-gateway/guacamole'].gid=10001
        self.nodes['/etc/hyperwatch-gateway/guacamole'].mode=stat.S_IFDIR|0o750
        self.nodes['/etc/hyperwatch-gateway/guacamole/guacamole.properties']=Node(5,data=gateway.INITIAL_PROPERTIES,gid=10001)
    def geteuid(self):return 0
    def getegid(self):return 0
    def event(self,name):
        self.events.append(name);self.counter+=1
        if self.fault==name or self.counter==self.fault_at:raise OSError('synthetic-native-failure')
    def path(self,name,dir_fd=None):
        if name.startswith('/'):return name
        return self.fds[dir_fd][1].rstrip('/')+'/'+name
    def open(self,name,flags,mode=0o777,dir_fd=None):
        path=self.path(name,dir_fd);self.event('open')
        if path in self.nodes and flags&self.O_CREAT and flags&self.O_EXCL:raise FileExistsError(path)
        if path not in self.nodes:
            if not flags&self.O_CREAT:raise FileNotFoundError(path)
            self.event('create-before');self.nodes[path]=Node(100+len(self.nodes),mode=mode);self.event('create-after')
        node=self.nodes[path]
        if stat.S_ISLNK(node.mode):raise OSError('synthetic-link')
        if flags&self.O_DIRECTORY and not stat.S_ISDIR(node.mode):raise NotADirectoryError(path)
        descriptor=self.nextfd;self.nextfd+=1;self.fds[descriptor]=[node,path,0];return descriptor
    def fstat(self,fd):self.event('fstat');return self.fds[fd][0].info()
    def stat(self,name,dir_fd=None,follow_symlinks=False):
        self.event('stat');path=self.path(name,dir_fd)
        if path not in self.nodes:raise FileNotFoundError(path)
        return self.nodes[path].info()
    def listxattr(self,fd):self.event('xattrs');return self.fds[fd][0].acl
    def getxattr(self,fd,name):
        self.event('xattrs')
        if name in self.fds[fd][0].acl:return b'SYNTHETIC-ACL'
        raise OSError(errno.ENODATA,'SYNTHETIC-NO-ACL')
    def fchown(self,fd,uid,gid):self.event('chown');node=self.fds[fd][0];node.uid=uid;node.gid=gid;node.changed+=1
    def fchmod(self,fd,mode):self.event('chmod');node=self.fds[fd][0];node.mode=(node.mode&~0o7777)|mode;node.changed+=1
    def write(self,fd,data):
        self.event('write-before');node,_,position=self.fds[fd];node.data[position:position+len(data)]=data;self.fds[fd][2]+=len(data);node.changed+=1;self.event('write-after');return len(data)
    def read(self,fd,count):
        self.event('read');node,_,position=self.fds[fd];data=bytes(node.data[position:position+count]);self.fds[fd][2]+=len(data);return data
    def readv(self,fd,buffers):
        data=self.read(fd,len(buffers[0]));buffers[0][:len(data)]=data;return len(data)
    def preadv(self,fd,buffers,offset):
        self.event('pread');data=self.fds[fd][0].data[offset:offset+len(buffers[0])];buffers[0][:len(data)]=data;return len(data)
    def pwrite(self,fd,data,offset):
        previous=self.fds[fd][2];self.fds[fd][2]=offset
        try:return self.write(fd,data)
        finally:self.fds[fd][2]=previous
    def lseek(self,fd,offset,how):self.event('seek');self.fds[fd][2]=offset;return offset
    def fsync(self,fd):self.event('flush')
    def replace(self,source,destination,src_dir_fd,dst_dir_fd):
        self.event('replace-before');src=self.path(source,src_dir_fd);dst=self.path(destination,dst_dir_fd);self.nodes[dst]=self.nodes.pop(src);self.event('replace-after')
    def link(self,source,destination,src_dir_fd,dst_dir_fd,follow_symlinks=False):
        self.event('link-before');src=self.path(source,src_dir_fd);dst=self.path(destination,dst_dir_fd)
        if dst in self.nodes:raise FileExistsError(dst)
        self.nodes[dst]=self.nodes[src];self.nodes[dst].links+=1;self.event('link-after')
    def unlink(self,name,dir_fd):
        self.event('unlink-before');node=self.nodes.pop(self.path(name,dir_fd));node.links-=1;self.event('unlink-after')
    def close(self,fd):self.event('close-before');del self.fds[fd];self.event('close-after')

def fake_tls_helper(kernel):
    # Only fake file data is created. The real parent and retained file-proof
    # algorithms still run; no process, crypto utility or host path is accessed.
    class Helper:
        def run(self,marker,journal,fence):
            fence();kernel.event('helper-before')
            if bytes(kernel.fds[marker][0].data)!=journal:raise AssertionError('FAKE-JOURNAL-MISMATCH')
            home='/etc/hyperwatch-gateway/tls'
            if home in kernel.nodes:raise FileExistsError(home)
            kernel.nodes[home]=Node(900,True,gid=10001,mode=0o750)
            files={}
            for index,(name,_) in enumerate(gateway.InitializationTlsProof.INPUTS):
                data=b'a'*64+b'\n' if name.endswith('-password') else ('SYNTHETIC-NONCERTIFICATE-'+name).encode()
                kernel.nodes[home+'/'+name]=Node(901+index,data=data,gid=10001)
                files[name]=hashlib.sha256(data).hexdigest()
            kernel.event('helper-after');fence();return dict(files=files)
        def close(self):pass
    return Helper

def run_native(value,kernel):
    with patch.object(gateway,'os',kernel),patch.object(gateway,'sys',types.SimpleNamespace(platform='linux')),\
         patch.object(gateway,'InitializationTlsHelper',fake_tls_helper(kernel)):
        window=gateway.StartupWindow(0,lambda:0)
        return gateway.initialize(value,gateway.InitializationNative(window))

class FirstInitializationTests(unittest.TestCase):
    def run_native(self,value,kernel):
        return run_native(value,kernel)
    def test_native_algorithm_positive_and_secret_separation(self):
        value=payload();kernel=PosixFake();result=self.run_native(value,kernel)
        self.assertEqual(kernel.fds,{})
        self.assertFalse(result['gatewayVerified']);self.assertFalse(result['guestSessionVerified'])
        self.assertEqual(result['state'],'initialized-unverified')
        purpose=['HyperWatch-1.3.7-initialize',value['nonce'],value['operationId'],value['keyGeneration']]+[value['installation'][name] for name in ['installationId','sourceCommit','sourceTree','bundleSha256','windowsOwnerSid']]
        self.assertEqual(result['keyProof'],hmac.digest(bytes.fromhex(value['secretKey']),'\0'.join(purpose).encode(),'sha256').hex())
        self.assertNotIn(value['secretKey'],json.dumps(result));self.assertNotIn('secretKey',json.dumps(result))
        config=kernel.nodes[gateway.CONFIG];properties=kernel.nodes[gateway.GUAC_HOME+'/guacamole.properties'];marker=kernel.nodes['/etc/hyperwatch-gateway/.initialize-state']
        for node in [config,properties,marker]:self.assertEqual((node.uid,node.gid,stat.S_IMODE(node.mode),node.links),(0,10001,0o640,1))
        self.assertEqual(json.loads(config.data),value['installation'])
        self.assertEqual(bytes(properties.data),gateway.INITIAL_PROPERTIES+b'json-secret-key: '+value['secretKey'].encode()+b'\n')
        self.assertNotIn(value['secretKey'].encode(),marker.data)
        public=gateway.initialization_history(bytes(marker.data),value['installation']);self.assertEqual(public['nonce'],value['nonce'])
        self.assertLess(kernel.events.index('replace-before'),kernel.events.index('link-before'))
    def test_reinitialization_refuses_completed_state_without_mutation(self):
        kernel=PosixFake();value=payload();self.run_native(value,kernel);snapshot={p:bytes(n.data) for p,n in kernel.nodes.items()}
        with self.assertRaises(gateway.Rejected):self.run_native(value,kernel)
        self.assertEqual(snapshot,{p:bytes(n.data) for p,n in kernel.nodes.items()})
    def test_malformed_input_has_no_filesystem_effects(self):
        for field,bad in [('operation','start'),('operationId','bad'),('keyGeneration','bad'),('nonce','F'*64),('secretKey','0'*32),('secretKey','xyz')]:
            with self.subTest(field=field,bad=bad):
                kernel=PosixFake();value=payload();value[field]=bad
                with self.assertRaises(gateway.Rejected):self.run_native(value,kernel)
                self.assertEqual(kernel.events,[])
    def test_foreign_source_schema_owner_and_unknown_fields_rejected(self):
        for field,bad in [('sourceCommit','a'*39),('sourceTree','B'*40),('bundleSha256','bad'),('schemaVersion',8),('runUid',0),('windowsOwnerSid','S-1-5-18')]:
            with self.subTest(field=field):
                kernel=PosixFake();value=payload();value['installation'][field]=bad
                with self.assertRaises(gateway.Rejected):self.run_native(value,kernel)
                self.assertEqual(kernel.events,[])
        value=payload();value['password']='never-a-supported-field';kernel=PosixFake()
        with self.assertRaises(gateway.Rejected):self.run_native(value,kernel)
        self.assertEqual(kernel.events,[])
    def test_every_native_boundary_failure_cannot_return_success(self):
        positive=PosixFake();self.run_native(payload(),positive)
        for point in range(1,len(positive.events)+1):
            with self.subTest(point=point,event=positive.events[point-1]):
                kernel=PosixFake();kernel.fault_at=point
                with self.assertRaises((OSError,gateway.Rejected)):self.run_native(payload(),kernel)
                self.assertLessEqual(sum(event=='replace-before' for event in kernel.events),1)
                self.assertLessEqual(sum(event=='link-before' for event in kernel.events),1)
    def test_marker_all_truncations_corruptions_and_trailing_bytes_reject(self):
        kernel=PosixFake();value=payload();self.run_native(value,kernel);raw=bytes(kernel.nodes['/etc/hyperwatch-gateway/.initialize-state'].data)
        for size in range(len(raw)):
            with self.subTest(size=size),self.assertRaises(gateway.Rejected):gateway.initialization_history(raw[:size],value['installation'])
        for offset in range(len(raw)):
            changed=bytearray(raw);changed[offset]^=1
            with self.subTest(offset=offset),self.assertRaises(gateway.Rejected):gateway.initialization_history(bytes(changed),value['installation'])
        with self.assertRaises(gateway.Rejected):gateway.initialization_history(raw+b'\n',value['installation'])
    def test_modified_baseline_and_untrusted_paths_or_acl_block(self):
        for fault in ['properties','directory-owner','directory-write','directory-acl','properties-owner','properties-group','properties-links','properties-acl','config-present','marker-present']:
            with self.subTest(fault=fault):
                kernel=PosixFake();directory=kernel.nodes['/etc/hyperwatch-gateway/guacamole'];properties=kernel.nodes[gateway.GUAC_HOME+'/guacamole.properties']
                if fault=='properties':properties.data.extend(b'json-secret-key: forbidden\n')
                if fault=='directory-owner':directory.uid=10001
                if fault=='directory-write':directory.mode|=0o020
                if fault=='directory-acl':directory.acl=['system.posix_acl_default']
                if fault=='properties-owner':properties.uid=10001
                if fault=='properties-group':properties.gid=0
                if fault=='properties-links':properties.links=2
                if fault=='properties-acl':properties.acl=['system.posix_acl_access']
                if fault=='config-present':kernel.nodes[gateway.CONFIG]=Node(50,data=b'existing',gid=10001)
                if fault=='marker-present':kernel.nodes['/etc/hyperwatch-gateway/.initialize-state']=Node(50,data=b'interrupted',gid=10001)
                snapshot={p:bytes(n.data) for p,n in kernel.nodes.items()}
                with self.assertRaises(gateway.Rejected):self.run_native(payload(),kernel)
                self.assertEqual(snapshot,{p:bytes(n.data) for p,n in kernel.nodes.items()})
    def test_bounded_private_input_requires_one_complete_frame_and_eof(self):
        raw=json.dumps(payload(),separators=(',',':')).encode()+b'\n'
        chunks=iter([raw[:20],raw[20:],b''])
        value=gateway.initialization_input(lambda count: next(chunks),lambda:True,lambda:0)
        self.assertEqual(value,payload())
        for raw in [b'',b'{}',b'{}\n{}\n',b'x'*(gateway.MAX_FRAME+1),b'{"operation":1,"operation":2}\n']:
            chunks=iter([raw,b''])
            with self.subTest(raw=raw[:30]),self.assertRaises(gateway.Rejected):
                gateway.initialization_input(lambda count:next(chunks),lambda:True,lambda:0)

    def test_input_timeout_clock_reversal_and_stalled_clock_are_bounded(self):
        for values in [[0,gateway.INITIALIZATION_INPUT_SECONDS+1],[1,0]]:
            clock=iter(values)
            with self.assertRaises(gateway.Rejected):gateway.initialization_input(lambda count:b'',lambda:False,lambda:next(clock))
        calls=[]
        with self.assertRaises(gateway.Rejected):gateway.initialization_input(lambda count:b'',lambda:calls.append(1) or False,lambda:0)
        self.assertEqual(len(calls),gateway.MAX_FRAME+202)

    def test_deadline_and_clock_reversal_during_wait_read_eof_or_parse_reject(self):
        raw=json.dumps(payload(),separators=(',',':')).encode()+b'\n'
        for phase in ['wait','read','eof','parse']:
            for changed in [-1,gateway.INITIALIZATION_INPUT_SECONDS+1]:
                with self.subTest(phase=phase,changed=changed):
                    now=[0];chunks=iter([raw,b'']);read_calls=[]
                    original_parse=gateway.parse_frame
                    def ready():
                        if phase=='wait':now[0]=changed
                        return True
                    def read(count):
                        data=next(chunks);read_calls.append(1)
                        if phase=='read' or (phase=='eof' and not data):now[0]=changed
                        return data
                    def parse(data):
                        value=original_parse(data)
                        if phase=='parse':now[0]=changed
                        return value
                    with patch.object(gateway,'parse_frame',side_effect=parse),self.assertRaisesRegex(gateway.Rejected,'initialization-input-timeout'):
                        gateway.initialization_input(read,ready,lambda:now[0])
                    if phase=='wait':self.assertEqual(read_calls,[])

    def test_native_root_gate_never_executes_on_windows(self):
        kernel=PosixFake()
        with patch.object(gateway,'os',kernel),patch.object(gateway,'sys',types.SimpleNamespace(platform='win32')):
            with self.assertRaises(gateway.Rejected):gateway.InitializationNative(gateway.StartupWindow(0,lambda:0))
        self.assertEqual(kernel.events,[])
    def test_entrypoint_errors_never_echo_key_or_native_error(self):
        import io
        output=io.StringIO();value=payload()
        system=types.SimpleNamespace(platform='linux',stdout=output,stdin=types.SimpleNamespace(fileno=lambda:0))
        class Selector:
            def __enter__(self):return self
            def __exit__(self,*args):pass
            def register(self,*args):pass
        kernel=PosixFake()
        with patch.object(gateway,'sys',system),patch.object(gateway,'os',kernel),patch.object(gateway.selectors,'DefaultSelector',return_value=Selector()),patch.object(gateway,'initialization_input',return_value=value),patch.object(gateway,'initialize',side_effect=OSError(value['secretKey'])):
            self.assertEqual(gateway.initialize_main(),2)
        self.assertNotIn(value['secretKey'],output.getvalue())
        self.assertEqual(json.loads(output.getvalue())['reason'],'initialization-failed')

    def test_partial_initialization_cannot_load_for_supervision(self):
        installation=payload()['installation']
        with patch.object(gateway,'read_trusted',side_effect=[json.dumps(installation).encode(),b'']):
            with self.assertRaises(gateway.Rejected):gateway.load_installation()

if __name__=='__main__':unittest.main()
