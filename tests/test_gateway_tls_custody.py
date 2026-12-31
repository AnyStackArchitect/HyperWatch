# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Explicit fake Linux kernel only. No host opens, credentials or child creation."""
import errno
import importlib.util
from pathlib import Path
import stat
import struct
import types
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('tls_custody',Path(__file__).resolve().parents[1]/'src/gateway-linux-supervisor.py')
tls=importlib.util.module_from_spec(spec)
spec.loader.exec_module(tls)


def info(inode,directory=False,tls_directory=False,size=0):
    return types.SimpleNamespace(st_dev=1,st_ino=inode,st_mode=(stat.S_IFDIR|0o755) if directory else (stat.S_IFREG|0o640),
        st_uid=0,st_gid=10001 if tls_directory or not directory else 0,st_nlink=2 if directory else 1,
        st_size=size,st_mtime_ns=100,st_ctime_ns=100)


class Kernel:
    O_RDONLY=0;O_DIRECTORY=1;O_NOFOLLOW=2;O_CLOEXEC=4;O_NONBLOCK=8
    def __init__(self):
        self.names=['/','/etc','/etc/hyperwatch-gateway','/etc/hyperwatch-gateway/tls']
        self.files={'guacd-client.p12':b'P12-SYNTHETIC','client-password':b'a'*64+b'\n','guacd-server.der':b'DER-SYNTHETIC'}
        self.facts={name:info(i+1,True,i==3) for i,name in enumerate(self.names)}
        self.facts[self.names[-1]].st_mode=stat.S_IFDIR|0o750
        self.facts.update({self.names[-1]+'/'+name:info(i+5,size=len(data)) for i,(name,data) in enumerate(self.files.items())})
        self.fds={};self.next_fd=100;self.events=[];self.offsets={};self.acls={}
        self.fail_open=None;self.fail_close=None;self.read_action=None;self.write_actions=[]
        self.writes=bytearray();self.set_failure=False;self.read_buffers=[];self.hook=None
    def open(self,name,flags,dir_fd=None):
        self.events.append(('open',name,flags,dir_fd))
        if name==self.fail_open:raise OSError('SYNTHETIC_OPEN')
        path=name if dir_fd is None else self.fds[dir_fd]+'/'+name
        if path.startswith('//'):path=path[1:]
        if self.hook:self.hook('open',path)
        if flags&self.O_NOFOLLOW and stat.S_ISLNK(self.facts[path].st_mode):raise OSError('SYNTHETIC_NOFOLLOW')
        fd=self.next_fd;self.next_fd+=1;self.fds[fd]=path;self.offsets[fd]=0
        return fd
    def fstat(self,fd):
        if self.hook:self.hook('fstat',self.fds[fd])
        return types.SimpleNamespace(**vars(self.facts[self.fds[fd]]))
    def stat(self,name,dir_fd=None,follow_symlinks=False):
        if follow_symlinks:raise AssertionError('FOLLOWED_LINK')
        path=name if dir_fd is None else self.fds[dir_fd]+'/'+name
        if path.startswith('//'):path=path[1:]
        if self.hook:self.hook('stat',path)
        return types.SimpleNamespace(**vars(self.facts[path]))
    def getxattr(self,fd,name):
        value=self.acls.get((self.fds[fd],name),errno.ENODATA)
        if type(value) is int:raise OSError(value,'SYNTHETIC_XATTR')
        return value
    def close(self,fd):
        self.events.append(('close',fd))
        if fd==self.fail_close:raise OSError('SYNTHETIC_CLOSE')
        del self.fds[fd]
    def readv(self,fd,buffers):
        self.read_buffers.extend(buffers)
        if self.read_action is not None:
            action=self.read_action;self.read_action=None
            if isinstance(action,BaseException):raise action
            return action
        data=self.files[self.fds[fd].rsplit('/',1)[1]]
        offset=self.offsets[fd];count=min(3,len(buffers[0]),len(data)-offset)
        buffers[0][:count]=data[offset:offset+count];self.offsets[fd]+=count
        return count
    def set_blocking(self,fd,blocking):
        self.events.append(('blocking',fd,blocking))
        if self.set_failure:raise OSError('SYNTHETIC_BLOCKING')
    def write(self,fd,data):
        self.events.append(('write',fd,len(data)))
        action=self.write_actions.pop(0) if self.write_actions else 3
        if isinstance(action,BaseException):raise action
        count=min(len(data),action)
        self.writes.extend(data[:max(0,count)])
        return count


class Pipe:
    def __init__(self,kernel):self.kernel=kernel;self.closed=False;self.fail_before=False;self.fail_after=False;self.calls=0
    def fileno(self):return 900
    def close(self):
        self.calls+=1
        if self.fail_before:raise OSError('SYNTHETIC_BEFORE_CLOSE')
        self.closed=True
        if self.fail_after:raise OSError('SYNTHETIC_AFTER_CLOSE')


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.kernel=Kernel();self.os_patch=patch.object(tls,'os',self.kernel);self.os_patch.start()
        self.addCleanup(self.os_patch.stop)
    def lease(self):
        lease=tls.TlsLease();lease.acquire(lambda:None);return lease
    def packet(self,lease):
        packet=tls.Packet();packet.build(lease,lambda:None,bytearray(b'T'*32));return packet
    def cleanup(self,lease):
        lease.close();self.assertFalse(self.kernel.fds)
    def test_real_component_custody_and_exact_frame(self):
        lease=self.lease();packet=self.packet(lease)
        data=packet.data;self.assertEqual(data[:8],b'HWTLS\0\2\0')
        self.assertEqual(struct.unpack_from('>I',data,8)[0],13)
        self.assertEqual(data[12:25],self.kernel.files['guacd-client.p12'])
        self.assertEqual(struct.unpack_from('>I',data,25)[0],64)
        self.assertEqual(data[29:93],b'a'*64)
        self.assertEqual(struct.unpack_from('>I',data,93)[0],13)
        self.assertEqual(data[97:110],self.kernel.files['guacd-server.der'])
        self.assertEqual(struct.unpack_from('>I',data,110)[0],32)
        self.assertEqual(data[114:],b'T'*32)
        self.assertEqual(len(lease.held),7)
        for event in self.kernel.events:
            if event[0]=='open':self.assertEqual(event[2]&(2|4|8),2|4|8)
        packet.wipe();self.assertFalse(any(data));self.cleanup(lease)
    def test_all_ancestry_and_leaf_acl_denials(self):
        for path in self.kernel.facts:
            for name in ('system.posix_acl_access','system.posix_acl_default'):
                for value in (b'POSIX_NAMED_READER',errno.EACCES,errno.ENOTSUP):
                    with self.subTest(path=path,name=name,value=value):
                        self.kernel.acls[(path,name)]=value;lease=tls.TlsLease()
                        with self.assertRaises(tls.Denied):lease.acquire(lambda:None)
                        self.cleanup(lease);self.kernel.acls.clear()
    def test_every_directory_and_leaf_symlink_or_permission_rejected(self):
        for path,facts in self.kernel.facts.items():
            changes={'st_uid':10001,'st_gid':1,'st_mode':stat.S_IFLNK|0o777}
            if stat.S_ISDIR(facts.st_mode):changes['st_mode_writable']=stat.S_IFDIR|0o777
            else:changes.update(st_nlink=2,st_size=0,st_mode_writable=stat.S_IFREG|0o660)
            for key,value in changes.items():
                name='st_mode' if key=='st_mode_writable' else key;old=getattr(facts,name)
                with self.subTest(path=path,change=key):
                    setattr(facts,name,value);lease=tls.TlsLease()
                    with self.assertRaises((tls.Denied,OSError)):lease.acquire(lambda:None)
                    self.cleanup(lease);setattr(facts,name,old)
    def test_failed_open_retains_all_previous_handles(self):
        for name in ('/','etc','hyperwatch-gateway','tls',*self.kernel.files):
            self.kernel.fail_open=name;lease=tls.TlsLease()
            with self.assertRaises(OSError):lease.acquire(lambda:None)
            self.cleanup(lease)
        self.kernel.fail_open=None
    def test_acquire_fence_failure_at_every_fence_has_retryable_cleanup(self):
        baseline=tls.TlsLease();observed=[];baseline.acquire(lambda:observed.append(1));self.cleanup(baseline)
        self.assertEqual(len(observed),15)
        for boundary in range(len(observed)):
            lease=tls.TlsLease();calls=[0]
            def fence():
                if calls[0]==boundary:raise tls.Denied('SYNTHETIC_FENCE')
                calls[0]+=1
            with self.subTest(boundary=boundary):
                with self.assertRaises(tls.Denied):lease.acquire(fence)
                self.cleanup(lease)
    def test_each_held_object_and_fresh_path_must_stay_identical(self):
        for index in range(1,7):
            lease=self.lease();path=self.kernel.fds[lease.held[index][0]]
            self.kernel.facts[path].st_ctime_ns+=1
            with self.assertRaisesRegex(tls.Denied,'drift'):lease.check(lambda:None)
            self.cleanup(lease)
        lease=self.lease();target=self.kernel.names[-1]+'/guacd-client.p12'
        def hook(operation,path):
            if operation=='stat' and path==target:self.kernel.facts[path].st_ino+=1
        self.kernel.hook=hook
        with self.assertRaisesRegex(tls.Denied,'drift'):lease.check(lambda:None)
        self.kernel.hook=None;self.cleanup(lease)
    def test_global_root_namespace_times_are_not_private_tls_identity(self):
        lease=self.lease()
        for name in ('st_size','st_mtime_ns','st_ctime_ns'):
            setattr(self.kernel.facts['/'],name,getattr(self.kernel.facts['/'],name)+1)
            lease.check(lambda:None)
        self.cleanup(lease)
    def test_global_root_original_security_identity_never_rebased(self):
        for name in ('st_dev','st_ino','st_mode','st_uid','st_gid','st_nlink'):
            with self.subTest(field=name):
                lease=self.lease();old=getattr(self.kernel.facts['/'],name)
                setattr(self.kernel.facts['/'],name,old+1)
                with self.assertRaises(tls.Denied):lease.check(lambda:None)
                setattr(self.kernel.facts['/'],name,old);self.cleanup(lease)
        for acl in ('system.posix_acl_access','system.posix_acl_default'):
            lease=self.lease();self.kernel.acls[('/',acl)]=b'SYNTHETIC-ACL'
            with self.assertRaises(tls.Denied):lease.check(lambda:None)
            self.kernel.acls.clear();self.cleanup(lease)
    def test_global_root_current_path_and_held_times_must_agree(self):
        lease=self.lease();original=self.kernel.stat
        def changed(name,**kwargs):
            value=original(name,**kwargs)
            if name=='/':value.st_ctime_ns+=1
            return value
        self.kernel.stat=changed
        with self.assertRaisesRegex(tls.Denied,'drift'):lease.check(lambda:None)
        self.kernel.stat=original;self.cleanup(lease)
    def test_runtime_material_all_fifteen_protected_objects_keep_full_identity(self):
        root='/etc/hyperwatch-gateway'
        self.kernel.facts[root+'/guacamole']=info(40,True,True)
        self.kernel.facts[root+'/guacamole'].st_mode=stat.S_IFDIR|0o750
        for index,(name,_) in enumerate(tls.RuntimeMaterial.INPUTS):
            if name not in self.kernel.files:self.kernel.files[name]=b'SYNTHETIC-PUBLIC-OR-PRIVATE-FILE'
            parent=tls.RuntimeMaterial.LOCATIONS.get(name,'tls')
            path={'root':root,'guac':root+'/guacamole','tls':root+'/tls'}[parent]+'/'+name
            self.kernel.facts[path]=info(50+index,size=len(self.kernel.files[name]))
        installation=dict(formatVersion=1,packageVersion='1.3.7',schemaVersion=9,
            installationId='22222222-2222-4222-8222-222222222222',sourceCommit='a'*40,sourceTree='b'*40,
            bundleSha256='c'*64,windowsOwnerSid='S-1-5-21-1001-2002-3003-1004',runUid=10001,runGid=10001)
        for index in range(1,16):
            lease=tls.RuntimeMaterial(installation,'d'*64);lease.acquire(lambda:None)
            self.assertEqual(len(lease.held),16)
            path=self.kernel.fds[lease.held[index][0]];old=self.kernel.facts[path].st_ctime_ns
            self.kernel.facts[path].st_ctime_ns+=1
            with self.subTest(path=path),self.assertRaisesRegex(tls.Denied,'drift'):lease.check(lambda:None)
            self.kernel.facts[path].st_ctime_ns=old;self.cleanup(lease)
    def test_short_growing_interrupted_and_changed_reads(self):
        for action in (0,-1,100000):
            lease=self.lease();packet=tls.Packet();self.kernel.read_action=action
            with self.assertRaises(tls.Denied):packet.build(lease,lambda:None,bytearray(b'T'*32))
            self.assertFalse(any(packet.data));self.cleanup(lease)
        lease=self.lease();self.kernel.read_action=InterruptedError();packet=self.packet(lease)
        packet.wipe();self.cleanup(lease)
        lease=self.lease();self.kernel.files['guacd-client.p12']+=b'GROWTH';packet=tls.Packet()
        with self.assertRaisesRegex(tls.Denied,'growing'):packet.build(lease,lambda:None,bytearray(b'T'*32))
        self.assertFalse(any(packet.data));self.cleanup(lease)
    def test_password_validation_and_packet_one_use(self):
        original=self.kernel.files['client-password']
        for password in (b'A'*64+b'\n',b'a'*64+b'X',b'\0'*64+b'\n'):
            self.kernel.files['client-password']=password;lease=self.lease();packet=tls.Packet()
            with self.assertRaisesRegex(tls.Denied,'password-format'):packet.build(lease,lambda:None,bytearray(b'T'*32))
            self.assertFalse(any(packet.data));self.assertFalse(packet.built)
            with self.assertRaisesRegex(tls.Denied,'one-use'):packet.build(lease,lambda:None,bytearray(b'T'*32))
            self.cleanup(lease)
        self.kernel.files['client-password']=original
    def test_failed_raw_close_retires_number_once_and_retains_uncertainty(self):
        for index in range(7):
            lease=self.lease();fd=lease.held[index][0];self.kernel.fail_close=fd
            with self.assertRaisesRegex(tls.Denied,'close-unconfirmed'):lease.close()
            self.assertEqual(lease.held,[]);self.assertEqual(lease.uncertain,[('held',fd)])
            before=list(self.kernel.events)
            with self.assertRaisesRegex(tls.Denied,'close-unconfirmed'):lease.close()
            self.assertEqual(self.kernel.events,before)
            with self.assertRaises(tls.Denied):lease.check(lambda:None)
            # Explicit fake owning-process exit reclaims the ambiguous open fd.
            # This is not a retry or a claim that actual process exit ran.
            self.kernel.fds.clear();self.kernel.fail_close=None
    def test_after_effect_raw_close_and_number_reuse_never_closes_foreign_fd(self):
        for index in range(7):
            lease=self.lease();fd=lease.held[index][0];original=self.kernel.close;calls=[]
            def close(value):
                calls.append(value);original(value)
                if value==fd:
                    self.kernel.fds[value]='FOREIGN_REUSED_DESCRIPTOR'
                    raise OSError('SYNTHETIC_AFTER_EFFECT')
            self.kernel.close=close
            with self.assertRaisesRegex(tls.Denied,'close-unconfirmed'):lease.close()
            self.assertEqual(self.kernel.fds,{fd:'FOREIGN_REUSED_DESCRIPTOR'})
            first=list(calls)
            with self.assertRaisesRegex(tls.Denied,'close-unconfirmed'):lease.close()
            self.assertEqual(calls,first);self.assertEqual(calls.count(fd),1)
            self.assertEqual(lease.uncertain,[('held',fd)]);self.assertIsNone(lease.pending)
            self.kernel.close=original;self.kernel.fds.clear()
    def test_pending_validation_raw_close_error_is_not_retried(self):
        self.kernel.acls[('/','system.posix_acl_access')]=b'BAD';lease=tls.TlsLease()
        with self.assertRaises(tls.Denied):lease.acquire(lambda:None)
        fd=lease.pending;self.assertIsNotNone(fd);self.kernel.fail_close=fd
        with self.assertRaisesRegex(tls.Denied,'close-unconfirmed'):lease.close()
        self.assertIsNone(lease.pending);self.assertEqual(lease.uncertain,[('pending',fd)])
        before=list(self.kernel.events)
        with self.assertRaisesRegex(tls.Denied,'close-unconfirmed'):lease.close()
        self.assertEqual(self.kernel.events,before);self.kernel.fds.clear()
    def feed(self):
        lease=self.lease();packet=self.packet(lease);pipe=Pipe(self.kernel)
        child=types.SimpleNamespace(stdin=pipe);feed=tls.Feed();feed.attach(child,packet)
        return lease,packet,pipe,child,feed
    def test_partial_eagain_interrupted_feed_and_wipe_after_eof(self):
        lease,packet,pipe,child,feed=self.feed();expected=packet.data.copy()
        self.kernel.write_actions=[BlockingIOError(),InterruptedError(),1,2,3];waits=[]
        feed.run(lease,lambda:None,lambda fd:waits.append(fd))
        self.assertEqual(self.kernel.writes,expected);self.assertEqual(waits,[900,900])
        self.assertTrue(pipe.closed);self.assertTrue(feed.complete);self.assertIs(feed.child,child)
        self.assertFalse(any(packet.data));self.assertIsNone(feed.pipe)
        with self.assertRaises(tls.Denied):feed.attach(child,packet)
        self.cleanup(lease)
    def test_zero_write_nonblocking_setup_and_fence_failures_never_complete(self):
        for failure in ('zero','setup','fence'):
            lease,packet,pipe,child,feed=self.feed()
            self.kernel.write_actions=[0] if failure=='zero' else []
            self.kernel.set_failure=failure=='setup'
            def fence():
                if failure=='fence':raise tls.Denied('SYNTHETIC_EXPIRED')
            with self.assertRaises((tls.Denied,OSError)):feed.run(lease,fence,lambda fd:None)
            self.assertFalse(feed.complete);self.assertIs(feed.child,child);self.assertTrue(pipe.closed)
            self.assertFalse(any(packet.data));self.kernel.set_failure=False;self.cleanup(lease)
    def test_close_before_or_after_effect_keeps_pipe_and_unwiped_packet_for_retry(self):
        for after in (False,True):
            lease,packet,pipe,child,feed=self.feed();pipe.fail_after=after;pipe.fail_before=not after
            with self.assertRaises(OSError):feed.run(lease,lambda:None,lambda fd:None)
            self.assertFalse(feed.complete);self.assertIs(feed.pipe,pipe);self.assertIs(feed.child,child)
            self.assertTrue(any(packet.data));self.assertEqual(pipe.closed,after)
            # A valid frame/EOF may already have reached Java. No permission is
            # granted; exact child custody remains for outer TERM/KILL/reap.
            pipe.fail_after=pipe.fail_before=False;feed.close()
            self.assertFalse(any(packet.data));self.assertIsNone(feed.pipe);self.cleanup(lease)
    def test_deadline_after_valid_bytes_and_eof_suppresses_completion(self):
        lease,packet,pipe,child,feed=self.feed()
        def fence():
            if pipe.closed:raise tls.Denied('SYNTHETIC_LATE')
        with self.assertRaises(tls.Denied):feed.run(lease,fence,lambda fd:None)
        self.assertTrue(pipe.closed);self.assertFalse(feed.complete);self.assertIs(feed.child,child)
        self.assertFalse(any(packet.data));self.cleanup(lease)
    def test_deadline_expiring_during_wipe_cannot_publish_success(self):
        lease,packet,pipe,child,feed=self.feed();now=[0]
        window=tls.StartupWindow(0,lambda:now[0]);original=packet.wipe
        def delayed_wipe():original();now[0]=10
        packet.wipe=delayed_wipe
        with self.assertRaisesRegex(tls.Denied,'expired'):feed.run(lease,window.check,lambda fd:None)
        self.assertFalse(feed.complete);self.assertIs(feed.child,child);self.assertTrue(pipe.closed)
        self.assertFalse(any(packet.data));self.cleanup(lease)
    def test_no_reentrant_close_or_second_writer_while_sync_write_is_active(self):
        lease,packet,pipe,child,feed=self.feed();original=self.kernel.write
        def write(fd,data):
            with self.assertRaisesRegex(tls.Denied,'in-progress'):feed.close()
            with self.assertRaisesRegex(tls.Denied,'feed-state'):feed.run(lease,lambda:None,lambda fd:None)
            return original(fd,data)
        self.kernel.write=write;feed.run(lease,lambda:None,lambda fd:None);self.cleanup(lease)


class WindowTests(unittest.TestCase):
    def test_original_absolute_window_and_permanent_poison(self):
        now=[10];window=tls.StartupWindow(10,lambda:now[0]);window.check()
        now[0]=19.999;window.check();now[0]=20
        with self.assertRaisesRegex(tls.Denied,'expired'):window.check()
        now[0]=11
        with self.assertRaisesRegex(tls.Denied,'poisoned'):window.check()
    def test_regression_nonfinite_bool_and_invalid_start_cannot_extend_window(self):
        for value in (-1,float('inf'),float('nan'),True,'1'):
            with self.assertRaises(tls.Denied):tls.StartupWindow(value,lambda:0)
        for value in (10.5,float('inf'),float('nan'),True,'1'):
            now=[11];window=tls.StartupWindow(10,lambda:now[0]);window.check();now[0]=value
            with self.assertRaises(tls.Denied):window.check()
            now[0]=12
            with self.assertRaises(tls.Denied):window.check()


if __name__=='__main__':unittest.main(verbosity=2)
