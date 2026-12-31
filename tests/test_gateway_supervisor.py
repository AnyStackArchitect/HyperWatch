# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

import importlib.util
import io
import contextlib
import json
import os
import pathlib
import stat
import sys
import tempfile
import types
import unittest
import ast
from contextlib import ExitStack
from unittest.mock import patch

SOURCE = pathlib.Path(__file__).resolve().parents[1] / "src" / "gateway-linux-supervisor.py"
SPEC = importlib.util.spec_from_file_location("gateway_supervisor", SOURCE)
gateway = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gateway)
# The host is Windows. These are explicit fake POSIX signals/backend controls,
# never a call to a Windows/Linux kill or WSL process.
signal = types.SimpleNamespace(SIGTERM=15, SIGINT=2, SIGKILL=9, SIGHUP=1, SIGCHLD=17, SIG_DFL=0, signal=lambda *_: None)
gateway.signal = signal


def installation():
    return {"formatVersion": 1, "packageVersion": "1.3.7", "schemaVersion": 9,
            "installationId": "22222222-2222-4222-8222-222222222222", "sourceCommit": "a" * 40,
            "sourceTree": "b" * 40, "bundleSha256": "c" * 64,
            "windowsOwnerSid": "S-1-5-21-1001-2002-3003-1004", "runUid": 10001, "runGid": 10001}


def start():
    value = installation()
    return {"operation": "start", "session": "d" * 64,
            **{name: value[name] for name in ("installationId", "sourceCommit", "sourceTree", "bundleSha256", "windowsOwnerSid")}}


def heartbeat(sequence=1):
    return {"operation": "heartbeat", "session": "d" * 64, "sequence": sequence}


def wire(value):
    return json.dumps(value).encode() + b"\n"


class FakeChildren:
    def __init__(self, spawn_failure=False, death=False, error=None):
        self.events = []
        self.count = 0
        self.spawn_failure = spawn_failure
        self.death = death
        self.error = error

    def spawn(self, command, env, fence):
        fence()
        self.count += 1
        self.events.append(("spawn", self.count, command, env))
        if self.spawn_failure and self.count == 2:
            raise RuntimeError("fixture spawn failure")
        return FakeChild(self.count,self)

    def exited(self, child):
        return self.death

    def signal_group(self, child, number):
        self.events.append(("signal", child, number))
        if self.error == (child, number):
            raise RuntimeError("fixture signal failure")

    def grace(self):
        self.events.append(("grace",))
        if self.error == "grace":
            raise RuntimeError("fixture grace failure")

    def reap(self, child):
        self.events.append(("reap", child))
        if self.error == ("reap", child):
            raise RuntimeError("fixture reap failure")


class FakePipe:
    def __init__(self):self.closed=False
    def fileno(self):return 900
    def close(self):self.closed=True


class FakeChild:
    def __init__(self,index,backend):
        self.pid=index;self.backend=backend;self.returncode=None;self.stdin=FakePipe() if index==2 else None
    def wait(self,timeout):
        self.backend.reap(self.pid);self.returncode=0;return 0


class FakeMaterial(gateway.TlsLease):
    def __init__(self,*unused):
        super().__init__();self.web_pin='f'*64
        self.data={'guacd-client.p12':b'SYNTHETIC-P12','client-password':b'a'*64+b'\n','guacd-server.der':b'SYNTHETIC-DER'}
        self.inputs={name:(None,None,None,(0,0,0,0,0,0,len(data))) for name,data in self.data.items()}
    def acquire(self,fence):fence()
    def check(self,fence):fence()
    def admission(self,fence):fence();return bytearray(b'a'*32)
    def fill(self,name,destination,fence):fence();destination[:]=self.data[name];fence()
    def close(self):self.closed=True


def actual_backend(fake):
    # Compile the actual production adapter class with explicit fake OS and
    # process primitives. No signal, wait, process or file API reaches the host.
    def waitid(_kind,pid,_flags):return object() if fake.exited(pid) else None
    scope=dict(os=types.SimpleNamespace(P_PID=1,WEXITED=4,WNOHANG=1,WNOWAIT=8,
                waitid=waitid,killpg=fake.signal_group,get_inheritable=lambda fd:False),
        io=types.SimpleNamespace(FileIO=FakePipe),signal=signal,time=types.SimpleNamespace(sleep=lambda _:fake.grace()),
        subprocess=types.SimpleNamespace(Popen=lambda command,**kw:fake.spawn(command,kw['env'],lambda:None),PIPE=-1,DEVNULL=-3),
        commands=gateway.commands,environment=gateway.environment,trusted_file=lambda _:None,fail=gateway.fail)
    tree=ast.parse(SOURCE.read_text())
    node=next(item for item in tree.body if isinstance(item,ast.ClassDef) and item.name=='TlsPosixChildren')
    exec(compile(ast.Module(body=[node],type_ignores=[]),str(SOURCE),'exec'),scope)
    return scope['TlsPosixChildren']()


class ChildrenHarness:
    def __init__(self,backend):self.backend=backend;self.stack=None;self.startup=None
    @property
    def children(self):return self.startup.children
    def start(self,fence):
        self.stack=ExitStack()
        self.stack.enter_context(patch.object(gateway,'io',types.SimpleNamespace(FileIO=FakePipe)))
        self.stack.enter_context(patch.object(gateway,'os',types.SimpleNamespace(get_inheritable=lambda _:False,
            set_blocking=lambda *_:None,write=lambda _fd,data:len(data))))
        self.startup=gateway.Startup(0,lambda:0,fence,actual_backend(self.backend),FakeMaterial())
        try:self.startup.prepare();self.startup.start()
        except BaseException:
            self.stop();raise
    def check(self):self.startup.backend.assert_live(self.startup.children)
    def stop(self):
        try:self.startup.close()
        finally:
            if self.stack:self.stack.close();self.stack=None


class ControlTests(unittest.TestCase):
    def test_reporter_binds_status_to_source_nonce_and_control_sequence(self):
        control = gateway.Control(installation())
        reporter = gateway.Reporter()
        reporter.control = control
        reporter.web_pin = 'f'*64
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            control.accept(start(), 0)
            reporter.write("running-unverified")
            control.accept(heartbeat(), 2)
            reporter.write("lease-ack")
        values = [json.loads(line) for line in output.getvalue().splitlines()]
        self.assertEqual([value["controlSequence"] for value in values], [0, 1])
        self.assertEqual([value["statusSequence"] for value in values], [1, 2])
        for value in values:
            self.assertEqual(value["session"], "d" * 64)
            self.assertFalse(value["gatewayVerified"])
            self.assertFalse(value["guestSessionVerified"])
            for field in ("sourceCommit", "sourceTree", "windowsOwnerSid", "installationId", "bundleSha256"):
                self.assertEqual(value[field], installation()[field])
        reporter.sequence = gateway.MAX_SEQUENCE
        with self.assertRaisesRegex(gateway.Rejected, "status-sequence-exhausted"):
            reporter.write("lease-ack")

    def test_public_failure_does_not_echo_unexpected_arguments_or_attempt_startup(self):
        output = io.StringIO()
        fake_sys = types.SimpleNamespace(argv=[str(SOURCE), "secret-do-not-echo"])
        with patch.object(gateway, "sys", fake_sys), patch.object(gateway, "run") as run, contextlib.redirect_stdout(output):
            self.assertEqual(gateway.main(), 2)
            run.assert_not_called()
        self.assertNotIn("secret-do-not-echo", output.getvalue())
        self.assertEqual(json.loads(output.getvalue())["state"], "unexpected-arguments")

    def test_non_linux_execution_is_blocked_before_config_or_process_access(self):
        with patch.object(gateway, "sys", types.SimpleNamespace(platform="win32")), patch.object(gateway, "load_installation") as load:
            with self.assertRaisesRegex(gateway.Rejected, "unsupported-supervisor-identity-or-platform"):
                gateway.run()
            load.assert_not_called()

    def test_start_binds_exact_source_installation_owner_and_bundle(self):
        for field in ("sourceCommit", "sourceTree", "bundleSha256", "windowsOwnerSid", "installationId"):
            request = start()
            request[field] += "0"
            with self.assertRaisesRegex(gateway.Rejected, "binding-mismatch"):
                gateway.Control(installation()).accept(request, 0)
        control = gateway.Control(installation())
        self.assertEqual(control.accept(start(), 10), "start")
        self.assertEqual(control.accept(heartbeat(), 12), "heartbeat")
        self.assertEqual(control.deadline, 22)

    def test_replay_gaps_wrong_session_bool_and_shell_commands_are_rejected(self):
        for request in (heartbeat(0), heartbeat(2), {**heartbeat(), "session": "e" * 64},
                        heartbeat(True), {**heartbeat(), "operation": "exec"},
                        {**heartbeat(), "command": "must not execute"}, start()):
            control = gateway.Control(installation())
            control.accept(start(), 1)
            with self.assertRaises(gateway.Rejected):
                control.accept(request, 2)
        control = gateway.Control(installation())
        control.accept(start(), 1)
        control.accept(heartbeat(), 2)
        with self.assertRaises(gateway.Rejected):
            control.accept(heartbeat(), 3)

    def test_late_heartbeat_cannot_revive_an_expired_owner_lease(self):
        control = gateway.Control(installation())
        control.accept(start(), 1)
        with self.assertRaisesRegex(gateway.Rejected, "lease-expired"):
            control.accept(heartbeat(), 11)

    def test_invalid_identity_or_schema_is_not_adopted(self):
        changes = {"formatVersion": True, "schemaVersion": 10, "runUid": 0, "runGid": 0,
                   "windowsOwnerSid": "S-1-5-18", "sourceCommit": "a" * 39,
                   "sourceTree": "A" * 40, "installationId": "not-a-guid", "packageVersion": "1.3.5"}
        for name, value in changes.items():
            item = installation()
            item[name] = value
            with self.assertRaises(gateway.Rejected):
                gateway.validate_installation(item)
        for sid in ("S-1-5-21-1001-2002-3003-500", "S-1-5-21-1001-2002-3003-9999999999"):
            with self.assertRaises(gateway.Rejected):
                gateway.validate_installation({**installation(), "windowsOwnerSid": sid})

    def test_invalid_control_json_is_bounded_and_never_echoes_raw_secret(self):
        for raw in (b"", b"x" * 4097, b"\xff", b'{"operation":"start","operation":"secret"}', b'{"value":NaN}', b"[" * 2000):
            with self.assertRaises(gateway.Rejected) as result:
                gateway.parse_frame(raw)
            self.assertNotIn("secret", str(result.exception))


class SupervisionTests(unittest.TestCase):
    def test_expired_lease_after_first_spawn_prevents_second_spawn_and_cleans_first(self):
        backend = FakeChildren()
        original = backend.spawn
        expired = [False]

        def fence():
            if expired[0]:
                gateway.fail("owner-lease-expired")

        def spawn(command, env, check):
            child = original(command, env, check)
            expired[0] = True
            return child

        backend.spawn = spawn
        children = ChildrenHarness(backend)
        with self.assertRaisesRegex(gateway.Rejected, "lease-expired"):
            children.start(fence)
        self.assertEqual(backend.count, 1)
        self.assertIn(("signal", 1, signal.SIGKILL), backend.events)
        self.assertIn(("reap", 1), backend.events)

    def test_posix_backend_does_not_signal_a_pid_it_no_longer_owns(self):
        child = types.SimpleNamespace(pid=1234)
        with patch.object(gateway.os, "waitid", side_effect=ChildProcessError(), create=True), \
             patch.object(gateway.os, "P_PID", 1, create=True), patch.object(gateway.os, "WEXITED", 4, create=True), \
             patch.object(gateway.os, "WNOHANG", 1, create=True), patch.object(gateway.os, "WNOWAIT", 0x1000000, create=True), \
             patch.object(gateway.os, "killpg", create=True) as kill:
            with self.assertRaises(ChildProcessError):
                gateway.TlsPosixChildren.waitable(child)
            kill.assert_not_called()

    def test_all_groups_killed_before_any_leader_reaped(self):
        backend = FakeChildren()
        children = ChildrenHarness(backend)
        children.start(lambda: None)
        children.stop()
        events = backend.events
        kill_indexes = [i for i, item in enumerate(events) if item[0] == "signal" and item[2] == signal.SIGKILL]
        reap_indexes = [i for i, item in enumerate(events) if item[0] == "reap"]
        self.assertEqual(len(kill_indexes), 2)
        self.assertGreater(min(reap_indexes), max(kill_indexes))
        before = len(events)
        children.stop()
        self.assertEqual(len(events), before, "cleanup must not repeat signals against old PIDs")

    def test_second_child_start_failure_cleans_first_child(self):
        backend = FakeChildren(spawn_failure=True)
        children = ChildrenHarness(backend)
        with self.assertRaisesRegex(gateway.Rejected,'cleanup-unconfirmed'):
            children.start(lambda: None)
        self.assertIn(("signal", 1, signal.SIGKILL), backend.events)
        self.assertIn(("reap", 1), backend.events)
        self.assertEqual(children.children, [None,None])
        self.assertTrue(children.startup.uncertain)
        self.assertTrue(children.startup.backend.spawn_uncertain[1], 'Unknown child construction remains HOLD')

    def test_cleanup_errors_do_not_skip_remaining_owned_children(self):
        for failure in ("grace", (1, signal.SIGTERM), (1, signal.SIGKILL), ("reap", 1)):
            backend = FakeChildren(error=failure)
            children = ChildrenHarness(backend)
            children.start(lambda: None)
            with self.assertRaisesRegex(gateway.Rejected, "cleanup-unconfirmed"):
                children.stop()
            self.assertIn(("signal", 2, signal.SIGKILL), backend.events)
            self.assertIn(("reap", 2), backend.events)

    def test_exited_child_is_a_failure_without_reaping_it(self):
        backend = FakeChildren()
        children = ChildrenHarness(backend)
        children.start(lambda: None)
        backend.death=True
        with self.assertRaisesRegex(gateway.Rejected, "child-exited"):
            children.check()
        self.assertFalse(any(item[0] == "reap" for item in backend.events))
        children.stop()

    def test_fixed_commands_bind_guacd_loopback_and_do_not_inherit_host_environment(self):
        guacd, java = gateway.commands()
        self.assertEqual(guacd, ("/opt/hyperwatch-gateway/guacamole/sbin/guacd", "-f", "-b", "127.0.0.1", "-l", "4822", "-L", "warning",
            '-C','/etc/hyperwatch-gateway/tls/guacd-server.der','-K','/etc/hyperwatch-gateway/tls/guacd-server.key'))
        self.assertEqual(java[0], "/opt/hyperwatch-gateway/java/bin/java")
        self.assertIn("hyperwatch.gateway.TlsBootstrap", java)
        for forbidden in ("JAVA_TOOL_OPTIONS", "LD_PRELOAD", "WSLENV", "PASSWORD", "HTTP_PROXY", "NODE_OPTIONS"):
            with patch.dict(gateway.os.environ, {forbidden: "secret-fixture"}):
                self.assertNotIn(forbidden, gateway.environment())
                self.assertNotIn("secret-fixture", str(gateway.environment()))


class LoopTests(unittest.TestCase):
    def run_loop(self, chunks, *, delta=0.1, backend=None, purged=None):
        remaining = list(chunks)
        backend = backend or FakeChildren()
        ticks = [0]

        def now():
            if ticks[0] > 100:
                self.fail("supervisor failed to stop within bounded fixture time")
            return ticks[0]

        class Selector:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def register(self, *args): pass
            def select(self, **kwargs):
                ticks[0] += delta
                return [(None, None)] if remaining else []

        fake_sys = types.SimpleNamespace(platform="linux", stdin=types.SimpleNamespace(fileno=lambda: 0))
        with patch.object(gateway, "sys", fake_sys), patch.object(gateway.os, "WNOWAIT", 0x1000000, create=True), \
             patch.object(gateway.os, "geteuid", return_value=10001, create=True), patch.object(gateway.os, "getegid", return_value=10001, create=True), \
             patch.object(gateway.os, "getgroups", return_value=[10001], create=True), patch.object(gateway, "load_installation", return_value=installation()), \
             patch.object(gateway, "TlsPosixChildren", side_effect=lambda:actual_backend(backend)), \
             patch.object(gateway, "RuntimeMaterial", FakeMaterial), patch.object(gateway, "purge_transfer", side_effect=purged) as self.purge, \
             patch.object(gateway, "io", types.SimpleNamespace(FileIO=FakePipe)), \
             patch.object(gateway.os,"get_inheritable",return_value=False,create=True), \
             patch.object(gateway.os,"set_blocking",create=True),patch.object(gateway.os,"write",side_effect=lambda _fd,data:len(data)), \
             patch.object(gateway, "time", types.SimpleNamespace(monotonic=now, time=lambda: 0)), \
             patch.object(gateway.signal, "signal"), patch.object(gateway.selectors, "DefaultSelector", Selector), \
             patch.object(gateway.os, "read", side_effect=lambda *_: remaining.pop(0)):
            return gateway.run(), backend

    def test_stopped_status_is_emitted_only_after_successful_group_cleanup(self):
        for failed in (False, True):
            output = io.StringIO()
            backend = FakeChildren(error="grace" if failed else None)
            with contextlib.redirect_stdout(output):
                if failed:
                    with self.assertRaisesRegex(gateway.Rejected, "cleanup-unconfirmed"):
                        self.run_loop([wire(start()), wire({**heartbeat(), "operation": "stop"})], backend=backend)
                else:
                    result, _ = self.run_loop([wire(start()), wire({**heartbeat(), "operation": "stop"})], backend=backend)
                    self.assertEqual(result, 0)
            statuses = [json.loads(line) for line in output.getvalue().splitlines()]
            self.assertEqual([value["state"] for value in statuses], ["running-unverified"] if failed else ["running-unverified", "stopped"])
            self.assertIn(("reap", 2), backend.events)

    def test_fragmented_start_heartbeat_and_explicit_stop_run_the_actual_loop(self):
        first = wire(start())
        result, backend = self.run_loop([first[:20], first[20:], wire(heartbeat()), wire({**heartbeat(2), "operation": "stop"})])
        self.assertEqual(result, 0)
        self.assertIn(("reap", 2), backend.events)
        # Startup clears leftovers. The fixture must never reach the real folder.
        self.purge.assert_any_call()

    def test_an_unfinished_purge_continues_between_heartbeats(self):
        chunks = [wire(start()), *(wire(heartbeat(number)) for number in range(1, 9)), wire({**heartbeat(9), "operation": "stop"})]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result, _ = self.run_loop(chunks, delta=0.6, purged=[False, False, True])
        self.assertEqual(result, 0)
        self.assertEqual([item.args for item in self.purge.call_args_list], [(), (-60,), (-60,)])
        self.assertEqual([json.loads(line)["state"] for line in output.getvalue().splitlines()],
                         ["running-unverified", *["lease-ack"] * 8, "stopped"])

    def test_owner_pipe_eof_is_failure_and_stops_children(self):
        backend = FakeChildren()
        with self.assertRaisesRegex(gateway.Rejected, "owner-pipe-closed"):
            self.run_loop([wire(start()), b""], backend=backend)
        self.assertIn(("signal", 2, signal.SIGKILL), backend.events)

    def test_owner_lease_loss_stops_children_without_waiting_for_input(self):
        backend = FakeChildren()
        with self.assertRaisesRegex(gateway.Rejected, "lease-expired"):
            self.run_loop([wire(start())], delta=2, backend=backend)
        self.assertIn(("signal", 2, signal.SIGKILL), backend.events)

    def test_invalid_control_and_child_exit_stop_all_children(self):
        for backend, chunks in ((FakeChildren(), [wire(start()), wire({**heartbeat(), "operation": "shell"})]),
                                (FakeChildren(death=True), [wire(start())])):
            with self.assertRaises(gateway.Rejected):
                self.run_loop(chunks, backend=backend)
            self.assertIn(("reap", 2), backend.events)

    def test_no_start_frame_times_out_without_launching_children(self):
        backend = FakeChildren()
        with self.assertRaisesRegex(gateway.Rejected, "tls-start-window-expired"):
            self.run_loop([], delta=2, backend=backend)
        self.assertEqual(backend.events, [])

    def test_first_start_delayed_in_input_wait_cannot_extend_start_deadline(self):
        backend = FakeChildren()
        with self.assertRaisesRegex(gateway.Rejected, "tls-start-window-expired"):
            self.run_loop([wire(start())], delta=11, backend=backend)
        self.assertEqual(backend.events, [])


class TransferPurgeTests(unittest.TestCase):
    """Runs the shipped purge on a disposable folder; only its owner is a fixture."""

    reserved = ()

    def purge(self, root, ended_before=None, uid=10001, mode=stat.S_IFDIR | 0o700):
        info = types.SimpleNamespace(st_mode=mode, st_uid=uid)
        actual = gateway.os.lstat

        def lstat(path, **options):
            return info if path == str(root) else actual(path, **options)

        with patch.object(gateway, "TRANSFER", str(root)), patch.object(gateway.os, "lstat", side_effect=lstat), \
             patch.object(gateway, "has_reservation", side_effect=lambda path: gateway.os.stat(path).st_ino in self.reserved):
            return gateway.purge_transfer(ended_before)

    @contextlib.contextmanager
    def locks(self, root, held=()):
        # flock does not exist on Windows. Other tests use the real one.
        opened, closed, order = {}, [], []

        def flock(descriptor, operation):
            self.assertEqual(operation, 6)
            if opened[descriptor] in held:
                raise BlockingIOError()
            order.append(opened[descriptor])

        def open_folder(path, flags):
            descriptor = 1000 + len(opened)
            opened[descriptor] = "" if str(path) == str(root) else pathlib.Path(path).name
            return descriptor

        def close(descriptor):
            closed.append(descriptor)
            order.append("close " + opened[descriptor])

        locks = types.SimpleNamespace(LOCK_EX=2, LOCK_NB=4, flock=flock)
        with patch.dict(sys.modules, {"fcntl": locks}), patch.object(gateway.os, "open", side_effect=open_folder), \
             patch.object(gateway.os, "close", side_effect=close), \
             patch.object(gateway.os, "O_DIRECTORY", 0, create=True), patch.object(gateway.os, "O_NOFOLLOW", 0, create=True), \
             patch.object(gateway.os, "O_CLOEXEC", 0, create=True):
            yield order
        self.assertEqual(sorted(closed), sorted(opened))

    def fill(self, root):
        for name, age in (("old", 0), ("new", 1000)):
            (root / name).mkdir()
            (root / name / "file.txt").write_text("x")
            gateway.os.utime(root / name, (age, age))

    def test_start_removes_everything_and_running_removes_only_expired_folders(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            self.fill(root)
            with self.locks(root):
                self.purge(root, 500)
            self.assertEqual([item.name for item in root.iterdir()], ["new"])
            (root / "loose.txt").write_text("x")
            self.purge(root)
            self.assertEqual(list(root.iterdir()), [])

    def test_folders_that_a_guest_nested_by_moving_them_are_removed(self):
        # guacd accepts 64 levels in one path. Moving a folder into another adds up.
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
            root = pathlib.Path(name)
            nested = root / "session" / "nested"
            nested.mkdir(parents=True)
            for _ in range(30):
                chain = root / "session" / "chain"
                inner = chain.joinpath(*["a"] * 40)
                inner.mkdir(parents=True)
                nested.rename(inner / "nested")
                chain.rename(nested)
            # One pass works for half a second and the next one goes on. A busy
            # computer needs more of them.
            finished = [self.purge(root) for _ in range(300) if any(root.iterdir())]
            self.assertTrue(finished[-1])
            self.assertEqual(list(root.iterdir()), [])

    def test_an_ended_session_gives_its_space_back_and_a_running_one_keeps_it(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            # A session that has run for days without a new file at the top of its folder still runs.
            for folder, age in (("ended", 100), ("running", 1), (".print-1", 100), ("starting", 1000)):
                (root / folder).mkdir()
                (root / folder / "file.txt").write_text("x")
                gateway.os.utime(root / folder, (age, age))
            with self.locks(root, held=("running", "starting")) as order:
                self.assertTrue(self.purge(root, 500))
            self.assertEqual(sorted(item.name for item in root.iterdir()), ["running", "starting"])
            self.assertEqual(sorted(item for item in order if item and not item.startswith("close")), [".print-1", "ended"])
            self.assertNotIn("close starting", order)

    def test_an_ended_folder_keeps_its_name_while_guacd_adds_up_the_reservations(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            self.fill(root)
            with self.locks(root, held=("",)):
                self.assertFalse(self.purge(root, 500), "it is not tried again soon")
            self.assertEqual(sorted(item.name for item in root.iterdir()), ["new", "old"])
            actual, renamed = gateway.os.rename, []
            with self.locks(root) as order:
                def rename(source, target):
                    renamed.append(list(order))
                    actual(source, target)

                with patch.object(gateway.os, "rename", side_effect=rename):
                    self.assertTrue(self.purge(root, 500))
            # Both locks are held for the new name, and the common one not for the removal.
            self.assertEqual(renamed, [["old", ""]])
            self.assertEqual(order, ["old", "", "close ", "close old"])
            self.assertEqual([item.name for item in root.iterdir()], ["new"])

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "needs Linux")
    def test_a_real_lock_keeps_the_folder_of_a_running_session(self):
        import fcntl
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            for folder in ("ended", "running"):
                (root / folder).mkdir()
                (root / folder / "file.txt").write_text("x")
                os.utime(root / folder, (100, 100))
            descriptor = os.open(root / "running", os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(descriptor, fcntl.LOCK_SH)
                self.assertTrue(self.purge(root, 500))
                self.assertEqual([item.name for item in root.iterdir()], ["running"])
            finally:
                os.close(descriptor)
            common = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
            try:
                fcntl.flock(common, fcntl.LOCK_EX)
                self.assertFalse(self.purge(root, 500))
                self.assertEqual([item.name for item in root.iterdir()], ["running"])
            finally:
                os.close(common)
            self.assertTrue(self.purge(root, 500))
            self.assertEqual(list(root.iterdir()), [])

    def test_a_folder_that_guacd_removes_at_the_same_time_is_no_error(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            self.fill(root)
            with self.locks(root), patch.object(gateway, "discard_transfer", side_effect=FileNotFoundError()):
                self.assertTrue(self.purge(root, 500))

    def test_a_reservation_stays_until_the_folders_moved_up_from_it_are_gone(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            session = root / "session"
            for number in range(3):
                (session / str(number) / "inner").mkdir(parents=True)
                (session / str(number) / "inner" / "file.txt").write_text("x")
            self.reserved = (session.stat().st_ino,)
            actual, order = gateway.os.rmdir, []

            def rmdir(path):
                order.append(gateway.os.stat(path).st_ino in self.reserved)
                actual(path)

            with patch.object(gateway.os, "rmdir", side_effect=rmdir):
                self.assertTrue(self.purge(root))
            self.assertEqual(list(root.iterdir()), [])
            self.assertEqual(order.index(True), len(order) - 1)
            self.assertEqual(len(order), 7)

    def test_a_large_folder_is_removed_in_short_rounds_and_new_sessions_keep_theirs(self):
        with tempfile.TemporaryDirectory() as name, patch.object(gateway, "TRANSFER_PRUNE_SECONDS", 0):
            root = pathlib.Path(name)
            for number in range(5):
                (root / "session" / str(number)).mkdir(parents=True)
                (root / "session" / str(number) / "file.txt").write_text("x")
            self.assertFalse(self.purge(root))
            (root / "new").mkdir()
            rounds = 0
            while not self.purge(root, 0):
                rounds += 1
                self.assertLess(rounds, 50)
            self.assertGreater(rounds, 4)
            self.assertEqual([item.name for item in root.iterdir()], ["new"])

    def test_a_full_disk_does_not_stop_the_removal(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            (root / "session" / "inner").mkdir(parents=True)
            (root / "session" / "large.bin").write_text("x")
            actual = gateway.os.rename

            def rename(source, target):
                if (root / "session" / "large.bin").exists():
                    raise OSError(gateway.errno.ENOSPC, "No space left on device")
                actual(source, target)

            with patch.object(gateway.os, "rename", side_effect=rename):
                self.assertTrue(self.purge(root))
            self.assertEqual(list(root.iterdir()), [])

    def test_a_folder_with_another_owner_mode_or_type_is_left_alone(self):
        with tempfile.TemporaryDirectory() as name:
            root = pathlib.Path(name)
            self.fill(root)
            for change in ({"uid": 0}, {"mode": stat.S_IFDIR | 0o755}, {"mode": stat.S_IFLNK | 0o700}):
                with self.assertRaisesRegex(gateway.Rejected, "transfer-folder-unsafe"):
                    self.purge(root, **change)
            self.assertEqual(len(list(root.iterdir())), 2)


if __name__ == "__main__":
    unittest.main()
