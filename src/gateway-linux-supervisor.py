#!/usr/bin/python3
# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Foreground gateway supervisor, plus a distinct root-only first-init command.

Ordinary supervision performs no installation, shell, daemon or task creation.

The Windows owner worker must hold stdin open and send ordered heartbeats.
EOF, lease loss, invalid control, child exit or shutdown stops both owned process
groups. Native Windows ownership and EOF propagation require separate acceptance.
"""
import json
import errno
import io
import math
import struct
import hashlib
import hmac
import os
import re
import selectors
import signal
import stat
import subprocess
import sys
import time
import uuid

ROOT = "/opt/hyperwatch-gateway"
BASE = "/var/lib/hyperwatch-gateway/tomcat"
CONFIG = "/etc/hyperwatch-gateway/installation.json"
GUAC_HOME = "/etc/hyperwatch-gateway/guacamole"
# Browser RDP drive redirection and printing: guacd keeps one folder per
# session here (drive-path). Files are transient and removed at every start.
TRANSFER = "/var/lib/hyperwatch-gateway/transfer"
LEASE_SECONDS = 10.0
# First initialization runs once and cannot be repeated, so a very busy server
# gets more time for it than for a start. The Windows side waits longer still.
INITIALIZATION_SECONDS = 60.0
INITIALIZATION_INPUT_SECONDS = 30.0
MAX_FRAME = 4096
MAX_SEQUENCE = 9007199254740991


class Rejected(Exception):
    """Only fixed reason codes may leave the supervisor."""


def fail(reason):
    raise Rejected(reason)


def exact(value, names):
    if type(value) is not dict or set(value) != set(names):
        fail("invalid-fields")


def parse_frame(raw):
    if not raw or len(raw) > MAX_FRAME:
        fail("invalid-frame-size")

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                fail("duplicate-field")
            result[key] = value
        return result

    def constant(_):
        fail("invalid-json-number")

    try:
        return json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, UnicodeError, RecursionError):
        fail("invalid-json")


def validate_installation(value):
    exact(value, ("formatVersion", "packageVersion", "schemaVersion", "installationId",
                  "sourceCommit", "sourceTree", "bundleSha256", "windowsOwnerSid", "runUid", "runGid"))
    if type(value["formatVersion"]) is not int or value["formatVersion"] != 1 or value["packageVersion"] != "1.3.7":
        fail("unsupported-installation")
    if type(value["schemaVersion"]) is not int or value["schemaVersion"] != 9:
        fail("unsupported-schema")
    try:
        install_id = uuid.UUID(value["installationId"])
        if install_id.version != 4 or str(install_id) != value["installationId"]:
            fail("invalid-installation-id")
    except (ValueError, TypeError, AttributeError):
        fail("invalid-installation-id")
    for field, length in (("sourceCommit", 40), ("sourceTree", 40), ("bundleSha256", 64)):
        if type(value[field]) is not str or re.fullmatch("[0-9a-f]{%d}" % length, value[field]) is None:
            fail("invalid-source-binding")
    sid = value["windowsOwnerSid"]
    if type(sid) is not str or re.fullmatch(r"S-1-5-21-(?:[1-9][0-9]{0,9}-){3}[1-9][0-9]{0,9}", sid) is None:
        fail("invalid-owner-sid")
    if int(sid.rsplit("-", 1)[1]) < 1000:
        fail("built-in-owner-rejected")
    if any(int(part) > 4294967295 for part in sid.split("-")[4:]):
        fail("invalid-owner-sid")
    if type(value["runUid"]) is not int or value["runUid"] != 10001 or type(value["runGid"]) is not int or value["runGid"] != 10001:
        fail("invalid-linux-identity")
    return dict(value)


class Control:
    def __init__(self, installation):
        self.installation = validate_installation(installation)
        self.session = None
        self.sequence = 0
        self.deadline = None

    def accept(self, value, now):
        if self.session is None:
            names = ("operation", "session", "installationId", "sourceCommit", "sourceTree", "bundleSha256", "windowsOwnerSid")
            exact(value, names)
            if value["operation"] != "start" or type(value["session"]) is not str or re.fullmatch("[0-9a-f]{64}", value["session"]) is None:
                fail("invalid-start")
            if any(value[name] != self.installation[name] for name in names if name not in ("operation", "session")):
                fail("installation-binding-mismatch")
            self.session = value["session"]
            self.deadline = now + LEASE_SECONDS
            return "start"
        self.check_lease(now)
        exact(value, ("operation", "session", "sequence"))
        if value["session"] != self.session or type(value["sequence"]) is not int or not 1 <= value["sequence"] <= MAX_SEQUENCE or value["sequence"] != self.sequence + 1:
            fail("control-replay-or-session-mismatch")
        if value["operation"] not in ("heartbeat", "stop"):
            fail("unsupported-control")
        self.sequence = value["sequence"]
        self.deadline = now + LEASE_SECONDS
        return value["operation"]

    def check_lease(self, now):
        if self.deadline is None or now >= self.deadline:
            fail("owner-lease-expired")


def trusted_file(filename, max_bytes=None):
    """Root-owned image content; no symlink/hard-link or writable ancestry."""
    current = "/"
    parts = filename.split("/")[1:]
    for index, part in enumerate(parts):
        current = os.path.join(current, part)
        info = os.lstat(current)
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            fail("untrusted-image-path")
        if index < len(parts) - 1 and not stat.S_ISDIR(info.st_mode):
            fail("invalid-image-directory")
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (max_bytes is not None and info.st_size > max_bytes):
        fail("invalid-image-file")
    return info


def read_trusted(filename, maximum):
    before = trusted_file(filename, maximum)
    with open(filename, "rb") as source:
        opened = os.fstat(source.fileno())
        if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns) != (opened.st_dev, opened.st_ino, opened.st_mtime_ns, opened.st_ctime_ns):
            fail("installation-changed")
        data = source.read(maximum + 1)
        after = os.fstat(source.fileno())
        if (opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns, opened.st_ctime_ns) != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            fail("installation-changed")
    return data


def load_installation():
    installation = validate_installation(parse_frame(read_trusted(CONFIG, MAX_FRAME)))
    initialization_history(read_trusted("/etc/hyperwatch-gateway/.initialize-state", 16384), installation)
    return installation




Denied = Rejected


def require(value, code):
    if not value:
        raise Denied(code)


class StartupWindow:
    """Absolute accepted-start budget. Any regression poisons it permanently."""
    def __init__(self, accepted, clock, seconds=10.0):
        require(type(accepted) in (int, float) and math.isfinite(accepted) and accepted >= 0,
                'tls-invalid-start-clock')
        self.clock = clock
        self.last = accepted
        self.end = accepted + seconds
        self.poisoned = False

    def check(self):
        if self.poisoned:
            raise Denied('tls-start-window-poisoned')
        now = self.clock()
        if type(now) not in (int, float) or not math.isfinite(now) or now < self.last or now >= self.end:
            self.poisoned = True
            raise Denied('tls-start-window-expired')
        self.last = now


def identity(info):
    return tuple(getattr(info, name) for name in
                 ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink',
                  'st_size', 'st_mtime_ns', 'st_ctime_ns'))


class TlsLease:
    # No inputs can name paths. Raw fd close is attempted exactly once.
    INPUTS = (('guacd-client.p12', 16384), ('client-password', 65), ('guacd-server.der', 16384))
    DIRECTORIES = (('etc', '/', 'etc', False), ('root', 'etc', 'hyperwatch-gateway', False),
                   ('tls', 'root', 'tls', True))
    LOCATIONS = {}

    def __init__(self):
        self.held = []
        self.pending = None
        self.inputs = {}
        self.closed = False
        self.uncertain = []

    @staticmethod
    def no_acl(fd):
        for name in ('system.posix_acl_access', 'system.posix_acl_default'):
            try:
                os.getxattr(fd, name)
            except OSError as error:
                # Unsupported inspection is not successful proof.
                if error.errno == errno.ENODATA:
                    continue
                raise Denied('tls-acl-unverifiable') from None
            raise Denied('tls-acl-present')

    @staticmethod
    def validate(info, directory, tls=False, maximum=None):
        if directory:
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0
                    and info.st_gid == (10001 if tls else 0)
                    and (stat.S_IMODE(info.st_mode) == 0o750 if tls else not info.st_mode & 0o7022),
                    'tls-directory-permissions')
        else:
            require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_gid == 10001
                    and stat.S_IMODE(info.st_mode) == 0o640 and info.st_nlink == 1
                    and 0 < info.st_size <= maximum, 'tls-file-permissions')

    def _retain(self, fd, parent, name, directory, tls=False, maximum=None):
        require(self.pending is None and not self.closed, 'tls-custody-state')
        self.pending = fd
        info = os.fstat(fd)
        self.validate(info, directory, tls, maximum)
        self.no_acl(fd)
        row = (fd, parent, name, identity(info), directory, tls, maximum)
        self.held.append(row)
        self.pending = None
        return row

    def acquire(self, fence):
        require(not self.held and self.pending is None and not self.closed, 'tls-custody-one-use')
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        fence()
        parents = {'/': self._retain(os.open('/', directory_flags), None, '/', True)}
        for key, parent_key, name, private in self.DIRECTORIES:
            fence()
            parent = parents[parent_key]
            parents[key] = self._retain(os.open(name, directory_flags, dir_fd=parent[0]), parent[0], name,
                                        True, private)
        for name, maximum in self.INPUTS:
            fence()
            parent = parents[self.LOCATIONS.get(name, 'tls')]
            row = self._retain(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                                       dir_fd=parent[0]), parent[0], name, False, maximum=maximum)
            self.inputs[name] = row
        self.check(fence)

    def check(self, fence):
        require(not self.closed and self.pending is None and len(self.held) == 1 + len(self.DIRECTORIES) + len(self.INPUTS)
                and len(self.inputs) == len(self.INPUTS), 'tls-custody-incomplete')
        for index, (fd, parent, name, expected, directory, tls, maximum) in enumerate(self.held):
            fence()
            current = os.fstat(fd)
            self.validate(current, directory, tls, maximum)
            self.no_acl(fd)
            fresh = os.stat(name, dir_fd=parent, follow_symlinks=False)
            current_facts, fresh_facts = identity(current), identity(fresh)
            if index == 0 and parent is None and name == '/' and directory and not tls:
                # Global / is a shared system namespace, not immutable TLS
                # content. Freeze its original device/inode/mode/owner/links;
                # require all fresh path facts to match the held descriptor.
                # Never rebase that identity. Every protected descendant keeps
                # the original full identity, including size/mtime/ctime.
                require(current_facts[:6] == expected[:6] and current_facts == fresh_facts,
                        'tls-custody-drift')
            else:
                require(current_facts == expected == fresh_facts, 'tls-custody-drift')
        fence()

    def fill(self, name, destination, fence):
        fd, _, _, expected, _, _, _ = self.inputs[name]
        require(len(destination) == expected[6], 'tls-read-size')
        offset = 0
        while offset < len(destination):
            self.check(fence)
            try:
                count = os.readv(fd, [destination[offset:]])
            except InterruptedError:
                fence()
                continue
            require(type(count) is int and 0 < count <= len(destination) - offset, 'tls-short-read')
            offset += count
            self.check(fence)
        extra = bytearray(1)
        try:
            while True:
                fence()
                try:
                    require(os.readv(fd, [extra]) == 0, 'tls-growing-read')
                    break
                except InterruptedError:
                    fence()
            self.check(fence)
        finally:
            extra[:] = b'\0'

    def close(self):
        # Linux may release/reuse an fd even when close reports an error.
        # Retire its numeric authority BEFORE calling close; never retry it.
        # Diagnostic uncertainty remains HOLD until the owning process and the
        # independently owned WSL target are proven stopped by their owners.
        if self.pending is not None:
            descriptor, self.pending = self.pending, None
            try:
                os.close(descriptor)
            except BaseException:
                self.uncertain.append(('pending', descriptor))
        while self.held:
            row = self.held.pop()
            try:
                os.close(row[0])
            except BaseException:
                self.uncertain.append(('held', row[0]))
        self.inputs.clear()
        self.closed = True
        if self.uncertain:
            raise Denied('tls-close-unconfirmed')


class Packet:
    def __init__(self):
        self.data = None
        self.built = False
        self.used = False

    def build(self, lease, fence, admission):
        require(self.data is None and not self.used, 'tls-packet-one-use')
        self.used = True
        require(type(admission) is bytearray and len(admission) == 32 and any(admission), 'tls-admission-size')
        lease.check(fence)
        size = lease.inputs['guacd-client.p12'][3][6]
        server_size = lease.inputs['guacd-server.der'][3][6]
        require(lease.inputs['client-password'][3][6] == 65, 'tls-password-size')
        self.data = bytearray(8 + 16 + size + 64 + server_size + 32)
        password_file = bytearray(65)
        view = memoryview(self.data)
        try:
            self.data[:8] = b'HWTLS\0\2\0'
            struct.pack_into('>I', self.data, 8, size)
            lease.fill('guacd-client.p12', view[12:12 + size], fence)
            offset = 12 + size
            struct.pack_into('>I', self.data, offset, 64)
            lease.fill('client-password', memoryview(password_file), fence)
            require(password_file[64] == 10 and all(48 <= c <= 57 or 97 <= c <= 102
                                                   for c in memoryview(password_file)[:64]),
                    'tls-password-format')
            view[offset + 4:offset + 68] = memoryview(password_file)[:64]
            offset += 68
            struct.pack_into('>I', self.data, offset, server_size)
            lease.fill('guacd-server.der', view[offset + 4:offset + 4 + server_size], fence)
            offset += 4 + server_size
            struct.pack_into('>I', self.data, offset, 32)
            view[offset + 4:] = admission
            lease.check(fence)
            self.built = True
        except BaseException:
            self.wipe()
            raise
        finally:
            view.release()
            for i in range(len(password_file)):
                password_file[i] = 0

    def wipe(self):
        if self.data is not None:
            for i in range(len(self.data)):
                self.data[i] = 0
        self.built = False


class Feed:
    """Child AND its unbuffered pipe are retained by caller before attach()."""
    def __init__(self):
        self.child = None
        self.pipe = None
        self.packet = None
        self.busy = False
        self.used = False
        self.complete = False

    def attach(self, child, packet):
        require(not self.used and self.child is None and packet.built, 'tls-feed-one-use')
        self.used = True
        self.child = child
        # Child remains the custodian if accessing stdin itself fails.
        self.packet = packet
        self.pipe = child.stdin
        require(self.pipe is not None, 'tls-pipe-missing')

    def run(self, lease, fence, wait):
        require(self.used and self.child is not None and self.pipe is not None
                and self.packet.built and not self.busy and not self.complete, 'tls-feed-state')
        self.busy = True
        view = None
        try:
            fence()
            fd = self.pipe.fileno()
            os.set_blocking(fd, False)
            lease.check(fence)
            view = memoryview(self.packet.data)
            offset = 0
            while offset < len(view):
                lease.check(fence)
                try:
                    count = os.write(fd, view[offset:])
                except (BlockingIOError, InterruptedError):
                    fence()
                    wait(fd)
                    fence()
                    continue
                require(type(count) is int and 0 < count <= len(view) - offset, 'tls-pipe-write')
                offset += count
                lease.check(fence)
            lease.check(fence)
            self.pipe.close()
            self.pipe = None
            lease.check(fence)
        finally:
            if view is not None:
                view.release()
            self.busy = False
            # Synchronous os.write has returned; no background writer owns data.
            # Wipe only after confirmed pipe close in close().
            self.close()
        # All close/wipe work precedes both the final original-window/source
        # fence and the success latch. A late failure retains the exact child;
        # valid bytes/EOF may already have started it, but confer no permission.
        lease.check(fence)
        self.complete = True

    def close(self):
        require(not self.busy, 'tls-feed-in-progress')
        if self.pipe is not None:
            self.pipe.close()
            self.pipe = None
        if self.packet is not None:
            self.packet.wipe()



class Startup:
    def __init__(self, accepted, clock, owner_fence, backend, material):
        require(backend is not None and isinstance(material, TlsLease), 'tls-startup-backend')
        self.backend = backend
        self.window = StartupWindow(accepted, clock)
        self.owner_fence = owner_fence
        self.lease = material
        self.admission = None
        self.packet = Packet()
        self.feed = Feed()
        self.children = [None, None]
        self.started = False
        self.prepared = False
        self.start_attempted = False
        self.used = False
        self.closing = False
        self.closed = False
        self.uncertain = False

    def fence(self):
        require(not self.closing and not self.closed and not self.uncertain, 'tls-startup-closed')
        self.window.check()
        self.owner_fence()
        self.window.check()

    def prepare(self):
        require(not self.used, 'tls-startup-one-use')
        self.used = True
        self.fence()
        self.lease.acquire(self.fence)
        try:
            # The fixed supervisor constructs the concrete RuntimeMaterial
            # itself from its actual accepted Control. No CLI/HTTP can supply
            # an object, key, pin, header value or derivation payload here.
            self.admission = self.lease.admission(self.fence)
            self.packet.build(self.lease, self.fence, self.admission)
        finally:
            self.wipe_admission()
        self.lease.check(self.fence)
        self.prepared = True

    def wait(self, fd):
        self.fence()
        with selectors.DefaultSelector() as selector:
            selector.register(fd, selectors.EVENT_WRITE)
            self.fence()
            selector.select(timeout=0.1)
            self.fence()
        self.fence()

    def wipe_admission(self):
        if self.admission is not None:
            require(type(self.admission) is bytearray, 'tls-admission-buffer')
            for index in range(len(self.admission)):
                self.admission[index] = 0
            self.admission = None

    def start(self):
        require(self.prepared and self.packet.built and self.children == [None, None]
                and not self.started and not self.start_attempted, 'tls-startup-state')
        self.start_attempted = True
        self.lease.check(self.fence)
        # Backend owns each pending child before it returns from its factory;
        # the fixed slots retain returned actual children before any next work.
        self.children[0] = self.backend.spawn(0, self.fence)
        self.lease.check(self.fence)
        self.children[1] = self.backend.spawn(1, self.fence)
        self.feed.attach(self.children[1], self.packet)
        self.feed.run(self.lease, self.fence, self.wait)
        self.lease.check(self.fence)
        self.backend.assert_live(self.children)
        self.lease.check(self.fence)
        require(self.feed.complete, 'tls-feed-incomplete')
        self.started = True

    def close(self):
        # Cleanup never needs fresh proof/forward permission. No numeric PID/fd
        # retry is inferred from an exception. The backend must retain a failed
        # real child handle and supply final process/WSL proof independently.
        if self.closed:
            if self.uncertain:
                raise Denied('tls-startup-cleanup-unconfirmed')
            return
        self.closing = True
        errors = []
        try:
            self.wipe_admission()
        except BaseException:
            errors.append('admission')
        try:
            self.feed.close()
        except BaseException:
            errors.append('feed')
        try:
            self.backend.stop_owned(self.children)
        except BaseException:
            errors.append('children')
        try:
            self.lease.close()
        except BaseException:
            errors.append('lease')
        if self.feed.pipe is None:
            try:
                self.packet.wipe()
            except BaseException:
                errors.append('wipe')
        self.uncertain = self.uncertain or bool(errors)
        self.closed = not errors
        if self.uncertain:
            raise Denied('tls-startup-cleanup-unconfirmed')

# Inlined into the fixed supervisor, using its actual validate_installation.
# Pure domain-separated codec only; never a native/current-worker permission.
def web_admission(installation, generation, session, web_sha256, key):
    installation = validate_installation(installation)
    initialization_uuid(generation)
    if not isinstance(key, (bytearray, bytes)) or len(key) != 16 or not any(key):
        fail('web-admission-key')
    for digest in (session, web_sha256):
        if type(digest) is not str or re.fullmatch('[0-9a-f]{64}', digest) is None:
            fail('web-admission-context')
    fields = ['HyperWatch/1.3.7/schema9/Core-to-Tomcat-admission/v1']
    fields += [installation[name] for name in ('installationId', 'sourceCommit', 'sourceTree', 'bundleSha256', 'windowsOwnerSid')]
    fields += [generation, session, web_sha256]
    return bytearray(hmac.digest(key, ('\0'.join(fields) + '\0').encode('ascii'), 'sha256'))

# Inlined into the fixed supervisor after its existing parsing/history helpers
# and private stdin components. No runtime module import or caller-chosen paths.
class RuntimeMaterial(TlsLease):
    DIRECTORIES = TlsLease.DIRECTORIES + (('guac', 'root', 'guacamole', True),)
    INPUTS = TlsLease.INPUTS + (
        ('guacd-server.key', 16384), ('guacd-client.der', 16384),
        ('web-server.p12', 16384), ('web-password', 65), ('web-server.der', 16384),
        ('installation.json', 4096), ('.initialize-state', 16384), ('guacamole.properties', 4096))
    LOCATIONS = {'installation.json': 'root', '.initialize-state': 'root', 'guacamole.properties': 'guac'}

    def __init__(self, expected_installation, session):
        super().__init__()
        # Metadata comparison only, never a native/current-worker grant.
        self.expected = validate_installation(expected_installation)
        require(type(session) is str and re.fullmatch('[0-9a-f]{64}', session) is not None,
                'tls-material-session')
        self.session = session
        self.material_attempted = False
        self.web_pin = None
        self.derived = None
        self.buffers = []

    def read_owned(self, name, fence):
        size = self.inputs[name][3][6]
        buffer = bytearray(size)
        self.buffers.append(buffer)
        self.fill(name, memoryview(buffer), fence)
        return buffer

    def wipe_material(self):
        for buffer in self.buffers:
            for index in range(len(buffer)):
                buffer[index] = 0
        if self.derived is not None:
            for index in range(len(self.derived)):
                self.derived[index] = 0

    def admission(self, fence):
        require(not self.material_attempted, 'tls-material-one-use')
        self.material_attempted = True
        key = bytearray(16)
        try:
            self.check(fence)
            # These public bytes may be parsed/copied; properties/key/admission
            # remain mutable private buffers and are never serialized or logged.
            installation = validate_installation(parse_frame(self.read_owned('installation.json', fence)))
            require(installation == self.expected, 'tls-material-installation-drift')
            history = initialization_history(self.read_owned('.initialize-state', fence), installation)
            web = self.read_owned('web-server.der', fence)
            self.web_pin = hashlib.sha256(web).hexdigest()
            properties = self.read_owned('guacamole.properties', fence)
            prefix = INITIAL_PROPERTIES + b'json-secret-key: '
            require(len(properties) == len(prefix) + 33 and properties[:len(prefix)] == prefix
                    and properties[-1] == 10, 'tls-material-properties')
            def digit(value):
                if 48 <= value <= 57:
                    return value - 48
                if 97 <= value <= 102:
                    return value - 87
                raise Denied('tls-material-key-format')
            for index in range(16):
                key[index] = digit(properties[len(prefix) + index * 2]) * 16 + digit(properties[len(prefix) + index * 2 + 1])
            self.derived = web_admission(installation, history['keyGeneration'], self.session, self.web_pin, key)
            self.check(fence)
            return self.derived
        except BaseException:
            self.wipe_material()
            raise
        finally:
            for index in range(len(key)):
                key[index] = 0
            # Keep derived only until the startup copies it into its owned frame.
            for buffer in self.buffers:
                for index in range(len(buffer)):
                    buffer[index] = 0

    def close(self):
        self.wipe_material()
        super().close()

# Fixed supervisor globals: os, io, signal, subprocess, time, commands,
# environment, trusted_file, fail. Never accepts a command, PID or descriptor.
class TlsPosixChildren:
    def __init__(self):
        self.owned = [None, None]
        self.reaped = [False, False]
        self.spawn_uncertain = [False, False]
        self.next_child = 0

    def spawn(self, index, fence):
        if type(index) is not int or index != self.next_child or index not in (0, 1):
            fail('tls-child-order')
        self.next_child += 1
        command = commands()[index]
        trusted_file(command[0])
        fence()
        # Assignment to a preallocated owner slot immediately retains the real
        # Popen before pipe inspection, any subsequent fence or caller return.
        # If the factory throws without returning its object, do not infer that
        # no Linux child exists. Keep HOLD for independent native WSL cleanup.
        self.spawn_uncertain[index] = True
        self.owned[index] = subprocess.Popen(command, env=environment(), cwd='/',
            stdin=subprocess.PIPE if index == 1 else subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, bufsize=0,
            close_fds=True, pass_fds=(), start_new_session=True)
        self.spawn_uncertain[index] = False
        child = self.owned[index]
        if index == 1:
            if not isinstance(child.stdin, io.FileIO) or child.stdin.closed or os.get_inheritable(child.stdin.fileno()):
                fail('tls-child-pipe-custody')
        fence()
        return child

    @staticmethod
    def waitable(child):
        # A retained, never-polled/reaped direct child reserves its PID. No
        # observed/adopted PID or /proc enumeration is group-signal authority.
        return os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)

    def assert_live(self, children):
        if len(children) != 2 or any(self.spawn_uncertain):
            fail('tls-child-custody')
        for index, child in enumerate(children):
            if child is None or child is not self.owned[index] or self.reaped[index] or child.returncode is not None:
                fail('tls-child-custody')
            if self.waitable(child) is not None:
                fail('gateway-child-exited')

    def stop_owned(self, slots):
        # This proves cleanup of these known client groups/leaders only. guacd
        # may fork RDP children into other groups: no ACK here proves Linux/WSL
        # stop. Independent native target termination/proof remains mandatory.
        errors = ['unreturned-child'] if any(self.spawn_uncertain) else []
        for number in (signal.SIGTERM, signal.SIGKILL):
            for index, child in enumerate(self.owned):
                if child is None or self.reaped[index]:
                    continue
                if child.returncode is not None:
                    self.reaped[index] = True
                    continue
                try:
                    self.waitable(child)
                    try:
                        os.killpg(child.pid, number)
                    except ProcessLookupError:
                        pass
                except BaseException:
                    errors.append('signal')
            if number == signal.SIGTERM and any(child is not None for child in self.owned):
                try:
                    time.sleep(2)
                except BaseException:
                    errors.append('grace')
        # Every known group received its KILL attempt before any leader wait.
        for index, child in enumerate(self.owned):
            if child is None:
                continue
            if not self.reaped[index]:
                try:
                    child.wait(timeout=3)
                    self.reaped[index] = True
                except BaseException:
                    # Real Popen owns its wait state. An after-effect exception
                    # never permits a later signal against a reaped/reused PID.
                    if child.returncode is not None:
                        self.reaped[index] = True
                    errors.append('reap')
            try:
                if child.stdin is not None:
                    child.stdin.close()
            except BaseException:
                errors.append('pipe')
                continue
            if self.reaped[index]:
                self.owned[index] = None
                if slots[index] is child:
                    slots[index] = None
        if errors:
            fail('tls-child-cleanup-unconfirmed')


TRANSFER_ENDED_AGE = 60
TRANSFER_PRUNE_INTERVAL = 15
TRANSFER_PRUNE_SECONDS = 0.5
TRANSFER_DISCARDED = ".discarded-"  # never the name of a session's folder
TRANSFER_RESERVED = "user.hyperwatch.reserved"  # set by guacd, see fs.h in transfer-limits.patch


def discard_transfer(entry):
    # A guest can move folders into each other until they are nested deeper
    # than a path or the call stack allows. Each one is moved up here first.
    # Returns whether that happened.
    if not entry.is_dir(follow_symlinks=False):
        os.unlink(entry.path)
        return False
    try:
        os.rename(entry.path, os.path.join(TRANSFER, TRANSFER_DISCARDED + uuid.uuid4().hex))
    except OSError as error:
        # A full disk has room again once other files are removed.
        if error.errno != errno.ENOSPC:
            raise
    return True


def lock_transfer(path):
    # Returns a descriptor that holds the lock on the folder until it is closed,
    # or None if guacd holds it.
    import fcntl
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    locked = False
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = True
    except BlockingIOError:
        pass
    finally:
        if not locked:
            os.close(descriptor)
    return descriptor if locked else None


def discard_ended_transfer(entry):
    # guacd holds a lock on the folder of each session and print job for as
    # long as it runs. The kernel releases it, however that process ends.
    # guacd also holds one on the common folder while it adds up all
    # reservations. A folder that gets another name meanwhile could be missing
    # from that sum, so this returns False if it has to be tried again.
    folder = lock_transfer(entry.path)
    if folder is None:
        return True
    try:
        common = lock_transfer(TRANSFER)
        if common is None:
            return False
        try:
            discard_transfer(entry)
        finally:
            os.close(common)
    finally:
        os.close(folder)
    return True


def has_reservation(path):
    try:
        os.getxattr(path, TRANSFER_RESERVED, follow_symlinks=False)
        return True
    except OSError:
        return False


def purge_transfer(ended_before=None):
    # Never follow links: the folder must be the image's own 0700 directory
    # owned by the runtime identity. At start every entry is removed; while
    # running, only folders that were last changed before the given time and
    # whose session has ended. The owner waits for a heartbeat meanwhile, so
    # this ends after a short time and returns False while the next call still
    # has something to remove.
    try:
        info = os.lstat(TRANSFER)
    except FileNotFoundError:
        fail("transfer-folder-missing")
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 10001 or stat.S_IMODE(info.st_mode) != 0o700:
        fail("transfer-folder-unsafe")
    complete = True
    with os.scandir(TRANSFER) as entries:
        for entry in entries:
            if entry.name.startswith(TRANSFER_DISCARDED):
                continue
            try:
                if ended_before is None:
                    discard_transfer(entry)
                elif entry.is_dir(follow_symlinks=False) and entry.stat(follow_symlinks=False).st_mtime <= ended_before:
                    complete = discard_ended_transfer(entry) and complete
            except FileNotFoundError:
                pass  # guacd removes the folder of a print job itself
    end = time.monotonic() + TRANSFER_PRUNE_SECONDS
    found = True
    while found:
        found = False
        nested = False
        reserved = []
        with os.scandir(TRANSFER) as folders:
            for folder in folders:
                if ended_before is not None and not folder.name.startswith(TRANSFER_DISCARDED):
                    continue
                found = True
                with os.scandir(folder.path) as entries:
                    for entry in entries:
                        if discard_transfer(entry):
                            nested = True
                        if time.monotonic() >= end:
                            return False
                # The reservation of a session also covers the folders which
                # were moved up from it. So it goes last.
                if has_reservation(folder.path):
                    reserved.append(folder.path)
                    continue
                nested = True
                remove_empty(folder.path)
                if time.monotonic() >= end:
                    return False
        if not nested:
            for path in reserved:
                remove_empty(path)
    return complete


def remove_empty(path):
    try:
        os.rmdir(path)
    except OSError as error:
        if error.errno != errno.ENOTEMPTY:
            raise


def commands():
    java = ROOT + "/java/bin/java"
    guacd = ROOT + "/guacamole/sbin/guacd"
    tomcat = ROOT + "/tomcat"
    return (
        (guacd, "-f", "-b", "127.0.0.1", "-l", "4822", "-L", "warning",
         "-C", "/etc/hyperwatch-gateway/tls/guacd-server.der", "-K", "/etc/hyperwatch-gateway/tls/guacd-server.key"),
        (java, "-Xms64m", "-Xmx256m", "-Djava.net.preferIPv4Stack=true",
         "-Djava.util.logging.config.file=" + BASE + "/conf/logging.properties",
         "-Djava.util.logging.manager=org.apache.juli.ClassLoaderLogManager", "-Dguacamole.home=" + GUAC_HOME,
         "-Dcatalina.home=" + tomcat, "-Dcatalina.base=" + BASE, "-Djava.io.tmpdir=" + BASE + "/temp",
         "-classpath", ROOT + "/hyperwatch-bootstrap.jar:" + tomcat + "/bin/bootstrap.jar:" + tomcat + "/bin/tomcat-juli.jar",
         "hyperwatch.gateway.TlsBootstrap"),
    )


def environment():
    # Never inherit JAVA_TOOL_OPTIONS, LD_PRELOAD, proxies, Windows/runner
    # credentials, WSLENV, user shell hooks or arbitrary Java/Tomcat options.
    return {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "HOME": "/var/lib/hyperwatch-gateway",
            "JAVA_HOME": ROOT + "/java", "CATALINA_HOME": ROOT + "/tomcat", "CATALINA_BASE": BASE,
            "GUACAMOLE_HOME": GUAC_HOME}


def emit(state, control=None, status_sequence=None, web_pin=None):
    value = {"kind": "managed-gateway-supervisor", "state": state,
             "gatewayVerified": False, "guestSessionVerified": False}
    if control is not None and control.session is not None:
        value.update({name: control.installation[name] for name in
                      ("installationId", "sourceCommit", "sourceTree", "bundleSha256", "windowsOwnerSid", "packageVersion", "schemaVersion")})
        value.update(session=control.session, controlSequence=control.sequence, statusSequence=status_sequence)
    if web_pin is not None:
        if type(web_pin) is not str or re.fullmatch('[0-9a-f]{64}', web_pin) is None:
            fail('tls-public-pin-invalid')
        value['webCertificateSha256'] = web_pin
    if state in ('running-unverified', 'lease-ack', 'stopped') and web_pin is None:
        fail('tls-public-pin-unavailable')
    print(json.dumps(value, separators=(",", ":"), sort_keys=True), flush=True)


class Reporter:
    def __init__(self):
        self.control = None
        self.sequence = 0
        self.web_pin = None

    def write(self, state):
        if self.control is not None and self.control.session is not None:
            if self.sequence >= MAX_SEQUENCE:
                fail("status-sequence-exhausted")
            self.sequence += 1
        emit(state, self.control, self.sequence, self.web_pin)


def run(reporter=None):
    first_window = StartupWindow(time.monotonic(), time.monotonic)
    if sys.platform != "linux" or not hasattr(os, "WNOWAIT") or os.geteuid() != 10001 or os.getegid() != 10001 or any(group != 10001 for group in os.getgroups()):
        fail("unsupported-supervisor-identity-or-platform")
    first_window.check()
    installation = load_installation()
    first_window.check()
    control = Control(installation)
    purged = purge_transfer()
    first_window.check()
    reporter = Reporter() if reporter is None else reporter
    reporter.control = control
    startup = None
    interrupted = False
    started = False
    graceful_stop = False

    def shutdown(_number, _frame):
        nonlocal interrupted
        interrupted = True

    for number in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(number, shutdown)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    buffer = b""
    with selectors.DefaultSelector() as selector:
        selector.register(sys.stdin.fileno(), selectors.EVENT_READ)
        def owner_fence():
            if interrupted:
                fail("owner-stop-requested")
            control.check_lease(time.monotonic())
        def running_fence():
            owner_fence()
            startup.backend.assert_live(startup.children)
            startup.lease.check(owner_fence)
        next_prune = time.monotonic() + (TRANSFER_PRUNE_INTERVAL if purged else 1)
        try:
            while not interrupted:
                if started:
                    running_fence()
                    if time.monotonic() >= next_prune:
                        purged = purge_transfer(time.time() - TRANSFER_ENDED_AGE)
                        next_prune = time.monotonic() + (TRANSFER_PRUNE_INTERVAL if purged else 1)
                else:
                    first_window.check()
                for _key, _events in selector.select(timeout=0.1):
                    chunk = os.read(sys.stdin.fileno(), MAX_FRAME)
                    if not chunk:
                        fail("owner-pipe-closed")
                    buffer += chunk
                    while b"\n" in buffer:
                        raw, buffer = buffer.split(b"\n", 1)
                        if not started:
                            first_window.check()
                        accepted_at = time.monotonic()
                        action = control.accept(parse_frame(raw), accepted_at)
                        if action == "stop":
                            running_fence()
                            graceful_stop = True
                            return 0
                        if action == "start":
                            # Only this fixed source path constructs actual
                            # material/backend. Control has no such arguments.
                            backend = TlsPosixChildren()
                            material = RuntimeMaterial(control.installation, control.session)
                            startup = Startup(accepted_at, time.monotonic, owner_fence, backend, material)
                            startup.prepare()
                            startup.start()
                            reporter.web_pin = material.web_pin
                            startup.fence()
                            started = True
                            reporter.write("running-unverified")
                        elif action == "heartbeat":
                            running_fence()
                            reporter.write("lease-ack")
                    if len(buffer) > MAX_FRAME:
                        fail("invalid-frame-size")
            return 0
        finally:
            if startup is not None:
                startup.close()
            if graceful_stop:
                # Cleanup may block. Preserve the stop frame's existing live
                # Control lease; never renew it or reuse the old start window.
                owner_fence()
                reporter.write("stopped")


# A distinct root-only, finite first-initialization entry; ordinary supervision
# never installs/configures anything and still runs as UID/GID10001.
INITIAL_PROPERTIES = b"guacd-hostname: 127.0.0.1\nguacd-port: 4822\nguacd-ssl: true\n"


def initialization_uuid(value):
    try:
        parsed = uuid.UUID(value)
        if parsed.version != 4 or str(parsed) != value:
            fail("invalid-initialization-id")
    except (ValueError, TypeError, AttributeError):
        fail("invalid-initialization-id")
    return value



def initialization_history(raw, installation):
    if not raw or len(raw) > 16384 or not raw.endswith(b"\n"):
        fail("incomplete-initialization-history")
    lines = raw.splitlines(keepends=True)
    if len(lines) != 4:
        fail("incomplete-initialization-history")
    first = None
    for line, phase in zip(lines, ("intent", "properties", "installation", "complete")):
        frame = parse_frame(line[:-1])
        exact(frame, ("installation", "operationId", "keyGeneration", "nonce", "phase"))
        if frame["phase"] != phase or validate_installation(frame["installation"]) != installation:
            fail("inconsistent-initialization-history")
        initialization_uuid(frame["operationId"])
        initialization_uuid(frame["keyGeneration"])
        if type(frame["nonce"]) is not str or re.fullmatch("[0-9a-f]{64}", frame["nonce"]) is None:
            fail("inconsistent-initialization-history")
        public = {name: frame[name] for name in frame if name != "phase"}
        if first is None:
            first = public
        elif public != first:
            fail("inconsistent-initialization-history")
        if (json.dumps(frame, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii") != line:
            fail("noncanonical-initialization-history")
    return first


def initialize(value, backend):
    key = bytearray()
    try:
        exact(value, ("operation", "installation", "operationId", "keyGeneration", "nonce", "secretKey"))
        if value["operation"] != "initialize":
            fail("invalid-initialization-operation")
        installation = validate_installation(value["installation"])
        operation = initialization_uuid(value["operationId"])
        generation = initialization_uuid(value["keyGeneration"])
        nonce = value["nonce"]
        if type(nonce) is not str or re.fullmatch("[0-9a-f]{64}", nonce) is None:
            fail("invalid-initialization-nonce")
        secret = value["secretKey"]
        if type(secret) is not str or re.fullmatch("[0-9a-f]{32}", secret) is None or secret == "0" * 32:
            fail("invalid-initialization-key")
        key = bytearray.fromhex(secret)
        public = dict(installation=installation, operationId=operation, keyGeneration=generation, nonce=nonce)
        backend.begin(public)
        properties = INITIAL_PROPERTIES + b"json-secret-key: " + secret.encode("ascii") + b"\n"
        backend.publish_properties(properties)
        config = (json.dumps(installation, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        backend.publish_installation(config)
        backend.complete(config, properties)
        purpose = ["HyperWatch-1.3.7-initialize", nonce, operation, generation]
        purpose += [installation[name] for name in ("installationId", "sourceCommit", "sourceTree", "bundleSha256", "windowsOwnerSid")]
        proof = hmac.new(key, "\0".join(purpose).encode("ascii"), hashlib.sha256).hexdigest()
        return dict(formatVersion=1, packageVersion="1.3.7", schemaVersion=9,
                    state="initialized-unverified", installation=installation, operationId=operation,
                    keyGeneration=generation, nonce=nonce, keyProof=proof,
                    gatewayVerified=False, guestSessionVerified=False)
    finally:
        for index in range(len(key)):
            key[index] = 0
        backend.close()


# Inlined fixed supervisor component. Only InitializationNative supplies its
# actual held intent descriptor and the original initialize_main window/fence.
# No command, path, PID, key, env or replacement timeout is accepted.
class InitializationTlsHelper:
    FILES = ('client-password', 'guacd-client.der', 'guacd-client.p12',
             'guacd-server.der', 'guacd-server.key', 'web-password',
             'web-server.der', 'web-server.p12')

    def __init__(self):
        self.child = None
        self.spawn_uncertain = False
        self.attempted = False
        self.closed = False
        self.uncertain = False
        self.output = bytearray()
        self.receipt = None

    def run(self, actual_journal, expected_journal, fence):
        require(not self.attempted and not self.closed, 'tls-initialize-helper-one-use')
        self.attempted = True
        command = ROOT + '/gateway-initialize-tls'
        trusted_file(command)
        fence()
        # Root-only fixed environment: inherited loader/crypto settings and
        # private key material never become a command line or environment value.
        env = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C', 'LC_ALL': 'C',
               'HOME': '/nonexistent'}
        self.spawn_uncertain = True
        self.child = subprocess.Popen((command,), stdin=actual_journal,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
            env=env, cwd='/', close_fds=True, pass_fds=(), start_new_session=True)
        self.spawn_uncertain = False
        child = self.child
        require(isinstance(child.stdout, io.FileIO) and not child.stdout.closed
                and not os.get_inheritable(child.stdout.fileno()), 'tls-initialize-pipe-custody')
        fence()
        os.set_blocking(child.stdout.fileno(), False)
        fence()
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout.fileno(), selectors.EVENT_READ)
            fence()
            eof = False
            # Time is bounded by the original caller's window, including every
            # blocking predecessor and receipt parse. No fresh helper budget.
            while not eof:
                fence()
                available = selector.select(timeout=0.05)
                fence()
                if not available:
                    continue
                try:
                    chunk = os.read(child.stdout.fileno(), 2049 - len(self.output))
                except (BlockingIOError, InterruptedError):
                    continue
                fence()
                if not chunk:
                    eof = True
                else:
                    self.output.extend(chunk)
                    require(len(self.output) <= 2048, 'tls-initialize-receipt-bounds')
            while True:
                fence()
                try:
                    result = child.wait(timeout=0.05)
                except subprocess.TimeoutExpired:
                    continue
                fence()
                require(result == 0, 'tls-initialize-helper-failed')
                break
        # Retain the real stream until actual close returns, even if close had
        # an effect and throws. Never retry an integer descriptor.
        child.stdout.close()
        fence()
        raw = self.output
        require(raw and raw[-1] == 10 and 10 not in raw[:-1], 'tls-initialize-receipt-shape')
        value = parse_frame(raw[:-1])
        exact(value, ('files', 'formatVersion', 'journalSha256', 'packageVersion', 'schemaVersion', 'state'))
        require(type(value['formatVersion']) is int and value['formatVersion'] == 1
                and value['packageVersion'] == '1.3.7'
                and type(value['schemaVersion']) is int and value['schemaVersion'] == 9
                and value['state'] == 'tls-initialized-unverified', 'tls-initialize-receipt-shape')
        exact(value['files'], self.FILES)
        for digest in list(value['files'].values()) + [value['journalSha256']]:
            require(type(digest) is str and re.fullmatch('[0-9a-f]{64}', digest) is not None,
                    'tls-initialize-receipt-digest')
        require(value['journalSha256'] == hashlib.sha256(expected_journal).hexdigest(),
                'tls-initialize-receipt-journal')
        canonical = (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
        require(raw == canonical, 'tls-initialize-receipt-canonical')
        fence()
        # Hash metadata only. Actual held file custody/readback is a separate
        # mandatory caller operation before appending any subsequent journal.
        self.wipe()
        fence()
        self.receipt = value
        return value

    def wipe(self):
        for index in range(len(self.output)):
            self.output[index] = 0

    def close(self):
        if self.closed:
            require(not self.uncertain, 'tls-initialize-helper-cleanup-unconfirmed')
            return
        self.closed = True
        # Any exceptional unwind, including an interrupted buffer wipe, leaves
        # this finite initializer terminal/HOLD. Only confirmed cleanup clears.
        self.uncertain = True
        errors = ['unreturned-child'] if self.spawn_uncertain else []
        child = self.child
        if child is not None:
            # The unpolled retained direct child reserves its PID until wait.
            # After an ambiguous wait, Popen.returncode prevents reused-PID IO.
            if child.returncode is None:
                for number in (signal.SIGTERM, signal.SIGKILL):
                    try:
                        os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
                        try:
                            os.killpg(child.pid, number)
                        except ProcessLookupError:
                            pass
                    except BaseException:
                        errors.append('signal')
                try:
                    child.wait(timeout=1)
                except BaseException:
                    errors.append('reap')
            try:
                if child.stdout is not None:
                    child.stdout.close()
            except BaseException:
                errors.append('pipe')
        self.wipe()
        self.uncertain = bool(errors)
        require(not self.uncertain, 'tls-initialize-helper-cleanup-unconfirmed')


# Fixed private caller proof: all eight actual held files must match the
# finite helper's private receipt before subsequent initialization publication.
class InitializationTlsProof(TlsLease):
    INPUTS = (('client-password', 65), ('guacd-client.der', 16384),
              ('guacd-client.p12', 16384), ('guacd-server.der', 16384),
              ('guacd-server.key', 16384), ('web-password', 65),
              ('web-server.der', 16384), ('web-server.p12', 16384))

    def __init__(self):
        super().__init__()
        self.attempted = False
        self.verified = False
        self.poisoned = False
        self.buffer = None

    def check(self, fence):
        require(not self.closed and not self.poisoned and self.pending is None
                and len(self.held) == 1 + len(self.DIRECTORIES) + len(self.INPUTS)
                and len(self.inputs) == len(self.INPUTS), 'tls-initialize-custody-incomplete')
        for fd, parent, name, expected, directory, tls, maximum in self.held:
            fence()
            actual = os.fstat(fd)
            self.validate(actual, directory, tls, maximum)
            self.no_acl(fd)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            current, fresh = identity(actual), identity(named)
            # Initialization subsequently publishes installation.json and its
            # journal under this same root. Only that root namespace's size/
            # times may change. Its exact inode/owner/mode/link count remain
            # held; fresh and held facts must agree. Every TLS file/directory
            # retains the original full identity, including size/ctime/mtime.
            if directory and name == 'hyperwatch-gateway':
                require(current[:6] == expected[:6] and current == fresh,
                        'tls-initialize-root-drift')
            else:
                require(current == expected == fresh, 'tls-initialize-file-drift')
        fence()

    def verify(self, receipt, fence):
        require(not self.attempted and not self.closed, 'tls-initialize-proof-one-use')
        self.attempted = True
        try:
            exact(receipt['files'], tuple(name for name, _ in self.INPUTS))
            self.acquire(fence)
            for name, maximum in self.INPUTS:
                self.buffer = bytearray(self.inputs[name][3][6])
                self.fill(name, memoryview(self.buffer), fence)
                if name.endswith('-password'):
                    require(len(self.buffer) == 65 and self.buffer[-1] == 10
                            and all(48 <= c <= 57 or 97 <= c <= 102 for c in memoryview(self.buffer)[:-1]),
                            'tls-initialize-password-format')
                require(hashlib.sha256(self.buffer).hexdigest() == receipt['files'][name],
                        'tls-initialize-file-digest')
                self.wipe()
            self.wipe()
            self.check(fence)
            self.verified = True
        except BaseException:
            self.poisoned = True
            self.verified = False
            raise
        finally:
            if not self.verified:
                self.wipe()

    def require_verified(self, fence):
        require(self.verified and not self.poisoned and not self.closed, 'tls-initialize-files-unverified')
        self.check(fence)

    def wipe(self):
        if self.buffer is not None:
            for index in range(len(self.buffer)):
                self.buffer[index] = 0

    def close(self):
        self.verified = False
        self.poisoned = True
        errors = []
        try:
            self.wipe()
        except BaseException:
            errors.append('wipe')
        try:
            super().close()
        except BaseException:
            errors.append('descriptors')
        if errors:
            self.uncertain.append(('proof-cleanup', None))
            raise Denied('tls-initialize-proof-cleanup-unconfirmed')


# Fixed root-only finite first-init backend. No installation service, listener,
# caller-selected command, adopted process or alternate timeout is introduced.
class InitializationNative:
    def __init__(self, window):
        require(sys.platform == 'linux' and os.geteuid() == 0 and os.getegid() == 0,
                'initialization-requires-root')
        self.window = window
        self.held = []
        self.directories = []
        self.buffers = []
        self.root = self.guac = self.marker = None
        self.public = None
        self.expected = b''
        self.step = 0
        self.original_properties = None
        self.helper = InitializationTlsHelper()
        self.tls = InitializationTlsProof()
        self.closed = False
        self.uncertain = False

    def fence(self):
        require(not self.closed and not self.uncertain, 'initialization-terminal')
        self.window.check()
        for fd, parent, name, private, before in self.directories:
            self.window.check()
            actual = os.fstat(fd)
            TlsLease.validate(actual, True, private)
            TlsLease.no_acl(fd)
            named = os.stat(name, dir_fd=parent, follow_symlinks=False)
            # The owned helper and publication modify protected namespaces.
            # Their inode/mode/owner remain fixed, and current fresh/held facts
            # must agree. TLS leaf facts are separately retained in self.tls.
            require(identity(actual)[:5] == before[:5] and identity(actual) == identity(named),
                    'initialization-directory-drift')
        self.window.check()

    def keep(self, descriptor):
        self.held.append(descriptor)  # retain before a potentially late fence
        self.window.check()
        return descriptor

    def directory(self, parts, private_last=False):
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
        parent = None
        for index, name in enumerate(parts):
            self.fence()
            fd = self.keep(os.open(name, flags, dir_fd=parent))
            private = private_last and index == len(parts)-1
            actual = os.fstat(fd)
            TlsLease.validate(actual, True, private)
            TlsLease.no_acl(fd)
            self.directories.append((fd,parent,name,private,identity(actual)))
            self.fence()
            parent = fd
        return parent

    def read(self, directory, name, maximum):
        self.fence()
        descriptor = self.keep(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                                       dir_fd=directory))
        actual = os.fstat(descriptor)
        TlsLease.validate(actual, False, maximum=maximum)
        TlsLease.no_acl(descriptor)
        before = identity(actual)
        buffer = bytearray(actual.st_size)
        self.buffers.append(buffer)
        offset = 0
        while offset < len(buffer):
            self.fence()
            try:
                count = os.readv(descriptor, [memoryview(buffer)[offset:]])
            except InterruptedError:
                continue
            self.fence()
            require(type(count) is int and 0 < count <= len(buffer)-offset, 'initialization-short-read')
            offset += count
        extra = bytearray(1)
        self.buffers.append(extra)
        self.fence()
        require(os.readv(descriptor,[extra]) == 0, 'initialization-growing-read')
        self.fence()
        named = os.stat(name, dir_fd=directory, follow_symlinks=False)
        require(identity(os.fstat(descriptor)) == before == identity(named), 'initialization-file-changed')
        self.fence()
        return buffer, before

    def absent(self, directory, name):
        self.fence()
        try:
            os.stat(name, dir_fd=directory, follow_symlinks=False)
        except FileNotFoundError:
            self.fence()
            return
        fail('initialization-already-present')

    def sync(self, descriptor):
        self.fence()
        os.fsync(descriptor)
        self.fence()

    def append(self, phase):
        phases = ('intent','properties','installation','complete')
        require(self.step < 4 and phases[self.step] == phase, 'initialization-journal-order')
        encoded = (json.dumps(dict(self.public,phase=phase),sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
        require(len(self.expected)+len(encoded) <= 16384, 'initialization-journal-bounds')
        self.expected += encoded
        offset = 0
        while offset < len(encoded):
            self.fence()
            count = os.pwrite(self.marker,memoryview(encoded)[offset:],len(self.expected)-len(encoded)+offset)
            self.fence()
            require(type(count) is int and 0 < count <= len(encoded)-offset, 'initialization-write-failed')
            offset += count
        self.sync(self.marker)
        actual, _ = self.read(self.root,'.initialize-state',16384)
        require(actual == self.expected, 'initialization-journal-readback')
        self.fence()
        self.step += 1

    def create(self, directory, name, data):
        require(type(name) is str and '/' not in name and name not in ('','.','..')
                and data and len(data) <= MAX_FRAME, 'initialization-file-bounds')
        self.fence()
        descriptor = self.keep(os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                                       0o600, dir_fd=directory))
        self.fence()
        os.fchown(descriptor,0,10001)
        self.fence()
        os.fchmod(descriptor,0o640)
        self.fence()
        offset = 0
        while offset < len(data):
            self.fence()
            count = os.write(descriptor,memoryview(data)[offset:])
            self.fence()
            require(type(count) is int and 0 < count <= len(data)-offset, 'initialization-write-failed')
            offset += count
        self.sync(descriptor)
        require(self.read(directory,name,MAX_FRAME)[0] == data, 'initialization-file-readback')
        self.sync(directory)

    def begin(self, public):
        require(self.public is None, 'initialization-already-used')
        self.public = public
        self.root = self.directory(('/', 'etc', 'hyperwatch-gateway'))
        self.guac = self.directory(('/', 'etc', 'hyperwatch-gateway', 'guacamole'),True)
        self.absent(self.root,'installation.json')
        self.absent(self.root,'.initialize-state')
        self.absent(self.root,'tls')
        baseline,self.original_properties = self.read(self.guac,'guacamole.properties',MAX_FRAME)
        require(baseline == INITIAL_PROPERTIES, 'initialization-unexpected-baseline')
        self.fence()
        self.marker = self.keep(os.open('.initialize-state',os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                                       0o600,dir_fd=self.root))
        self.fence()
        os.fchown(self.marker,0,10001)
        self.fence()
        os.fchmod(self.marker,0o640)
        self.fence()
        self.append('intent')
        self.sync(self.root)
        receipt = self.helper.run(self.marker,self.expected,self.fence)
        self.tls.verify(receipt,self.fence)
        self.tls.require_verified(self.fence)
        # The independent helper path and the parent's retained root must name
        # the same actual object; matching installation JSON is insufficient.
        tls_root = next(row for row in self.tls.held if row[2] == 'hyperwatch-gateway')
        require(identity(os.fstat(self.root)) == identity(os.fstat(tls_root[0])), 'initialization-root-mismatch')
        self.fence()

    def publish_properties(self, data):
        require(self.step == 1, 'initialization-journal-order')
        self.tls.require_verified(self.fence)
        name = '.initialize-'+self.public['keyGeneration']+'.properties'
        self.create(self.guac,name,data)
        old, facts = self.read(self.guac,'guacamole.properties',MAX_FRAME)
        require(old == INITIAL_PROPERTIES and facts == self.original_properties, 'initialization-baseline-changed')
        self.fence()
        os.replace(name,'guacamole.properties',src_dir_fd=self.guac,dst_dir_fd=self.guac)
        self.fence()
        self.sync(self.guac)
        require(self.read(self.guac,'guacamole.properties',MAX_FRAME)[0] == data, 'initialization-file-readback')
        self.tls.require_verified(self.fence)
        self.append('properties')

    def publish_installation(self, data):
        require(self.step == 2, 'initialization-journal-order')
        self.tls.require_verified(self.fence)
        name = '.initialize-'+self.public['keyGeneration']+'.json'
        self.create(self.root,name,data)
        self.fence()
        os.link(name,'installation.json',src_dir_fd=self.root,dst_dir_fd=self.root,follow_symlinks=False)
        self.fence()
        os.unlink(name,dir_fd=self.root)
        self.fence()
        self.sync(self.root)
        require(self.read(self.root,'installation.json',MAX_FRAME)[0] == data, 'initialization-file-readback')
        self.tls.require_verified(self.fence)
        self.append('installation')

    def complete(self, config, properties):
        require(self.step == 3, 'initialization-journal-order')
        self.tls.require_verified(self.fence)
        require(self.read(self.root,'installation.json',MAX_FRAME)[0] == config
                and self.read(self.guac,'guacamole.properties',MAX_FRAME)[0] == properties, 'initialization-file-changed')
        self.append('complete')
        self.sync(self.root)
        self.tls.require_verified(self.fence)
        self.fence()

    def close(self):
        if self.closed:
            require(not self.uncertain, 'initialization-cleanup-unconfirmed')
            return
        self.closed = True
        self.uncertain = True
        errors = []
        for owner in (self.helper,self.tls):
            try:
                owner.close()
            except BaseException:
                errors.append('owned-cleanup')
        while self.held:
            descriptor = self.held.pop()  # retire numeric authority before close
            try:
                os.close(descriptor)
            except BaseException:
                errors.append('descriptor')
        for buffer in self.buffers:
            try:
                for index in range(len(buffer)):
                    buffer[index] = 0
            except BaseException:
                errors.append('buffer')
        self.uncertain = bool(errors)
        require(not self.uncertain, 'initialization-cleanup-unconfirmed')



def initialization_input(read, ready, clock):
    start = last = clock()
    data = bytearray()

    def deadline():
        nonlocal last
        now = clock()
        if now < last or now - start >= INITIALIZATION_INPUT_SECONDS:
            fail("initialization-input-timeout")
        last = now

    for _ in range(MAX_FRAME + 202):
        deadline()
        available = ready()
        deadline()
        if not available:
            continue
        chunk = read(MAX_FRAME + 1 - len(data))
        deadline()
        if not chunk:
            if not data.endswith(b"\n") or b"\n" in data[:-1]:
                fail("invalid-initialization-frame")
            value = parse_frame(data[:-1])
            deadline()
            return value
        data.extend(chunk)
        if len(data) > MAX_FRAME:
            fail("invalid-frame-size")
    fail("initialization-input-timeout")


def initialize_main():
    try:
        # This outer original budget begins before root/input/setup. Inner
        # parsers/helper clocks may shorten it, never renew or replace it.
        window = StartupWindow(time.monotonic(), time.monotonic, INITIALIZATION_SECONDS)
        if sys.platform != "linux" or os.geteuid() != 0 or os.getegid() != 0:
            fail("initialization-requires-root")
        def checked_clock():
            window.check()
            return window.last
        with selectors.DefaultSelector() as selector:
            selector.register(sys.stdin.fileno(), selectors.EVENT_READ)
            value = initialization_input(lambda count: os.read(sys.stdin.fileno(), count),
                                         lambda: bool(selector.select(timeout=0.1)), checked_clock)
        window.check()
        result = initialize(value, InitializationNative(window))
        # initialize's finally closes the actual retained helper, file proof,
        # descriptors and owned buffers before this final original check.
        window.check()
        sys.stdout.write(json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n")
        sys.stdout.flush()
        window.check()
        return 0
    except Rejected as error:
        sys.stdout.write(json.dumps(dict(state="initialization-blocked", reason=str(error)), separators=(",", ":")) + "\n")
        return 2
    except BaseException:
        sys.stdout.write('{"state":"initialization-blocked","reason":"initialization-failed"}\n')
        return 2



def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--initialize":
        return initialize_main()
    reporter = Reporter()
    try:
        if len(sys.argv) != 1:
            fail("unexpected-arguments")
        return run(reporter)
    except Rejected as error:
        # Rejected messages are internal fixed reason codes only.
        try:
            reporter.write(str(error))
        except (OSError, BrokenPipeError):
            pass
        return 2
    except BaseException:
        try:
            reporter.write("supervisor-failed")
        except (OSError, BrokenPipeError):
            pass
        return 2


if __name__ == "__main__":
    sys.exit(main())
