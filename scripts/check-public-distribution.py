# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Read-only public artifact guard. References to prerequisites are permitted.

Inspect bytes and supported nested containers, not filename extensions. Native
MSI database access is read-only and never invokes installer/custom actions.
Unknown Windows Installer payloads fail closed. Source/provenance review remains
required: this is not a proof against arbitrary encryption or custom encoding.
"""
import argparse
import bz2
import lzma
import zlib
import ctypes
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import struct
import subprocess
import sys
import tarfile
import tempfile
import zipfile

FORBIDDEN = {
    '37342ff2f585f263f34f48e9de59eb1051d61015a8e967dbde4075716230a32a': 'IIS URL Rewrite',
    'fb61fdb7101795a34d5129cb37eee43ab675c7ed76ba3a3b23b039d8c90c2a4b': 'IIS ARR',
    'ae977286974255bd26bf925f00f40f5692c6b2084155cbc0563c09aea091f211': 'WSL administrator-acquired prerequisite (historical 3.0.3.0)',
    '2313efc5873e3f8552f42e77f950fabd913c0289078fa89d2100f3421a525eaa': 'WSL administrator-acquired prerequisite (3.0.5.0)',
}
OLE = bytes.fromhex('d0cf11e0a1b11ae1')
MAX_BYTES = 32 * 1024**3
MAX_FILE = 2 * 1024**3
MAX_FILES = 1000000


class PolicyError(RuntimeError):
    pass


def msi_identity(path):
    if os.name != 'nt':
        raise PolicyError('Windows Installer inspection requires the Windows release inspection host')
    msi = ctypes.WinDLL('msi')
    handle = ctypes.c_uint
    signatures = {
        'MsiOpenDatabaseW': [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.POINTER(handle)],
        'MsiDatabaseOpenViewW': [handle, ctypes.c_wchar_p, ctypes.POINTER(handle)],
        'MsiViewExecute': [handle, handle], 'MsiViewFetch': [handle, ctypes.POINTER(handle)],
        'MsiRecordGetStringW': [handle, ctypes.c_uint, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint)],
        'MsiCloseHandle': [handle],
    }
    for name, arguments in signatures.items():
        function = getattr(msi, name)
        function.argtypes = arguments
        function.restype = ctypes.c_uint
    database, view = handle(), handle()
    if msi.MsiOpenDatabaseW(str(path), None, ctypes.byref(database)):
        return None
    try:
        query = 'SELECT `Property`,`Value` FROM `Property`'
        if msi.MsiDatabaseOpenViewW(database, query, ctypes.byref(view)) or msi.MsiViewExecute(view, 0):
            raise PolicyError('Unreviewed compound/installer database')
        result = {}
        for _ in range(4096):
            record = handle()
            code = msi.MsiViewFetch(view, ctypes.byref(record))
            if code == 259:
                return result
            if code:
                raise PolicyError('Installer database could not be inspected')
            try:
                values = []
                for index in (1, 2):
                    size = ctypes.c_uint(0)
                    code = msi.MsiRecordGetStringW(record, index, None, ctypes.byref(size))
                    if code not in (0, 234) or size.value > 65536:
                        raise PolicyError('Installer property exceeds inspection bounds')
                    size.value += 1
                    buffer = ctypes.create_unicode_buffer(size.value)
                    if msi.MsiRecordGetStringW(record, index, buffer, ctypes.byref(size)):
                        raise PolicyError('Installer property could not be read')
                    values.append(buffer.value)
                if values[0] in ('ProductCode', 'ProductName', 'ProductVersion'):
                    result[values[0]] = values[1]
            finally:
                msi.MsiCloseHandle(record)
        raise PolicyError('Installer property count exceeds inspection bounds')
    finally:
        if view:
            msi.MsiCloseHandle(view)
        msi.MsiCloseHandle(database)


def portable_name(name, *, windows=True):
    p = PurePosixPath(name)
    if '\\' in name or '\0' in name or p.is_absolute() or '..' in p.parts or (windows and ':' in name):
        raise PolicyError('Unsafe nested artifact path')


class Inspector:
    def __init__(self):
        self.files = 0
        self.bytes = 0
        self.containers = 0
        self.receipts = []

    def inspect(self, data, label, depth=0):
        self.files += 1
        self.bytes += len(data)
        if depth > 12 or self.files > MAX_FILES or self.bytes > MAX_BYTES or len(data) > MAX_FILE:
            raise PolicyError('Artifact inspection bound exceeded; no passing result')
        digest = hashlib.sha256(data).hexdigest()
        if digest in FORBIDDEN:
            raise PolicyError('Prohibited installer payload: ' + FORBIDDEN[digest])
        # Raw or PE-embedded compound files cannot bypass the top-level ZIP scan.
        at = data.find(OLE)
        while at >= 0:
            with tempfile.TemporaryDirectory(prefix='hw-public-msi-') as temporary:
                target = Path(temporary) / 'inspected.bin'
                target.write_bytes(data[at:])
                identity = msi_identity(target)
                if identity is not None:
                    name = identity.get('ProductName', 'unidentified MSI')
                    raise PolicyError('Windows Installer payload is not permitted in this public distribution: ' + name)
            at = data.find(OLE, at + len(OLE))
        # Cabinet data can contain compressed installer bytes. Inspect valid
        # CAB headers even when embedded in another executable/container.
        at = data.find(b'MSCF')
        while at >= 0:
            if len(data) - at >= 36:
                size = struct.unpack_from('<I', data, at + 8)[0]
                reserved = (data[at+4:at+8], data[at+12:at+16], data[at+20:at+24])
                if all(value == b'\0'*4 for value in reserved) and 36 <= size <= len(data)-at:
                    self.cabinet(data[at:at+size], label+'!cabinet', depth+1)
            at = data.find(b'MSCF', at+4)
        # Inspect bounded standalone or embedded compressed members as well as
        # tar containers. This covers ordinary compressed PE resources; exact
        # compiler/resource provenance still excludes custom encrypted payloads.
        compressed_root=False
        for magic, kind in [(b'\x1f\x8b\x08','gzip'),(b'\xfd7zXZ\x00','xz'),(b'BZh','bzip2')]:
            at=data.find(magic)
            while at>=0:
                try:
                    if kind=='gzip':decoder=zlib.decompressobj(31)
                    elif kind=='xz':decoder=lzma.LZMADecompressor()
                    else:decoder=bz2.BZ2Decompressor()
                    payload=decoder.decompress(memoryview(data)[at:],MAX_FILE+1)
                    if len(payload)>MAX_FILE:raise PolicyError('Compressed member exceeds inspection bound')
                    if decoder.eof:
                        if at==0:compressed_root=True
                        self.containers+=1
                        self.inspect(payload,label+'!'+kind,depth+1)
                    elif at==0:raise PolicyError('Incomplete or oversized compressed artifact')
                except (zlib.error,lzma.LZMAError,OSError,EOFError):
                    if at==0:raise PolicyError('Malformed compressed artifact')
                at=data.find(magic,at+len(magic))
        if compressed_root:return
        stream=io.BytesIO(data)
        try:
            archive = tarfile.open(fileobj=stream, mode='r:')
        except tarfile.ReadError:
            archive=None
        if archive is not None:
            with archive:
                self.containers += 1
                names = set()
                for entry in archive:
                    portable_name(entry.name,windows=False)
                    if entry.name in names:
                        raise PolicyError('Duplicate nested tar member')
                    names.add(entry.name)
                    if entry.isfile():
                        if entry.size > MAX_FILE:
                            raise PolicyError('Nested tar member exceeds inspection bound')
                        with archive.extractfile(entry) as member:
                            self.inspect(member.read(MAX_FILE+1), label+'!'+entry.name, depth+1)
            return

        stream = io.BytesIO(data)
        if zipfile.is_zipfile(stream):
            self.containers += 1
            stream.seek(0)
            with zipfile.ZipFile(stream) as archive:
                names = set()
                for entry in archive.infolist():
                    portable_name(entry.orig_filename)
                    portable_name(entry.filename)
                    if entry.filename.casefold() in names or entry.flag_bits & 1:
                        raise PolicyError('Duplicate or encrypted nested ZIP member')
                    names.add(entry.filename.casefold())
                    if entry.is_dir():
                        continue
                    if entry.file_size > MAX_FILE:
                        raise PolicyError('Nested ZIP member exceeds inspection bound')
                    with archive.open(entry) as member:
                        payload = member.read(MAX_FILE+1)
                    self.inspect(payload, label+'!'+entry.filename, depth+1)
            return
        if data[:4] == bytes.fromhex('edabeedb'):
            self.native_archive(data,label,depth)

    def native_archive(self, data, label, depth):
        executable = Path(os.environ.get('SystemRoot', 'C:/Windows')) / 'System32/tar.exe'
        if os.name != 'nt' or not executable.is_file():
            raise PolicyError('Native source archive reader unavailable; no passing result')
        with tempfile.TemporaryDirectory(prefix='hw-source-archive-') as temporary:
            target = Path(temporary)/'input.bin'
            target.write_bytes(data)
            listing = subprocess.run([str(executable), '-tf', str(target)], capture_output=True, timeout=120)
            if listing.returncode:
                raise PolicyError('Source archive reader failed; no passing result')
            names = listing.stdout.decode('utf-8').splitlines()
            if len(names) > MAX_FILES or len(names) != len(set(names)):
                raise PolicyError('Source archive member count/collision')
            self.containers += 1
            for name in names:
                portable_name(name)
                process = subprocess.Popen([str(executable), '-xOf', str(target), '--', name], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                try:
                    payload = process.stdout.read(MAX_FILE+1)
                    if len(payload) > MAX_FILE:
                        raise PolicyError('Source member exceeds inspection bound')
                    if process.wait(timeout=120):
                        raise PolicyError('Source member read failed')
                    self.inspect(payload, label+'!'+name, depth+1)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
                    process.stdout.close()

    def cabinet(self, data, label, depth):
        # A CAB is a reviewed-data requirement rather than a silent pass. The
        # public product/profile currently needs no cabinet distribution.
        raise PolicyError('Cabinet payload requires explicit component inspection; not permitted by this public profile')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--paths-json', type=Path)
    parser.add_argument('paths', nargs='*', type=Path)
    args = parser.parse_args()
    paths = args.paths + ([Path(p) for p in json.loads(args.paths_json.read_text(encoding='utf-8-sig'))] if args.paths_json else [])
    if not paths:
        parser.error('Provide explicit files or a private path inventory')
    inspector = Inspector()
    try:
        for path in paths:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_FILE:
                raise PolicyError('Only bounded regular artifact files may be inspected')
            inspector.inspect(path.read_bytes(), path.name)
        print(json.dumps({'status':'PASS_REVIEWED_PUBLIC_CONTAINER_POLICY','filesInspected':inspector.files,'expandedBytes':inspector.bytes,'containers':inspector.containers,'policy':'No Windows Installer/CAB payload distribution; administrator-acquired prerequisites','scope':'Supported nested ZIP/tar/RPM formats and raw/embedded installer signatures; separate provenance/resource/disclosure review required'}))
    except (PolicyError, OSError, ValueError, EOFError, zipfile.BadZipFile, tarfile.TarError, subprocess.TimeoutExpired) as error:
        print(json.dumps({'status':'BLOCKED_PUBLIC_DISTRIBUTION','reason':str(error)}))
        return 2
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
