# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Real container/MSI guard controls. No installation or lab mutation."""
import ctypes
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile

SPEC=importlib.util.spec_from_file_location('policy',Path(__file__).resolve().parents[1]/'scripts/check-public-distribution.py')
POLICY=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(POLICY)

class PublicDistributionTests(unittest.TestCase):
    def test_references_are_not_redistribution(self):
        data=b'https://download.microsoft.com/rewrite_amd64_en-US.msi\nIIS ARR; license terms; wsl.3.0.3.0.x64.msi; https://github.com/microsoft/WSL/releases/download/3.0.5/wsl.3.0.5.0.x64.msi'
        inspector=POLICY.Inspector();inspector.inspect(data,'documentation.msi')
        self.assertEqual(inspector.files,1)

    def test_nested_archives_are_actually_read(self):
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w',zipfile.ZIP_DEFLATED) as z:z.writestr('notes.txt',b'Microsoft official download reference')
        outer=io.BytesIO()
        with tarfile.open(fileobj=outer,mode='w:gz') as t:
            data=stream.getvalue();entry=tarfile.TarInfo('inner.data');entry.size=len(data);t.addfile(entry,io.BytesIO(data))
        inspector=POLICY.Inspector();inspector.inspect(outer.getvalue(),'outer.bin')
        self.assertEqual((inspector.files,inspector.containers),(4,3))
        # Debian multiarch paths are valid in a Linux rootfs. The scanner never
        # extracts these names onto Windows; it must still inspect their bytes.
        stream=io.BytesIO()
        with tarfile.open(fileobj=stream,mode='w') as t:
            payload=b'package file list';entry=tarfile.TarInfo('var/lib/dpkg/info/libc6:amd64.list');entry.size=len(payload);t.addfile(entry,io.BytesIO(payload))
        inspected=POLICY.Inspector();inspected.inspect(stream.getvalue(),'linux-rootfs.tar')
        self.assertEqual(inspected.files,2)


    def test_encrypted_duplicate_and_unsafe_containers_do_not_pass(self):
        for name in ('../escape','C:/escape','/absolute','dir\\escape'):
            stream=io.BytesIO()
            with zipfile.ZipFile(stream,'w') as z:
                info=zipfile.ZipInfo('safe');info.filename=name;z.writestr(info,b'payload')
            with self.assertRaises(POLICY.PolicyError):POLICY.Inspector().inspect(stream.getvalue(),'unsafe')
        stream=io.BytesIO()
        with zipfile.ZipFile(stream,'w') as z:z.writestr('A.txt',b'a');z.writestr('a.TXT',b'b')
        with self.assertRaisesRegex(POLICY.PolicyError,'Duplicate'):POLICY.Inspector().inspect(stream.getvalue(),'duplicate')

    def test_embedded_cabinet_requires_review(self):
        import struct
        header=bytearray(36);header[:4]=b'MSCF';struct.pack_into('<I',header,8,36)
        with self.assertRaisesRegex(POLICY.PolicyError,'Cabinet'):POLICY.Inspector().inspect(b'wrapper'+header,'renamed.data')

    @unittest.skipUnless(os.name=='nt','Native MSI read-only inspection requires Windows')
    def test_real_msi_database_cannot_hide_by_renaming_nesting_or_embedding(self):
        with tempfile.TemporaryDirectory(prefix='hw-msi-policy-test-') as d:
            p=Path(d)/'fixture.msi';api=ctypes.WinDLL('msi');db=ctypes.c_uint();view=ctypes.c_uint()
            api.MsiOpenDatabaseW.argtypes=[ctypes.c_wchar_p,ctypes.c_void_p,ctypes.POINTER(ctypes.c_uint)]
            api.MsiDatabaseOpenViewW.argtypes=[ctypes.c_uint,ctypes.c_wchar_p,ctypes.POINTER(ctypes.c_uint)]
            self.assertEqual(api.MsiOpenDatabaseW(str(p),ctypes.c_void_p(3),ctypes.byref(db)),0)
            try:
                for sql in ("CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` CHAR(0) LOCALIZABLE PRIMARY KEY `Property`)","INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductName','IIS Application Request Routing 3.0')","INSERT INTO `Property` (`Property`,`Value`) VALUES ('ProductCode','{3C876E4D-B486-49FA-AB33-D94367357A69}')"):
                    self.assertEqual(api.MsiDatabaseOpenViewW(db,sql,ctypes.byref(view)),0)
                    self.assertEqual(api.MsiViewExecute(view,0),0);api.MsiCloseHandle(view)
                self.assertEqual(api.MsiDatabaseCommit(db),0)
            finally:api.MsiCloseHandle(db)
            raw=p.read_bytes();self.assertEqual(POLICY.msi_identity(p)['ProductName'],'IIS Application Request Routing 3.0')
            import gzip,lzma,bz2
            variants=[raw,b'EXE-RESOURCE-PREFIX'+raw]
            for compress in (gzip.compress,lzma.compress,bz2.compress):
                variants.extend([compress(raw),b'PE-RESOURCE'+compress(raw)])
            inner=io.BytesIO()
            with zipfile.ZipFile(inner,'w',zipfile.ZIP_DEFLATED) as z:z.writestr('innocent.txt',raw)
            variants.append(inner.getvalue())
            outer=io.BytesIO()
            with tarfile.open(fileobj=outer,mode='w:gz') as t:
                entry=tarfile.TarInfo('nested.data');entry.size=len(inner.getvalue());t.addfile(entry,io.BytesIO(inner.getvalue()))
            variants.append(outer.getvalue())
            # An ordinary nested ZIP must not mask another tar member.
            ambiguous=io.BytesIO();safe=io.BytesIO()
            with zipfile.ZipFile(safe,'w') as z:z.writestr('readme.txt',b'benign')
            with tarfile.open(fileobj=ambiguous,mode='w') as t:
                for name,payload in [('first.dat',gzip.compress(raw)),('last.zip',safe.getvalue())]:
                    entry=tarfile.TarInfo(name);entry.size=len(payload);t.addfile(entry,io.BytesIO(payload))
            variants.append(ambiguous.getvalue())
            for payload in variants:
                with self.assertRaisesRegex(POLICY.PolicyError,'Windows Installer payload'):POLICY.Inspector().inspect(payload,'renamed.dat')
            q=Path(d)/'not-an-msi.bin';q.write_bytes(raw)
            run=subprocess.run([sys.executable,'-I','-B',str(Path(POLICY.__file__)),str(q)],capture_output=True,text=True)
            self.assertEqual(run.returncode,2);self.assertIn('BLOCKED_PUBLIC_DISTRIBUTION',run.stdout)

if __name__=='__main__':unittest.main()