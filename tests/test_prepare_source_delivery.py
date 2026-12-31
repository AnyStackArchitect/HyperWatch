# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Source-delivery path and held-file controls use isolated synthetic files."""
import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

SPEC=importlib.util.spec_from_file_location('source_delivery',Path(__file__).resolve().parents[1]/'scripts/Prepare-HyperWatchSourceDelivery.py')
DELIVERY=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(DELIVERY)


class SourceDeliveryBoundaryTests(unittest.TestCase):
    def test_metadata_paths_are_portable_relative_names(self):
        for value in ('pool/main/p/package/package_1.0.orig.tar.xz','org/example/library/1.0/library-1.0-sources.jar'):
            self.assertEqual(DELIVERY.portable_path(value),value)
        for value in ('','/absolute','../escape','a/../escape','a/./file','a//file','C:/escape','dir\\escape','a/con.txt','a/trailing.','a/\u2215/escape','a/\uff0e\uff0e/escape'):
            with self.assertRaises(ValueError):DELIVERY.portable_path(value)

    def test_digests_and_package_names_are_strict(self):
        self.assertEqual(DELIVERY.required_digest('a'*64),'a'*64)
        for value in ('','A'*64,'a'*63,'a'*65,None):
            with self.assertRaises(ValueError):DELIVERY.required_digest(value)
        for value in ('libc6','python3.12','libstdc++6'):self.assertEqual(DELIVERY.package_name(value),value)
        for value in ('a','../escape','pkg/name','UPPER',''):
            with self.assertRaises(ValueError):DELIVERY.package_name(value)

    @unittest.skipUnless(DELIVERY.NOFOLLOW and DELIVERY.DIRECTORY,'Descriptor-relative no-follow operations require POSIX support')
    def test_held_source_and_confined_output(self):
        with tempfile.TemporaryDirectory() as temporary:
            base=Path(temporary);source_path=base/'source';source_path.mkdir();(source_path/'files').mkdir()
            original=b'verified source bytes';replacement=b'replacement bytes'
            selected=source_path/'files/source.txt';selected.write_bytes(original)
            outside=base/'outside';outside.mkdir();(outside/'secret').write_bytes(b'outside')
            (source_path/'escape').symlink_to(outside,target_is_directory=True)
            os.link(outside/'secret',source_path/'hardlink')
            with DELIVERY.Directory.open(source_path) as source, DELIVERY.Directory.create(base/'output') as output:
                with self.assertRaises(OSError):source.open_file('escape/secret')
                with self.assertRaises(ValueError):source.open_file('hardlink')
                with source.open_file('files/source.txt') as held:
                    selected.rename(source_path/'files/original.txt');selected.write_bytes(replacement)
                    record=output.copy('nested/source.txt',held,hashlib.sha256(original).hexdigest())
                self.assertEqual(record['sha256'],hashlib.sha256(original).hexdigest())
                self.assertEqual((base/'output/nested/source.txt').read_bytes(),original)
                with self.assertRaises(ValueError):output.write('../escape',b'unsafe')
            self.assertFalse((base/'escape').exists())


if __name__=='__main__':unittest.main()
