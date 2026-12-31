# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Data-only JAR/XML policy tests. No listener, TLS helper or image execution."""
from pathlib import Path
import ast
import importlib.util
import io
import tempfile
import types
import struct
import unittest
import zipfile
import xml.etree.ElementTree as ET
import zlib
from unittest.mock import patch

root=Path(__file__).resolve().parents[1]/'verification/gateway-build'
spec=importlib.util.spec_from_file_location('tls_image_policy',root/'tls_image_policy.py')
policy=importlib.util.module_from_spec(spec);spec.loader.exec_module(policy)


class PolicyTests(unittest.TestCase):
    def config(self):
        tree=ast.parse((root/'assemble.py').read_text())
        found=[node.args[0].value for node in ast.walk(tree)if isinstance(node,ast.Call)
               and isinstance(node.func,ast.Attribute)and node.func.attr=='write_text'and node.args
               and isinstance(node.args[0],ast.Constant)and isinstance(node.args[0].value,str)
               and node.args[0].value.startswith('<?xml')]
        self.assertEqual(len(found),1)
        return found[0].encode()

    def jar(self,names,modify=None):
        output=io.BytesIO()
        with zipfile.ZipFile(output,'w',compression=zipfile.ZIP_DEFLATED)as archive:
            for name in names:
                value=b'\xca\xfe\xba\xbe\0\0\0='+b'SYNTHETIC-STRUCTURE-ONLY'
                if modify:value=modify(value)
                archive.writestr('hyperwatch/gateway/'+name,value)
        return output.getvalue()

    def test_positive_metadata_only_exact_split_and_https_shape(self):
        policy.check_jar(self.jar(policy.BOOTSTRAP),policy.BOOTSTRAP)
        policy.check_jar(self.jar(policy.VALVE),policy.VALVE)
        policy.check_server_xml(self.config())

    def test_duplicate_missing_extra_holder_wrong_java_or_empty_class_rejected(self):
        for names in (policy.VALVE+policy.VALVE,(),policy.VALVE+('WebAdmission.class',),
                      policy.BOOTSTRAP+('EngineValve.class',)):
            with self.assertRaises(RuntimeError):policy.check_jar(self.jar(names),policy.VALVE)
        for alter in (lambda value:b'',lambda value:b'NOTCLASS',lambda value:value[:7]+b'>'+value[8:]):
            with self.assertRaises(RuntimeError):policy.check_jar(self.jar(policy.VALVE,alter),policy.VALVE)

    def test_every_fixed_https_attribute_and_admission_position_mandatory(self):
        raw=self.config()
        tree=ET.fromstring(raw)
        for node in tree.iter():
            for key in node.attrib:
                current=ET.fromstring(raw)
                target=list(current.iter())[list(tree.iter()).index(node)]
                del target.attrib[key]
                with self.subTest(tag=node.tag,missing=key),self.assertRaises(RuntimeError):
                    policy.check_server_xml(ET.tostring(current))
                current=ET.fromstring(raw)
                target=list(current.iter())[list(tree.iter()).index(node)]
                target.attrib[key]='UNAPPROVED'
                with self.subTest(tag=node.tag,altered=key),self.assertRaises(RuntimeError):
                    policy.check_server_xml(ET.tostring(current))
        current=ET.fromstring(raw);engine=current.find('./Service/Engine')
        valve=engine[0];engine.remove(valve);engine.append(valve)
        with self.assertRaises(RuntimeError):policy.check_server_xml(ET.tostring(current))
        current=ET.fromstring(raw);service=current.find('Service');service.append(ET.Element('Connector'))
        with self.assertRaises(RuntimeError):policy.check_server_xml(ET.tostring(current))

    def test_image_builder_never_executes_finite_helper_or_contains_installation_material(self):
        docker=(root/'Dockerfile').read_text()
        self.assertIn('test ! -e /etc/hyperwatch-gateway/tls',docker)
        self.assertIn('openjdk-17-jdk-headless',docker)
        self.assertIn('FROM runtime-base AS rootfs',docker)
        self.assertIn('patch --batch --forward --fuzz=0',docker)
        self.assertIn('! grep -Ei "offset|fuzz|FAILED"',docker)
        spec=importlib.util.spec_from_file_location('compile_tls',root/'compile-tls.py')
        build=importlib.util.module_from_spec(spec);spec.loader.exec_module(build)
        with patch.object(build,'sys',types.SimpleNamespace(platform='win32',argv=[])):
            with self.assertRaisesRegex(RuntimeError,'ephemeral Linux'):build.main()

    def test_dtd_entities_and_alternate_wide_encoding_rejected_before_parse(self):
        raw=self.config()
        variants=[raw.replace(b'<Server',b'<!DOCTYPE Server SYSTEM "https://example.invalid/unapproved.dtd"><Server',1),
            raw.replace(b'<Server',b'<!DOCTYPE Server [<!ENTITY scheme "https">]><Server',1).replace(b'scheme="https"',b'scheme="&scheme;"'),
            raw.decode().replace('encoding="UTF-8"','encoding="UTF-16"').encode('utf-16')]
        for value in variants:
            # Normalized trees conceal these disallowed source declarations.
            self.assertEqual(ET.tostring(ET.fromstring(value)),ET.tostring(ET.fromstring(raw)))
            with self.assertRaisesRegex(RuntimeError,'declarations'):policy.check_server_xml(value)

    def test_forged_declared_size_crc_cannot_hide_deflate_expansion(self):
        header=b'\xca\xfe\xba\xbe\0\0\0='
        output=io.BytesIO()
        with zipfile.ZipFile(output,'w',compression=zipfile.ZIP_DEFLATED)as archive:
            archive.writestr('hyperwatch/gateway/EngineValve.class',header+b'X'*100000)
        raw=bytearray(output.getvalue());central=raw.index(b'PK\x01\x02')
        struct.pack_into('<I',raw,14,zlib.crc32(header));struct.pack_into('<I',raw,22,len(header))
        struct.pack_into('<I',raw,central+16,zlib.crc32(header));struct.pack_into('<I',raw,central+24,len(header))
        # Standard declared-size truncation conceals the larger raw stream.
        with zipfile.ZipFile(io.BytesIO(bytes(raw)))as hidden:
            self.assertEqual(hidden.read('hyperwatch/gateway/EngineValve.class'),header)
        actual=zlib.decompressobj;observed=[]
        class Decoder:
            def __init__(self,*args):self.actual=actual(*args)
            def __getattr__(self,name):return getattr(self.actual,name)
            def decompress(self,data,limit):
                value=self.actual.decompress(data,limit);observed.append((limit,len(value)));return value
        with patch.object(policy.zlib,'decompressobj',Decoder):
            with self.assertRaisesRegex(RuntimeError,'expansion'):policy.check_jar(bytes(raw),policy.VALVE)
        self.assertEqual(observed,[(65537,65537)])


if __name__=='__main__':unittest.main()
