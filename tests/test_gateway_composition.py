# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Composition controls use synthetic receipts; they prove no native build."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec=importlib.util.spec_from_file_location('composition',Path(__file__).resolve().parents[1]/'scripts/Compose-HyperWatchGatewayBundle.py')
C=importlib.util.module_from_spec(spec);spec.loader.exec_module(C)

class CompositionControls(unittest.TestCase):
    def fixture(self,root):
        repo=root/'repo';repo.mkdir();C.git(repo,'init','--quiet');C.git(repo,'config','core.autocrlf','false')
        def put(name,data):
            p=repo/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
        put('package.json',b'{"version":"1.3.7"}');put(C.SUPERVISOR,b'# synthetic supervisor\n');put(C.CLOSURE_ROOT+'Dockerfile',b'# synthetic Linux input\n')
        def commit(message):
            C.git(repo,'add','--all');C.git(repo,'-c','user.name=synthetic composition test','-c','user.email=fixture@invalid.example','-c','commit.gpgsign=false','commit','--quiet','-m',message)
            return C.git(repo,'rev-parse','HEAD').decode().strip()
        original=commit('Synthetic original, not an actual Linux build');tree=C.git(repo,'rev-parse','HEAD^{tree}').decode().strip();base=root/'base';base.mkdir();files=[]
        for role,name in C.ROLES.items():
            data=json.dumps({'sourceCommit':original,'sourceTree':tree}).encode() if role=='inventory' else (repo/C.SUPERVISOR).read_bytes() if role=='supervisor' else b'synthetic '+role.encode()
            p=base/name;p.write_bytes(data);files.append({'role':role,'path':name,'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()})
        m={'formatVersion':1,'packageVersion':'1.3.7','schemaVersion':9,'sourceCommit':original,'sourceTree':tree,'architecture':'linux-x64','components':{},'files':files};(base/'MANAGED-GATEWAY-BUNDLE.json').write_text(json.dumps(m),encoding='utf-8');sha=C.digest(base/'MANAGED-GATEWAY-BUNDLE.json')
        receipt=root/'synthetic-receipt.json';receipt.write_text(json.dumps({'status':'BUILT_LINUX_SMOKE_PASS_NATIVE_UNQUALIFIED','sourceCommit':original,'sourceTree':tree,'manifestSha256':sha,'nativeQualified':False,'installed':False,'guestSessionVerified':False}),encoding='utf-8')
        put('docs/readme.md',b'# non-Linux change\n');target=commit('Synthetic non-Linux successor')
        return repo,base,receipt,sha,original,target,put,commit

    def test_reuse_preserves_real_origin_and_binary_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);repo,base,receipt,sha,original,target,put,commit=self.fixture(root)
            result=C.compose(repo,base,receipt,sha,root/'derived')
            self.assertEqual(result['actualLinuxBuildCommit'],original);self.assertEqual(result['compositionCommit'],target)
            inventory=json.loads((root/'derived/dependency-inventory.json').read_text())
            self.assertEqual(inventory['sourceCommit'],original);self.assertFalse(inventory['composition']['linuxRecompiled'])
            self.assertEqual(C.digest(root/'derived/hyperwatch-gateway-rootfs.tar'),C.digest(base/'hyperwatch-gateway-rootfs.tar'))
            self.assertEqual(json.loads((base/'MANAGED-GATEWAY-BUNDLE.json').read_text())['sourceCommit'],original)

    def test_changed_linux_input_requires_actual_rebuild(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);repo,base,receipt,sha,original,target,put,commit=self.fixture(root)
            put(C.CLOSURE_ROOT+'Dockerfile',b'changed compiled input\n');commit('Synthetic Linux input change')
            with self.assertRaisesRegex(ValueError,'Linux build inputs changed'):C.compose(repo,base,receipt,sha,root/'blocked')
            self.assertFalse((root/'blocked').exists())

    def test_new_package_version_reuses_the_unchanged_linux_build(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);repo,base,receipt,sha,original,target,put,commit=self.fixture(root)
            put('package.json',b'{"version":"1.3.9"}');target=commit('Synthetic package version change')
            result=C.compose(repo,base,receipt,sha,root/'derived')
            self.assertEqual(result['actualLinuxBuildCommit'],original);self.assertEqual(result['compositionCommit'],target)
            self.assertEqual(json.loads((root/'derived/MANAGED-GATEWAY-BUNDLE.json').read_text())['packageVersion'],C.PROTOCOL_VERSION)

    def test_tampered_binary_or_changed_protocol_does_not_compose(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);repo,base,receipt,sha,original,target,put,commit=self.fixture(root)
            (base/'hyperwatch-gateway-rootfs.tar').write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError,'Original Linux payload changed'):C.compose(repo,base,receipt,sha,root/'blocked')
            self.assertFalse((root/'blocked').exists())
            path=base/'MANAGED-GATEWAY-BUNDLE.json';manifest=json.loads(path.read_text(encoding='utf-8'));manifest['packageVersion']='1.3.9';path.write_text(json.dumps(manifest),encoding='utf-8')
            changed=C.digest(path);record=json.loads(receipt.read_text(encoding='utf-8'));record['manifestSha256']=changed;receipt.write_text(json.dumps(record),encoding='utf-8')
            with self.assertRaisesRegex(ValueError,'protocol version'):C.compose(repo,base,receipt,changed,root/'blocked')
            self.assertFalse((root/'blocked').exists())

if __name__=='__main__':unittest.main()