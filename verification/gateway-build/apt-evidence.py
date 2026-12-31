# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Record APT's authenticated resolution without changing its trust policy."""
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys

out = pathlib.Path(sys.argv[1])
out.mkdir(parents=True, exist_ok=True)
metadata = out / 'signed-indexes'
metadata.mkdir(exist_ok=True)
for path in pathlib.Path('/var/lib/apt/lists').glob('*InRelease'):
    shutil.copyfile(path, metadata / path.name)
if len(list(metadata.iterdir())) < 3:
    raise RuntimeError('Missing signed Ubuntu archive metadata')
shutil.copyfile('/usr/share/keyrings/ubuntu-archive-keyring.gpg', out/'ubuntu-archive-keyring.gpg')
for path in metadata.iterdir():
    result = subprocess.run(['gpgv', '--keyring', str(out/'ubuntu-archive-keyring.gpg'), str(path)], capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(result.stderr)
    (out/(path.name+'.signature.log')).write_text(result.stdout+result.stderr)
packages = subprocess.check_output(['dpkg-query','-W','-f=${binary:Package}\t${Version}\t${Architecture}\n'], text=True)
(out/'packages.tsv').write_text(packages)
debs = []
for path in sorted(pathlib.Path('/var/cache/apt/archives').glob('*.deb')):
    package,version = subprocess.check_output(['dpkg-deb','-f',str(path),'Package','Version'],text=True).splitlines()
    package=package.removeprefix('Package: ')
    version=version.removeprefix('Version: ')
    fields=subprocess.check_output(['apt-cache','show',package+'='+version],text=True)
    filename=next(line.removeprefix('Filename: ') for line in fields.splitlines() if line.startswith('Filename: '))
    expected=next(line.removeprefix('SHA256: ') for line in fields.splitlines() if line.startswith('SHA256: '))
    actual=hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise RuntimeError('Downloaded deb disagrees with authenticated index: '+package)
    debs.append(dict(name=path.name,package=package,version=version,sourceUrl='https://archive.ubuntu.com/ubuntu/'+filename,bytes=path.stat().st_size,sha256=actual))
(out/'downloaded-debs.json').write_text(json.dumps(debs,indent=2)+'\n')
# Retain signed Release plus the actual validated package indexes, not just a
# green apt exit code. APT has already checked these against signed SHA-256s.
for path in pathlib.Path('/var/lib/apt/lists').glob('*Packages*'):
    if path.is_file():
        shutil.copyfile(path, out/path.name)
