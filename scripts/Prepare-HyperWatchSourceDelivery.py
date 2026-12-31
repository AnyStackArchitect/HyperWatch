# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Stage a version-bound component source delivery directory; never publish.

Inputs are retained acquisition records and actual bundle bytes. Acquisition
and technical coverage do not substitute for component license review.
"""
import argparse
from contextlib import ExitStack
import hashlib
import io
import json
import os
import posixpath
from pathlib import Path
import re
import stat
import tarfile
import zipfile


SHA256=re.compile(r'[0-9a-f]{64}')
PORTABLE_PART=re.compile(r'[A-Za-z0-9._+~@=-]+')
DEBIAN_PACKAGE=re.compile(r'[a-z0-9][a-z0-9+.-]+')
RESERVED_PART=re.compile(r'(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)',re.I)
NOFOLLOW=getattr(os,'O_NOFOLLOW',0);DIRECTORY=getattr(os,'O_DIRECTORY',0);CLOEXEC=getattr(os,'O_CLOEXEC',0)
READ_FLAGS=os.O_RDONLY|NOFOLLOW|CLOEXEC;DIRECTORY_FLAGS=READ_FLAGS|DIRECTORY


def path_parts(value,portable=False):
    if not isinstance(value,str) or not value or value.startswith('/') or '\\' in value or re.match(r'^[A-Za-z]:',value):
        raise ValueError('Source delivery requires a relative portable path')
    parts=value.split('/')
    for part in parts:
        if not part or part in ('.','..') or part.endswith(('.', ' ')) or any(ord(c)<32 or ord(c)==127 for c in part):
            raise ValueError('Source delivery path contains an unsafe component')
        if portable and (not PORTABLE_PART.fullmatch(part) or RESERVED_PART.match(part)):
            raise ValueError('Source delivery metadata path is not portable')
    return parts


def portable_path(value):path_parts(value,True);return value


def required_digest(value):
    if not isinstance(value,str) or not SHA256.fullmatch(value):raise ValueError('Source delivery requires a lowercase SHA-256')
    return value


def package_name(value):
    if not isinstance(value,str) or not DEBIAN_PACKAGE.fullmatch(value):raise ValueError('Invalid dpkg package name')
    return value


def file_state(stream):
    value=os.fstat(stream.fileno())
    if not stat.S_ISREG(value.st_mode) or value.st_nlink!=1:raise ValueError('Source delivery requires single-link regular files')
    return (value.st_dev,value.st_ino,value.st_mode,value.st_nlink,value.st_size,value.st_mtime_ns,value.st_ctime_ns)


def consume(stream,target=None):
    before=file_state(stream);value=hashlib.sha256();count=0
    while True:
        data=stream.read(1024*1024)
        if not data:break
        value.update(data);count+=len(data)
        if target is not None:
            view=memoryview(data)
            while view:
                written=os.write(target,view)
                if written<1:raise OSError('Source-delivery write made no progress')
                view=view[written:]
    if file_state(stream)!=before or count!=before[4]:raise ValueError('Source file changed while being staged')
    return value.hexdigest(),count,before


class Directory:
    def __init__(self,descriptor):self.descriptor=descriptor;self.files={}
    def __enter__(self):return self
    def __exit__(self,*_):self.close()
    def close(self):
        if self.descriptor is not None:os.close(self.descriptor);self.descriptor=None
    @staticmethod
    def supported():
        if not NOFOLLOW or not DIRECTORY or any(x not in os.supports_dir_fd for x in (os.open,os.mkdir,os.unlink)):
            raise OSError('Source delivery requires descriptor-relative no-follow filesystem operations')
    @classmethod
    def open(cls,path):
        cls.supported();resolved=Path(path).resolve(strict=True);current=os.open(resolved.anchor,DIRECTORY_FLAGS)
        try:
            for part in resolved.parts[1:]:
                next_descriptor=os.open(part,DIRECTORY_FLAGS,dir_fd=current);os.close(current);current=next_descriptor
            return cls(current)
        except BaseException:
            os.close(current);raise
    @classmethod
    def create(cls,path):
        target=Path(path);parts=path_parts(target.name)
        if len(parts)!=1:raise ValueError('Invalid source-delivery output')
        with cls.open(target.parent) as parent:
            try:os.mkdir(parts[0],0o755,dir_fd=parent.descriptor)
            except FileExistsError:raise ValueError('Use a fresh source-delivery output') from None
            descriptor=os.open(parts[0],DIRECTORY_FLAGS,dir_fd=parent.descriptor)
        return cls(descriptor)
    def parent(self,parts,create=False):
        current=os.dup(self.descriptor)
        try:
            for part in parts[:-1]:
                try:next_descriptor=os.open(part,DIRECTORY_FLAGS,dir_fd=current)
                except FileNotFoundError:
                    if not create:raise
                    try:os.mkdir(part,0o755,dir_fd=current)
                    except FileExistsError:pass
                    next_descriptor=os.open(part,DIRECTORY_FLAGS,dir_fd=current)
                os.close(current);current=next_descriptor
            return current,parts[-1]
        except BaseException:
            os.close(current);raise
    def open_file(self,relative):
        parent,name=self.parent(path_parts(relative))
        try:descriptor=os.open(name,READ_FLAGS,dir_fd=parent)
        finally:os.close(parent)
        stream=os.fdopen(descriptor,'rb')
        try:file_state(stream)
        except BaseException:stream.close();raise
        return stream
    def read(self,relative):
        with self.open_file(relative) as stream:
            data=stream.read();stream.seek(0);value,size,_=consume(stream)
            if len(data)!=size or hashlib.sha256(data).hexdigest()!=value:raise ValueError('Source file changed while being read')
        return data,value,size
    def load(self,relative):return json.loads(self.read(relative)[0].decode('utf-8-sig'))
    def verify(self,relative,expected,expected_size=None,retain=False):
        expected=required_digest(expected);stream=self.open_file(relative)
        try:
            value,size,identity=consume(stream)
            if value!=expected or expected_size is not None and (not isinstance(expected_size,int) or isinstance(expected_size,bool) or size!=expected_size):
                raise ValueError('Actual bundle mismatch')
            if retain:stream.seek(0);return stream,identity
        except BaseException:
            stream.close();raise
        stream.close();return value,size
    @staticmethod
    def existing(parent,name):
        descriptor=os.open(name,READ_FLAGS,dir_fd=parent)
        try:
            with os.fdopen(descriptor,'rb') as stream:return consume(stream)[:2]
        except BaseException:
            try:os.close(descriptor)
            except OSError:pass
            raise
    def finish(self,relative,value,size,parent,name,descriptor,created):
        if descriptor is not None:os.close(descriptor)
        actual,actual_size=self.existing(parent,name)
        if actual!=value or actual_size!=size:
            if created:os.unlink(name,dir_fd=parent)
            raise ValueError('Source-delivery collision')
        record={'path':relative,'sha256':value,'bytes':size};self.files[relative]=record;return record
    def copy(self,relative,source,expected=None):
        parts=path_parts(relative);relative='/'.join(parts)
        if expected is not None:expected=required_digest(expected)
        parent,name=self.parent(parts,True);descriptor=None;created=False
        try:
            try:descriptor=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|NOFOLLOW|CLOEXEC,0o644,dir_fd=parent);created=True
            except FileExistsError:pass
            value,size,_=consume(source,descriptor)
            if expected is not None and value!=expected:raise ValueError('Acquired source digest mismatch')
            return self.finish(relative,value,size,parent,name,descriptor,created)
        except BaseException:
            if descriptor is not None:
                try:os.close(descriptor)
                except OSError:pass
            if created:
                try:os.unlink(name,dir_fd=parent)
                except FileNotFoundError:pass
            raise
        finally:os.close(parent)
    def write(self,relative,data):
        if not isinstance(data,bytes):raise TypeError('Source-delivery output requires bytes')
        parts=path_parts(relative);relative='/'.join(parts);parent,name=self.parent(parts,True);descriptor=None;created=False
        value=hashlib.sha256(data).hexdigest();size=len(data)
        try:
            try:descriptor=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|NOFOLLOW|CLOEXEC,0o644,dir_fd=parent);created=True
            except FileExistsError:pass
            if descriptor is not None:
                view=memoryview(data)
                while view:
                    written=os.write(descriptor,view)
                    if written<1:raise OSError('Source-delivery write made no progress')
                    view=view[written:]
            return self.finish(relative,value,size,parent,name,descriptor,created)
        except BaseException:
            if descriptor is not None:
                try:os.close(descriptor)
                except OSError:pass
            if created:
                try:os.unlink(name,dir_fd=parent)
                except FileNotFoundError:pass
            raise
        finally:os.close(parent)


def source_identity(row):
    value=row.get('Source',row['Package']);match=re.fullmatch(r'([^ ]+)(?: \(([^)]+)\))?',value)
    if not match:raise ValueError('Unrecognized dpkg source identity')
    return match[1],match[2] or row['Version']


def paragraphs(data):
    result=[]
    for block in data.decode('utf-8').strip().split('\n\n'):
        row={}
        for line in block.splitlines():
            if line and not line[0].isspace() and ': ' in line:
                key,value=line.split(': ',1);row[key]=value
        if row.get('Status')=='install ok installed':result.append(row)
    return result


class Rootfs:
    def __init__(self,stream):
        self.archive=tarfile.open(fileobj=stream,mode='r:');self.entries={m.name.removeprefix('./').rstrip('/'):m for m in self.archive}
    def read(self,name):
        current=name.lstrip('/')
        for _ in range(32):
            parts=current.split('/');changed=False
            for i in range(1,len(parts)+1):
                prefix='/'.join(parts[:i]);entry=self.entries.get(prefix)
                if entry and (entry.issym() or entry.islnk()):
                    target=entry.linkname
                    base='' if entry.islnk() or target.startswith('/') else posixpath.dirname(prefix)
                    current=posixpath.normpath(posixpath.join(base,target.lstrip('/'),*parts[i:]))
                    if current.startswith('../'):raise ValueError('Notice link escapes virtual root')
                    changed=True;break
            if not changed:
                member=self.entries[current]
                if not member.isfile() or member.size>64*1024*1024:raise ValueError('Invalid bounded notice/source member')
                return self.archive.extractfile(member).read(),current
        raise ValueError('Notice link cycle')


def stage(args):
    with ExitStack() as stack:
        bundle_dir=stack.enter_context(Directory.open(args.bundle));ubuntu_dir=stack.enter_context(Directory.open(args.ubuntu))
        nested_dir=stack.enter_context(Directory.open(args.nested));upstream_dir=stack.enter_context(Directory.open(args.upstream))
        public_dir=stack.enter_context(Directory.open(args.public_source));output=stack.enter_context(Directory.create(args.output))
        bundle_bytes,bundle_manifest_sha,_=bundle_dir.read('MANAGED-GATEWAY-BUNDLE.json')
        bundle=json.loads(bundle_bytes.decode('utf-8-sig'));retained={};seen=set()
        for entry in bundle['files']:
            relative=portable_path(entry['path'])
            if relative in seen:raise ValueError('Duplicate bundle path')
            seen.add(relative);expected=required_digest(entry['sha256']);expected_size=entry['bytes']
            if relative in ('hyperwatch-gateway-rootfs.tar','dependency-inventory.json'):
                held=bundle_dir.verify(relative,expected,expected_size,True);stack.callback(held[0].close)
                retained[relative]=(held,expected,expected_size)
            else:bundle_dir.verify(relative,expected,expected_size)
        if set(retained)!=set(('hyperwatch-gateway-rootfs.tar','dependency-inventory.json')):raise ValueError('Bundle omits required source-delivery inputs')
        rootfs_stream,rootfs_identity=retained['hyperwatch-gateway-rootfs.tar'][0]
        inventory_stream,inventory_identity=retained['dependency-inventory.json'][0]
        with inventory_stream:
            inventory_bytes=inventory_stream.read()
            if file_state(inventory_stream)!=inventory_identity or len(inventory_bytes)!=retained['dependency-inventory.json'][2] or hashlib.sha256(inventory_bytes).hexdigest()!=retained['dependency-inventory.json'][1]:
                raise ValueError('Bundle inventory changed while being read')
        binary_inventory=json.loads(inventory_bytes.decode('utf-8-sig'));root=Rootfs(rootfs_stream);stack.callback(root.archive.close)
        acquisition=ubuntu_dir.load('SOURCE-ACQUISITION.json');sources={(x['sourcePackage'],x['version']):x for x in acquisition['sources']}
        components=[];copies=[]
        def copy_file(source_dir,source_relative,relative,expected=None):
            with source_dir.open_file(source_relative) as stream:record=output.copy(relative,stream,expected)
            copies.append(record);return record['path']
        def write_bytes(relative,data):return output.write(relative,data)
        actual=paragraphs(root.read('var/lib/dpkg/status')[0])
        for row in actual:
            package=package_name(row.get('Package'));name,version=source_identity(row)
            if (name,version) not in sources:raise ValueError('Version-correct source not acquired: '+name+' '+version)
            source=sources[name,version];paths=[]
            for entry in source['files']:
                relative=portable_path(entry['path']);paths.append(copy_file(ubuntu_dir,relative,'ubuntu/'+relative,entry['sha256']))
            data,resolved=root.read('usr/share/doc/'+package+'/copyright')
            notice=write_bytes('notices/ubuntu/'+package+'/copyright',data)
            licenses=sorted(set(re.findall(r'^License:\s*(.+)$',data.decode('utf-8',errors='replace'),re.M)))
            components.append({'component':package,'binaryVersion':row['Version'],'binaryLocation':'Managed rootfs dpkg package/file lists','sourcePackage':name,'sourceVersion':version,'sourceFiles':paths,'terms':notice,'noticeResolvedRootfsPath':resolved,'embeddedLicenseLabels':licenses,'coverage':'EXACT_SOURCE_VERSION_AND_NOTICE_DELIVERED','licenseRouteReview':'Use exact embedded terms and final component disposition; not automatic legal clearance'})
        for name,member in root.entries.items():
            if name.startswith('usr/share/common-licenses/') and member.isfile():write_bytes('licenses/'+name.rsplit('/',1)[1],root.read(name)[0])
        upstream_records={x['file']:x for x in upstream_dir.load('ACQUISITION.json')['items']}
        for name in ['guacamole-client-1.6.0.tar.gz','guacamole-server-1.6.0.tar.gz','apache-tomcat-9.0.125-src.tar.gz']:
            copy_file(upstream_dir,name,'upstream/'+name,upstream_records[name]['sha256'])
        freerdp = binary_inventory.get('freerdp')
        if freerdp is not None:
            version = freerdp['version'];name = freerdp['name']
            if not isinstance(version,str) or not re.fullmatch(r'\d+\.\d+\.\d+',version) or name != f'freerdp-{version}.tar.gz':
                raise ValueError('Invalid FreeRDP source identity')
            source = copy_file(upstream_dir,name,'upstream/'+name,freerdp['sha256'])
            notice_prefix = 'usr/share/doc/hyperwatch-freerdp/'
            notices = [write_bytes('notices/freerdp/'+path.removeprefix(notice_prefix),root.read(path)[0])
                       for path in sorted(root.entries) if path.startswith(notice_prefix) and root.entries[path].isfile()]
            if not any(entry['path'] == 'notices/freerdp/LICENSE' for entry in notices):
                raise ValueError('Missing bundled FreeRDP LICENSE')
            components.append({'component':'FreeRDP','binaryVersion':version,
                               'binaryLocation':'/opt/hyperwatch-gateway/freerdp/lib',
                               'sourcePackage':'freerdp','sourceVersion':version,'sourceFiles':[source],
                               'terms':notices,'coverage':'EXACT_SOURCE_VERSION_AND_NOTICE_DELIVERED'})
        nested=nested_dir.load('MAVEN-ACQUISITION.json');nested_rows=nested_dir.load('NESTED-COMPONENTS.json')
        for row in nested:
            for entry in row['files']:
                relative=portable_path(entry['path']);expected=required_digest(entry['sha256'])
                if relative.endswith(('.pom','-sources.jar')):copy_file(nested_dir,relative,'nested/'+relative,expected)
        for p in sorted((args.nested/'parent-poms').rglob('*.pom')):
            relative=p.relative_to(args.nested).as_posix();copy_file(nested_dir,relative,'nested/'+relative)
        for p in sorted((args.nested/'embedded').rglob('*')):
            if p.is_file():
                relative=p.relative_to(args.nested).as_posix();copy_file(nested_dir,relative,'notices/nested/'+p.relative_to(args.nested/'embedded').as_posix())
        # Only the positive source snapshot, never its Git history or private receipts.
        for p in sorted(args.public_source.rglob('*')):
            relative=p.relative_to(args.public_source)
            if not p.is_file() or '.git' in relative.parts:continue
            copy_file(public_dir,relative.as_posix(),'hyperwatch-source/'+relative.as_posix())
        if file_state(rootfs_stream)!=rootfs_identity:raise ValueError('Bundle rootfs changed while being staged')
        index={'schema':1,'status':'STAGED_TECHNICAL_SOURCE_COVERAGE_REQUIRES_FINAL_COMPONENT_REVIEW','bundleManifestSha256':bundle_manifest_sha,'actualLinuxBuildCommit':binary_inventory['sourceCommit'],'actualLinuxBuildTree':binary_inventory['sourceTree'],'compositionCommit':bundle['sourceCommit'],'compositionTree':bundle['sourceTree'],'composition':binary_inventory.get('composition'),'rootfsSha256':retained['hyperwatch-gateway-rootfs.tar'][1],'runtimeBinaryCount':len(actual),'sourcePackageVersionCount':len({(x['sourcePackage'],x['sourceVersion']) for x in components}),'components':components,'nestedBinaries':nested_rows,'nestedAcquisition':nested,'delivery':'Stage alongside binary downloads; GPLv2 3(a), GPLv3 6(d) where applicable; source/replacement materials for LGPL. No new written offer. Final license elections and live equivalent access must be verified.','limitations':['Not a new installed acceptance result','Acquired source presence does not establish linking/replacement or every license condition','No public availability or publication authorization asserted']}
        index_record=write_bytes('SOURCE-DELIVERY-INDEX.json',(json.dumps(index,indent=2)+'\n').encode())
        write_bytes('README.txt',b'Corresponding-source staging. Consult SOURCE-DELIVERY-INDEX.json and hyperwatch-source/docs/CORRESPONDING-SOURCE.md.\nThe rootfs and vendor components retain their own licenses, not the first-party AGPL-3.0 license.\nSources, distro patches/build recipes, original notices and HyperWatch build/install materials are included.\nBefore public distribution complete the exact component license/route review and make this matching source material durably available alongside the binary downloads. No written offer or live availability is claimed.\n')
        paths=sorted(output.files.values(),key=lambda x:x['path'])
        write_bytes('SHA256SUMS.txt',''.join(x['sha256']+'  '+x['path']+'\n' for x in paths).encode())
        return {'status':'STAGED_TECHNICAL_COVERAGE','runtimeBinaries':len(actual),'sourceVersions':index['sourcePackageVersionCount'],'files':len(output.files),'rootfsSha256':index['rootfsSha256'],'indexSha256':index_record['sha256']}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ['bundle','ubuntu','nested','upstream','public-source','output']:parser.add_argument('--'+name,type=Path,required=True)
    print(json.dumps(stage(parser.parse_args())))
