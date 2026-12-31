# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

"""Fail-closed listener inspection for Linux /proc's little-endian address words."""
import ipaddress

def validate_listeners(tcp,tcp6,*,require_ipv4_web=False):
    listeners={}
    for content,words in ((tcp,1),(tcp6,4)):
        for line in content.splitlines()[1:]:
            fields=line.split()
            if len(fields)<4:
                raise RuntimeError('Malformed Linux socket metadata')
            if fields[3]!='0A':
                continue
            raw,port=fields[1].split(':')
            if len(raw)!=words*8:
                raise RuntimeError('Malformed listener address')
            binary=b''.join(bytes.fromhex(raw[index:index+8])[::-1] for index in range(0,len(raw),8))
            address=ipaddress.ip_address(binary)
            if isinstance(address,ipaddress.IPv6Address) and address.ipv4_mapped:
                address=address.ipv4_mapped
            port=int(port,16)
            # Linux can accept IPv4 traffic on a mapped IPv6 socket while the
            # installed Windows WSL localhost relay exposes no IPv4 endpoint.
            # The package smoke must prove the socket family as well as scope.
            if require_ipv4_web and port==8080 and words!=1:
                raise RuntimeError('Gateway web listener requires an IPv4 socket for Windows forwarding')
            if str(address) not in ('127.0.0.1','::1') or port not in (4822,8080) or port in listeners:
                raise RuntimeError('Unexpected or duplicate gateway listener')
            listeners[port]=str(address)
    if set(listeners)!={4822,8080}:
        raise RuntimeError('Missing gateway loopback listeners')
    return listeners
