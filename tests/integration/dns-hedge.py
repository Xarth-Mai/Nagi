#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Emit a tar stream for the isolated DNS scheduling fixture."""
import io
from pathlib import Path
import sys
import tarfile

here = Path(__file__).resolve().parent
selector = here.parents[1] / 'packages/nagi/files/usr/lib/nagi/dns-select.uc'
files = {
    'dns-select.uc': selector.read_bytes(),
    'fixture.uc': (here / 'dns-hedge.uc').read_bytes(),
    'config.uc': b'''export const selectDnsPort=62085,directDnsPort=62086,foreignDnsPort=62087;
export function require(v,m){if(!v)die(m);};
''',
    'cn-ipv4.txt': b'1.0.0.0/8\n',
    'cn-ipv6.txt': b'2400::/12\n',
}
with tarfile.open(fileobj=sys.stdout.buffer, mode='w|') as tar:
    for name, data in files.items():
        member = tarfile.TarInfo(name)
        member.size = len(data)
        tar.addfile(member, io.BytesIO(data))
