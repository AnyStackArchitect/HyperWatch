// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

const read=path=>readFileSync(new URL(`../${path}`,import.meta.url),'utf8');

// HW-16: a VM with a pass-through physical disk reports a descriptive Path such as
// "Disk 1 64.00 GB Bus 0 Lun 1 Target 0" and a DiskNumber. Get-VHD cannot read it,
// so the cluster access check and the cluster snapshot must skip it, as the
// standalone scripts do (behaviour covered by standalone-remote-serialization.ps1).
test('cluster VHD reads skip pass-through physical disks (HW-16)',()=>{
  const access=read('collector/Test-HyperWatchClusterAccess.ps1');
  assert.match(access,/if \(\$disk\.Path -and \$null -eq \$disk\.DiskNumber\) \{ \$null = Get-HyperWatchVhd/);
  const snapshot=read('collector/Get-HyperWatchSnapshot.ps1');
  assert.match(snapshot,/if \(\$null -ne \$disk\.DiskNumber\) \{ continue \}\s+try \{\s+\$vhd = Get-HyperWatchVhd -CimSession \$connection\.CimSession/);
});

test('standalone VHD reads skip pass-through physical disks (HW-16)',()=>{
  assert.match(read('collector/Test-HyperWatchStandaloneAccess.Remote.ps1'),/if\(\$disk\.Path -and \$null -eq \$disk\.DiskNumber\)\{\$null=Get-HwVhd/);
  assert.match(read('collector/Get-HyperWatchStandaloneSnapshot.Remote.ps1'),/if\(-not \$disk\.Path -or \$null -ne \$disk\.DiskNumber\)\{continue\}/);
});
