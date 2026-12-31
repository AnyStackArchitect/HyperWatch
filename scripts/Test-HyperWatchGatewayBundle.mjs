// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs/promises';
import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';
import {verifyGatewayBundle} from '../src/gateway-bundle.mjs';

const allowed = new Set(['--bundle','--manifest-sha256','--source-commit','--source-tree']);
try {
  const args = process.argv.slice(2), values = new Map();
  if (args.length !== 8) throw new Error('Provide exactly --bundle, --manifest-sha256, --source-commit and --source-tree. This command is read-only.');
  for (let i=0;i<args.length;i+=2) {
    if (!allowed.has(args[i]) || values.has(args[i]) || !args[i+1] || args[i+1].startsWith('--')) throw new Error('Invalid or duplicate gateway verifier argument.');
    values.set(args[i],args[i+1]);
  }
  const supervisor = fileURLToPath(new URL('../src/gateway-linux-supervisor.py',import.meta.url));
  const expectedSupervisorSha256 = crypto.createHash('sha256').update(await fs.readFile(supervisor)).digest('hex');
  const evidence = await verifyGatewayBundle({directory:values.get('--bundle'),
    expectedManifestSha256:values.get('--manifest-sha256'),sourceCommit:values.get('--source-commit'),
    sourceTree:values.get('--source-tree'),expectedSupervisorSha256});
  console.log(JSON.stringify({verdict:'VERIFIED_BYTES_ONLY',...evidence}));
} catch (error) {
  // Never print raw manifests, paths, arbitrary thrown values or native errors.
  // Contract validation messages are static; filesystem details stay private.
  const message = error?.code ? 'Gateway bundle files could not be safely read.' : error.message;
  console.error(JSON.stringify({verdict:'BLOCKED',installed:false,nativeQualified:false,error:message}));
  process.exitCode = 2;
}
