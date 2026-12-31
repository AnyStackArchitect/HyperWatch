// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import fs from 'node:fs/promises';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const copyright = 'Copyright (c) 2026 Eric Black';
const spdx = 'SPDX-License-Identifier: AGPL-3.0-only';
const upstream = relative => relative.startsWith('src/vendor/') || relative.startsWith('public/vendor/') ||
  relative.startsWith('THIRD-PARTY-NOTICES/Node.') || relative.startsWith('docs/third-party/');
// Kept byte for byte as evidence, so its attribution is in the inventory and not in the file.
const evidence = new Set(['tests/accepted/HyperWatch-139-Clipboard-Regression.mjs']);
const alternate = relative => evidence.has(relative) || /\.(?:json|jsonl|png|ico|jpg|jpeg|gif|woff2?)$/i.test(relative);
function decode(bytes) {
  if (bytes[0] === 0xff && bytes[1] === 0xfe) return new TextDecoder('utf-16le',{fatal:true}).decode(bytes);
  if (bytes[0] === 0xfe && bytes[1] === 0xff) return new TextDecoder('utf-16be',{fatal:true}).decode(bytes);
  return new TextDecoder('utf-8',{fatal:true}).decode(bytes);
}
export async function checkSourceAttribution(source, selected) {
  const manifest = JSON.parse(await fs.readFile(path.join(source,'FIRST-PARTY-ATTRIBUTION.json'),'utf8'));
  if (manifest.schemaVersion !== 1 || manifest.copyright !== copyright || manifest.spdx !== 'AGPL-3.0-only' || !Array.isArray(manifest.entries)) {
    throw new Error('Invalid first-party attribution inventory');
  }
  const entries = new Map();
  for (const entry of manifest.entries) {
    if (typeof entry.path !== 'string' || entries.has(entry.path) || !entry.reason || !entry.ownership || !entry.placement) throw new Error('Invalid or duplicate attribution entry');
    entries.set(entry.path,entry);
  }
  for (const relative of selected) {
    const entry = entries.get(relative);
    if (!entry) throw new Error('Missing attribution inventory entry: '+relative);
    if (relative === 'LICENSE') continue;
    if (upstream(relative)) {
      if (entry.ownership.startsWith('first-party')) throw new Error('Vendor file relabeled as first-party: '+relative);
      continue;
    }
    if (relative.endsWith('.patch')) {
      if (!entry.ownership.includes('third-party')) throw new Error('Upstream patch attribution lost: '+relative);
      continue;
    }
    if (!entry.ownership.startsWith('first-party')) throw new Error('Unreviewed ownership exclusion: '+relative);
    if (alternate(relative)) {
      if (entry.placement !== 'root-license-and-inventory') throw new Error('Invalid alternate attribution: '+relative);
      continue;
    }
    const bytes = await fs.readFile(path.join(source,...relative.split('/')));
    const preamble = decode(bytes).slice(0,4096);
    if (entry.placement !== 'inline' || !/^\s*(?:\/\/|#|\/\*|\*|<!--)\s*Copyright \(c\) 2026 Eric Black\s*$/m.test(preamble) || !/^\s*(?:\/\/|#|\*)?\s*SPDX-License-Identifier: AGPL-3\.0-only(?:\s*(?:\*\/|-->))?\s*$/m.test(preamble)) {
      throw new Error('Missing first-party copyright/SPDX header: '+relative);
    }
  }
  return {files:selected.length,inventoryEntries:entries.size,license:'AGPL-3.0-only'};
}
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const source = path.resolve(process.argv[2] || '.');
  const inventory = JSON.parse(await fs.readFile(path.join(source,'FIRST-PARTY-ATTRIBUTION.json'),'utf8'));
  console.log(JSON.stringify(await checkSourceAttribution(source,inventory.entries.map(entry=>entry.path))));
}
