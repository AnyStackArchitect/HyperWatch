// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
const directory=new URL('../../public/',import.meta.url).pathname;
// Node imports browser modules as file: URLs. Assert their actual package base
// before mapping to the Core-relative route understood by operation fakes.
// Real /app/ HTTP publication is exercised separately by the browser harness.
export function canonicalManagedPublicationPath(value){
  assert.equal(typeof value,'string');assert.ok(value.startsWith(directory),value);
  return '/'+value.slice(directory.length);
}
export const expectedManagedPublicationPath=value=>directory+value.replace(/^\//,'');
