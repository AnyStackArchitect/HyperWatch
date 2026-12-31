// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export const MIN_NODE_22_VERSION = '22.23.5';
export const MIN_NODE_24_VERSION = '24.24.0';

function parseVersion(value) {
  const match = String(value || '').trim().match(/^(\d+)\.(\d+)\.(\d+)(?:[-+].*)?$/);
  if (!match) return null;
  return match.slice(1, 4).map(Number);
}

function compareVersions(left, right) {
  for (let index = 0; index < 3; index++) {
    if (left[index] > right[index]) return 1;
    if (left[index] < right[index]) return -1;
  }
  return 0;
}

export function nodeVersionAtLeast(value, minimum) {
  const actual = parseVersion(value);
  const floor = parseVersion(minimum);
  return Boolean(actual && floor && compareVersions(actual, floor) >= 0);
}

export function supportedNodeVersion(value) {
  const actual = parseVersion(value);
  if (!actual) return false;
  if (actual[0] === 22) return nodeVersionAtLeast(value, MIN_NODE_22_VERSION);
  if (actual[0] === 24) return nodeVersionAtLeast(value, MIN_NODE_24_VERSION);
  return false;
}

export function assertSupportedNodeVersion(value = process.versions.node) {
  if (!supportedNodeVersion(value)) {
    throw new Error(`HyperWatch requires Node.js ${MIN_NODE_22_VERSION}+ within 22.x or ${MIN_NODE_24_VERSION}+ within 24.x. Found ${String(value || 'unknown')}.`);
  }
  return value;
}
