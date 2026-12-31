// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

process.env.NODE_ENV ||= 'development';
process.env.HYPERWATCH_AUTH_MODE ||= 'disabled';
process.env.HYPERWATCH_ALLOW_UNAUTHENTICATED_LOOPBACK ||= 'true';
process.env.HYPERWATCH_COLLECTOR_MODE ||= 'mock';
process.env.HYPERWATCH_SEED_DEMO ||= 'true';
await import('../src/server.mjs');
