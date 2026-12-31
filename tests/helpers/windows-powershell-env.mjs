// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import path from 'node:path';

// Node sorts Windows environment keys and passes only the first spelling.
// Remove every inherited spelling before selecting PS5's stock modules.
export function windowsPowerShellEnvironment(base, executable) {
  const env=Object.fromEntries(Object.entries(base).filter(([key])=>key.toLowerCase()!=='psmodulepath'));
  env.PSModulePath=path.win32.join(path.win32.dirname(executable),'Modules');
  return env;
}
