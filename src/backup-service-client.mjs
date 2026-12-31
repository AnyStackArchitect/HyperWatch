// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {callHostHelperOperation} from './host-helper-operations.mjs';
import {createBackup} from './lifecycle.mjs';

export async function createOperatorBackup(version){
  // IIS waits 120 seconds for an answer, so report before that. The helper then
  // finishes a backup of a large database without this request.
  if(process.env.HYPERWATCH_CORE_SERVICE==='true')return (await callHostHelperOperation('CreateBackup',{}, {timeoutMs:110000})).result;
  return createBackup({appVersion:version,reason:'operator-ui'});
}
