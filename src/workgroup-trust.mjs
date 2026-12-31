// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {validEndpoint} from './http-utils.mjs';

// Preserve the proof-scope API used by target mutations, but do not provision
// TrustedHosts or retry. Stored credentials are HTTPS-only, so every proof has
// exactly one opportunity to reach the Collector's authenticated TLS boundary.
export async function createStoredTargetTrustScope(endpoint){
  if(!validEndpoint(endpoint)||!String(endpoint).match(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/)||String(endpoint).length>255)throw new Error('One exact stored-credential host is required.');
  let closed=false;
  return {
    async prove(run){
      if(closed)throw new Error('Stored-credential proof scope is closed.');
      return await run();
    },
    commit(){if(closed)throw new Error('Stored-credential proof scope is closed.');},
    async close(){
      closed=true;
    }
  };
}
