// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {connectionFailureDetails,connectionFailureKind} from '../public/connection-feedback.js';
test('connection feedback preserves actual alert, collection and diagnostic failure details without the active password',()=>{
  const details=connectionFailureDetails({collectionError:'WinRM failed with fixture-secret',collectionAlerts:[{title:'Standalone discovery unavailable',message:'Stored-credential WinRM requires HTTPS; HTTP fallback is disabled.'}],diagnostics:{checks:[{id:'tcp',ok:true,detail:'reachable'},{name:'CIM',ok:false,message:'Access denied'}]}},{password:'fixture-secret'});
  assert.equal(details.length,3);
  assert.match(details.join(' '),/\[redacted\].*requires HTTPS.*Access denied/);
  assert.doesNotMatch(details.join(' '),/fixture-secret|reachable/);
  assert.equal(connectionFailureKind(details),'A stored credential needs WinRM over HTTPS on this host');
});
test('connection feedback distinguishes verified failure categories and leaves missing evidence incomplete',()=>{
  for(const [message,expected] of [
    ['WinRM connection refused','Remote connection failed'],
    ['Authentication failed','Windows authentication failed'],
    ['Hyper-V permission denied','Required monitoring permissions were denied'],
    ['CIM provider missing','Hyper-V CIM/WMI collection failed'],
    ['Stable identity mismatch','Stable host identity could not be confirmed'],
    ['Request timed out','Connection test timed out'],
    ['', 'Required monitoring evidence is incomplete']
  ])assert.equal(connectionFailureKind([message]),expected);
  assert.deepEqual(connectionFailureDetails(null),[]);
});
