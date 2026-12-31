// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {accessOperationErrorMessage} from '../src/access-groups.mjs';

test('Unresolvable sign-in account gets server-local guidance without native exception or stack',()=>{
  const failure=new Error('Access principal could not be resolved to one Windows SID: Exception calling "Translate" with "1" argument(s): "Some or all identity references could not be translated." At C:\\Program Files\\HyperWatch\\scripts\\Manage-HyperWatchAccessGroups.ps1:94 char:9 + CategoryInfo: OperationStopped + FullyQualifiedErrorId: Access principal');
  const message=accessOperationErrorMessage(failure);
  assert.match(message,/could not be resolved on the HyperWatch server/);
  assert.match(message,/local to this server or a reachable trusted domain/);
  assert.match(message,/Add Hyper-V Environment, under Stored credential/);
  assert.doesNotMatch(message,/Exception|Translate|CategoryInfo|FullyQualifiedErrorId|\.ps1|C:\\/);
});

test('Sign-in resolution failure stays a rejection and preserves unrelated access safeguards',()=>{
  const denied='HyperWatch Administrators must retain at least one resolved direct member.';
  assert.equal(accessOperationErrorMessage(new Error(denied)),denied);
  assert.equal(accessOperationErrorMessage(new Error('HyperWatch IPC server authentication failed.')),'HyperWatch IPC server authentication failed.');
});
