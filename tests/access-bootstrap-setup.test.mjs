// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const setup=await readFile('scripts/Setup-HyperWatch.ps1','utf8');
const install=await readFile('scripts/Install-HyperWatch.ps1','utf8');
const publishing=await readFile('scripts/Install-HyperWatchIisPublishing.ps1','utf8');
const webConfig=await readFile('config/iis-hyperwatch.web.config.example','utf8');

test('clean Setup bootstraps fixed local role groups instead of requiring an AD Admin mapping',()=>{
  assert.match(setup,/BootstrapAdministrator/);
  assert.match(setup,/Manage-HyperWatchAccessGroups\.ps1'.*?-Mode Ensure/s);
  assert.match(setup,/authorizationMode='bridge-role'/);
  assert.doesNotMatch(
    setup.slice(setup.indexOf("if($Action -eq 'Install'){"),setup.indexOf("} elseif($Action -eq 'Upgrade'){")),
    /AdminGroup is required for Install/
  );
});

test('clean Setup passes exact group SIDs into the bridge-role install path',()=>{
  assert.match(setup,/-AdminGroupSid/);
  assert.match(setup,/-OperatorGroupSid/);
  assert.match(setup,/-ReaderGroupSid/);
  assert.match(install,/Bridge-role authorization requires Admin, Operator, and Reader local group SIDs/);
  assert.match(install,/HYPERWATCH_GROUP_SOURCE/);
  assert.match(install,/AuthorizationMode/);
});

test('IIS protected config carries role SIDs only when all three are supplied',()=>{
  assert.match(publishing,/IIS role-group SID test configuration must supply either zero SIDs or Admin, Operator, and Reader SIDs together/);
  assert.match(publishing,/Production IIS publication requires Admin, Operator, and Reader HyperWatch local role-group SIDs/);
  assert.match(publishing,/role-group SIDs must be distinct/);
  assert.match(webConfig,/HyperWatchAdminGroupSid/);
  assert.match(webConfig,/HyperWatchOperatorGroupSid/);
  assert.match(webConfig,/HyperWatchReaderGroupSid/);
});

test('failed clean install removes only SID-owned access groups created in this run',()=>{
  assert.match(setup,/AccessGroupsCreatedThisRun/);
  assert.match(setup,/Mode RemoveOwned/);
  assert.match(setup,/clean-install rollback could not remove HyperWatch-owned local access groups/);
});
