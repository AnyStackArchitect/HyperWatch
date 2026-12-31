// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const accessClient=await readFile('src/access-groups.mjs','utf8');
const serviceIpc=await readFile('src/service-ipc.mjs','utf8');
const helper=await readFile('scripts/Start-HyperWatchHostHelper.ps1','utf8');
const operations=await readFile('scripts/HyperWatch.HelperOperations.psm1','utf8');
const manager=await readFile('scripts/Manage-HyperWatchAccessGroups.ps1','utf8');
const routes=await readFile('src/routes.mjs','utf8');
const auth=await readFile('src/auth.mjs','utf8');
const app=await readFile('public/app.js','utf8');
const bridge=await readFile('iis/HyperWatch.WindowsAuthBridge.cs','utf8');
const deploymentDocs=await readFile('docs/DEPLOYMENT-WINDOWS.md','utf8');

test('Step 12 Host Helper exposes only bounded fixed Access operations',()=>{
  for(const operation of ['AccessGroupStatus','ResolveAccessPrincipal','AddAccessMember','RemoveAccessMember']){
    assert.match(serviceIpc,new RegExp("'"+operation+"'"));
    assert.match(helper,new RegExp("'"+operation+"'"));
  }
  assert.match(accessClient,/callHostHelperOperation\(operation,payload/);
  assert.match(accessClient,/requestLimitBytes:32\*1024/);
  assert.match(operations,/WaitForExit\(15000\)/);
  assert.match(operations,/access-group operation timed out/);
  assert.match(operations,/HYPERWATCH_ACCESS_REQUEST_B64/);
  assert.doesNotMatch(helper+operations,/Invoke-Expression|Start-Process\s+[^\n]*-ArgumentList\s+\$message/i);
  assert.equal((helper.match(/while\(\$true\)/g)||[]).length,1,'Host Helper must contain exactly one service request loop');
  assert.equal((helper.match(/AccessGroupStatus/g)||[]).length,2,'AccessGroupStatus should appear once in the allowlist and once in dispatch');
  assert.match(helper,/Assert-HyperWatchAccessPayload/);
  assert.match(operations,/returned too much data/);
});

test('Step 12 Access manager contains one complete bounded helper block',()=>{
  for(const name of ['Read-AccessRequest','Assert-AccessRole','Get-DirectMembers','Get-RoleGroup','Remove-VerifiedMember','ConvertFrom-HyperWatchMemberJson','Add-HyperWatchMappedMembers']){
    assert.equal((manager.match(new RegExp('function '+name.replace(/[-]/g,'\\-')+'\\b','g'))||[]).length,1,name+' must be defined exactly once');
  }
  assert.match(manager,/\$RequestJsonBase64 -notmatch '\^\[A-Za-z0-9\+\/=\]\+\$'/);
  assert.match(manager,/FromBase64String\(\$RequestJsonBase64\)/);
  assert.match(manager,/Get-LocalGroupMember -Group \$GroupName/);
  assert.match(manager,/Remove-LocalGroupMember -Group \$GroupName -Member \$before\[0\]/);
});

test('Step 12 Access manager restricts mutation to owned Admin Operator Reader groups',()=>{
  assert.match(manager,/Assert-AccessRole/);
  assert.match(manager,/@\('Admin','Operator','Reader'\)/);
  assert.match(manager,/Get-VerifiedGroups \$state/);
  assert.match(manager,/Get-RoleGroup \$groups \$role/);
  assert.doesNotMatch(manager,/Remove-LocalGroup\s+-Name\s+\$accessRequest/i);
  assert.doesNotMatch(manager,/Add-LocalGroupMember\s+-Group\s+\$accessRequest/i);
});

test('Step 12 Access member removal refuses self lockout and requires a resolved remaining direct Admin',()=>{
  assert.match(manager,/signed-in administrator cannot remove its own direct Admin membership/i);
  assert.match(manager,/HyperWatch Administrators must retain at least one resolved direct member/);
  assert.match(manager,/if\(\$role -eq 'Admin' -and \$actor\.Value -eq \$member\.Value\)/);
  assert.match(manager,/\$resolvedRemaining=@\(\$remaining \| Where-Object \{\$_.resolved -eq \$true\}\)/);
  assert.match(manager,/if\(\$resolvedRemaining\.Count -lt 1\)/);
});

test('Step 12 Access status keeps unresolved member SIDs instead of failing the page',()=>{
  assert.match(manager,/Get-DirectMembers/);
  assert.match(manager,/resolved=\$resolved/);
  assert.match(manager,/sid=\$sid/);
  assert.match(manager,/catch\{[\s\S]*\$account=\[string\]\$member\.Name/);
  assert.match(manager,/members=@\(Get-DirectMembers \$group\.name\)/);
});

test('Step 12 Access API is Admin-only and uses live Host Helper membership operations',()=>{
  assert.match(routes,/getAccessGroupStatus\(\)/);
  assert.match(routes,/resolveAccessPrincipal\(body\)/);
  assert.match(routes,/addAccessMember\(body\)/);
  assert.match(routes,/removeAccessMember\(body,\{actorSid:req\.hyperwatchUser\?\.sid\|\|''\}\)/);
  assert.match(routes,/Legacy AD role mappings are not supported by HyperWatch 1\.3/);
  assert.match(auth,/access\.member\.add/);
  assert.match(auth,/access\.member\.remove/);
  assert.match(auth,/requiredRole:'Admin'/);
});

test('Step 12 browser Access UI manages direct local-role members and does not save AD mapping textareas',()=>{
  assert.match(app,/Manage the direct members of HyperWatch's owned local roles/);
  assert.match(app,/Nested domain-group membership/);
  assert.match(app,/Local administrator recovery/);
  assert.match(app,/fresh Windows-authenticated browser session/);
  assert.match(app,/\/api\/settings\/access\/members/);
  assert.match(app,/data-sid=/);
  assert.match(app,/Unresolved/);
  assert.doesNotMatch(app,/Save role mappings/);
  assert.doesNotMatch(app,/Map Active Directory groups to HyperWatch roles/);
});


test('Step 12 IIS bridge requires all fixed role SIDs and has no username-only compatibility path',()=>{
  assert.match(bridge,/string adminRaw = ConfigurationManager\.AppSettings\[AdminSidSetting\]/);
  assert.match(bridge,/string operatorRaw = ConfigurationManager\.AppSettings\[OperatorSidSetting\]/);
  assert.match(bridge,/string readerRaw = ConfigurationManager\.AppSettings\[ReaderSidSetting\]/);
  assert.match(bridge,/if \(string\.IsNullOrWhiteSpace\(adminRaw\) \|\|[\s\S]*string\.IsNullOrWhiteSpace\(readerRaw\)\)[\s\S]*Reject\(context, 500\)/);
  assert.doesNotMatch(bridge,/if \(!anyRoleSid\) return/);
  assert.doesNotMatch(bridge,/upgrade remains reversible/i);
  assert.match(bridge,/HTTP_X_HYPERWATCH_USER_SID/);
  assert.match(bridge,/HTTP_X_HYPERWATCH_ROLE/);
});

test('Step 12 role membership activation requires fresh Windows logon token, not just browser reload',()=>{
  assert.match(app,/sign out of Windows and sign back in/);
  assert.match(app,/new logon token with the updated group SID/);
  assert.match(app,/Reopening the browser alone does not refresh/);
  assert.match(deploymentDocs,/sign out of Windows and sign back in/);
  assert.match(deploymentDocs,/bootstrap administrator added during clean Setup/);
  assert.match(deploymentDocs,/Closing and reopening the browser alone cannot refresh/);
});
