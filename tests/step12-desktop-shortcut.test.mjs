// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';

const paths = {
  wizard: 'installer/HyperWatch.Setup.cs',
  setup: 'scripts/Setup-HyperWatch.ps1',
  uninstall: 'scripts/Uninstall-HyperWatch.ps1',
  prereq: 'scripts/HyperWatch.SetupPrerequisites.psm1',
  build: 'scripts/Build-HyperWatchPackage.ps1',
  verify: 'scripts/Test-HyperWatchPackage.ps1',
  docs: 'docs/DEPLOYMENT-WINDOWS.md'
};
const source=Object.fromEntries(await Promise.all(Object.entries(paths).map(async ([key,path])=>
  [key,await readFile(path,'utf8')])));

test('Complete page offers opt-in Launch HyperWatch, without launching merely because Setup completed',()=>{
  assert.match(source.wizard,/private readonly CheckBox launchHyperWatch = new CheckBox/);
  assert.match(source.wizard,/Text = "Launch HyperWatch when Setup closes"/);
  assert.match(source.wizard,/launchHyperWatch.Checked = false/);
  assert.match(source.wizard,/openHyperWatchLink\.Visible = canOpenHyperWatch;\s*launchHyperWatch\.Checked = false;\s*launchHyperWatch\.Visible = canOpenHyperWatch;/);
  assert.match(source.wizard,/if \(launchHyperWatch.Visible && launchHyperWatch.Checked\) OpenHyperWatch\(\)/);
  assert.match(source.wizard,/OpenHyperWatch\(\);[\s\S]{0,80}Close\(\)/);
  assert.match(source.wizard,/UseShellExecute = true/);
  assert.match(source.wizard,/openHyperWatchLink.LinkClicked \+= delegate \{ OpenHyperWatch\(\); \}/);
});

test('Launch is not offered after failure, reboot-required, or uninstall',()=>{
  const seed=source.wizard.slice(source.wizard.indexOf('private void SeedVisualProofState('),
    source.wizard.indexOf('private static void CreateVisualHandles(',source.wizard.indexOf('private void SeedVisualProofState(')));
  assert.match(seed,/terminalVariant == "failure"[\s\S]*?launchHyperWatch.Visible = false/);
  assert.match(seed,/terminalVariant == "restart-required"[\s\S]*?launchHyperWatch.Visible = false/);
  assert.match(seed,/visualAction == "Uninstall"[\s\S]*?launchHyperWatch.Visible = false/);
  assert.match(seed,/launchHyperWatch.Visible = true/);
  assert.match(source.wizard,/bool canOpenHyperWatch = success && SelectedAction\(\) != "Uninstall";/);
  assert.match(source.wizard,/if \(terminalState == "restart-required"\)\s*\{[\s\S]*?ShowResult\(false,\s*"Restart required to finish"/);
  assert.match(source.wizard,/else if \(terminalState == "failure" \|\| result\.Item1 != 0\)\s*\{[\s\S]*?ShowResult\(false,\s*"HyperWatch Setup did not complete"/);
});

test('Desktop icon is generated from the verified HyperWatch 64x64 logo, not a generic Windows icon',()=>{
  assert.match(source.build,/hyperwatch-mark-64\.png/);
  assert.match(source.build,/hyperwatch-mark\.ico/);
  assert.match(source.build,/00-00-00-40-00-00-00-40/);
  assert.match(source.build,/\[Array\]::Copy\(\$logoBytes,0,\$icoBytes,22,\$logoBytes.Length\)/);
  assert.match(source.build,/New-Object System.Drawing.Icon\(\$iconPath\)/);
  assert.match(source.verify,/public\/assets\/hyperwatch-mark\.ico/);
  assert.match(source.verify,/HyperWatch packaged desktop icon payload is malformed/);
});

test('Production install creates all-users HTTPS URL Internet Shortcut only after runtime validation',()=>{
  const install=source.setup.indexOf('function Install-HyperWatchDesktopShortcut(');
  const shortcut=source.setup.indexOf('Install-HyperWatchDesktopShortcut $state');
  const validation=source.setup.lastIndexOf('Assert-HyperWatchPostActionState $state',shortcut);
  const gateway=source.setup.indexOf('elseif($null -ne $GatewaySelection)',shortcut);
  assert.ok(install>=0 && validation>install && shortcut>validation && gateway>shortcut);
  assert.match(source.setup.slice(validation,shortcut),
    /^Assert-HyperWatchPostActionState \$state -ServicesBefore \$ordinaryMaintenanceRuntimeBefore\s*\}\s*$/);
  const maintenance=source.setup.indexOf("} elseif($Action -in @('Modify','Repair')){");
  const maintenanceEnd=source.setup.indexOf("Set-StateProperty $state 'monitoringProfile'",maintenance);
  for(const [initial,override] of [
    ['$managedFreshProvisioning=$false','$managedFreshProvisioning=$true'],
    ['$preservedGateway=$null','$preservedGateway=Get-HyperWatchStoppedManagedRepairEvidence']
  ]){
    const initialPosition=source.setup.indexOf(initial);
    const assignment=source.setup.lastIndexOf(override);
    assert.ok(initialPosition>=0 && initialPosition<maintenance,initial);
    if(override==='$managedFreshProvisioning=$true'){
      // Interrupted Repair has its own explicitly Repair-only prelude. It must
      // not be mistaken for a change to normal clean Install validation.
      const recovery=source.setup.match(/^    if\(-not \$managedMaintenance -and \$Action -ceq 'Repair' -and \$GatewayMode -cin @\('Preserve','LocalManagedWsl'\)\)\{\r?\n[\s\S]*?^    \}/m);
      assert.ok(recovery,'Interrupted recovery must remain guarded by Repair');
      const first=source.setup.indexOf(override);
      assert.ok(first>recovery.index && first<recovery.index+recovery[0].length,
        'The additional provisioning assignment must remain inside Repair recovery');
      assert.equal(source.setup.split(override).length-1,2,override);
    }else{
      assert.equal(source.setup.indexOf(override),assignment,override);
    }
    assert.ok(assignment>maintenance && assignment<maintenanceEnd,
      'Only maintenance may change the normal Install validation branch');
  }
  const done=source.setup.indexOf("Write-SetupProgress 'complete' 'success'",shortcut);
  assert.ok(done>shortcut,'Shortcut must still precede terminal success');
  assert.match(source.setup,/GetFolderPath\('CommonDesktopDirectory'\)/);
  assert.match(source.setup,/Join-Path \(\[IO\.Path\]::GetFullPath\(\$desktop\)\) 'HyperWatch\.url'/);
  assert.match(source.setup,/\$url='https:\/\/'\+\$HostName\+'\/'/);
  assert.match(source.setup,/IconFile=\$iconPath/);
  assert.match(source.setup,/public\\assets\\hyperwatch-mark\.ico/);
  assert.match(source.setup,/if\(\$Action -ne 'Install'\)\{return\}/);
  assert.match(source.setup,/if\(\$TestLocalSystem\)\{return\}/);
});

test('The actual Install validation statements prevent shortcut creation after validation failure',{
  skip:process.platform!=='win32'?'Requires Windows PowerShell 5.1 AST execution':false
},()=>{
  const script=String.raw`
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile([IO.Path]::GetFullPath('scripts/Setup-HyperWatch.ps1'),[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Setup parse failed'}
$shortcut=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.PipelineAst]-and$n.Extent.Text-ceq'Install-HyperWatchDesktopShortcut $state'},$true))
if($shortcut.Count-ne1){throw 'Could not locate the production shortcut statement'}
$prior=@($shortcut[0].Parent.Statements|Where-Object {$_.Extent.EndOffset -le $shortcut[0].Extent.StartOffset})
if($prior.Count-eq0 -or $prior[-1]-isnot[Management.Automation.Language.IfStatementAst]){throw 'Install validation/shortcut statement boundary changed'}
$flow=[scriptblock]::Create($prior[-1].Extent.Text+[Environment]::NewLine+$shortcut[0].Extent.Text)
$Action='Install';$preservedGateway=$null;$managedFreshProvisioning=$false;$state=@{};$script:calls=[Collections.Generic.List[string]]::new();$script:failValidation=$false
$initial=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.AssignmentStatementAst]-and$n.Left-is[Management.Automation.Language.VariableExpressionAst]-and$n.Left.VariablePath.UserPath-ceq'ordinaryMaintenanceRuntimeBefore'-and$n.Right.Extent.Text-ceq'@()'},$true))
if($initial.Count-ne1-or$initial[0].Extent.StartOffset-ge$prior[-1].Extent.StartOffset){throw 'Fresh Install must initialize an empty maintenance-service observation before validation'}
. ([scriptblock]::Create($initial[0].Extent.Text))
function Assert-HyperWatchPostActionState($State,[object[]]$ServicesBefore){if($ServicesBefore.Count-ne0){throw 'Fresh Install must not inherit maintenance service states'};$script:calls.Add('validate');if($script:failValidation){throw 'Injected runtime validation failure'}}
function Install-HyperWatchDesktopShortcut($State){$script:calls.Add('shortcut')}
. $flow
if(($script:calls-join',')-cne'validate,shortcut'){throw 'Successful validation did not precede shortcut'}
$script:calls.Clear();$script:failValidation=$true;$rejected=$false
try{. $flow}catch{if($_.Exception.Message-cne'Injected runtime validation failure'){throw};$rejected=$true}
if(-not$rejected-or($script:calls-join',')-cne'validate'){throw 'Validation failure allowed a shortcut'}
@{cases=2;actualProductionStatements=$true;systemResourcesMutated=$false}|ConvertTo-Json -Compress
`;
  const result=spawnSync('powershell.exe',['-NoProfile','-NonInteractive','-Command',script],{encoding:'utf8',timeout:15000});
  assert.equal(result.status,0,result.stderr+'\n'+result.stdout);
  assert.deepEqual(JSON.parse(result.stdout.trim()),{cases:2,actualProductionStatements:true,systemResourcesMutated:false});
});

test('Shortcut creation is atomic, and ownership is recorded before it can be created',()=>{
  const p=source.setup.slice(source.setup.indexOf('function Install-HyperWatchDesktopShortcut('),
    source.setup.indexOf('function Assert-HyperWatchPostActionState('));
  assert.match(p,/IO\.FileMode\]::CreateNew/);
  assert.doesNotMatch(p,/WriteAllText\(\$path/);
  assert.match(p,/Test-Path -LiteralPath \$path[\s\S]*?refusing to overwrite it/);
  assert.match(p,/createdBySetup=\$true/);
  assert.match(p,/sha256=\$hash/);
  assert.match(p,/Save-State \$State/);
  assert.ok(p.indexOf('Save-State $State')<p.indexOf('[IO.File]::Open('));
  assert.match(p,/Get-FileHash -LiteralPath \$path -Algorithm SHA256/);
});

test('Preflight blocks collisions rather than overwriting a user desktop shortcut',()=>{
  assert.match(source.prereq,/if\(\$Action -eq 'Install'\)[\s\S]*?CommonDesktopDirectory/);
  assert.match(source.prereq,/desktop-shortcut' 'All-users HyperWatch desktop shortcut' blocking/);
  assert.match(source.prereq,/Setup never overwrites existing links/);
});

test('Uninstall removes only the exact tracked shortcut, at the canonical Windows Common Desktop location',()=>{
  assert.match(source.uninstall,/\$state\.desktopShortcut/);
  assert.match(source.uninstall,/createdBySetup -ne \$true/);
  assert.match(source.uninstall,/GetFolderPath\('CommonDesktopDirectory'\)/);
  assert.match(source.uninstall,/Join-Path \(\[IO\.Path\]::GetFullPath\(\$desktop\)\) 'HyperWatch\.url'/);
  assert.match(source.uninstall,/\$shortcut\.sha256/);
  assert.match(source.uninstall,/Assert-NoManagedReparsePoint \$recordedPath 'HyperWatch desktop shortcut'/);
  assert.match(source.uninstall,/Get-FileHash -LiteralPath \$ownedDesktopShortcutPath -Algorithm SHA256/);
  assert.match(source.uninstall,/Remove-Item -LiteralPath \$ownedDesktopShortcutPath -Force -ErrorAction Stop/);
  assert.match(source.uninstall,/Preserving a modified HyperWatch desktop shortcut/);
  const ownedCheck=source.uninstall.indexOf('Preflight the fixed all-users shortcut');
  const stoppedServices=source.uninstall.indexOf('Enter-HyperWatchOffline -InstallPath');
  assert.ok(ownedCheck>=0 && stoppedServices>ownedCheck,'Shortcut ledger must be validated before runtime mutation');
});

test('Documentation describes ownership, default browser, trust warning and launch option accurately',()=>{
  assert.match(source.docs,/all-users \*\*HyperWatch\*\* desktop Internet Shortcut/);
  assert.match(source.docs,/default browser/);
  assert.match(source.docs,/modified or unrelated existing shortcut is never overwritten or deleted/);
  assert.match(source.docs,/Launch HyperWatch when Setup closes/);
});

test('Windows PowerShell 5.1 desktop shortcut prerequisite rows are contiguous parse-safe statements',()=>{
  const prefix="New-HyperWatchSetupCheck 'desktop-shortcut' 'All-users HyperWatch desktop shortcut'";
  assert.equal((source.prereq.match(/New-HyperWatchSetupCheck 'desktop-shortcut' 'All-users HyperWatch desktop shortcut'/g)||[]).length,3);
  for(const line of source.prereq.split(/\r?\n/)){
    if(!line.includes(prefix))continue;
    assert.match(line,/\$checks\.Add\(\(New-HyperWatchSetupCheck .*\)\)$/);
    assert.ok(line.includes('ready') || line.includes('blocking'));
  }
});
