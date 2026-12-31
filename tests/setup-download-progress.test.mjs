// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';

const run=promisify(execFile);
const setupCs=await fs.readFile('installer/HyperWatch.Setup.cs','utf8');
const downloads=await fs.readFile('scripts/HyperWatch.IisPrerequisiteDownloads.psm1','utf8');
const prepare=await fs.readFile('scripts/Prepare-HyperWatchPrerequisites.ps1','utf8');
const setupPs=await fs.readFile('scripts/Setup-HyperWatch.ps1','utf8');
const resume=await fs.readFile('scripts/HyperWatch.SetupResume.ps1','utf8');
const protectedState=await fs.readFile('scripts/HyperWatch.ProtectedState.psm1','utf8');
const packageBuilder=await fs.readFile('scripts/Build-HyperWatchPackage.ps1','utf8');

test('the wizard streams each progress record into the details box while Setup runs',()=>{
  assert.match(setupCs,/foreach \(var record in newRecords\) AppendProgressDetail\(record\);/);
  assert.match(setupCs,/if \(newRecords != null && sequence > lastSequence\) newRecords\.Add\(record\);/);
  // Process output is appended at the end instead of replacing the live log.
  assert.doesNotMatch(setupCs,/detailsBox\.Text = result\.Item2;/);
  assert.match(setupCs,/AppendDetail\("Setup output:"/);
});

test('the wizard says downloads need internet access and shows download progress',()=>{
  assert.match(setupCs,/Downloading needs internet access to download\.microsoft\.com \(IIS modules\) and github\.com \(WSL\)/);
  assert.match(setupCs,/private readonly ProgressBar downloadBar = new ProgressBar\(\);/);
  assert.match(setupCs,/ShowDownloadProgress\(downloadStatusPath\);/);
  assert.match(setupCs,/runId \+ "\.download\.json"/);
  // The status file is display-only and bounded.
  assert.match(setupCs,/info\.Length <= 4096/);
  assert.match(setupPs,/-DownloadStatusPath',\(Join-Path \$ProgressRoot \(\$RunId\+'\.download\.json'\)\)/);
  assert.match(setupPs,/This needs internet access and can take several minutes on a slow connection\./);
  assert.match(prepare,/Save-HyperWatchIisOfficialMsi -FileName \$fileName -DestinationDirectory \$directory -StatusPath \$DownloadStatusPath/);
  assert.match(prepare,/Write-HyperWatchDownloadStatus -Path \$DownloadStatusPath[^\n]*-State 'downloading'/);
});

test('download status writes replace the whole file and never pass $null as a .NET string',()=>{
  assert.match(downloads,/\[IO\.File\]::Replace\(\$temp,\$Path,\[NullString\]::Value\)/);
  assert.match(downloads,/Export-ModuleMember -Function [^\n]*Write-HyperWatchDownloadStatus/);
});

test('Windows PowerShell 5.1 rewrites the download status file each time',{skip:process.platform!=='win32'},async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hw-download-status-'));
  try{
    const status=path.join(dir,'run.download.json');
    const script=[
      "$ErrorActionPreference='Stop'",
      `Import-Module '${path.resolve('scripts/HyperWatch.IisPrerequisiteDownloads.psm1').replace(/'/g,"''")}' -Force`,
      `$p='${status.replace(/'/g,"''")}'`,
      "Write-HyperWatchDownloadStatus -Path $p -FileName 'a.msi' -ProductName 'A' -SourceHost 'download.microsoft.com' -Bytes 0 -Total 100 -State 'downloading'",
      "Write-HyperWatchDownloadStatus -Path $p -FileName 'a.msi' -ProductName 'A' -SourceHost 'download.microsoft.com' -Bytes 40 -Total 100 -State 'downloading'",
      "Write-HyperWatchDownloadStatus -Path $p -FileName 'a.msi' -ProductName 'A' -SourceHost 'download.microsoft.com' -Bytes 100 -Total 100 -State 'verified'"
    ].join('\n');
    await run('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-Command',script],{windowsHide:true});
    const record=JSON.parse((await fs.readFile(status,'utf8')).replace(/^\uFEFF/,''));
    assert.equal(record.state,'verified');
    assert.equal(record.bytes,100);
    assert.deepEqual((await fs.readdir(dir)).sort(),['run.download.json']);
  }finally{await fs.rm(dir,{recursive:true,force:true});}
});

test('the details box shows Setup is still working during long quiet steps',()=>{
  assert.match(setupCs,/quietClock\.Elapsed\.TotalSeconds >= 30/);
  assert.match(setupCs,/AppendDetail\("Still working: "/);
  assert.doesNotMatch(setupCs,/detailsBox\.Text \+=/);
});

test('after a requested restart, Setup reopens itself once for the signed-in administrator',()=>{
  const restart=setupCs.slice(setupCs.indexOf('if (terminalState == "restart-required")'),setupCs.indexOf('else if (terminalState == "failure" || result.Item1 != 0)'));
  assert.match(restart,/RetainVerifiedPackageForResume\(snapshot\)[\s\S]*RegisterResumeAfterRestart\(resume\)[\s\S]*snapshot = null;/);
  // If the task cannot be created, the operator is still told to resume by hand.
  assert.match(restart,/open HyperWatch Setup, select Resume and choose Next\./);
  // One logon task for this user only, interactive, no stored password.
  assert.match(setupCs,/<LogonTrigger><Enabled>true<\/Enabled><UserId>" \+ xml\(binding\.UserSid\) \+ "<\/UserId><\/LogonTrigger>/);
  assert.match(setupCs,/<LogonType>InteractiveToken<\/LogonType><RunLevel>HighestAvailable<\/RunLevel>/);
  assert.match(setupCs,/Environment\.SpecialFolder\.System\), "schtasks\.exe"\)/);
  const registration=setupCs.slice(setupCs.indexOf('private static void RegisterResumeAfterRestart('),setupCs.indexOf('internal static void RemoveResumeTask()'));
  assert.doesNotMatch(registration,/Application\.ExecutablePath/);
  assert.match(registration,/string command = WindowsPowerShellPath\(\);[\s\S]*AssertDelayedTaskPathCustody\(command\);/);
  assert.match(registration,/<Command>" \+ xml\(command\)[\s\S]*<Arguments>" \+ xml\(arguments\)[\s\S]*<WorkingDirectory>" \+ xml\(Environment\.SystemDirectory\)/);
  assert.match(setupCs,/Directory\.Move\(snapshot, target\)[\s\S]*AssertProtectedPackageDirectory\(target\)/);
  assert.match(setupCs,/Staged HyperWatch Setup does not match the running bootstrapper/);
  assert.match(packageBuilder,/'scripts\/HyperWatch\.SetupResume\.ps1'/);

  // The delayed launcher re-establishes package custody and checkpoint identity
  // before a freshly verified snapshot becomes the interactive Setup process.
  assert.match(resume,/Assert-HyperWatchInstalledExecutionTrust -Path \$package/);
  assert.match(resume,/Assert-HyperWatchStateObject -Path \$statePath/);
  assert.match(protectedState,/i\.Links != 1/);
  for(const expected of ['$ExpectedLauncherSha256','$ExpectedModuleSha256','$ExpectedSetupSha256','$ExpectedTrustSha256','$ExpectedManifestSha256']){
    assert.ok(resume.includes(expected),`resume launcher must validate ${expected}`);
  }
  assert.match(resume,/pendingRunId[\s\S]*pendingAction[\s\S]*rebootRequired[\s\S]*restartPackageManifestSha256/);
  assert.match(resume,/Get-AuthenticodeSignature -LiteralPath \$setup[\s\S]*Get-AuthenticodeSignature -LiteralPath \$trust/);
  assert.match(resume,/& \$setup '--stage-package-for-resume' \| ForEach-Object[\s\S]*Assert-HyperWatchInstalledExecutionTrust -Path \$stage[\s\S]*Start-Process -FilePath \$stagedSetup/);
  // The wizard removes the task whenever it starts, so it runs at most once.
  const main=setupCs.slice(setupCs.indexOf('private static int Main(string[] args)'));
  assert.ok(main.indexOf('SetupForm.RemoveResumeTask();')>main.indexOf('return SetupForm.RunUnattended(args[1]);'));
  assert.ok(main.indexOf('SetupForm.RemoveResumeTask();')<main.indexOf('Application.Run(new SetupForm());'));
  assert.match(setupCs,/RemoveResumeTask\(\)[\s\S]*DeleteRetainedResumePackages\(\)/);
  // Nothing may be added to the Setup state folder: Uninstall refuses unknown entries there.
  assert.match(setupCs,/Path\.Combine\(Path\.GetDirectoryName\(stateRoot\), ResumePackagePrefix \+ runId/);
  // A successful command line run leaves no task behind. After any other result the task may still be needed.
  const unattended=setupCs.slice(setupCs.indexOf('internal static int RunUnattended('),setupCs.indexOf('private static string UnattendedFailureJson('));
  assert.match(unattended,/if \(result\.Item1 == 0\) RemoveResumeTask\(\);[\s\S]*return result\.Item1;/);
  assert.equal(unattended.split('RemoveResumeTask').length,2);
  // Without a pending run the launcher cleans up and ends without a message. A pending run with a wrong checkpoint still reports it.
  const quiet=resume.slice(resume.indexOf('$pending=Test-Path -LiteralPath $statePath'),resume.indexOf('Protected resume checkpoint no longer authorizes'));
  assert.match(quiet,/pendingRunId -ceq \$RunId[\s\S]*if\(-not \$pending\)\{\s*try\{Remove-HyperWatchResumeTree \$package \$expectedPackage\}catch\{\}\s*exit 0\s*\}/);
  assert.ok(resume.indexOf('Protected resume requires the original elevated administrator identity')<resume.indexOf('if(-not $pending)'));
  // Files are hashed before any of them is loaded, and the task never repeats.
  assert.ok(resume.indexOf('Protected resume file hash changed')<resume.indexOf('Import-Module $module'));
  assert.ok(resume.indexOf("/Delete /F /TN 'HyperWatch Setup Resume'")<resume.indexOf('$expectedPackage'));
});

test('network failures are retried automatically, integrity failures are not',{skip:process.platform!=='win32'},async()=>{
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'hw-download-retry-'));
  try{
    const status=path.join(dir,'run.download.json').replace(/'/g,"''");
    const script=[
      "$ErrorActionPreference='Stop'",
      `Import-Module '${path.resolve('scripts/HyperWatch.IisPrerequisiteDownloads.psm1').replace(/'/g,"''")}' -Force`,
      "$script:n=0",
      `$r=Invoke-HyperWatchDownloadWithRetry -StatusPath '${status}' -FileName 'a.msi' -ProductName 'A' -SourceHost 'github.com' -Total 10 -DelaySeconds 0 -Download {$script:n++;if($script:n -lt 3){throw 'WSL_DOWNLOAD_TIMEOUT'};'done'}`,
      "$transient=\"$r/$script:n\"",
      "$script:n=0",
      "try{Invoke-HyperWatchDownloadWithRetry -DelaySeconds 0 -Download {$script:n++;throw 'Downloaded IIS prerequisite failed pinned SHA-256 or Microsoft Authenticode verification.'}}catch{}",
      "$integrity=$script:n",
      "$script:n=0",
      "try{Invoke-HyperWatchDownloadWithRetry -DelaySeconds 0 -Download {$script:n++;throw 'WSL_DOWNLOAD_TIMEOUT'}}catch{$last=$_.Exception.Message}",
      "@{transient=$transient;integrity=$integrity;exhausted=$script:n;last=$last}|ConvertTo-Json -Compress"
    ].join('\n');
    const {stdout}=await run('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-Command',script],{windowsHide:true});
    const result=JSON.parse(stdout.trim());
    assert.equal(result.transient,'done/3');
    assert.equal(result.integrity,1);
    assert.equal(result.exhausted,3);
    assert.equal(result.last,'WSL_DOWNLOAD_TIMEOUT');
    assert.equal(JSON.parse((await fs.readFile(path.join(dir,'run.download.json'),'utf8')).replace(/^\uFEFF/,'')).state,'retrying');
  }finally{await fs.rm(dir,{recursive:true,force:true});}
});

test('a dropped or refused download reports its real cause and offers a retry',{skip:process.platform!=='win32'},async()=>{
  const script=[
    "$ErrorActionPreference='Stop'",
    `Import-Module '${path.resolve('scripts/HyperWatch.IisPrerequisiteDownloads.psm1').replace(/'/g,"''")}' -Force`,
    "$reset=[AggregateException]::new([IO.IOException]::new('Unable to read data from the transport connection.'))",
    "$late=[AggregateException]::new([Threading.Tasks.TaskCanceledException]::new())",
    "$reasons=@($reset,$late)|ForEach-Object {Get-HyperWatchDownloadFailureReason $_}",
    "$retry=@('WSL_OFFICIAL_ACQUISITION_FAILED: '+$reasons[0];'WSL_OFFICIAL_ACQUISITION_FAILED: '+$reasons[1];'WSL_DOWNLOAD_INCOMPLETE';'Microsoft prerequisite endpoint returned HTTP 503; redirects are not accepted.')|ForEach-Object {Test-HyperWatchRetryableDownloadFailure $_}",
    "$stop=@('Microsoft prerequisite endpoint returned HTTP 302; redirects are not accepted.','Microsoft prerequisite endpoint returned HTTP 404; redirects are not accepted.','WSL_DOWNLOADED_INPUT_NOT_VERIFIED','WSL_OFFICIAL_REDIRECT_REJECTED')|ForEach-Object {Test-HyperWatchRetryableDownloadFailure $_}",
    "@{reasons=@($reasons);retry=@($retry);stop=@($stop)}|ConvertTo-Json -Compress"
  ].join('\n');
  const {stdout}=await run('powershell.exe',['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-Command',script],{windowsHide:true});
  const result=JSON.parse(stdout.trim());
  assert.deepEqual(result.reasons,['Unable to read data from the transport connection','The connection timed out before the server answered']);
  assert.deepEqual(result.retry,[true,true,true,true]);
  assert.deepEqual(result.stop,[false,false,false,false]);
});

test('downloads allow slow links but stop on a stalled one, then let the administrator retry',()=>{
  assert.match(downloads,/\[ValidateRange\(1,1800000\)\]\[int\]\$StallMilliseconds=60000/);
  assert.match(downloads,/\$read\.Wait\(\[Math\]::Min\(\$remaining,\$StallMilliseconds\)\)/);
  assert.match(prepare,/\$remaining=1800000-\[int\]\$watch\.ElapsedMilliseconds/);
  assert.match(prepare,/\$read\.Wait\(\[Math\]::Min\(\$remaining,60000\)\)/);
  assert.match(prepare,/Invoke-HyperWatchDownloadWithRetry @retry -Download \{Save-HyperWatchIisOfficialMsi /);
  assert.match(prepare,/Invoke-HyperWatchDownloadWithRetry @retry -Download \{Save-WslOfficialMsi /);
  assert.match(setupPs,/\[Windows\.Forms\.MessageBoxButtons\]::RetryCancel/);
  assert.match(setupPs,/-not\(Test-HyperWatchRetryableDownloadFailure \(\[string\]\$result\.failure\)\)\)\{break\}/);
  assert.match(setupCs,/state == "retrying"\) text = "The connection to "/);
});

test('the certificate button shows elapsed time, and a restart-required result offers Restart now',()=>{
  assert.match(setupCs,/certificateProgress\.Text = step \+ "\.\.\. "/);
  assert.match(setupCs,/certificateTimer\.Stop\(\);/);
  const restart=setupCs.slice(setupCs.indexOf('if (terminalState == "restart-required")'),setupCs.indexOf('else if (terminalState == "failure" || result.Item1 != 0)'));
  assert.match(restart,/The install resumes after the restart to complete\. When you sign in again, HyperWatch Setup reopens by itself: select Resume and choose Next\./);
  assert.match(restart,/restartNowButton\.Visible = true;/);
  assert.match(setupCs,/SpecialFolder\.System\), "shutdown\.exe"\)/);
  assert.match(setupCs,/Arguments = "\/r \/t 5 \/d p:4:2 /);
  // Restart asks first, and a reopened Setup preselects Resume.
  assert.match(setupCs,/"Restart this server now\?"/);
  assert.match(setupCs,/action\.Items\.Contains\("Resume"\) \? action\.Items\.IndexOf\("Resume"\) : 0/);
});
