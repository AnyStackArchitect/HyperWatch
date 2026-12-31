// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import {execFile, spawn} from 'node:child_process';
import {once} from 'node:events';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {setTimeout as delay} from 'node:timers/promises';
import {promisify} from 'node:util';

const execute = promisify(execFile);

const harness = `
using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Threading.Tasks;
using HyperWatch.Setup;

internal static class AssessmentLifetimeFixture
{
    public static int Main(string[] args)
    {
        var method = typeof(SetupForm).GetMethod("RunAssessmentPowerShellAsync", BindingFlags.NonPublic | BindingFlags.Static);
        var arguments = new List<string> {"-NoLogo", "-NoProfile", "-NonInteractive", "-File", Path.GetFullPath(args[0])};
        var result = ((Task<Tuple<int,string>>)method.Invoke(null, new object[] {arguments, Directory.GetCurrentDirectory()})).GetAwaiter().GetResult();
        Console.Write(result.Item2);
        return result.Item1;
    }
}
`;

function isAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (error.code === 'ESRCH') return false;
    throw error;
  }
}

async function waitForChildPid(marker, parent) {
  const deadline = Date.now() + 8_000;
  while (Date.now() < deadline) {
    assert.equal(parent.exitCode, null, 'assessment launcher exited before its child started');
    try {
      const pid = Number(await fs.readFile(marker, 'utf8'));
      if (Number.isSafeInteger(pid) && pid > 0) return pid;
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
    await delay(50);
  }
  throw new Error('the read-only child did not start');
}

test('read-only Setup assessment preserves output and ends with its wizard', {
  skip: process.platform !== 'win32',
  timeout: 30_000,
}, async () => {
  const temporaryRoot = path.resolve(os.tmpdir());
  const fixture = await fs.mkdtemp(path.join(temporaryRoot, 'hw-setup-assessment-'));
  let parent;
  let childPid;
  try {
    const source = await fs.readFile('installer/HyperWatch.Setup.cs', 'utf8');
    assert.match(source, /await RunAssessmentPowerShellAsync\(args, snapshot\)/, 'the GUI must use the protected assessment launcher');
    const harnessSource = path.join(fixture, 'AssessmentLifetime.cs');
    const executable = path.join(fixture, 'AssessmentLifetime.exe');
    const script = path.join(fixture, 'read-only fixture.ps1');
    await fs.writeFile(harnessSource, harness);
    await execute(path.join(process.env.WINDIR, 'Microsoft.NET', 'Framework64', 'v4.0.30319', 'csc.exe'), [
      '/nologo', '/target:exe', '/platform:x64', '/optimize+',
      '/main:AssessmentLifetimeFixture', '/out:' + executable,
      ...['System', 'System.Core', 'System.Drawing', 'System.Security', 'System.Web.Extensions', 'System.Windows.Forms'].map(name => '/reference:' + name + '.dll'),
      path.resolve('installer/HyperWatch.Setup.cs'), path.resolve('services/OwnedProcess.cs'), harnessSource,
    ], {timeout: 12_000, windowsHide: true});

    await fs.writeFile(script, "[Console]::WriteLine('read-only result'); [Console]::Error.WriteLine('read-only detail'); exit 17\n");
    await assert.rejects(execute(executable, [script], {cwd: fixture, timeout: 8_000, windowsHide: true}), error => {
      assert.equal(error.code, 17);
      assert.match(error.stdout, /read-only result/);
      assert.match(error.stdout, /read-only detail/);
      return true;
    });

    await fs.writeFile(script, "[IO.File]::WriteAllText('child.id', [string]$PID); Start-Sleep -Seconds 60\n");
    parent = spawn(executable, [script], {cwd: fixture, windowsHide: true, stdio: 'ignore'});
    const exited = once(parent, 'exit');
    childPid = await waitForChildPid(path.join(fixture, 'child.id'), parent);
    assert.ok(isAlive(childPid), 'the child must be running before the simulated wizard interruption');
    assert.ok(parent.kill(), 'failed to terminate the owned fixture launcher');
    await exited;
    const deadline = Date.now() + 4_000;
    while (isAlive(childPid) && Date.now() < deadline) await delay(50);
    assert.ok(!isAlive(childPid), 'the read-only assessment survived its launcher');
  } finally {
    if (parent?.pid && parent.exitCode === null && parent.signalCode === null) {
      const reaped = once(parent, 'exit');
      parent.kill();
      await reaped;
    }
    if (childPid && isAlive(childPid)) process.kill(childPid);
    assert.equal(path.dirname(fixture), temporaryRoot);
    assert.ok(path.basename(fixture).startsWith('hw-setup-assessment-'));
    await fs.rm(fixture, {recursive: true, force: true, maxRetries: 4, retryDelay: 100});
  }
});
