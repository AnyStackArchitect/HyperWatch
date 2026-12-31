# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param(
    [ValidateSet('Status','Validate','Apply','Restart','Server')]
    [string]$Mode = 'Status',
    [string]$TaskName = 'HyperWatch',
    [string]$PipeName = 'HyperWatchCollectionIdentity',
    [string]$ConfigPath = '',
    [string]$DataPath = '',
    [string]$LogPath = ''
)
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$InformationPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$PowerShellExe=Join-Path ([Environment]::GetFolderPath('System')) 'WindowsPowerShell\v1.0\powershell.exe'
$IcaclsExe=Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe'
if(-not(Test-Path -LiteralPath $PowerShellExe -PathType Leaf)){throw 'Windows PowerShell was not found in System32.'}
if(-not(Test-Path -LiteralPath $IcaclsExe -PathType Leaf)){throw 'icacls.exe was not found in System32.'}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.Offline.psm1') -Force -ErrorAction Stop

if(-not ('HyperWatch.NativePipe' -as [type])){
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace HyperWatch {
    public static class NativePipe {
        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        public static extern bool GetNamedPipeClientProcessId(IntPtr Pipe, out uint ClientProcessId);
    }
}
'@ -ErrorAction Stop
}


if(-not ('HyperWatch.NativeProcess' -as [type])){
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace HyperWatch {
    public sealed class NativeProcessSnapshot {
        public int ProcessId { get; set; }
        public int ParentProcessId { get; set; }
        public string ExecutablePath { get; set; }
        public string CommandLine { get; set; }
        public DateTime CreationDate { get; set; }
    }

    public static class NativeProcess {
        private const uint ProcessQueryLimitedInformation = 0x1000;
        private const uint ProcessVmRead = 0x0010;
        private const int ProcessBasicInformation = 0;
        private const int ProcessCommandLineInformation = 60;
        private const int StatusInfoLengthMismatch = unchecked((int)0xC0000004);

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessBasicInfo {
            public IntPtr Reserved1;
            public IntPtr PebBaseAddress;
            public IntPtr Reserved2_0;
            public IntPtr Reserved2_1;
            public IntPtr UniqueProcessId;
            public IntPtr InheritedFromUniqueProcessId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct UnicodeString {
            public ushort Length;
            public ushort MaximumLength;
            public IntPtr Buffer;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NativeFileTime {
            public uint Low;
            public uint High;
        }

        [DllImport("kernel32.dll", SetLastError=true)]
        private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, uint processId);

        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool QueryFullProcessImageName(
            IntPtr process,
            uint flags,
            StringBuilder executablePath,
            ref uint size
        );

        [DllImport("kernel32.dll", SetLastError=true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetProcessTimes(
            IntPtr process,
            out NativeFileTime creation,
            out NativeFileTime exit,
            out NativeFileTime kernel,
            out NativeFileTime user
        );

        [DllImport("ntdll.dll")]
        private static extern int NtQueryInformationProcess(
            IntPtr process,
            int processInformationClass,
            IntPtr processInformation,
            int processInformationLength,
            out int returnLength
        );

        private static void ThrowNtStatus(string operation, int status) {
            throw new InvalidOperationException(
                operation + " failed with NTSTATUS 0x" + unchecked((uint)status).ToString("X8") + "."
            );
        }

        private static ProcessBasicInfo ReadBasicInformation(IntPtr process) {
            int size=Marshal.SizeOf(typeof(ProcessBasicInfo));
            IntPtr buffer=Marshal.AllocHGlobal(size);
            try {
                int returned;
                int status=NtQueryInformationProcess(
                    process,
                    ProcessBasicInformation,
                    buffer,
                    size,
                    out returned
                );
                if(status < 0) {
                    ThrowNtStatus("Process lineage query",status);
                }
                return (ProcessBasicInfo)Marshal.PtrToStructure(buffer,typeof(ProcessBasicInfo));
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
        }

        private static string ReadCommandLine(IntPtr process) {
            int needed;
            int status=NtQueryInformationProcess(
                process,
                ProcessCommandLineInformation,
                IntPtr.Zero,
                0,
                out needed
            );
            if(status != StatusInfoLengthMismatch && status < 0) {
                ThrowNtStatus("Process command-line size query",status);
            }
            if(needed <= 0) {
                throw new InvalidOperationException("Process command-line query returned an invalid buffer length.");
            }

            IntPtr buffer=Marshal.AllocHGlobal(needed);
            try {
                int returned;
                status=NtQueryInformationProcess(
                    process,
                    ProcessCommandLineInformation,
                    buffer,
                    needed,
                    out returned
                );
                if(status < 0) {
                    ThrowNtStatus("Process command-line query",status);
                }
                UnicodeString command=(UnicodeString)Marshal.PtrToStructure(buffer,typeof(UnicodeString));
                if(command.Buffer == IntPtr.Zero || command.Length == 0) {
                    return String.Empty;
                }
                return Marshal.PtrToStringUni(command.Buffer,command.Length / 2) ?? String.Empty;
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
        }

        public static NativeProcessSnapshot GetSnapshot(uint processId) {
            IntPtr process=OpenProcess(
                ProcessQueryLimitedInformation | ProcessVmRead,
                false,
                processId
            );
            if(process == IntPtr.Zero) {
                throw new Win32Exception(
                    Marshal.GetLastWin32Error(),
                    "Unable to open process " + processId + " for identity verification."
                );
            }

            try {
                uint pathSize=32768;
                StringBuilder path=new StringBuilder((int)pathSize);
                if(!QueryFullProcessImageName(process,0,path,ref pathSize)) {
                    throw new Win32Exception(
                        Marshal.GetLastWin32Error(),
                        "Unable to resolve process executable path."
                    );
                }

                NativeFileTime creation;
                NativeFileTime exit;
                NativeFileTime kernel;
                NativeFileTime user;
                if(!GetProcessTimes(process,out creation,out exit,out kernel,out user)) {
                    throw new Win32Exception(
                        Marshal.GetLastWin32Error(),
                        "Unable to resolve process creation time."
                    );
                }

                ProcessBasicInfo basic=ReadBasicInformation(process);
                long creationTicks=((long)creation.High << 32) | creation.Low;

                return new NativeProcessSnapshot {
                    ProcessId=unchecked((int)processId),
                    ParentProcessId=basic.InheritedFromUniqueProcessId.ToInt32(),
                    ExecutablePath=path.ToString(),
                    CommandLine=ReadCommandLine(process),
                    CreationDate=DateTime.FromFileTimeUtc(creationTicks)
                };
            } finally {
                CloseHandle(process);
            }
        }
    }
}
'@ -ErrorAction Stop
}



function Get-HyperWatchRunningTaskEnginePids {
    param([string]$TaskName)

    $service=$null
    $folder=$null
    $registered=$null
    $instances=$null
    $pids=New-Object System.Collections.Generic.List[int]
    try {
        $service=New-Object -ComObject 'Schedule.Service'
        $service.Connect()
        $folder=$service.GetFolder('\')
        $registered=$folder.GetTask($TaskName)
        $instances=$registered.GetInstances(0)
        for($i=1;$i -le [int]$instances.Count;$i++){
            $instance=$null
            try {
                $instance=$instances.Item($i)
                $enginePid=[int]$instance.EnginePID
                if($enginePid -gt 0 -and -not $pids.Contains($enginePid)){[void]$pids.Add($enginePid)}
            } finally {
                if($instance){try{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($instance)}catch{}}
            }
        }
        return @($pids)
    } finally {
        foreach($com in @($instances,$registered,$folder,$service)){
            if($com){try{[void][Runtime.InteropServices.Marshal]::ReleaseComObject($com)}catch{}}
        }
    }
}

function Assert-HyperWatchManagedPipeClient {
    param([System.IO.Pipes.NamedPipeServerStream]$Pipe,[string]$Configuration,[string]$TaskName='HyperWatch')
    if(-not $Pipe -or -not $Pipe.IsConnected){ throw 'Collection identity pipe has no connected client to verify.' }
    [uint32]$clientPid=0
    $handle=$Pipe.SafePipeHandle.DangerousGetHandle()
    if(-not [HyperWatch.NativePipe]::GetNamedPipeClientProcessId($handle,[ref]$clientPid)){
        $code=[Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "Collection identity helper could not resolve the pipe client process. Win32=$code"
    }
    if($clientPid -le 0){ throw 'Collection identity helper received an invalid pipe client process ID.' }

    $configFull=[IO.Path]::GetFullPath($Configuration)
    $installPath=Split-Path -Parent (Split-Path -Parent $configFull)
    $expectedNode=[IO.Path]::GetFullPath((Join-Path $installPath 'runtime\node\node.exe'))
    $expectedBootstrap=[IO.Path]::GetFullPath((Join-Path $installPath 'src\bootstrap.mjs'))

    # Prove the owned task and its currently running Scheduler engine before reading
    # the connected client's process identity. Process metadata is read directly from
    # local Windows process handles instead of WMI/CIM so a provider stall cannot hold
    # the privileged named-pipe request open. The proof remains fail-closed and still
    # checks PID, executable, command line, parent lineage, creation time and task binding.
    $ownedRuntime=Get-HyperWatchOwnedRuntimeTask -Name $TaskName -Configuration $Configuration
    $taskAction=$ownedRuntime.task.Actions[0]
    $enginePids=@(Get-HyperWatchRunningTaskEnginePids -TaskName $TaskName)
    if($enginePids.Count -eq 0){
        throw 'Collection identity helper could not prove a running HyperWatch Task Scheduler instance.'
    }

    try {
        $process=[HyperWatch.NativeProcess]::GetSnapshot([uint32]$clientPid)
    } catch {
        throw "Collection identity helper could not inspect the pipe client process. $($_.Exception.Message)"
    }

    $actualExecutable=[IO.Path]::GetFullPath([string]$process.ExecutablePath)
    if(-not $actualExecutable.Equals($expectedNode,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Collection identity helper rejected a pipe client outside the private HyperWatch Node runtime.'
    }

    $command=([string]$process.CommandLine).Trim().Replace('/','\')
    $nodePattern='(?:"'+[regex]::Escape($expectedNode)+'"|'+[regex]::Escape($expectedNode)+')'
    $bootstrapPattern='(?:"'+[regex]::Escape($expectedBootstrap)+'"|'+[regex]::Escape($expectedBootstrap)+')'
    if($command -notmatch ('^\s*'+$nodePattern+'\s+'+$bootstrapPattern+'\s*$')){
        throw 'Collection identity helper rejected a Node process that was not the managed HyperWatch bootstrap runtime.'
    }

    $parentPid=[int]$process.ParentProcessId
    if($parentPid -le 0){
        throw 'Collection identity helper could not prove the managed runtime parent process.'
    }
    try {
        $parent=[HyperWatch.NativeProcess]::GetSnapshot([uint32]$parentPid)
    } catch {
        throw 'Collection identity helper could not prove the managed runtime parent process.'
    }
    if(-not (Test-HyperWatchProcessDescendant -Parent $parent -Child $process)){
        throw 'Collection identity helper could not prove the managed runtime parent process.'
    }

    try {
        $actualParentExecutable=[IO.Path]::GetFullPath([string]$parent.ExecutablePath)
        $trustedParentExecutable=[IO.Path]::GetFullPath([string]$PowerShellExe)
    } catch {
        throw 'Collection identity helper could not resolve the managed runtime PowerShell launcher path.'
    }
    if(-not $actualParentExecutable.Equals($trustedParentExecutable,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Collection identity helper rejected a runtime not launched by the trusted PowerShell task executable.'
    }

    $expectedArguments=([string]$taskAction.Arguments).Trim().Replace('/','\')
    if([string]::IsNullOrWhiteSpace($expectedArguments)){
        throw 'Collection identity helper rejected an owned runtime task without launch arguments.'
    }
    $parentCommand=([string]$parent.CommandLine).Trim().Replace('/','\')
    if(-not $parentCommand.EndsWith($expectedArguments,[StringComparison]::OrdinalIgnoreCase)){
        throw 'Collection identity helper rejected a runtime whose parent command does not match the owned HyperWatch task action.'
    }
    $launcherPrefix=$parentCommand.Substring(0,$parentCommand.Length-$expectedArguments.Length).Trim()
    if($launcherPrefix.EndsWith(' ')){$launcherPrefix=$launcherPrefix.TrimEnd()}
    $launcherToken=$launcherPrefix.Trim('"')
    $launcherMatches=$false
    if($launcherToken.Equals('powershell.exe',[StringComparison]::OrdinalIgnoreCase)){
        $launcherMatches=$true
    } else {
        try {
            $launcherMatches=[IO.Path]::GetFullPath($launcherToken).Equals($trustedParentExecutable,[StringComparison]::OrdinalIgnoreCase)
        } catch {$launcherMatches=$false}
    }
    if(-not $launcherMatches){
        throw 'Collection identity helper rejected extra or untrusted arguments before the owned HyperWatch task action.'
    }

    # Matching argv is not sufficient proof: the collection account can launch its own
    # PowerShell/Node process with identical arguments. Bind the wrapper to an actual
    # running Task Scheduler instance before allowing LocalSystem helper operations.
    $engineBound=$enginePids -contains $parentPid
    if(-not $engineBound){
        $engineParentPid=[int]$parent.ParentProcessId
        if($enginePids -contains $engineParentPid){
            $engine=$null
            try {
                $engine=[HyperWatch.NativeProcess]::GetSnapshot([uint32]$engineParentPid)
            } catch {
                $engine=$null
            }
            $engineBound=[bool]($engine -and (Test-HyperWatchProcessDescendant -Parent $engine -Child $parent))
        }
    }
    if(-not $engineBound){
        throw 'Collection identity helper rejected a runtime that is not bound to a running HyperWatch Task Scheduler instance.'
    }

    return [pscustomobject]@{
        pid=[int]$clientPid
        creationDate=[string]$process.CreationDate
        parentPid=[int]$process.ParentProcessId
    }
}

function Get-HyperWatchOwnedRuntimeTask {
    param([string]$Name,[string]$Configuration)
    if ([string]::IsNullOrWhiteSpace($Configuration)) {
        throw 'Collection identity mutation requires the installed HyperWatch configuration path.'
    }
    $configFull=[IO.Path]::GetFullPath($Configuration)
    $configDir=Split-Path -Parent $configFull
    $installPath=Split-Path -Parent $configDir
    if ([string]::IsNullOrWhiteSpace($installPath)) { throw 'Unable to resolve the HyperWatch installation root from configuration.' }
    $task=Get-ScheduledTask -TaskName $Name -TaskPath '\' -ErrorAction Stop
    Assert-HyperWatchTaskOwner -Task $task -InstallPath $installPath -AllowedRelativeScripts @('scripts\Start-HyperWatch.ps1')
    return [pscustomobject]@{ task=$task; installPath=$installPath }
}

function Read-HyperWatchRequest {
    $raw = [Console]::In.ReadToEnd()
    if ([string]::IsNullOrWhiteSpace($raw)) { return [pscustomobject]@{} }
    if ($raw.Length -gt 65536) { throw 'Collection identity request is too large.' }
    return $raw | ConvertFrom-Json -ErrorAction Stop
}

function Resolve-HyperWatchAccount {
    param([Parameter(Mandatory=$true)][string]$Account)
    $nt = [System.Security.Principal.NTAccount]::new($Account)
    $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier])
    $qualified = $sid.Translate([System.Security.Principal.NTAccount]).Value
    return [pscustomobject]@{ input=$Account; sid=$sid.Value; qualifiedName=$qualified }
}

function Get-HyperWatchIdentityKind {
    param([string]$Account, [string]$LogonType)
    if ($Account -and $Account.EndsWith('$')) { return 'gmsa' }
    if ($LogonType -eq 'ServiceAccount' -and $Account -match '^NT AUTHORITY\\') { return 'built-in' }
    if ($Account) { return 'service-account' }
    return 'unknown'
}

function Get-HyperWatchTaskStatus {
    param([string]$Name)
    $task = Get-ScheduledTask -TaskName $Name -TaskPath '\' -ErrorAction SilentlyContinue
    if (-not $task) {
        return [pscustomobject]@{
            taskName=$Name; taskConfigured=$false; configuredAccount=''; configuredUserId='';
            configuredSid=''; configuredKind='unknown'; logonType=''; runLevel=''
        }
    }

    $configuredUserId = [string]$task.Principal.UserId
    $resolved = $null
    try { $resolved = Resolve-HyperWatchAccount -Account $configuredUserId } catch {}
    return [pscustomobject]@{
        taskName=$Name
        taskConfigured=$true
        configuredAccount=$(if ($resolved) { [string]$resolved.qualifiedName } else { $configuredUserId })
        configuredUserId=$configuredUserId
        configuredSid=$(if ($resolved) { [string]$resolved.sid } else { '' })
        configuredKind=Get-HyperWatchIdentityKind -Account $configuredUserId -LogonType ([string]$task.Principal.LogonType)
        logonType=[string]$task.Principal.LogonType
        runLevel=[string]$task.Principal.RunLevel
    }
}

function Assert-HyperWatchAccount {
    param([string]$Kind, [string]$Account)
    if ($Kind -notin @('gmsa','service-account')) { throw 'Collection identity type must be gmsa or service-account.' }
    $value = [string]$Account
    if ([string]::IsNullOrWhiteSpace($value) -or $value.Length -gt 256 -or $value -match '[\r\n\0]') {
        throw 'Collection identity account is invalid.'
    }
    if ($value -notmatch '^[^\\\s]+\\[^\\\s]+$' -and $value -notmatch '^[^@\s]+@[^@\s]+$') {
        throw 'Collection identity account must use DOMAIN\\account or account@domain format.'
    }
    if ($Kind -eq 'gmsa' -and -not $value.EndsWith('$')) { throw 'A gMSA account name must end with $.' }
    if ($Kind -eq 'service-account' -and $value.EndsWith('$')) { throw 'Use identity type gmsa for an account name ending with $.' }
    return Resolve-HyperWatchAccount -Account $value
}

function Test-HyperWatchGmsa {
    param([string]$Account)
    $command = Get-Command Test-ADServiceAccount -ErrorAction SilentlyContinue
    if (-not $command) {
        return [pscustomobject]@{ checked=$false; ready=$null; detail='ActiveDirectory PowerShell module is not available; gMSA password retrieval could not be prevalidated.' }
    }

    $leaf = ($Account -split '\\')[-1].TrimEnd('$')
    $probeName='HyperWatch gMSA Validation '+[guid]::NewGuid().ToString('N')
    $probeRegistered=$false
    $probeCleanupError=''
    $result=$null

    try {
        $passwordReady = [bool](Test-ADServiceAccount -Identity $leaf -ErrorAction Stop)
        if(-not $passwordReady){
            $result=[pscustomobject]@{
                checked=$true
                ready=$false
                detail='This host cannot currently retrieve the gMSA managed password.'
            }
        } else {
            # Password retrieval alone is not sufficient proof that Task Scheduler can
            # create the logon token HyperWatch needs. Prove the exact gMSA task-logon
            # mechanism with a disposable no-op task before mutating the real runtime.
            $probeAction=New-ScheduledTaskAction -Execute $PowerShellExe -Argument '-NoProfile -NonInteractive -Command "exit 0"'
            $probePrincipal=New-ScheduledTaskPrincipal -UserId $Account -LogonType Password -RunLevel Highest
            $probeSettings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
            Register-ScheduledTask -TaskName $probeName -TaskPath '\' -Action $probeAction -Principal $probePrincipal -Settings $probeSettings -ErrorAction Stop | Out-Null
            $probeRegistered=$true
            $beforeInfo=Get-ScheduledTaskInfo -TaskName $probeName -TaskPath '\' -ErrorAction Stop
            $startedAt=[DateTime]::UtcNow
            Start-ScheduledTask -TaskName $probeName -TaskPath '\' -ErrorAction Stop

            $deadline=[DateTime]::UtcNow.AddSeconds(20)
            $probeTask=$null
            $probeInfo=$null
            do {
                Start-Sleep -Milliseconds 200
                $probeTask=Get-ScheduledTask -TaskName $probeName -TaskPath '\' -ErrorAction Stop
                $probeInfo=Get-ScheduledTaskInfo -TaskName $probeName -TaskPath '\' -ErrorAction Stop
                $ran=[bool](
                    $probeInfo.LastRunTime -gt $beforeInfo.LastRunTime -and
                    $probeInfo.LastRunTime.ToUniversalTime() -ge $startedAt.AddSeconds(-2)
                )
                if($ran -and $probeTask.State -notin @('Running','Queued')){break}
            } while([DateTime]::UtcNow -lt $deadline)

            if(-not $ran){
                $result=[pscustomobject]@{
                    checked=$true
                    ready=$false
                    detail='Task Scheduler did not prove execution of the disposable gMSA validation task within 20 seconds.'
                }
            } elseif($probeTask.State -in @('Running','Queued')){
                $result=[pscustomobject]@{
                    checked=$true
                    ready=$false
                    detail='Task Scheduler did not complete the gMSA launch preflight within 20 seconds.'
                }
            } else {
                $lastResult=[uint32]$probeInfo.LastTaskResult
                if($lastResult -ne 0){
                    $hex=('0x{0:X8}' -f $lastResult)
                    $result=[pscustomobject]@{
                        checked=$true
                        ready=$false
                        detail="This host can retrieve the gMSA password, but Task Scheduler cannot launch it. LastTaskResult=$hex."
                    }
                } else {
                    $result=[pscustomobject]@{
                        checked=$true
                        ready=$true
                        detail='This host can retrieve the gMSA managed password and Task Scheduler successfully launched a disposable gMSA validation task.'
                    }
                }
            }
        }
    } catch {
        $result=[pscustomobject]@{ checked=$true; ready=$false; detail="gMSA validation failed: $($_.Exception.Message)" }
    } finally {
        if($probeRegistered){
            try { Stop-ScheduledTask -TaskName $probeName -TaskPath '\' -ErrorAction SilentlyContinue } catch {}
            try {
                Unregister-ScheduledTask -TaskName $probeName -TaskPath '\' -Confirm:$false -ErrorAction Stop
            } catch {
                $probeCleanupError=$_.Exception.Message
            }
        }
    }

    if($probeCleanupError){
        return [pscustomobject]@{
            checked=$true
            ready=$false
            detail="gMSA validation task cleanup failed: $probeCleanupError"
        }
    }
    return $result
}

function Invoke-HyperWatchIcacls {
    param([string[]]$Arguments, [string]$Failure)
    & $IcaclsExe @Arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw $Failure }
}

function Write-HyperWatchIdentityHelperLog {
    param([string]$Directory,[string]$Message)
    if([string]::IsNullOrWhiteSpace($Directory)){ return }
    try {
        $root=[IO.Path]::GetFullPath($Directory)
        if(-not(Test-Path -LiteralPath $root -PathType Container)){
            New-Item -ItemType Directory -Path $root -Force -ErrorAction Stop | Out-Null
        }
        $path=Join-Path $root 'hyperwatch-identity-helper.log'
        $archive=$path+'.1'
        if(Test-Path -LiteralPath $path -PathType Leaf){
            $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
            if([int64]$item.Length -ge 1048576){
                Remove-Item -LiteralPath $archive -Force -ErrorAction SilentlyContinue
                Move-Item -LiteralPath $path -Destination $archive -Force -ErrorAction Stop
            }
        }
        $safe=([string]$Message -replace '[\r\n\0]+',' ').Trim()
        if($safe.Length -gt 2000){ $safe=$safe.Substring(0,2000) }
        Add-Content -LiteralPath $path -Value (([DateTime]::UtcNow.ToString('o'))+' '+$safe) -Encoding UTF8 -ErrorAction Stop
    } catch {
        # Diagnostics must never replace the original helper failure.
    }
}

function Get-HyperWatchGraceStatePath {
    param([string]$Configuration)
    if (-not $Configuration) { return '' }
    $directory = Split-Path -Parent $Configuration
    if (-not $directory) { return '' }
    return Join-Path $directory '.hyperwatch-identity-grace.json'
}

function Get-HyperWatchManagedAccessPaths {
    param([string]$Configuration,[string]$Data,[string]$Logs)
    if(-not $Configuration -or -not $Data){ return @() }
    $configurationPath=[IO.Path]::GetFullPath($Configuration)
    $configDirectory=Split-Path -Parent $configurationPath
    $installPath=Split-Path -Parent $configDirectory
    if(-not $installPath){ throw 'Unable to resolve HyperWatch managed ACL roots.' }
    $dataPath=[IO.Path]::GetFullPath($Data)
    $paths=New-Object System.Collections.Generic.List[string]
    foreach($path in @($installPath,$configurationPath,$dataPath)){
        if($path -and -not $paths.Contains([string]$path)){ [void]$paths.Add([string]$path) }
    }
    if($Logs){
        $logPath=[IO.Path]::GetFullPath($Logs)
        if(
            -not $logPath.Equals($dataPath,[StringComparison]::OrdinalIgnoreCase) -and
            -not $logPath.StartsWith($dataPath + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase) -and
            -not $paths.Contains($logPath)
        ){
            [void]$paths.Add($logPath)
        }
    }
    return @($paths)
}

function Get-HyperWatchAclOwnershipStatePath {
    param([string]$Configuration)
    if(-not $Configuration){ return '' }
    $directory=Split-Path -Parent $Configuration
    if(-not $directory){ return '' }
    return Join-Path $directory '.hyperwatch-identity-acl-ownership.json'
}

function Read-HyperWatchAclOwnership {
    param([string]$StatePath,[string[]]$AllowedPaths)
    $owners=@{}
    if(-not $StatePath -or -not (Test-Path $StatePath -PathType Leaf)){ return $owners }

    $allowed=@{}
    foreach($path in @($AllowedPaths)){
        if(-not $path){ continue }
        $full=[IO.Path]::GetFullPath([string]$path)
        $allowed[$full.ToLowerInvariant()]=$full
    }

    try {
        $raw=Get-Content $StatePath -Raw -ErrorAction Stop
        if([string]::IsNullOrWhiteSpace($raw)){ return $owners }
        $parsed=$raw | ConvertFrom-Json -ErrorAction Stop
        # Windows PowerShell 5.1 emits a top-level JSON array as one pipeline
        # object. Wrapping that pipeline directly in @() creates a nested array,
        # so normalize only after assignment.
        [object[]]$rows=$(if($null -eq $parsed){@()}elseif($parsed -is [array]){$parsed}else{@($parsed)})
        if($rows.Count -gt 16){ throw 'ACL ownership entry count exceeds the supported limit.' }
        foreach($row in $rows){
            $sid=[string]$row.sid
            if(-not $sid){ throw 'ACL ownership entry is missing a SID.' }
            [void][System.Security.Principal.SecurityIdentifier]::new($sid)
            if($owners.ContainsKey($sid)){ throw 'ACL ownership state contains a duplicate SID.' }

            $owned=New-Object System.Collections.Generic.List[string]
            foreach($path in @($row.paths)){
                if(-not $path){ throw 'ACL ownership state contains an empty path.' }
                $full=[IO.Path]::GetFullPath([string]$path)
                $key=$full.ToLowerInvariant()
                if(-not $allowed.ContainsKey($key)){
                    throw "ACL ownership state contains an unmanaged path: $full"
                }
                $canonical=[string]$allowed[$key]
                if(-not $owned.Contains($canonical)){ [void]$owned.Add($canonical) }
            }
            $owners[$sid]=@($owned)
        }
        return $owners
    } catch {
        throw "Collection identity ACL ownership state is invalid: $($_.Exception.Message)"
    }
}

function Write-HyperWatchAclOwnership {
    param([hashtable]$Owners,[string]$StatePath)
    if(-not $StatePath){ return }
    if($Owners.Count -gt 16){ throw 'Too many collection identity ACL ownership entries.' }

    $rows=@($Owners.GetEnumerator() | ForEach-Object {
        [pscustomobject]@{
            sid=[string]$_.Key
            paths=@($_.Value | ForEach-Object {[string]$_})
        }
    })

    $token=[guid]::NewGuid().ToString('N')
    $temp="$StatePath.ownership.$token.tmp"
    $backup="$StatePath.ownership.$token.bak"
    try {
        $rows | ConvertTo-Json -Depth 5 | Set-Content $temp -Encoding UTF8
        Invoke-HyperWatchIcacls -Arguments @($temp,'/inheritance:r','/grant:r','SYSTEM:(F)','*S-1-5-32-544:(F)') -Failure 'Failed to protect temporary collection identity ACL ownership state.'
        if(Test-Path $StatePath -PathType Leaf){
            [IO.File]::Replace($temp,$StatePath,$backup,$true)
            Remove-Item $backup -Force -ErrorAction SilentlyContinue
        } else {
            Move-Item $temp $StatePath -Force
        }
        Invoke-HyperWatchIcacls -Arguments @($StatePath,'/inheritance:r','/grant:r','SYSTEM:(F)','*S-1-5-32-544:(F)') -Failure 'Failed to protect collection identity ACL ownership state.'
    } finally {
        Remove-Item $temp -Force -ErrorAction SilentlyContinue
        Remove-Item $backup -Force -ErrorAction SilentlyContinue
    }
}

function Read-HyperWatchGraceAccounts {
    param([string]$StatePath)
    $accounts = @{}
    if (-not $StatePath -or -not (Test-Path $StatePath -PathType Leaf)) { return $accounts }
    try {
        $raw = Get-Content $StatePath -Raw -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) { return $accounts }
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        # Keep row enumeration stable across Windows PowerShell 5.1 and pwsh.
        [object[]]$rows = $(if($null -eq $parsed){@()}elseif($parsed -is [array]){$parsed}else{@($parsed)})
        if ($rows.Count -gt 16) { throw 'Grace-state entry count exceeds the supported limit.' }
        foreach ($row in $rows) {
            $sid = [string]$row.sid
            $account = [string]$row.account
            if (-not $sid -or -not $account) { throw 'Grace-state entry is incomplete.' }
            [void][System.Security.Principal.SecurityIdentifier]::new($sid)
            if($accounts.ContainsKey($sid)){ throw 'Grace-state contains a duplicate SID.' }
            if($row.PSObject.Properties.Name -contains 'authorized'){
                if($row.authorized -isnot [bool]){ throw 'Grace-state authorized flag must be a JSON boolean.' }
                $authorized=[bool]$row.authorized
            } else {
                # Backward-compatible legacy rows represented active grace authorization.
                $authorized=$true
            }
            $accounts[$sid] = [pscustomobject]@{account=$account;authorized=$authorized}
        }
        return $accounts
    } catch {
        throw "Collection identity grace state is invalid: $($_.Exception.Message)"
    }
}

function Write-HyperWatchGraceAccounts {
    param([hashtable]$Accounts,[string]$StatePath)
    if (-not $StatePath) { return }
    if ($Accounts.Count -eq 0) {
        if (Test-Path $StatePath -PathType Leaf) {
            # Neutralize persisted authorization before deletion. If deletion later
            # fails or the helper restarts mid-cleanup, stale SIDs must not be
            # reloaded and re-authorized to the privileged identity pipe.
            $token=[guid]::NewGuid().ToString('N')
            $emptyTemp="$StatePath.empty.$token.tmp"
            $emptyBackup="$StatePath.empty.$token.bak"
            try {
                '[]' | Set-Content $emptyTemp -Encoding UTF8
                Invoke-HyperWatchIcacls -Arguments @($emptyTemp,'/inheritance:r','/grant:r','SYSTEM:(F)','*S-1-5-32-544:(F)') -Failure 'Failed to protect empty collection identity grace state.'
                [IO.File]::Replace($emptyTemp,$StatePath,$emptyBackup,$true)
                Invoke-HyperWatchIcacls -Arguments @($StatePath,'/inheritance:r','/grant:r','SYSTEM:(F)','*S-1-5-32-544:(F)') -Failure 'Failed to protect cleared collection identity grace state.'
                Remove-Item $emptyBackup -Force -ErrorAction SilentlyContinue
                try {
                    Remove-Item $StatePath -Force -ErrorAction Stop
                } catch {
                    $remaining=Read-HyperWatchGraceAccounts -StatePath $StatePath
                    if($remaining.Count -ne 0){throw}
                    return
                }
                if (Test-Path $StatePath -PathType Leaf) {
                    throw 'Collection identity grace state could not be cleared.'
                }
            } finally {
                Remove-Item $emptyTemp -Force -ErrorAction SilentlyContinue
                Remove-Item $emptyBackup -Force -ErrorAction SilentlyContinue
            }
        }
        return
    }
    if ($Accounts.Count -gt 16) { throw 'Too many pending collection identity ACL cleanup entries.' }

    $rows = @($Accounts.GetEnumerator() | ForEach-Object {
        [pscustomobject]@{
            sid=[string]$_.Key
            account=[string]$_.Value.account
            authorized=[bool]$_.Value.authorized
        }
    })
    $token=[guid]::NewGuid().ToString('N')
    $temp="$StatePath.grace.$token.tmp"
    $backup="$StatePath.grace.$token.bak"
    try {
        $rows | ConvertTo-Json -Depth 4 | Set-Content $temp -Encoding UTF8
        Invoke-HyperWatchIcacls -Arguments @($temp,'/inheritance:r','/grant:r','SYSTEM:(F)','*S-1-5-32-544:(F)') -Failure 'Failed to protect temporary collection identity grace state.'
        if(Test-Path $StatePath -PathType Leaf){
            [IO.File]::Replace($temp,$StatePath,$backup,$true)
            Remove-Item $backup -Force -ErrorAction SilentlyContinue
        } else {
            Move-Item $temp $StatePath -Force
        }
        Invoke-HyperWatchIcacls -Arguments @($StatePath,'/inheritance:r','/grant:r','SYSTEM:(F)','*S-1-5-32-544:(F)') -Failure 'Failed to protect collection identity grace state.'
    } finally {
        Remove-Item $temp -Force -ErrorAction SilentlyContinue
        Remove-Item $backup -Force -ErrorAction SilentlyContinue
    }
}

function Grant-HyperWatchRuntimeAccess {
    param([string]$Sid, [string]$Configuration, [string]$Data, [string]$Logs)
    if (-not $Sid -or -not $Configuration -or -not $Data) { return @() }
    [void][System.Security.Principal.SecurityIdentifier]::new($Sid)
    $principal='*'+$Sid
    $configDirectory=Split-Path -Parent ([IO.Path]::GetFullPath($Configuration))
    $installPath=Split-Path -Parent $configDirectory
    if(-not $installPath){ throw 'Unable to resolve the HyperWatch installation root for collection identity ACLs.' }
    $targets=@(
        [pscustomobject]@{
            path=$installPath
            rights='(OI)(CI)(RX)'
            required=[System.Security.AccessControl.FileSystemRights]::ReadAndExecute
            requireInheritance=$true
            failure='Failed to grant the new collection identity SID read/execute access to the HyperWatch application directory.'
        },
        [pscustomobject]@{
            path=$Configuration
            rights='(R)'
            required=[System.Security.AccessControl.FileSystemRights]::Read
            requireInheritance=$false
            failure='Failed to grant the new collection identity SID access to HyperWatch configuration.'
        },
        [pscustomobject]@{
            path=$Data
            rights='(OI)(CI)(M)'
            required=[System.Security.AccessControl.FileSystemRights]::Modify
            requireInheritance=$true
            failure='Failed to grant the new collection identity SID access to HyperWatch data.'
        }
    )
    if ($Logs -and -not $Logs.Equals($Data,[StringComparison]::OrdinalIgnoreCase) -and -not $Logs.StartsWith($Data + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)) {
        $targets += [pscustomobject]@{
            path=$Logs
            rights='(OI)(CI)(M)'
            required=[System.Security.AccessControl.FileSystemRights]::Modify
            requireInheritance=$true
            failure='Failed to grant the new collection identity SID access to HyperWatch logs.'
        }
    }

    $added=New-Object System.Collections.Generic.List[string]
    try {
        foreach($target in $targets){
            $path=[string]$target.path
            $sufficient=Test-HyperWatchGrantedSidAccess -Path $path -Sid $Sid -RequiredRights $target.required -RequireInheritance:([bool]$target.requireInheritance)
            if($sufficient){ continue }

            # Never overwrite an unknown partial explicit ACE. If a direct grant exists
            # but does not satisfy the required managed shape, fail closed and leave it
            # untouched so this transaction cannot destroy pre-existing access on rollback.
            if(Test-HyperWatchExplicitSidRule -Path $path -Sid $Sid){
                throw "Existing explicit ACL for collection identity SID $Sid on $path does not satisfy HyperWatch required access."
            }

            # Register rollback ownership before the external ACL mutation. If
            # icacls changes the ACL but still returns a failure code, catch cleanup
            # must already know this path may need to be reverted.
            [void]$added.Add($path)
            Invoke-HyperWatchIcacls -Arguments @($path,'/grant:r',('{0}:{1}' -f $principal,[string]$target.rights)) -Failure ([string]$target.failure)
        }
        return @($added)
    } catch {
        $grantFailure=$_.Exception
        $rollbackFailures=@()
        foreach($path in @($added)){
            try {
                Remove-HyperWatchRuntimeAccessFromPaths -Sid $Sid -Paths @([string]$path) -Configuration $Configuration -Data $Data -Logs $Logs
            } catch {
                $rollbackFailures += $_.Exception.Message
            }
        }
        if($rollbackFailures.Count){
            throw "Collection identity ACL grant failed and partial ACL rollback was incomplete: $($rollbackFailures -join '; '). Original: $($grantFailure.Message)"
        }
        throw $grantFailure
    }
}

function Test-HyperWatchGrantedSid {
    param([string]$Path,[string]$Sid)
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $rules=$acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier])
    return [bool](@($rules | Where-Object {
        $_.IdentityReference.Value -eq $Sid -and
        $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow
    }).Count)
}

function Test-HyperWatchExplicitSidRule {
    param([string]$Path,[string]$Sid)
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $rules=$acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier])
    return [bool](@($rules | Where-Object {
        $_.IdentityReference.Value -eq $Sid
    }).Count)
}

function Test-HyperWatchGrantedSidAccess {
    param(
        [string]$Path,
        [string]$Sid,
        [System.Security.AccessControl.FileSystemRights]$RequiredRights,
        [switch]$RequireInheritance
    )
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $rules=$acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier])

    foreach($rule in @($rules)){
        if($rule.IdentityReference.Value -ne $Sid){ continue }
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Deny){ continue }
        if(($rule.FileSystemRights -band $RequiredRights) -ne 0){ return $false }
    }

    foreach($rule in @($rules)){
        if($rule.IdentityReference.Value -ne $Sid){ continue }
        if($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow){ continue }
        if(($rule.FileSystemRights -band $RequiredRights) -ne $RequiredRights){ continue }
        if($RequireInheritance){
            $flags=$rule.InheritanceFlags
            $hasContainer=($flags -band [System.Security.AccessControl.InheritanceFlags]::ContainerInherit) -ne 0
            $hasObject=($flags -band [System.Security.AccessControl.InheritanceFlags]::ObjectInherit) -ne 0
            if(-not ($hasContainer -and $hasObject)){ continue }
        }
        return $true
    }
    return $false
}

function Get-HyperWatchManagedAclRemovalSpecs {
    param([string]$Configuration,[string]$Data,[string]$Logs)

    if(-not $Configuration -or -not $Data){ throw 'Managed ACL removal requires configuration and data paths.' }
    $configurationPath=[IO.Path]::GetFullPath($Configuration)
    $configDirectory=Split-Path -Parent $configurationPath
    $installPath=Split-Path -Parent $configDirectory
    if(-not $installPath){ throw 'Unable to resolve the HyperWatch installation root for ACL removal.' }
    $dataPath=[IO.Path]::GetFullPath($Data)
    $inheritBoth=[System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit

    $specs=@{}
    $specs[$installPath.ToLowerInvariant()]=[pscustomobject]@{
        path=$installPath
        rights=[System.Security.AccessControl.FileSystemRights]::ReadAndExecute
        inheritance=$inheritBoth
    }
    $specs[$configurationPath.ToLowerInvariant()]=[pscustomobject]@{
        path=$configurationPath
        rights=[System.Security.AccessControl.FileSystemRights]::Read
        inheritance=[System.Security.AccessControl.InheritanceFlags]::None
    }
    $specs[$dataPath.ToLowerInvariant()]=[pscustomobject]@{
        path=$dataPath
        rights=[System.Security.AccessControl.FileSystemRights]::Modify
        inheritance=$inheritBoth
    }

    if($Logs){
        $logPath=[IO.Path]::GetFullPath($Logs)
        if(
            -not $logPath.Equals($dataPath,[StringComparison]::OrdinalIgnoreCase) -and
            -not $logPath.StartsWith($dataPath + [IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)
        ){
            $specs[$logPath.ToLowerInvariant()]=[pscustomobject]@{
                path=$logPath
                rights=[System.Security.AccessControl.FileSystemRights]::Modify
                inheritance=$inheritBoth
            }
        }
    }
    return $specs
}

function Test-HyperWatchOwnedSidRemovalShape {
    param(
        [string]$Path,
        [string]$Sid,
        [hashtable]$Specs
    )

    $full=[IO.Path]::GetFullPath($Path)
    $key=$full.ToLowerInvariant()
    if(-not $Specs.ContainsKey($key)){
        throw "Collection identity ACL cleanup path is outside the managed ACL specification: $full"
    }

    $spec=$Specs[$key]
    $acl=Get-Acl -LiteralPath $full -ErrorAction Stop
    $rules=@($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]) | Where-Object {
        $_.IdentityReference.Value -eq $Sid
    })
    if($rules.Count -eq 0){ return $false }

    if(@($rules | Where-Object {
        $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Deny
    }).Count -gt 0){
        throw "Collection identity SID $Sid on '$full' has an explicit deny ACE; refusing destructive cleanup."
    }

    $allows=@($rules | Where-Object {
        $_.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow
    })
    if($allows.Count -ne 1){
        throw "Collection identity SID $Sid on '$full' has multiple or ambiguous explicit allow ACEs; refusing destructive cleanup."
    }

    $rule=$allows[0]
    $required=[int64]$spec.rights
    $synchronize=[int64][System.Security.AccessControl.FileSystemRights]::Synchronize
    $actual=[int64]$rule.FileSystemRights
    if(($actual -band $required) -ne $required -or ($actual -band (-bnot ($required -bor $synchronize))) -ne 0){
        throw "Collection identity SID $Sid on '$full' no longer matches the HyperWatch-owned rights shape; refusing destructive cleanup."
    }
    if([int]$rule.InheritanceFlags -ne [int]$spec.inheritance -or
       $rule.PropagationFlags -ne [System.Security.AccessControl.PropagationFlags]::None){
        throw "Collection identity SID $Sid on '$full' no longer matches the HyperWatch-owned inheritance shape; refusing destructive cleanup."
    }
    return $true
}

function Remove-HyperWatchRuntimeAccessFromPaths {
    param(
        [string]$Sid,
        [string[]]$Paths,
        [string]$Configuration,
        [string]$Data,
        [string]$Logs
    )
    if (-not $Sid -or -not $Paths -or $Paths.Count -eq 0) { return }
    [void][System.Security.Principal.SecurityIdentifier]::new($Sid)
    if($Sid -in @('S-1-5-18','S-1-5-32-544')){
        # SYSTEM and local Administrators are permanent HyperWatch recovery principals,
        # never collection-identity-owned ACEs.
        return
    }
    $principal='*'+$Sid
    $specs=Get-HyperWatchManagedAclRemovalSpecs -Configuration $Configuration -Data $Data -Logs $Logs
    foreach ($target in (@($Paths) | Where-Object { $_ } | Select-Object -Unique)) {
        # Cleanup is deliberately idempotent, but ownership is not inferred from SID
        # presence alone. If an administrator changed or added an explicit ACE after
        # HyperWatch created its grant, stop instead of deleting access this operation
        # no longer exclusively owns.
        if (-not (Test-HyperWatchOwnedSidRemovalShape -Path $target -Sid $Sid -Specs $specs)) { continue }
        Invoke-HyperWatchIcacls -Arguments @($target,'/remove:g',$principal) -Failure "Failed to remove previous collection identity SID $Sid access from $target."
    }
}

function Remove-HyperWatchRuntimeAccess {
    param([string]$Sid, [string]$Configuration, [string]$Data, [string]$Logs)
    if (-not $Sid -or -not $Configuration -or -not $Data) { return }
    $configDirectory=Split-Path -Parent ([IO.Path]::GetFullPath($Configuration))
    $installPath=Split-Path -Parent $configDirectory
    Remove-HyperWatchRuntimeAccessFromPaths -Sid $Sid -Paths @($installPath,$Configuration,$Data,$Logs) -Configuration $Configuration -Data $Data -Logs $Logs
}

function Invoke-HyperWatchIdentityOperation {
    param(
        [ValidateSet('Status','Validate','Apply','Restart')][string]$RequestedMode,
        $Request,
        [string]$TargetTaskName,
        [string]$Configuration,
        [string]$Data,
        [string]$Logs,
        [hashtable]$AclOwnership=$null,
        [string]$AclOwnershipStatePath=''
    )

    if ($RequestedMode -eq 'Status') {
        return [pscustomobject]@{
            ok=$true
            preferredKind='gmsa'
            profile=[pscustomobject]@{ id='primary'; name='Primary collection identity' }
            status=Get-HyperWatchTaskStatus -Name $TargetTaskName
        }
    }

    if ($RequestedMode -eq 'Restart') {
        $status = Get-HyperWatchTaskStatus -Name $TargetTaskName
        if (-not $status.taskConfigured) { throw "Scheduled task '$TargetTaskName' is not installed." }
        if (-not $status.configuredSid) {
            throw 'Configured collection identity can no longer be resolved. Restart is refused so the still-running recovery identity is not terminated.'
        }
        [void](Get-HyperWatchOwnedRuntimeTask -Name $TargetTaskName -Configuration $Configuration)
        return [pscustomobject]@{ ok=$true; restartScheduled=$true; status=$status }
    }

    $kind = [string]$Request.kind
    $account = ([string]$Request.account).Trim()
    $resolved = Assert-HyperWatchAccount -Kind $kind -Account $account
    $gmsa = if ($kind -eq 'gmsa') { Test-HyperWatchGmsa -Account $account } else { $null }

    if ($RequestedMode -eq 'Validate') {
        return [pscustomobject]@{
            ok=$(if ($kind -eq 'gmsa' -and $gmsa.checked -and $gmsa.ready -eq $false) { $false } else { $true })
            kind=$kind
            account=$resolved.qualifiedName
            sid=$resolved.sid
            credentialRequired=$kind -eq 'service-account'
            gmsa=$gmsa
            status=Get-HyperWatchTaskStatus -Name $TargetTaskName
        }
    }

    $before = Get-HyperWatchTaskStatus -Name $TargetTaskName
    if (-not $before.taskConfigured) { throw "Scheduled task '$TargetTaskName' is not installed." }
    [void](Get-HyperWatchOwnedRuntimeTask -Name $TargetTaskName -Configuration $Configuration)
    $sameIdentity = $before.configuredSid -and $before.configuredSid -eq $resolved.sid
    $credentialRefresh = [bool]($sameIdentity -and $kind -eq 'service-account')
    $grantedPaths=@()
    $targetOwnershipHadEntry=$false
    $targetOwnershipBefore=@()
    if (-not $sameIdentity) {
        $grantedPaths=@(Grant-HyperWatchRuntimeAccess -Sid $resolved.sid -Configuration $Configuration -Data $Data -Logs $Logs)

        if($null -ne $AclOwnership -and $AclOwnershipStatePath){
            $targetOwnershipHadEntry=$AclOwnership.ContainsKey([string]$resolved.sid)
            if($targetOwnershipHadEntry){ $targetOwnershipBefore=@($AclOwnership[[string]$resolved.sid]) }
            $owned=New-Object System.Collections.Generic.List[string]
            foreach($path in @($targetOwnershipBefore + $grantedPaths)){
                if($path -and -not $owned.Contains([string]$path)){ [void]$owned.Add([string]$path) }
            }
            $AclOwnership[[string]$resolved.sid]=@($owned)
            try {
                # Persist cleanup ownership before Task Scheduler mutation so a crash
                # cannot turn HyperWatch-created ACEs into untracked permanent access.
                Write-HyperWatchAclOwnership -Owners $AclOwnership -StatePath $AclOwnershipStatePath
            } catch {
                if($targetOwnershipHadEntry){$AclOwnership[[string]$resolved.sid]=@($targetOwnershipBefore)}
                else{$AclOwnership.Remove([string]$resolved.sid)}
                Remove-HyperWatchRuntimeAccessFromPaths -Sid $resolved.sid -Paths $grantedPaths -Configuration $Configuration -Data $Data -Logs $Logs
                throw
            }
        }
    }

    try {
        if ($kind -eq 'gmsa') {
            if ($gmsa.checked -and $gmsa.ready -eq $false) { throw $gmsa.detail }
            $principal = New-ScheduledTaskPrincipal -UserId $account -LogonType Password -RunLevel Highest
            Set-ScheduledTask -TaskName $TargetTaskName -TaskPath '\' -Principal $principal -ErrorAction Stop | Out-Null
        } else {
            $password = [string]$Request.password
            try {
                if ([string]::IsNullOrEmpty($password) -or $password.Length -gt 1024 -or $password -match '[\r\n\0]') {
                    throw 'A valid one-time service-account password is required.'
                }
                Set-ScheduledTask -TaskName $TargetTaskName -TaskPath '\' -User $account -Password $password -ErrorAction Stop | Out-Null
            } finally {
                $password = $null
                if ($Request -and $Request.PSObject.Properties.Name -contains 'password') { $Request.password = $null }
            }
        }

        $updated = Get-HyperWatchTaskStatus -Name $TargetTaskName
        if (-not $updated.configuredSid -or $updated.configuredSid -ne $resolved.sid) {
            throw 'Scheduled task identity did not update to the requested account.'
        }
        if ([string]$updated.runLevel -ne 'Highest') {
            throw 'Scheduled task identity update did not preserve the required Highest run level.'
        }
    } catch {
        $failure=$_.Exception
        $afterFailure=$null
        try { $afterFailure=Get-HyperWatchTaskStatus -Name $TargetTaskName } catch {}
        $confirmedUnchanged=[bool](
            $before.configuredSid -and
            $afterFailure -and
            $afterFailure.configuredSid -eq $before.configuredSid
        )
        if (-not $sameIdentity -and $confirmedUnchanged) {
            # Roll back only ACEs introduced by this Apply. Pre-existing managed ACLs
            # are not owned by this transaction and must survive a failed mutation.
            Remove-HyperWatchRuntimeAccessFromPaths -Sid $resolved.sid -Paths $grantedPaths -Configuration $Configuration -Data $Data -Logs $Logs
            if($null -ne $AclOwnership -and $AclOwnershipStatePath){
                if($targetOwnershipHadEntry){$AclOwnership[[string]$resolved.sid]=@($targetOwnershipBefore)}
                else{$AclOwnership.Remove([string]$resolved.sid)}
                try {
                    Write-HyperWatchAclOwnership -Owners $AclOwnership -StatePath $AclOwnershipStatePath
                } catch {
                    throw "Collection identity task mutation failed and ACL ownership rollback could not be persisted. Original: $($failure.Message)"
                }
            }
        } elseif (-not $sameIdentity) {
            # Once Task Scheduler may have accepted the new principal, the previous
            # service-account credential is unavailable for rollback. Preserve both
            # runtime ACLs and let the outer grace transaction retain recovery access.
            throw "Collection identity task mutation may have committed and cannot be safely rolled back automatically. Runtime access was preserved for recovery. Original: $($failure.Message)"
        } elseif ($credentialRefresh) {
            # Set-ScheduledTask can accept the new password before a later verification
            # fails. The SID is unchanged, so identity comparison cannot prove whether
            # the credential refresh committed. Require the same managed restart path.
            throw "Collection identity task mutation may have committed during same-account credential refresh. A managed restart is required before collection resumes. Original: $($failure.Message)"
        }
        throw $failure
    }

    $identityChanged = -not $sameIdentity
    $restartRequired = [bool]($identityChanged -or $credentialRefresh)
    return [pscustomobject]@{
        ok=$true
        applied=$true
        profile=[pscustomobject]@{ id='primary'; name='Primary collection identity'; kind=$kind; account=$updated.configuredAccount }
        status=$updated
        restartRequired=$restartRequired
        note=$(if ($identityChanged) {
            'The scheduled task identity is updated. Restart HyperWatch from Connections to activate it.'
        } elseif ($credentialRefresh) {
            'The service-account credential is updated. Restart HyperWatch from Connections to activate the refreshed logon session.'
        } else {
            'The scheduled task already uses the requested identity.'
        })
        previousAccount=[string]$before.configuredAccount
        previousSid=[string]$before.configuredSid
    }
}

function Add-HyperWatchPipeRule {
    param([System.IO.Pipes.PipeSecurity]$Security,[System.Security.Principal.SecurityIdentifier]$Sid,[System.IO.Pipes.PipeAccessRights]$Rights)
    $rule = [System.IO.Pipes.PipeAccessRule]::new($Sid,$Rights,[System.Security.AccessControl.AccessControlType]::Allow)
    [void]$Security.AddAccessRule($rule)
}

function Add-HyperWatchPipeDenyRule {
    param([System.IO.Pipes.PipeSecurity]$Security,[System.Security.Principal.SecurityIdentifier]$Sid,[System.IO.Pipes.PipeAccessRights]$Rights)
    $rule = [System.IO.Pipes.PipeAccessRule]::new($Sid,$Rights,[System.Security.AccessControl.AccessControlType]::Deny)
    [void]$Security.AddAccessRule($rule)
}

function New-HyperWatchPipeSecurity {
    param([string]$TargetTaskName,[hashtable]$GraceAccounts)
    $security = [System.IO.Pipes.PipeSecurity]::new()
    $security.SetAccessRuleProtection($true,$false)
    # Remote SMB named-pipe clients carry the NETWORK SID. Deny it before allowing
    # the local service identity so this LocalSystem helper cannot become a remote
    # privilege-escalation surface for the collection account.
    Add-HyperWatchPipeDenyRule -Security $security -Sid ([System.Security.Principal.SecurityIdentifier]'S-1-5-2') -Rights ([System.IO.Pipes.PipeAccessRights]::FullControl)
    Add-HyperWatchPipeRule -Security $security -Sid ([System.Security.Principal.SecurityIdentifier]'S-1-5-18') -Rights ([System.IO.Pipes.PipeAccessRights]::FullControl)
    Add-HyperWatchPipeRule -Security $security -Sid ([System.Security.Principal.SecurityIdentifier]'S-1-5-32-544') -Rights ([System.IO.Pipes.PipeAccessRights]::FullControl)

    $status = Get-HyperWatchTaskStatus -Name $TargetTaskName
    if (-not $status.taskConfigured) {
        throw "Cannot secure the collection identity pipe because scheduled task '$TargetTaskName' is not installed."
    }
    $sidValues = New-Object System.Collections.Generic.List[string]
    if ($status.configuredSid) { $sidValues.Add([string]$status.configuredSid) }
    foreach ($entry in @($GraceAccounts.GetEnumerator())) {
        if([bool]$entry.Value.authorized){ $sidValues.Add([string]$entry.Key) }
    }
    if ($sidValues.Count -eq 0) {
        throw "Cannot secure the collection identity pipe because scheduled task '$TargetTaskName' has no resolvable principal and no recovery SID."
    }

    foreach ($sidValue in @($sidValues | Select-Object -Unique)) {
        Add-HyperWatchPipeRule -Security $security -Sid ([System.Security.Principal.SecurityIdentifier]$sidValue) -Rights ([System.IO.Pipes.PipeAccessRights]::ReadWrite)
    }
    return $security
}

function Read-HyperWatchBoundedPipeLine {
    param(
        [System.IO.StreamReader]$Reader,
        [System.IO.Pipes.NamedPipeServerStream]$Pipe,
        [ValidateRange(1,1048576)][int]$MaxChars=65536,
        [ValidateRange(1,60000)][int]$TimeoutMs=5000
    )
    $builder=[System.Text.StringBuilder]::new()
    $buffer=New-Object char[] 1024
    $watch=[Diagnostics.Stopwatch]::StartNew()

    while($true){
        $remaining=$TimeoutMs-[int]$watch.ElapsedMilliseconds
        if($remaining -le 0){
            throw 'Collection identity pipe request timed out before a complete message was received.'
        }

        $readTask=$Reader.ReadAsync($buffer,0,$buffer.Length)
        if(-not $readTask.Wait($remaining)){
            # Abort the pending read before StreamReader disposal. The helper must
            # return to its accept loop instead of retaining a stalled async read.
            try { $Pipe.Dispose() } catch {}
            try { [void]$readTask.Wait(1000) } catch {}
            throw 'Collection identity pipe request timed out before a complete message was received.'
        }

        $count=[int]$readTask.Result
        if($count -le 0){ break }

        for($i=0;$i -lt $count;$i++){
            $ch=$buffer[$i]
            if($ch -eq [char]10){ return $builder.ToString() }
            if($builder.Length -ge $MaxChars){
                throw 'Collection identity pipe request is too large.'
            }
            [void]$builder.Append($ch)
        }
    }

    return $builder.ToString()
}

function Start-HyperWatchIdentityPipeServer {
    param([string]$TargetTaskName,[string]$Name,[string]$Configuration,[string]$Data,[string]$Logs)
    if ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') {
        throw 'Collection identity pipe server must run as LocalSystem.'
    }
    if ($Name -notmatch '^[A-Za-z0-9._-]{1,120}$') { throw 'Collection identity pipe name is invalid.' }

    $graceStatePath = Get-HyperWatchGraceStatePath -Configuration $Configuration
    $graceAccounts = Read-HyperWatchGraceAccounts -StatePath $graceStatePath
    $managedAccessPaths=@(Get-HyperWatchManagedAccessPaths -Configuration $Configuration -Data $Data -Logs $Logs)
    $aclOwnershipStatePath=Get-HyperWatchAclOwnershipStatePath -Configuration $Configuration
    $aclOwnership=Read-HyperWatchAclOwnership -StatePath $aclOwnershipStatePath -AllowedPaths $managedAccessPaths

    # Do not destructively reconcile orphan ownership during helper startup.
    # Task principal resolution can be temporarily unavailable (for example during
    # an AD/DC outage), and a startup snapshot is not proof that a recorded SID is
    # no longer the active runtime. Keep crash-leftover ownership durable until the
    # configured runtime authenticates and completes Status below.
    $startupStatus=Get-HyperWatchTaskStatus -Name $TargetTaskName
    $ownershipChanged=$false
    if($aclOwnership.ContainsKey('S-1-5-18') -and @($aclOwnership['S-1-5-18']).Count -gt 0){
        $aclOwnership['S-1-5-18']=@()
        $ownershipChanged=$true
    }
    if($startupStatus.configuredSid -and -not $aclOwnership.ContainsKey([string]$startupStatus.configuredSid)){
        # Existing installations predate the ownership ledger, but their active
        # runtime ACLs were created by HyperWatch installation/repair. SYSTEM is
        # different: its recovery ACEs are permanent and therefore never owned.
        $aclOwnership[[string]$startupStatus.configuredSid]=$(if([string]$startupStatus.configuredSid -eq 'S-1-5-18'){@()}else{@($managedAccessPaths)})
        $ownershipChanged=$true
    }
    if($ownershipChanged){
        Write-HyperWatchAclOwnership -Owners $aclOwnership -StatePath $aclOwnershipStatePath
    }

    Write-HyperWatchIdentityHelperLog -Directory $Logs -Message ('server entering accept loop; task='+$TargetTaskName+' pipe='+$Name)
    while ($true) {
        $pipe=$null; $reader=$null; $writer=$null
        try {
            $security = New-HyperWatchPipeSecurity -TargetTaskName $TargetTaskName -GraceAccounts $graceAccounts
            # ReadAsync is intentionally bounded below. Overlapped pipe I/O lets stream
            # disposal cancel a stalled read and release the single server instance
            # before another authorized client retries.
            $pipe = [System.IO.Pipes.NamedPipeServerStream]::new(
                $Name,[System.IO.Pipes.PipeDirection]::InOut,1,[System.IO.Pipes.PipeTransmissionMode]::Byte,
                [System.IO.Pipes.PipeOptions]::Asynchronous,65536,65536,$security
            )
            $pipe.WaitForConnection()

            # Create the response channel before managed-client verification. A rejected
            # client must receive the verifier's structured error instead of a silent EOF;
            # the pipe ACL still limits who can connect before this point.
            $utf8 = [System.Text.UTF8Encoding]::new($false)
            $reader = [System.IO.StreamReader]::new($pipe,$utf8,$true,4096,$true)
            $writer = [System.IO.StreamWriter]::new($pipe,$utf8,4096,$true)
            $writer.AutoFlush=$true

            # Read one bounded request line before the comparatively expensive
            # process/task proof. An ACL-authorized but incomplete client must not hold
            # the single accept loop inside Task Scheduler/CIM verification indefinitely.
            # Nothing is parsed or executed until both process ownership and SID checks
            # below have succeeded.
            $line=Read-HyperWatchBoundedPipeLine -Reader $reader -Pipe $pipe -MaxChars 65536 -TimeoutMs 5000
            if ([string]::IsNullOrWhiteSpace($line)) { throw 'Collection identity pipe request is empty.' }

            # SID authorization alone is insufficient: any process under the collection
            # account could otherwise call this LocalSystem helper directly and bypass
            # HyperWatch HTTP/Admin RBAC. Bind the completed bounded request to the exact
            # managed runtime before parsing it.
            $managedClient=Assert-HyperWatchManagedPipeClient -Pipe $pipe -Configuration $Configuration -TaskName $TargetTaskName

            # Windows named-pipe impersonation identifies the security context associated
            # with data read from the client. Authorize that SID before parsing or
            # executing any requested operation.
            $script:HyperWatchPipeClientSid = ''
            try {
                $pipe.RunAsClient({ $script:HyperWatchPipeClientSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value })
            } catch {}
            $currentStatus = Get-HyperWatchTaskStatus -Name $TargetTaskName
            $clientIsCurrent = [bool]($script:HyperWatchPipeClientSid -and $script:HyperWatchPipeClientSid -eq $currentStatus.configuredSid)
            # Current identity wins if an indeterminate pre-stage also left its SID in
            # grace. Do not mutate durable grace state merely because a client connected;
            # cleanup is committed only after a valid Status operation and fresh re-proof.
            $clientIsGrace = [bool](
                -not $clientIsCurrent -and
                $script:HyperWatchPipeClientSid -and
                $graceAccounts.ContainsKey($script:HyperWatchPipeClientSid) -and
                [bool]$graceAccounts[$script:HyperWatchPipeClientSid].authorized
            )
            if (-not $clientIsCurrent -and -not $clientIsGrace) {
                throw 'Collection identity pipe client is not the active or pending runtime identity.'
            }

            $message=$line | ConvertFrom-Json -ErrorAction Stop
            $requestedMode=[string]$message.mode
            if ($requestedMode -notin @('Status','Validate','Apply','Restart')) { throw 'Collection identity pipe request mode is invalid.' }
            if ($clientIsGrace -and $requestedMode -notin @('Status','Restart')) {
                throw 'Previous collection identity is limited to status and restart during handoff.'
            }
            $payload=$(if ($null -ne $message.payload) { $message.payload } else { [pscustomobject]@{} })

            $before=Get-HyperWatchTaskStatus -Name $TargetTaskName
            $stagedGraceSid=''
            if ($requestedMode -eq 'Apply') {
                # Persist the currently active identity before changing the scheduled-task
                # principal. If the helper or host fails immediately after task mutation,
                # the old runtime still has a durable, least-privilege recovery path.
                $targetKind=[string]$payload.kind
                $targetAccount=([string]$payload.account).Trim()
                $targetResolved=Assert-HyperWatchAccount -Kind $targetKind -Account $targetAccount
                if ($before.configuredSid -and $before.configuredSid -ne $targetResolved.sid) {
                    # Reserve one additional slot for the requested target SID so an
                    # indeterminate Set-ScheduledTask outcome can record both possible
                    # cleanup identities without exceeding the persisted-state limit.
                    if (-not $graceAccounts.ContainsKey($before.configuredSid) -and $graceAccounts.Count -ge 15) {
                        throw 'Too many pending collection identity ACL cleanup entries. Restart HyperWatch before changing identity again.'
                    }
                    $stagedGraceSid=[string]$before.configuredSid
                    $stagedGraceHadEntry=$graceAccounts.ContainsKey($stagedGraceSid)
                    $stagedGraceBefore=$(if($stagedGraceHadEntry){
                        [pscustomobject]@{
                            account=[string]$graceAccounts[$stagedGraceSid].account
                            authorized=[bool]$graceAccounts[$stagedGraceSid].authorized
                        }
                    }else{$null})
                    $graceAccounts[$stagedGraceSid]=[pscustomobject]@{
                        account=[string]$before.configuredAccount
                        authorized=$true
                    }
                    try {
                        Write-HyperWatchGraceAccounts -Accounts $graceAccounts -StatePath $graceStatePath
                    } catch {
                        if($stagedGraceHadEntry){$graceAccounts[$stagedGraceSid]=$stagedGraceBefore}
                        else{$graceAccounts.Remove($stagedGraceSid)}
                        throw
                    }
                }
            }

            try {
                $result=Invoke-HyperWatchIdentityOperation -RequestedMode $requestedMode -Request $payload -TargetTaskName $TargetTaskName -Configuration $Configuration -Data $Data -Logs $Logs -AclOwnership $aclOwnership -AclOwnershipStatePath $aclOwnershipStatePath
            } catch {
                $operationFailure=$_.Exception
                if ($stagedGraceSid) {
                    $afterFailure=$null
                    try { $afterFailure=Get-HyperWatchTaskStatus -Name $TargetTaskName } catch {}
                    $confirmedStillPrevious=[bool](
                        $afterFailure -and
                        $afterFailure.configuredSid -eq $stagedGraceSid
                    )
                    if ($confirmedStillPrevious) {
                        # Only erase staged recovery state when the task is positively
                        # proven to still use the previous identity.
                        $previousGraceEntry=$graceAccounts[$stagedGraceSid]
                        $graceAccounts.Remove($stagedGraceSid)
                        try {
                            Write-HyperWatchGraceAccounts -Accounts $graceAccounts -StatePath $graceStatePath
                        } catch {
                            $graceAccounts[$stagedGraceSid]=$previousGraceEntry
                            throw "Collection identity operation failed and staged recovery state could not be reconciled. Original: $($operationFailure.Message)"
                        }
                    } elseif ($targetResolved -and $targetResolved.sid) {
                        # The task may now be either previous or target. Both possible
                        # runtime SIDs remain authorized until one proves current.
                        $targetGraceSid=[string]$targetResolved.sid
                        $targetGraceHadEntry=$graceAccounts.ContainsKey($targetGraceSid)
                        $targetGraceBefore=$(if($targetGraceHadEntry){
                            [pscustomobject]@{
                                account=[string]$graceAccounts[$targetGraceSid].account
                                authorized=[bool]$graceAccounts[$targetGraceSid].authorized
                            }
                        }else{$null})
                        $graceAccounts[$targetGraceSid]=[pscustomobject]@{
                            account=[string]$targetResolved.qualifiedName
                            authorized=$true
                        }
                        try {
                            Write-HyperWatchGraceAccounts -Accounts $graceAccounts -StatePath $graceStatePath
                        } catch {
                            if($targetGraceHadEntry){$graceAccounts[$targetGraceSid]=$targetGraceBefore}
                            else{$graceAccounts.Remove($targetGraceSid)}
                            throw "Collection identity outcome is indeterminate and target ACL cleanup state could not be persisted. Original: $($operationFailure.Message)"
                        }
                    }
                }
                throw $operationFailure
            }

            if ($requestedMode -eq 'Apply' -and $result.restartRequired) {
                $identityActuallyChanged=[bool](
                    $targetResolved -and
                    $result.previousSid -and
                    [string]$result.previousSid -ne [string]$targetResolved.sid
                )
                if ($identityActuallyChanged -and (-not $stagedGraceSid -or [string]$result.previousSid -ne $stagedGraceSid)) {
                    throw 'Collection identity handoff changed the scheduled task without matching durable grace state.'
                }
            }

            $orphanOwnershipPending=[bool](@($aclOwnership.Keys | Where-Object {
                [string]$_ -ne [string]$currentStatus.configuredSid -and
                -not $graceAccounts.ContainsKey([string]$_)
            }).Count)
            if ($requestedMode -eq 'Status' -and $clientIsCurrent -and ($graceAccounts.Count -gt 0 -or $orphanOwnershipPending)) {
                # Re-prove the root task principal after the Status operation. The task
                # can be changed by an administrator between pipe authentication and
                # cleanup; a stale client must never revoke the newly configured SID.
                $commitStatus=Get-HyperWatchTaskStatus -Name $TargetTaskName
                if (
                    -not $commitStatus.configuredSid -or
                    [string]$script:HyperWatchPipeClientSid -ne [string]$commitStatus.configuredSid
                ) {
                    throw 'Collection identity changed while runtime proof was in progress; grace cleanup was not committed.'
                }

                # First revoke every grace row's pipe authorization durably. Cleanup-only
                # rows survive helper restarts but are never added back to PipeSecurity.
                # No filesystem ACL is removed until this authorization revocation sticks.
                $authorizationBefore=@()
                foreach($entry in @($graceAccounts.GetEnumerator())){
                    $authorizationBefore += [pscustomobject]@{
                        sid=[string]$entry.Key
                        authorized=[bool]$entry.Value.authorized
                    }
                    $entry.Value.authorized=$false
                }
                try {
                    Write-HyperWatchGraceAccounts -Accounts $graceAccounts -StatePath $graceStatePath
                } catch {
                    foreach($prior in $authorizationBefore){
                        if($graceAccounts.ContainsKey([string]$prior.sid)){
                            $graceAccounts[[string]$prior.sid].authorized=[bool]$prior.authorized
                        }
                    }
                    throw
                }

                # With old pipe authorization durably revoked, remove old runtime ACLs.
                # Keep every row in memory/disk until all cleanup succeeds so retries are
                # complete and idempotent after a partial filesystem failure.
                $expectedCommitSid=[string]$script:HyperWatchPipeClientSid
                $cleanupBySid=@{}
                foreach($entry in @($graceAccounts.GetEnumerator())){
                    $cleanupBySid[[string]$entry.Key]=[pscustomobject]@{
                        sid=[string]$entry.Key
                        account=[string]$entry.Value.account
                    }
                }
                # Ownership-only rows are interrupted Apply grants. They have no pipe
                # authorization, but still require bounded ACL retirement after the
                # current runtime has proved itself.
                foreach($ownedSid in @($aclOwnership.Keys)){
                    $ownedSidText=[string]$ownedSid
                    if($ownedSidText -eq $expectedCommitSid -or $cleanupBySid.ContainsKey($ownedSidText)){continue}
                    $cleanupBySid[$ownedSidText]=[pscustomobject]@{
                        sid=$ownedSidText
                        account=$ownedSidText
                    }
                }
                $cleanupRows=@($cleanupBySid.Values)
                foreach($entry in $cleanupRows){
                    # Re-prove immediately before every destructive ACL removal. Task
                    # Scheduler is outside this helper's transaction boundary, so an
                    # administrator can change the principal after the earlier Status
                    # proof and before a cleanup operation.
                    $cleanupStatus=Get-HyperWatchTaskStatus -Name $TargetTaskName
                    if(
                        -not $cleanupStatus.configuredSid -or
                        [string]$cleanupStatus.configuredSid -ne $expectedCommitSid
                    ){
                        throw 'Collection identity changed during grace ACL cleanup; destructive cleanup stopped.'
                    }
                    if([string]$entry.sid -eq $expectedCommitSid){continue}
                    $ownedPaths=$(if($aclOwnership.ContainsKey([string]$entry.sid)){@($aclOwnership[[string]$entry.sid])}else{@()})
                    Remove-HyperWatchRuntimeAccessFromPaths -Sid ([string]$entry.sid) -Paths $ownedPaths -Configuration $Configuration -Data $Data -Logs $Logs
                }

                # Persist ownership retirement before grace rows are removed. If this
                # write fails, cleanup-only grace rows remain and the idempotent ACL
                # removal can retry without expanding the removal boundary.
                $retiredOwnership=@{}
                foreach($entry in $cleanupRows){
                    $entrySid=[string]$entry.sid
                    if($entrySid -eq $expectedCommitSid -or -not $aclOwnership.ContainsKey($entrySid)){continue}
                    $retiredOwnership[$entrySid]=@($aclOwnership[$entrySid])
                    $aclOwnership.Remove($entrySid)
                }
                try {
                    Write-HyperWatchAclOwnership -Owners $aclOwnership -StatePath $aclOwnershipStatePath
                } catch {
                    foreach($sid in @($retiredOwnership.Keys)){$aclOwnership[$sid]=@($retiredOwnership[$sid])}
                    throw
                }

                # Re-prove once more after the destructive phase. If the principal
                # changed during the final removal window, restore the newly configured
                # SID's required runtime ACLs before aborting. Cleanup-only rows remain
                # durable for a later retry and never regain pipe authorization.
                $postCleanupStatus=Get-HyperWatchTaskStatus -Name $TargetTaskName
                if(
                    -not $postCleanupStatus.configuredSid -or
                    [string]$postCleanupStatus.configuredSid -ne $expectedCommitSid
                ){
                    if($postCleanupStatus.configuredSid){
                        $restoredPaths=@(Grant-HyperWatchRuntimeAccess -Sid ([string]$postCleanupStatus.configuredSid) -Configuration $Configuration -Data $Data -Logs $Logs)
                        if($restoredPaths.Count){
                            $restoredSid=[string]$postCleanupStatus.configuredSid
                            $owned=New-Object System.Collections.Generic.List[string]
                            foreach($path in @($(if($aclOwnership.ContainsKey($restoredSid)){@($aclOwnership[$restoredSid])}else{@()}) + $restoredPaths)){
                                if($path -and -not $owned.Contains([string]$path)){[void]$owned.Add([string]$path)}
                            }
                            $aclOwnership[$restoredSid]=@($owned)
                            Write-HyperWatchAclOwnership -Owners $aclOwnership -StatePath $aclOwnershipStatePath
                        }
                    }
                    throw 'Collection identity changed during grace ACL cleanup; current runtime access was restored and cleanup was not committed.'
                }

                foreach($entry in $cleanupRows){$graceAccounts.Remove([string]$entry.sid)}
                try {
                    Write-HyperWatchGraceAccounts -Accounts $graceAccounts -StatePath $graceStatePath
                } catch {
                    # Durable state still contains the same cleanup-only rows from the
                    # first write. Mirror that state in memory for retry without restoring
                    # any old SID's pipe authorization.
                    foreach($entry in $cleanupRows){
                        $graceAccounts[[string]$entry.sid]=[pscustomobject]@{
                            account=[string]$entry.account
                            authorized=$false
                        }
                    }
                    throw
                }
            }
            $writer.WriteLine(($result | ConvertTo-Json -Depth 8 -Compress))

            if ($requestedMode -eq 'Restart' -and $result.restartScheduled) {
                Start-Sleep -Seconds 2
                # Re-prove task ownership immediately before mutation because another
                # administrator could replace a same-named task after the Restart reply.
                $ownedRuntime=Get-HyperWatchOwnedRuntimeTask -Name $TargetTaskName -Configuration $Configuration
                $installPath=[string]$ownedRuntime.installPath
                $knownProcesses=@{}
                $null=@(Find-HyperWatchManagedProcess -InstallPath $installPath -Known $knownProcesses)

                $taskState=$ownedRuntime.task
                if($taskState.State -in @('Running','Queued')){
                    Stop-ScheduledTask -TaskName $TargetTaskName -TaskPath '\' -ErrorAction Stop
                }

                # Task Scheduler can stop only the PowerShell wrapper and leave its Node
                # descendant alive. Reuse the lifecycle guard's PID+creation-time proof
                # so only processes attributable to this installation are terminated.
                Stop-HyperWatchManagedProcess -InstallPath $installPath -Known $knownProcesses

                $stopped=$false
                for($attempt=0;$attempt -lt 40;$attempt++){
                    $taskState=Get-ScheduledTask -TaskName $TargetTaskName -TaskPath '\' -ErrorAction Stop
                    $live=@(Find-HyperWatchManagedProcess -InstallPath $installPath -Known $knownProcesses)
                    if($live.Count){
                        Stop-HyperWatchManagedProcess -InstallPath $installPath -Known $knownProcesses
                        $live=@(Find-HyperWatchManagedProcess -InstallPath $installPath -Known $knownProcesses)
                    }
                    if($taskState.State -notin @('Running','Queued') -and $live.Count -eq 0){$stopped=$true;break}
                    Start-Sleep -Milliseconds 250
                }
                if(-not $stopped){
                    throw 'HyperWatch runtime and owned descendants did not stop before the scheduled identity restart.'
                }

                # Prove ownership again after shutdown and before starting the task.
                [void](Get-HyperWatchOwnedRuntimeTask -Name $TargetTaskName -Configuration $Configuration)
                Start-ScheduledTask -TaskName $TargetTaskName -TaskPath '\' -ErrorAction Stop
                $started=$false
                for($attempt=0;$attempt -lt 40;$attempt++){
                    $taskState=Get-ScheduledTask -TaskName $TargetTaskName -TaskPath '\' -ErrorAction Stop
                    if($taskState.State -eq 'Running'){$started=$true;break}
                    Start-Sleep -Milliseconds 250
                }
                if(-not $started){
                    $taskInfo=Get-ScheduledTaskInfo -TaskName $TargetTaskName -TaskPath '\' -ErrorAction SilentlyContinue
                    throw "HyperWatch replacement runtime did not remain running after identity restart. State=$($taskState.State) LastTaskResult=$($taskInfo.LastTaskResult)"
                }

                # Running is only a scheduler-level start proof. Do not clear old-identity
                # ACL/grace here; the replacement runtime must authenticate to this helper
                # and complete Status before the handoff is committed above.
            }
        } catch {
            $message=($_.Exception.Message -replace '[\r\n]+',' ').Trim()
            Write-HyperWatchIdentityHelperLog -Directory $Logs -Message ('request/server-loop error: '+$message)
            $responseWritten=$false
            if ($writer -and $pipe -and $pipe.IsConnected) {
                try {
                    $writer.WriteLine(([pscustomobject]@{ok=$false;error=$message} | ConvertTo-Json -Compress))
                    $responseWritten=$true
                } catch {}
            }
            if (-not $responseWritten) {
                [Console]::Error.WriteLine($message)
            }
        } finally {
            foreach ($resource in @($writer,$reader,$pipe)) {
                if ($resource) {
                    try { $resource.Dispose() } catch {}
                }
            }
        }
    }
}

if ($Mode -eq 'Server') {
    $runtimeLease=$null
    $serverFailure=''
    try {
        if (-not $ConfigPath -or -not $DataPath) { throw 'Identity helper server requires ConfigPath and DataPath.' }
        $leasePath=Join-Path $DataPath '.runtime-lease'
        $seed=[IO.File]::Open($leasePath,[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite)
        $seed.Dispose()
        $runtimeLease=[IO.File]::Open($leasePath,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
        Write-HyperWatchIdentityHelperLog -Directory $LogPath -Message ('server task started; task='+$TaskName+' pipe='+$PipeName)
        Start-HyperWatchIdentityPipeServer -TargetTaskName $TaskName -Name $PipeName -Configuration $ConfigPath -Data $DataPath -Logs $LogPath
    } catch {
        $serverFailure=($_.Exception.Message -replace '[\r\n]+',' ').Trim()
    } finally {
        if($runtimeLease){ try{$runtimeLease.Dispose()}catch{} }
    }
    if($serverFailure){
        Write-HyperWatchIdentityHelperLog -Directory $LogPath -Message ('fatal server error: '+$serverFailure)
        [Console]::Error.WriteLine($serverFailure)
        exit 1
    }
    exit 0
}

try {
    $request=Read-HyperWatchRequest
    if ($Mode -in @('Apply','Restart')) {
        # Mutation/restart must flow through the long-running LocalSystem helper so
        # grace state, pipe authorization, and restart ordering remain transactional.
        throw 'Direct collection identity Apply/Restart is not supported. Use the HyperWatch Connections workflow.'
    }
    $result=Invoke-HyperWatchIdentityOperation -RequestedMode $Mode -Request $request -TargetTaskName $TaskName -Configuration $ConfigPath -Data $DataPath -Logs $LogPath
    $result | ConvertTo-Json -Depth 8 -Compress
} catch {
    [Console]::Error.WriteLine(($_.Exception.Message -replace '[\r\n]+',' '))
    exit 1
}
