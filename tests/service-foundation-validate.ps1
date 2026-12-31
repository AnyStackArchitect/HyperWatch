# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param()
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$repo=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path;$manager=Join-Path $repo 'scripts\Manage-HyperWatchServices.ps1';$source=Join-Path $repo 'services\HyperWatch.ServiceHost.cs'
$principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Windows service foundation validation requires an elevated runner.'}
$names=@('HyperWatchCore','HyperWatchCollector','HyperWatchHostHelper');foreach($name in $names){if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw "Service foundation test host is occupied by $name; refusing to mutate it."}}
$temp=Join-Path $env:RUNNER_TEMP ('hyperwatch-service-foundation-'+[guid]::NewGuid().ToString('N'));$runtime=Join-Path $temp 'runtime\service';$scripts=Join-Path $temp 'scripts';New-Item -ItemType Directory -Path $runtime,$scripts -Force|Out-Null
$exe=Join-Path $runtime 'HyperWatch.ServiceHost.exe';$csc=@((Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'),(Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe'))|Where-Object{Test-Path $_ -PathType Leaf}|Select-Object -First 1
if(-not $csc){throw '.NET Framework C# compiler is unavailable on the Windows service test host.'}
& $csc /nologo /target:winexe /platform:x64 /optimize+ "/out:$exe" /reference:System.dll /reference:System.Core.dll /reference:System.ServiceProcess.dll $source
if($LASTEXITCODE -ne 0 -or -not(Test-Path $exe -PathType Leaf)){throw 'Service-host test compilation failed.'}
$launcher=@'
$ErrorActionPreference='Stop'
while($true){Start-Sleep -Seconds 1}
'@
foreach($file in @('Start-HyperWatchCore.ps1','Start-HyperWatchCollector.ps1','Start-HyperWatchHostHelper.ps1')){Set-Content -LiteralPath (Join-Path $scripts $file) -Value $launcher -Encoding UTF8}
& (Join-Path ([Environment]::GetFolderPath('System')) 'icacls.exe') $temp '/grant' '*S-1-5-19:(OI)(CI)(RX)' '/T' '/C'|Out-Null
if($LASTEXITCODE -ne 0){throw 'Unable to grant LocalService read/execute access to the isolated service fixture.'}
function Get-Reversed([object[]]$Values){$copy=@($Values);[array]::Reverse($copy);return $copy}
function Wait-ProcessAbsent([int]$Id,[int]$Seconds=15){$watch=[Diagnostics.Stopwatch]::StartNew();do{if(-not(Get-Process -Id $Id -ErrorAction SilentlyContinue)){return};Start-Sleep -Milliseconds 100}while($watch.Elapsed.TotalSeconds -lt $Seconds);throw "Owned service process remained alive after stop. PID=$Id"}
function Wait-PowerShellChild([int]$Parent,[int]$Seconds=15){$watch=[Diagnostics.Stopwatch]::StartNew();do{$child=@(Get-CimInstance Win32_Process -Filter ("ParentProcessId = "+$Parent) -ErrorAction SilentlyContinue|Where-Object {[IO.Path]::GetFileName([string]$_.ExecutablePath) -ieq 'powershell.exe'}|Select-Object -First 1);if($child){return $child[0]};Start-Sleep -Milliseconds 100}while($watch.Elapsed.TotalSeconds -lt $Seconds);throw "Service host did not create the expected PowerShell launcher. Parent=$Parent"}
try{
    $installRaw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $manager -Mode Install -InstallPath $temp -StartupType Manual
    if($LASTEXITCODE -ne 0){throw 'Service registration helper failed.'};$install=$installRaw|Select-Object -Last 1|ConvertFrom-Json
    if(-not $install.ok -or @($install.services).Count -ne 3){throw 'Service registration helper did not prove all three services.'}
    foreach($item in @($install.services)){if([string]::IsNullOrWhiteSpace([string]$item.ServiceSid) -or $item.ServiceSid -notmatch '^S-1-5-80-'){throw "Service SID was not proven for $($item.Name)."};if($item.StartMode -ne 'Manual'){throw "Service test expected Manual start mode for $($item.Name)."}}
    foreach($name in $names){
        Start-Service -Name $name -ErrorAction Stop;$service=Get-Service -Name $name -ErrorAction Stop;$service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Running,[TimeSpan]::FromSeconds(20))
        $row=Get-CimInstance Win32_Service -Filter ("Name='"+$name+"'") -ErrorAction Stop;$hostPid=[int]$row.ProcessId;if($hostPid -le 0){throw "Service $name did not publish a running process ID."}
        $child=Wait-PowerShellChild $hostPid;$childPid=[int]$child.ProcessId
        Stop-Service -Name $name -Force -ErrorAction Stop;$service=Get-Service -Name $name -ErrorAction Stop;$service.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped,[TimeSpan]::FromSeconds(20));Wait-ProcessAbsent $childPid;Wait-ProcessAbsent $hostPid
    }
    $statusRaw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $manager -Mode Status -InstallPath $temp -StartupType Manual;if($LASTEXITCODE -ne 0){throw 'Service status ownership proof failed.'};$status=$statusRaw|Select-Object -Last 1|ConvertFrom-Json;if(-not $status.ok -or @($status.services).Count -ne 3){throw 'Service status did not prove all managed registrations.'}
    $removeRaw=& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $manager -Mode Remove -InstallPath $temp -StartupType Manual;if($LASTEXITCODE -ne 0){throw 'Service removal helper failed.'};$removed=$removeRaw|Select-Object -Last 1|ConvertFrom-Json;if(-not $removed.ok -or @($removed.removed).Count -ne 3){throw 'Service removal did not report all managed services.'}
    foreach($name in $names){if(Get-Service -Name $name -ErrorAction SilentlyContinue){throw "Managed test service remained after removal: $name"}}
    Write-Host 'HyperWatch Windows service foundation validation passed.'
}finally{
    foreach($name in @(Get-Reversed $names)){try{$key="HKLM:\SYSTEM\CurrentControlSet\Services\$name";if(Test-Path $key){$image=[string](Get-ItemProperty $key -ErrorAction Stop).ImagePath;if($image -like ('*'+$temp+'*')){Stop-Service -Name $name -Force -ErrorAction SilentlyContinue;& (Join-Path ([Environment]::GetFolderPath('System')) 'sc.exe') delete $name|Out-Null}}}catch{}}
    Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
}
