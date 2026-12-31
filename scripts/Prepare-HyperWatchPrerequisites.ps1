# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Administrator acquisition, separate from HyperWatch Setup/ownership.
# Microsoft owns the installation UI and its license/consent behavior.
param(
    [ValidateSet('Inspect','Acquire','Install')][string]$Action='Inspect',
    [ValidateSet('IIS','Rewrite','ARR','WSL','All')][string]$Component='IIS',
    [string]$OfflineDirectory='',
    [string]$AcquisitionDirectory=(Join-Path $env:ProgramData 'HyperWatchAdministratorPrerequisites'),
    [string]$DownloadStatusPath=''
)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$script:PrerequisitePackageRoot=[IO.Path]::GetFullPath((Split-Path -Parent $PSScriptRoot))
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.MsiIdentity.psm1') -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.IisPrerequisiteDownloads.psm1') -Force
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.WslPrerequisites.psm1') -Force

function Assert-AdministratorDirectory([string]$Path){
    if(-not [IO.Path]::IsPathRooted($Path) -or $Path.StartsWith('\') -or $Path.Substring(2).Contains(':')){
        throw 'PREREQUISITE_DIRECTORY_MUST_BE_A_LOCAL_ABSOLUTE_PATH'
    }
    $full=[IO.Path]::GetFullPath($Path).TrimEnd('\')
    if($full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\')){throw 'PREREQUISITE_VOLUME_ROOT_FORBIDDEN'}
    $package=$script:PrerequisitePackageRoot
    if($full -eq $package -or $full.StartsWith($package+'\',[StringComparison]::OrdinalIgnoreCase)){
        throw 'ACQUISITION_INSIDE_PACKAGE_FORBIDDEN: Use an administrator-owned directory outside the package/repository.'
    }
    $current=$full
    while($current){
        if(Test-Path -LiteralPath $current){
            $item=Get-Item -LiteralPath $current -Force
            if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'PREREQUISITE_DIRECTORY_REDIRECTED'}
        }
        $parent=Split-Path -Parent $current;if($parent -eq $current){break};$current=$parent
    }
    return $full
}
function Assert-AdministratorDirectoryAcl($Acl){
    if($Acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin @('S-1-5-32-544','S-1-5-18')){throw 'ADMINISTRATOR_DIRECTORY_OWNER_REQUIRED'}
    foreach($rule in $Acl.Access){
        $sid=$rule.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        $write=[int][Security.AccessControl.FileSystemRights]::Write -bor [int][Security.AccessControl.FileSystemRights]::Delete -bor [int][Security.AccessControl.FileSystemRights]::DeleteSubdirectoriesAndFiles -bor [int][Security.AccessControl.FileSystemRights]::ChangePermissions -bor [int][Security.AccessControl.FileSystemRights]::TakeOwnership -bor 0x10000000 -bor 0x40000000
        if($rule.AccessControlType -eq 'Allow' -and ([int]$rule.FileSystemRights -band $write) -and $sid -notin @('S-1-5-18','S-1-5-32-544')){throw 'ADMINISTRATOR_DIRECTORY_WRITE_ACCESS_REQUIRED'}
    }
}
function Initialize-AdministratorDirectory([string]$Path){
    $full=Assert-AdministratorDirectory $Path
    # Executable MSI staging stays under one protected, fixed ProgramData root.
    # Offline inputs may be elsewhere; they are copied and authenticated here.
    $base=[IO.Path]::GetFullPath((Join-Path $env:ProgramData 'HyperWatchAdministratorPrerequisites')).TrimEnd('\')
    if($full -ine $base){
        if((Split-Path -Parent $full) -ine $base){throw 'PROTECTED_ACQUISITION_ROOT_REQUIRED: Use ProgramData\HyperWatchAdministratorPrerequisites or its direct child.'}
        [void](Initialize-AdministratorDirectory $base)
    }

    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){
        $rule=New-Object Security.AccessControl.FileSystemAccessRule ([Security.Principal.SecurityIdentifier]$sid),'FullControl','ContainerInherit,ObjectInherit','None','Allow'
        $acl.AddAccessRule($rule)
    }
    $acl.SetOwner([Security.Principal.SecurityIdentifier]'S-1-5-32-544')
    # Atomic protected creation; an existing directory is validated, never
    # silently re-ACL'd. Do not change an administrator's unrelated directory.
    [void][IO.Directory]::CreateDirectory($full,$acl)
    [void](Assert-AdministratorDirectory $full)
    $actual=Get-Acl -LiteralPath $full
    Assert-AdministratorDirectoryAcl $actual
    return $full
}
function Test-Input([string]$Path,$Spec){
    if($Spec.kind -ceq 'WSL'){return Test-HyperWatchWslMsiExact $Path}
    return Test-HyperWatchIisMsiExact -Path $Path -FileName $Spec.fileName
}
function Read-AdministratorWslReviewMaterials($Spec){
    $root=$script:PrerequisitePackageRoot.TrimEnd('\')
    $materials=@()
    foreach($row in @(@('WSL project MIT license',$Spec.licensePath,$Spec.licenseSha256),@('MSI third-party notices',$Spec.noticePath,$Spec.noticeSha256))){
        $path=[IO.Path]::GetFullPath((Join-Path $root $row[1]))
        if(-not $path.StartsWith($root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'WSL_REVIEW_MATERIAL_PATH_REJECTED'}
        $cursor=$path
        while($true){
            $item=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
            if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'WSL_REVIEW_MATERIAL_REDIRECTED'}
            if($cursor -ieq $root){break}
            $cursor=Split-Path -Parent $cursor
        }
        $stream=[IO.File]::Open($path,'Open','Read','Read')
        try{
            if($stream.Length -le 0 -or $stream.Length -gt 4MB){throw 'WSL_REVIEW_MATERIAL_SIZE_REJECTED'}
            $algorithm=[Security.Cryptography.SHA256]::Create()
            try{$digest=([BitConverter]::ToString($algorithm.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}finally{$algorithm.Dispose()}
            if($digest -cne $row[2]){throw 'WSL_REVIEW_MATERIAL_INTEGRITY_MISMATCH'}
            $stream.Position=0;$reader=[IO.StreamReader]::new($stream,[Text.UTF8Encoding]::new($false,$true),$true,4096,$true)
            try{$text=$reader.ReadToEnd()}finally{$reader.Dispose()}
            $materials+=,[pscustomobject]@{title=$row[0];relativePath=$row[1];sha256=$digest;text=$text}
        }finally{$stream.Dispose()}
    }
    return $materials
}
function Confirm-AdministratorWslInstallation($Spec,[object[]]$Materials){
    Assert-HyperWatchInteractivePrerequisiteSession
    if($Materials.Count -ne 2){throw 'WSL_REVIEW_MATERIALS_REQUIRED'}
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [Windows.Forms.Application]::EnableVisualStyles()
    $form=[Windows.Forms.Form]::new()
    try{
        $form.Text='Microsoft WSL '+$Spec.version+' installation'
        $form.Font=[Drawing.Font]::new('Segoe UI',9)
        $form.StartPosition='CenterScreen';$form.AutoScaleMode='Font'
        $area=[Windows.Forms.Screen]::PrimaryScreen.WorkingArea
        $form.ClientSize=[Drawing.Size]::new([Math]::Min(720,[Math]::Max(480,$area.Width-80)),[Math]::Min(600,[Math]::Max(380,$area.Height-100)))
        $form.MinimizeBox=$false
        $layout=[Windows.Forms.TableLayoutPanel]::new();$layout.Dock='Fill';$layout.Padding=[Windows.Forms.Padding]::new(12);$layout.ColumnCount=1;$layout.RowCount=4
        [void]$layout.ColumnStyles.Add([Windows.Forms.ColumnStyle]::new('Percent',100))
        [void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
        [void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('Percent',100))
        [void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
        [void]$layout.RowStyles.Add([Windows.Forms.RowStyle]::new('AutoSize'))
        $intro=[Windows.Forms.Label]::new();$intro.AutoSize=$true;$intro.Dock='Fill';$intro.Padding=[Windows.Forms.Padding]::new(0,0,0,10)
        $intro.Text='Review the WSL project license and this MSI''s generated third-party notice. Other bundled components retain their own terms. This Microsoft MSI has no license-agreement page. Choosing Install authorizes the selected prerequisite installation; HyperWatch does not claim you accepted vendor terms or have redistribution rights.'
        $tabs=[Windows.Forms.TabControl]::new();$tabs.Dock='Fill'
        foreach($material in $Materials){
            $page=[Windows.Forms.TabPage]::new();$page.Text=$material.title
            $text=[Windows.Forms.RichTextBox]::new();$text.Dock='Fill';$text.ReadOnly=$true;$text.DetectUrls=$false;$text.WordWrap=$true;$text.Text=$material.text
            [void]$page.Controls.Add($text);[void]$tabs.TabPages.Add($page)
        }
        $choice=[Windows.Forms.CheckBox]::new();$choice.AutoSize=$true;$choice.Dock='Fill';$choice.Padding=[Windows.Forms.Padding]::new(0,10,0,10)
        $choice.Text='I choose to install this exact WSL prerequisite after reviewing these materials.'
        $buttons=[Windows.Forms.FlowLayoutPanel]::new();$buttons.AutoSize=$true;$buttons.Dock='Fill';$buttons.FlowDirection='RightToLeft'
        $cancel=[Windows.Forms.Button]::new();$cancel.Text='Cancel';$cancel.AutoSize=$true;$cancel.DialogResult='Cancel'
        $install=[Windows.Forms.Button]::new();$install.Text='Install selected WSL';$install.AutoSize=$true;$install.Enabled=$false;$install.DialogResult='OK'
        $choice.add_CheckedChanged({$install.Enabled=$choice.Checked})
        $form.add_SizeChanged({
            $width=[Math]::Max(100,$layout.ClientSize.Width-28)
            $intro.MaximumSize=[Drawing.Size]::new($width,0)
            $choice.MaximumSize=[Drawing.Size]::new($width,0)
        })
        $intro.MaximumSize=[Drawing.Size]::new([Math]::Max(100,$form.ClientSize.Width-52),0)
        $choice.MaximumSize=$intro.MaximumSize
        [void]$buttons.Controls.Add($cancel);[void]$buttons.Controls.Add($install)
        [void]$layout.Controls.Add($intro,0,0);[void]$layout.Controls.Add($tabs,0,1);[void]$layout.Controls.Add($choice,0,2);[void]$layout.Controls.Add($buttons,0,3)
        [void]$form.Controls.Add($layout);$form.AcceptButton=$install;$form.CancelButton=$cancel;$form.ActiveControl=$cancel
        $outcome=$form.ShowDialog()
        return ($outcome -eq [Windows.Forms.DialogResult]::OK -and $choice.Checked)
    }finally{$form.Dispose()}
}
function Save-WslOfficialMsi([string]$Destination,$Spec){
    Add-Type -AssemblyName System.Net.Http
    $handler=New-Object Net.Http.HttpClientHandler;$handler.AllowAutoRedirect=$false
    $client=New-Object Net.Http.HttpClient($handler);$client.Timeout=[TimeSpan]::FromSeconds(120)
    $response=$null;$inputStream=$null;$output=$null;$ok=$false;$created=$false
    try{
        $uri=[uri]$Spec.url
        if($uri.AbsoluteUri -cne 'https://github.com/microsoft/WSL/releases/download/3.0.5/wsl.3.0.5.0.x64.msi'){throw 'WSL_OFFICIAL_ENDPOINT_MISMATCH'}
        for($redirects=0;$redirects -le 3;$redirects++){
            if($uri.Scheme -cne 'https' -or $uri.Port -ne 443 -or $uri.UserInfo -or $uri.Host -notin @('github.com','release-assets.githubusercontent.com')){throw 'WSL_OFFICIAL_REDIRECT_REJECTED'}
            $response=$client.GetAsync($uri,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
            if([int]$response.StatusCode -eq 200){break}
            if([int]$response.StatusCode -notin @(301,302,303,307,308) -or -not $response.Headers.Location){throw 'WSL_OFFICIAL_ACQUISITION_FAILED'}
            $uri=[uri]::new($uri,$response.Headers.Location);$response.Dispose();$response=$null
        }
        if(-not $response -or [int]$response.StatusCode -ne 200){throw 'WSL_OFFICIAL_REDIRECT_BOUND'}
        if($response.Content.Headers.ContentLength -and $response.Content.Headers.ContentLength -ne $Spec.length){throw 'WSL_DOWNLOAD_LENGTH_MISMATCH'}
        $inputStream=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
        $output=[IO.File]::Open($Destination,'CreateNew','Write','None');$created=$true;$buffer=New-Object byte[] 65536;$total=0L;$watch=[Diagnostics.Stopwatch]::StartNew()
        $sourceFile=[IO.Path]::GetFileName(([uri]$Spec.url).AbsolutePath);$sourceHost=([uri]$Spec.url).Host;$reported=[Diagnostics.Stopwatch]::StartNew()
        Write-HyperWatchDownloadStatus -Path $DownloadStatusPath -FileName $sourceFile -ProductName $Spec.productName -SourceHost $sourceHost -Bytes 0 -Total $Spec.length -State 'downloading'
        while($true){
            # The WSL MSI is large: allow 30 minutes in all, but no more than
            # one minute without data before treating the link as stalled.
            $remaining=1800000-[int]$watch.ElapsedMilliseconds;if($remaining -le 0){throw 'WSL_DOWNLOAD_TIMEOUT'}
            $read=$inputStream.ReadAsync($buffer,0,$buffer.Length);if(-not $read.Wait([Math]::Min($remaining,60000))){throw 'WSL_DOWNLOAD_TIMEOUT'}
            $count=$read.GetAwaiter().GetResult();if(-not $count){break};$total+=$count
            if($total -gt $Spec.length){throw 'WSL_DOWNLOAD_LENGTH_MISMATCH'};$output.Write($buffer,0,$count)
            if($reported.ElapsedMilliseconds -ge 500){Write-HyperWatchDownloadStatus -Path $DownloadStatusPath -FileName $sourceFile -ProductName $Spec.productName -SourceHost $sourceHost -Bytes $total -Total $Spec.length -State 'downloading';$reported.Restart()}
        }
        Write-HyperWatchDownloadStatus -Path $DownloadStatusPath -FileName $sourceFile -ProductName $Spec.productName -SourceHost $sourceHost -Bytes $total -Total $Spec.length -State 'verifying'
        $output.Dispose();$output=$null
        if($total -ne $Spec.length){throw 'WSL_DOWNLOAD_INCOMPLETE'}
        if(-not(Test-Input $Destination $Spec)){throw 'WSL_DOWNLOADED_INPUT_NOT_VERIFIED'}
        Write-HyperWatchDownloadStatus -Path $DownloadStatusPath -FileName $sourceFile -ProductName $Spec.productName -SourceHost $sourceHost -Bytes $total -Total $Spec.length -State 'verified'
        $ok=$true
    }catch{
        Write-HyperWatchDownloadStatus -Path $DownloadStatusPath -FileName ([IO.Path]::GetFileName(([uri]$Spec.url).AbsolutePath)) -ProductName $Spec.productName -SourceHost ([uri]$Spec.url).Host -Bytes 0 -Total $Spec.length -State 'failed'
        # A code thrown above has no inner exception. Anything else is the network or the disk.
        if($null -eq $_.Exception.InnerException){throw}
        throw ('WSL_OFFICIAL_ACQUISITION_FAILED: '+(Get-HyperWatchDownloadFailureReason $_.Exception))
    }finally{
        if($output){$output.Dispose()};if($inputStream){$inputStream.Dispose()};if($response){$response.Dispose()};$client.Dispose();$handler.Dispose()
        if($created -and -not $ok -and (Test-Path -LiteralPath $Destination)){Remove-Item -LiteralPath $Destination -Force}
    }
}

$specs=New-Object 'Collections.Generic.List[object]'
if($Component -in @('IIS','Rewrite','All')){
    $spec=Get-HyperWatchIisMsiSpec 'iis-url-rewrite.msi';$spec|Add-Member -NotePropertyName kind -NotePropertyValue 'IIS';$specs.Add($spec)
}
if($Component -in @('IIS','ARR','All')){
    $spec=Get-HyperWatchIisMsiSpec 'iis-arr.msi';$spec|Add-Member -NotePropertyName kind -NotePropertyValue 'IIS';$specs.Add($spec)
}
if($Component -in @('WSL','All')){
    $spec=Get-HyperWatchWslMsiSpec;$spec|Add-Member -NotePropertyName kind -NotePropertyValue 'WSL';$spec|Add-Member -NotePropertyName productVersion -NotePropertyValue $spec.version;$specs.Add($spec)
}
$result=[ordered]@{status='INSPECTING';action=$Action;components=@();hyperWatchLicenseAcceptanceClaim=$false;hyperWatchOwnsPrerequisites=$false;restartRequired=$false;failure=$null}
$pendingRestartPaths=@('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$rewriteNeedsRestart=$false
try{
    if($Action -cne 'Inspect'){
        Assert-HyperWatchPrerequisiteAdministrator
    }
    if($Action -ceq 'Install'){
        foreach($pending in $pendingRestartPaths){
            if(Test-Path -LiteralPath $pending){throw 'WINDOWS_RESTART_REQUIRED_BEFORE_MICROSOFT_INSTALLATION'}
        }
    }
    $registry=@{}
    foreach($spec in $specs){
        $registry[$spec.fileName]=Test-HyperWatchInstalledMsiIdentity -ProductCode $spec.productCode -ProductVersion $spec.productVersion
    }
    if($Action -ceq 'Install' -and $Component -in @('WSL','All')){
        $wsl=Get-HyperWatchWslMsiSpec
        if(-not $registry[$wsl.fileName]){
            $platform=Get-HyperWatchWslPrerequisiteState -SourcePath $script:PrerequisitePackageRoot
            if($platform.otherProviderPresent){throw 'WSL_PROVIDER_NOT_SELECTED: No replacement or downgrade of another WSL provider is performed.'}
        }
    }
    $inputs=@{}
    if($OfflineDirectory){
        $OfflineDirectory=Assert-AdministratorDirectory $OfflineDirectory
        # Name every missing file at once, so one look at the folder is enough.
        $missing=@(foreach($spec in $specs){
            if($registry[$spec.fileName]){continue}
            $names=@($spec.fileName,([IO.Path]::GetFileName(([uri]$spec.url).AbsolutePath)))|Select-Object -Unique
            if(-not @($names|ForEach-Object {Join-Path $OfflineDirectory $_}|Where-Object {Test-Path -LiteralPath $_ -PathType Leaf}).Count){$spec.fileName}
        })
        if($missing.Count){throw ('ADMINISTRATOR_OFFLINE_INPUT_MISSING: '+($missing -join ', '))}
        foreach($spec in $specs){
            $names=@($spec.fileName,([IO.Path]::GetFileName(([uri]$spec.url).AbsolutePath)))|Select-Object -Unique
            $matches=@($names|ForEach-Object {Join-Path $OfflineDirectory $_}|Where-Object {Test-Path -LiteralPath $_ -PathType Leaf})
            if(-not $matches.Count){continue}
            foreach($candidate in $matches){if(-not(Test-Input $candidate $spec)){throw ('ADMINISTRATOR_OFFLINE_INPUT_REJECTED: '+$spec.fileName)}}
            $inputs[$spec.fileName]=$matches[0]
        }
    }
    foreach($spec in $specs){
        $installed=$registry[$spec.fileName]
        $row=[ordered]@{component=$spec.fileName;installed=$installed;inputValidated=$inputs.ContainsKey($spec.fileName);vendorInstallationStarted=$false;vendorExitCode=$null}
        $result.components+=,$row
        if($Action -ceq 'Inspect'){continue}
        if($installed){continue}
        if($Action -ceq 'Install'){
            if($pendingRestartPaths | Where-Object {Test-Path -LiteralPath $_}){
                if($result.restartRequired){break}
                throw 'WINDOWS_RESTART_REQUIRED_BEFORE_MICROSOFT_INSTALLATION'
            }
            Assert-HyperWatchInteractivePrerequisiteSession
        }
        $directory=Initialize-AdministratorDirectory $AcquisitionDirectory
        $path=Join-Path $directory $spec.fileName
        if($inputs.ContainsKey($spec.fileName)){
            if(-not [string]::Equals([IO.Path]::GetFullPath($inputs[$spec.fileName]),$path,[StringComparison]::OrdinalIgnoreCase)){
                if(Test-Path -LiteralPath $path){if(-not(Test-Input $path $spec)){throw 'ADMINISTRATOR_DESTINATION_COLLISION'}}
                else{
                    $copy=Join-Path $directory ([guid]::NewGuid().ToString('N')+'.msi')
                    try{
                        Copy-Item -LiteralPath $inputs[$spec.fileName] -Destination $copy
                        if(-not(Test-Input $copy $spec)){throw 'ADMINISTRATOR_OFFLINE_COPY_REJECTED'}
                        [IO.File]::Move($copy,$path)
                    }finally{if([IO.File]::Exists($copy)){[IO.File]::Delete($copy)}}
                }
            }
        }elseif(-not(Test-Path -LiteralPath $path)){
            $source=[uri]$spec.url
            $retry=@{StatusPath=$DownloadStatusPath;FileName=[IO.Path]::GetFileName($source.AbsolutePath);ProductName=[string]$spec.productName;SourceHost=$source.Host;Total=[long]$spec.length}
            if($spec.kind -ceq 'IIS'){$fileName=$spec.fileName;[void](Invoke-HyperWatchDownloadWithRetry @retry -Download {Save-HyperWatchIisOfficialMsi -FileName $fileName -DestinationDirectory $directory -StatusPath $DownloadStatusPath})}
            else{$wslSpec=$spec;Invoke-HyperWatchDownloadWithRetry @retry -Download {Save-WslOfficialMsi $path $wslSpec}}
        }
        if(-not(Test-Input $path $spec)){throw 'ADMINISTRATOR_STAGED_INPUT_REJECTED'}
        $row.inputValidated=$true
        if($Action -ceq 'Acquire'){continue}
        if($spec.fileName -ceq 'iis-arr.msi'){
            $rewrite=Get-HyperWatchIisMsiSpec 'iis-url-rewrite.msi'
            if(-not(Test-HyperWatchInstalledMsiIdentity $rewrite.productCode $rewrite.productVersion)){
                if($rewriteNeedsRestart){continue}
                throw 'URL_REWRITE_MUST_BE_INSTALLED_BEFORE_ARR'
            }
            if($rewriteNeedsRestart){
                try{$rewriteActive=@(Get-WebGlobalModule -ErrorAction Stop | Select-Object -ExpandProperty Name) -ccontains 'RewriteModule'}
                catch{$rewriteActive=$false}
                if(-not $rewriteActive){continue}
            }
        }
        if($spec.kind -ceq 'IIS' -and -not(Get-WindowsFeature -Name Web-Server -ErrorAction Stop).Installed){throw 'IIS_ROLE_REQUIRED: Use Windows Server Manager to enable Web Server (IIS), then rerun the Microsoft prerequisite flow.'}
        # Intentionally no /qn, /quiet, passive mode, EULA property, or hidden
        # license acceptance. The administrator operates Microsoft's own UI.
        $lease=[IO.File]::Open($path,'Open','Read','Read');$process=$null
        try{
            if(-not(Test-Input $path $spec)){throw 'ADMINISTRATOR_MSI_CHANGED'}
            if($spec.kind -ceq 'WSL'){
                $materials=@(Read-AdministratorWslReviewMaterials $spec)
                $authorized=Confirm-AdministratorWslInstallation -Spec $spec -Materials $materials
                if($authorized -isnot [bool]){throw 'WSL_INSTALLATION_DECISION_INVALID'}
                $row.wslMaterialsPresented=$true;$row.installationAuthorizedAfterMaterialReview=[bool]$authorized
                if(-not $authorized){$result.status='DECLINED_WSL_PREREQUISITE_INSTALLATION';$result|ConvertTo-Json -Depth 6;exit 2}
                # Revalidate the exact reviewed files after the UI decision.
                $null=Read-AdministratorWslReviewMaterials $spec
            }
            $process=Invoke-HyperWatchMicrosoftPrerequisiteInstaller -Path $path
            if(-not(Test-Input $path $spec)){throw 'ADMINISTRATOR_INPUT_CHANGED_BEFORE_VENDOR_INSTALL'}
            $row.vendorInstallationStarted=$true
            # Keep the verified input open across the vendor dialog and servicing.
            # Setup waits for the administrator to finish or cancel the vendor UI.
            $process.WaitForExit()
            $row.vendorExitCode=$process.ExitCode
            if($process.ExitCode -eq 1602){$result.status='DECLINED_OR_CANCELLED_IN_MICROSOFT_INSTALLER';$result|ConvertTo-Json -Depth 6;exit 2}
            if($process.ExitCode -notin @(0,3010,1641)){throw 'MICROSOFT_INSTALLER_FAILED'}
            if($process.ExitCode -in @(3010,1641)){
                $result.restartRequired=$true
                if($process.ExitCode -eq 1641){break}
                if($spec.fileName -ceq 'iis-url-rewrite.msi'){$rewriteNeedsRestart=$true}
                # A product can register before the reboot that makes it usable.
                $row.installed=Test-HyperWatchInstalledMsiIdentity $spec.productCode $spec.productVersion
                continue
            }
            if(-not(Test-HyperWatchInstalledMsiIdentity $spec.productCode $spec.productVersion)){throw 'MICROSOFT_INSTALLATION_NOT_CONFIRMED'}
            $row.installed=$true
        }finally{if($process){$process.Dispose()};$lease.Dispose()}
    }
    if($result.restartRequired){
        $result.status='MICROSOFT_PREREQUISITE_RESTART_REQUIRED'
        $result|ConvertTo-Json -Depth 6
        exit 3010
    }
    $result.status=if($Action -ceq 'Acquire'){'ADMINISTRATOR_INPUTS_ACQUIRED_AND_VERIFIED'}elseif(@($result.components|Where-Object {-not $_.installed}).Count){'ADMINISTRATOR_PREREQUISITES_STILL_REQUIRED'}else{'ADMINISTRATOR_PREREQUISITES_DETECTED'}
}catch{$result.status='SAFE_PREREQUISITE_STOP';$result.failure=$_.Exception.Message;$result|ConvertTo-Json -Depth 6;exit 2}
$result|ConvertTo-Json -Depth 6
