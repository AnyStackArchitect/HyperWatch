// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
const [definition, prereq, setup, build, packageTest, wizard, docs, uninstall] = await Promise.all([
  'scripts/HyperWatch.IisPrerequisiteDownloads.psm1',
  'scripts/HyperWatch.SetupPrerequisites.psm1',
  'scripts/Setup-HyperWatch.ps1',
  'scripts/Build-HyperWatchPackage.ps1',
  'scripts/Test-HyperWatchPackage.ps1',
  'installer/HyperWatch.Setup.cs',
  'docs/DEPLOYMENT-WINDOWS.md',
  'scripts/Uninstall-HyperWatch.ps1'
].map(p=>readFile(p,'utf8')));

test('official upstream URL Rewrite and ARR are separately pinned to the exact SHA-256 and product identities proved on Server 2025',()=>{
  assert.match(definition,/128E2E22-C1B9-44A4-BE2A-5859ED1D4592\/rewrite_amd64_en-US\.msi/);
  assert.match(definition,/e9849d6a-020e-47e4-9fd0-a023e99b54eb\/requestRouter_amd64\.msi/);
  for(const [name,sha,len,productCode] of [
    ['rewrite','37342ff2f585f263f34f48e9de59eb1051d61015a8e967dbde4075716230a32a','6078464','9BCA2118-F753-4A1E-BCF3-5A820729965C'],
    ['arr','fb61fdb7101795a34d5129cb37eee43ab675c7ed76ba3a3b23b039d8c90c2a4b','2498560','3C876E4D-B486-49FA-AB33-D94367357A69']
  ]){
    assert.match(definition,new RegExp(sha));
    assert.match(definition,new RegExp('length='+len+'L'));
    assert.match(definition,new RegExp(productCode));
  }
  assert.match(definition,/7\.2\.1993/);
  assert.match(definition,/3\.0\.05311/);
});

test('automatic downloads allow only Microsoft HTTPS host, forbid redirects, use TLS and bounded streaming',()=>{
  assert.match(definition,/\$uri\.Scheme -cne 'https'/);
  assert.match(definition,/\$uri\.Host -cne 'download\.microsoft\.com'/);
  assert.match(definition,/AllowAutoRedirect=\$false/);
  assert.match(definition,/SecurityProtocol=\[Net\.SecurityProtocolType\]::Tls12/);
  assert.match(definition,/ResponseHeadersRead/);
  assert.match(definition,/\$total -gt \$ExpectedLength/);
  assert.match(definition,/\$total -ne \$ExpectedLength/);
  assert.match(definition,/Copy-HyperWatchIisMsiBody -InputStream \$inputStream -OutputStream \$outputStream -ExpectedLength \$spec\.length/);
  assert.doesNotMatch(definition,/ServerCertificateValidationCallback|DangerousAcceptAnyServerCertificateValidator|SkipCertificateCheck/);
});

test('exact administrator inputs require hash, size, Microsoft signature and MSI identity',()=>{
  assert.match(definition,/Get-FileHash -LiteralPath \$Path -Algorithm SHA256/);
  assert.match(definition,/Get-AuthenticodeSignature -LiteralPath \$Path/);
  assert.match(definition,/\$identity\['ProductCode'\]/);
  assert.match(definition,/\$identity\['ProductName'\]/);
  assert.match(definition,/\$identity\['ProductVersion'\]/);
  assert.doesNotMatch(setup,/function Install-TrustedMsiIfPresent|New-Object -ComObject WindowsInstaller/);
});

test('missing modules are explicit administrator actions; Repair requires restoration first',()=>{
  assert.match(prereq,/Microsoft installer to let you review and accept or decline its terms/);
  assert.match(prereq,/URL Rewrite installs before ARR/);
  assert.match(prereq,/\$Action -in @\('Install','Modify'\)/);
  assert.match(prereq,/Restore the IIS add-on before Repair/);
  assert.match(prereq,/Test-HyperWatchInstalledMsiIdentity \$spec.productCode \$spec.productVersion/);
  assert.match(setup,/Repair requires the selected Microsoft IIS add-ons to be installed first/);
  assert.match(setup,/Repair requires the selected Microsoft WSL runtime to be installed first/);
});

test('acquire and verify all absent Microsoft inputs before feature changes; vendor UI comes afterward',()=>{
  const acquisition=setup.indexOf("if($missingIis){Invoke-AdministratorPrerequisiteStep 'Acquire' 'IIS' $state}");
  const wsl=setup.indexOf("if($missingWsl){Invoke-AdministratorPrerequisiteStep 'Acquire' 'WSL' $state}",acquisition);
  const feature=setup.indexOf('Ensure-ManagementPrerequisites $effectiveMonitoringProfile',wsl);
  const install=setup.indexOf("if($missingIis){Invoke-AdministratorPrerequisiteStep 'Install' 'IIS' $state}",feature);
  assert.ok(acquisition>0 && wsl>acquisition && feature>wsl && install>feature);
  assert.match(setup,/finally\{\s*Remove-HyperWatchPrerequisiteDownloadStaging/);
  assert.match(setup,/HyperWatchAdministratorPrerequisites/);
});

test('wizard separates acquisition choice from Microsoft vendor consent and unattended Setup stays fail closed',()=>{
  assert.match(wizard,/Microsoft prerequisite acquisition/);
  assert.match(wizard,/MessageBoxButtons.YesNoCancel/);
  assert.match(wizard,/MessageBoxDefaultButton.Button3/);
  assert.match(wizard,/Before WSL installation it shows the WSL project license and the MSI's third-party notice with a separate Install or Cancel choice/);
  assert.match(wizard,/that MSI has no license-agreement page/);
  assert.match(wizard,/Review any IIS license prompts in Microsoft's installers/);
  assert.match(wizard,/Downloading or approving machine changes is not license acceptance/);
  assert.match(wizard,/Prerequisites you install remain administrator-managed/);
  assert.match(setup,/if\(-not \$AllowMicrosoftPrerequisiteUi -or -not \$ConfirmPrerequisiteChanges\)/);
  assert.match(setup,/Unattended Setup requires preinstalled Microsoft prerequisites/);
  assert.match(setup,/Assert-HyperWatchInteractivePrerequisiteSession/);
});

test('public package construction rejects optional prerequisite bundles and requires byte inspection',()=>{
  assert.match(build,/PUBLIC_PREREQUISITE_PAYLOAD_FORBIDDEN/);
  assert.match(build,/\$offlinePrerequisites=@\(\)/);
  assert.match(build,/check-public-distribution\.mjs/);
  assert.match(packageTest,/Public packages do not redistribute Microsoft prerequisite installers/);
  assert.match(build,/'scripts\/Prepare-HyperWatchPrerequisites\.ps1'/);
  assert.match(build,/'scripts\/HyperWatch\.MsiIdentity\.psm1'/);
});

test('clean Server 2025 missing ARR config does not masquerade as installed',()=>{
  assert.match(setup,/function Test-HyperWatchIisArrPresent/);
  assert.match(setup,/function Get-HyperWatchIisProxyEnabled/);
  assert.match(setup,/if\(\$null -eq \$setting\)\{throw 'IIS ARR proxy setting is unavailable/);
  assert.match(setup,/\$null=Get-HyperWatchIisProxyEnabled/);
  assert.match(setup,/Test-HyperWatchIisArrPresent/);
  assert.match(prereq,/\$installed=\$null -ne \(Get-WebConfigurationProperty/);
});

test('IIS proxy getter handles bool and attribute wrappers and rejects missing configuration',()=>{
  assert.match(setup,/if\(\$setting -is \[bool\]\)\{return \[bool\]\$setting\}/);
  assert.match(setup,/\$setting.PSObject.Properties.Name -contains 'Value'/);
  assert.match(setup,/throw 'IIS ARR proxy setting has an unsupported representation\.'/);
  assert.match(setup,/\$proxyEnabled=Get-HyperWatchIisProxyEnabled/);
  assert.match(setup,/\$proxyVerify=Get-HyperWatchIisProxyEnabled/);
});

test('IIS certificate Server Authentication EKU uses provider-compatible ObjectId',()=>{
  const start=setup.indexOf('function Ensure-IisSite(');
  const end=setup.indexOf('function Restore-HyperWatchIisCertificateIfChanged(',start);
  assert.ok(start>=0 && end>start);
  const s=setup.slice(start,end);
  assert.match(s,/\[string\]\$_.ObjectId/);
  assert.doesNotMatch(s,/\$_.ObjectId.Value/);
});

test('failed prerequisite acquisition can roll back before any IIS publication or prerequisite ownership',()=>{
  const start=setup.indexOf('iisPublicationStarted=$false');
  const acquire=setup.indexOf("Invoke-AdministratorPrerequisiteStep 'Acquire' 'IIS' $state",start);
  const mark=setup.indexOf('$freshTransaction.iisPublicationStarted=$true',acquire);
  const publish=setup.indexOf('Ensure-IisProxyConfiguration $state',mark);
  assert.ok(start>=0 && acquire>start && mark>acquire && publish>mark);
  assert.match(uninstall,/\$beforeIisPublication=\$null -ne \$freshTransaction .* -is \[bool\] -and -not /);
  assert.match(uninstall,/reports no IIS publication but its ownership ledger records IIS changes/);
  assert.match(uninstall,/if\(\$state -and \$state\.iis -and -not \$beforeIisPublication\)\{\s*Import-Module WebAdministration -ErrorAction Stop/);
  assert.match(uninstall,/if\(\$hasIisPrerequisiteClaims\)\{\s*try\{\s*Import-Module WebAdministration -ErrorAction Stop\s*\$remainingSitesForPrerequisites=@\(Get-Website -ErrorAction Stop \| Where-Object \{-not\(Test-HyperWatchUntouchedIisDefaultSite \$_ \$state\)\}\)/);
});

test('IIS features Setup added are not kept alive by IIS\'s own untouched Default Web Site (HW-44)',()=>{
  const start=uninstall.indexOf('function Test-HyperWatchUntouchedIisDefaultSite(');
  const end=uninstall.indexOf('if($RemoveOwnedPrerequisites -and $state -and $state.prerequisites){',start);
  assert.ok(start>=0 && end>start,'default-site recognizer must precede prerequisite removal');
  if(process.platform!=='win32')return;
  const fn=uninstall.slice(start,end);
  const script=`$ErrorActionPreference='Stop'
${fn}
function Get-WebApplication{param($Site,$ErrorAction) @($script:apps)}
function Get-WebVirtualDirectory{param($Site,$ErrorAction) @()}
$drive=Join-Path $env:TEMP ('hw44-'+[guid]::NewGuid().ToString('N')); $env:SystemDrive=$drive
$root=Join-Path $drive 'inetpub\\wwwroot'; New-Item -ItemType Directory $root -Force | Out-Null
Set-Content (Join-Path $root 'iisstart.htm') 'x'; Set-Content (Join-Path $root 'iisstart.png') 'x'
function Site($name='Default Web Site',$id=1,$path='%SystemDrive%\\inetpub\\wwwroot',$binding='*:80:',$protocol='http'){[pscustomobject]@{Name=$name;Id=$id;PhysicalPath=$path;Bindings=[pscustomobject]@{Collection=@([pscustomobject]@{protocol=$protocol;bindingInformation=$binding})}}}
$receipt=@('iisstart.htm','iisstart.png' | ForEach-Object {[pscustomobject]@{path=$_;sha256=(Get-FileHash (Join-Path $root $_) -Algorithm SHA256).Hash}})
$owned=[pscustomobject]@{prerequisites=[pscustomobject]@{addedFeatures=@('Web-Server','Web-Windows-Auth');iisDefaultContent=$receipt}}
$unrecorded=[pscustomobject]@{prerequisites=[pscustomobject]@{addedFeatures=@('Web-Server','Web-Windows-Auth')}}
$preexisting=[pscustomobject]@{prerequisites=[pscustomobject]@{addedFeatures=@('Web-Windows-Auth')}}
$script:apps=@()
$r=[ordered]@{}
New-Item -ItemType Directory (Join-Path $root 'aspnet_client\\system_web\\4_0_30319') -Force | Out-Null
$r.untouched=Test-HyperWatchUntouchedIisDefaultSite (Site) $owned
$r.noReceipt=Test-HyperWatchUntouchedIisDefaultSite (Site) $unrecorded
Set-Content (Join-Path $root 'iisstart.htm') 'my own page'; $r.editedPage=Test-HyperWatchUntouchedIisDefaultSite (Site) $owned
Set-Content (Join-Path $root 'iisstart.htm') 'x'
Set-Content (Join-Path $root 'aspnet_client\\system_web\\4_0_30319\\x.aspx') 'mine'; $r.aspnetFile=Test-HyperWatchUntouchedIisDefaultSite (Site) $owned
Remove-Item (Join-Path $root 'aspnet_client\\system_web\\4_0_30319\\x.aspx')
New-Item -ItemType Directory (Join-Path $root 'images') | Out-Null; $r.extraFolder=Test-HyperWatchUntouchedIisDefaultSite (Site) $owned
Remove-Item (Join-Path $root 'images')
$r.notSetupIis=Test-HyperWatchUntouchedIisDefaultSite (Site) $preexisting
$r.renamed=Test-HyperWatchUntouchedIisDefaultSite (Site -name 'Intranet') $owned
$r.otherId=Test-HyperWatchUntouchedIisDefaultSite (Site -id 2) $owned
$r.https=Test-HyperWatchUntouchedIisDefaultSite (Site -protocol 'https' -binding '*:443:') $owned
$r.movedPath=Test-HyperWatchUntouchedIisDefaultSite (Site -path 'D:\\web') $owned
$script:apps=@('app'); $r.withApp=Test-HyperWatchUntouchedIisDefaultSite (Site) $owned; $script:apps=@()
Set-Content (Join-Path $root 'index.html') 'mine'; $r.withContent=Test-HyperWatchUntouchedIisDefaultSite (Site) $owned
Remove-Item -LiteralPath $drive -Recurse -Force
$r | ConvertTo-Json -Compress`;
  const run=spawnSync('powershell.exe',['-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-Command',script],{encoding:'utf8'});
  assert.equal(run.status,0,run.stderr);
  assert.deepEqual(JSON.parse(run.stdout.trim().split(/\r?\n/).pop()),
    {untouched:true,noReceipt:false,editedPage:false,aspnetFile:false,extraFolder:false,notSetupIis:false,renamed:false,otherId:false,https:false,movedPath:false,withApp:false,withContent:false});
});

test('the Welcome page offers scoped cleanup only for a proven same-version pre-IIS failed Install',()=>{
  assert.match(prereq,/Get-HyperWatchFailedInstallCleanupState \$SetupStateRoot \$recordedInstall \$ExpectedVersion[\s\S]*?state='failed-install'[\s\S]*?validActions=@\('Uninstall'\)/);
  assert.match(wizard,/FailedInstallCleanupLabel = "Clean up failed install"/);
  assert.match(wizard,/args\.Add\("-CleanupFailedInstall"\);\s*return args;/);
  assert.match(setup,/\$CleanupFailedInstall -and \(\$Action -cne 'Uninstall' -or \$RemoveData -or \$RemoveOwnedPrerequisites -or \$RecoverRetainedData\)/);
  assert.match(setup,/Remove-HyperWatchFailedInstallArtifacts \$SetupStateRoot \$InstallPath \$DataPath \$SourcePackageVersion \$UninstallEvidenceRoot \$script:SetupLock/);
  assert.match(setup,/Complete-HyperWatchSetupStorageRemoval \$SetupStateRoot \$UninstallEvidenceRoot/);
});

test('rollback uses pinned MSI catalog after temporary downloads are securely deleted',()=>{
  const start=uninstall.indexOf('function Get-HyperWatchTrustedPrerequisiteProductCode(');
  const end=uninstall.indexOf('function Remove-PackageOwnedFile(',start);
  assert.ok(start>=0 && end>start);
  const s=uninstall.slice(start,end);
  assert.match(s,/HyperWatch\.IisPrerequisiteDownloads\.psm1/);
  assert.match(s,/Get-HyperWatchIisMsiSpec -FileName \$FileName/);
  assert.ok(s.includes("if($code -notmatch '^[{][0-9A-Fa-f-]{36}[}]$'){"));
  assert.doesNotMatch(s,/source payload is unavailable|Get-AuthenticodeSignature/);
  assert.match(uninstall,/Preserving Setup-owned IIS prerequisite/);
  assert.match(uninstall,/Setup-owned ARR proxy configuration is unavailable/);
});


test('clean-install IIS SNI certificate comes from the host-specific IIS SSL provider',()=>{
  const a=setup.indexOf('function Get-IisBindingThumbprint(');
  const b=setup.indexOf('function Ensure-IisSite(',a);
  assert.ok(a>=0&&b>a);
  const f=setup.slice(a,b);
  assert.match(f,/Get-ChildItem -Path 'IIS:\\SslBindings'/);
  assert.match(f,/\[string\]\$_.Host/);
  assert.match(f,/\[int\]\$_.Port -eq 443/);
  assert.match(f,/\$entries.Count -ne 1/);
  assert.match(f,/\$Binding.sslFlags -band 1/);
  assert.doesNotMatch(f,/\$Binding.certificateHash/);
  assert.match(setup,/Set-WebBinding -Name \$SiteName -BindingInformation "\*:443:\$HostName" -PropertyName sslFlags -Value 1/);
});

test('owned IIS rollback retains concrete arrays for empty and singleton site directories',()=>{
  const a=uninstall.indexOf('if($state.iis.siteCreated -eq $true -and $site)');
  const b=uninstall.indexOf('if($state.iis.appPoolCreated',a);
  assert.ok(a>=0&&b>a);
  const f=uninstall.slice(a,b);
  assert.match(f,/\$remaining=@\(\)/);
  assert.match(f,/\$remaining=@\(Get-ChildItem -LiteralPath \$sitePath/);
  assert.match(f,/\$remainingAtCommit=@\(\)/);
  assert.match(f,/\$remainingAtCommit=@\(Get-ChildItem -LiteralPath \$sitePath/);
  assert.doesNotMatch(f,/\$remaining=\$\(if\(/);
  assert.doesNotMatch(f,/\$remainingAtCommit=\$\(if\(/);
});


test('owned IIS SSL rollback never shadows PowerShell automatic regex Matches variable',()=>{
  const start=uninstall.indexOf('    # If Setup created the site');
  const end=uninstall.indexOf('    if($state.iis.appPoolCreated',start);
  assert.ok(start>=0&&end>start);
  const block=uninstall.slice(start,end);
  assert.match(block,/\$ownedSslMappings=@\(Get-ChildItem/);
  assert.match(block,/\$ownedSslMappings\[0\]\.Thumbprint/);
  assert.doesNotMatch(block,/\$matches\b/i);
  assert.match(block,/\$recordedThumb -notmatch/);
});

test('rollback removes only its exact host:443 SNI certificate record after owned site is deleted',()=>{
  assert.match(uninstall,/Remove-Website -Name \$siteName/);
  assert.match(uninstall,/if\(\$state.iis.siteCreated -eq \$true -and \$siteName/);
  assert.match(uninstall,/\$remainingOwnedSite=@\(Get-Website -ErrorAction Stop \| Where-Object/);
  assert.match(uninstall,/\$remainingOwnedSite\.Count -eq 0/);
  assert.doesNotMatch(uninstall,/Get-Website -Name \$siteName -ErrorAction SilentlyContinue/);
  assert.match(uninstall,/\[string\]\$state.iis.certificateThumbprint/);
  assert.match(uninstall,/\[string\]\$_.Host/);
  assert.match(uninstall,/\[int\]\$_.Port -eq 443/);
  assert.match(uninstall,/Another IIS site still references the owned HTTPS hostname/);
  assert.match(uninstall,/Unexpected IIS SSL provider child name/);
  assert.match(uninstall,/Remove-Item -Path \('IIS:\\SslBindings\\'\+\$child\)/);
  assert.match(uninstall,/Setup-owned HTTPS SNI SSL binding remained/);
});

test('clean Install refuses orphaned HTTP.SYS SNI reservations and never removes unknown SSL mappings',()=>{
  const start=setup.indexOf('function Assert-NoExistingIisSniReservation(');
  const siteStart=setup.indexOf('function Ensure-IisSite(',start);
  const restoreStart=setup.indexOf('function Restore-HyperWatchIisCertificateIfChanged(',siteStart);
  assert.ok(start>0 && siteStart>start && restoreStart>siteStart);
  const guard=setup.slice(start,siteStart);
  const install=setup.slice(siteStart,restoreStart);
  assert.ok(guard.includes("Get-ChildItem -Path 'IIS:\\SslBindings'"));
  assert.match(guard,/\[string\]\$_\.Host/);
  assert.match(guard,/\[int\]\$_\.Port -eq 443/);
  assert.match(guard,/pre-existing HTTPS 443 SNI certificate reservation/);
  const create=install.indexOf('New-Website -Name $SiteName');
  const poolGuard=install.indexOf('Clean Install will not adopt the pre-existing IIS application pool');
  const beforeMutation=install.indexOf('Assert-NoExistingIisSniReservation $HostName');
  const secondCheck=install.lastIndexOf('Assert-NoExistingIisSniReservation $HostName');
  const sslCreate=install.indexOf('New-Item $sslPath -Value $cert -SSLFlags 1',create);
  assert.ok(poolGuard>=0 && beforeMutation>0 && beforeMutation<create);
  assert.ok(secondCheck>create && secondCheck<sslCreate);
  const cleanPath=install.slice(create);
  assert.match(cleanPath,/if\(Test-Path \$sslPath\)\{\s*throw "Clean Install found an existing HTTPS 443 SNI reservation/);
  assert.doesNotMatch(cleanPath,/if\(Test-Path \$sslPath\)\{Remove-Item \$sslPath/);
  assert.ok(prereq.includes("$sslReservation=@(Get-ChildItem -Path 'IIS:\\SslBindings'"));
  assert.match(prereq,/if\(\$bindingConflict\.Count -or \$sslReservation\.Count\)/);
  assert.match(prereq,/Setup will not replace an unowned certificate reservation/);
});

test('owned SNI SSL cleanup fails closed on IIS site enumeration failures',()=>{
  const start=uninstall.indexOf('    # If Setup created the site');
  const end=uninstall.indexOf('    if($state.iis.appPoolCreated',start);
  assert.ok(start>0 && end>start);
  const section=uninstall.slice(start,end);
  assert.match(section,/\$remainingOwnedSite=@\(Get-Website -ErrorAction Stop \| Where-Object/);
  assert.match(section,/\$remainingOwnedSite\.Count -eq 0/);
  assert.doesNotMatch(section,/Get-Website -Name \$siteName -ErrorAction SilentlyContinue/);
});
