# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory=$true)][string]$AssemblyPath)
# Compile and inspect a hidden native form. Never Show/Run/execute Setup,
# certificate creation, admission subprocesses or any lifecycle operation.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$root=Split-Path $PSScriptRoot -Parent
$csc=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
& $csc /nologo /target:winexe /optimize+ "/out:$AssemblyPath" /reference:System.dll /reference:System.Core.dll /reference:System.Drawing.dll /reference:System.Security.dll /reference:System.Web.Extensions.dll /reference:System.Windows.Forms.dll (Join-Path $root 'installer\HyperWatch.Setup.cs') (Join-Path $root 'services\OwnedProcess.cs')
if($LASTEXITCODE -ne 0){throw 'Actual installer compilation failed'}
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Web.Extensions
Import-Module (Join-Path $root 'scripts\HyperWatch.GatewaySetup.psm1') -Force
$assembly=[Reflection.Assembly]::LoadFile($AssemblyPath)
$type=$assembly.GetType('HyperWatch.Setup.SetupForm',$true)
$flags=[Reflection.BindingFlags]'Instance,NonPublic'
$form=[Activator]::CreateInstance($type)
$script:cases=0
function Assert($Value,$Message){$script:cases++;if(-not $Value){throw $Message}}
function Field($Name){$type.GetField($Name,$flags).GetValue($form)}
function SetField($Name,$Value){$type.GetField($Name,$flags).SetValue($form,$Value)}
function Call($Name,$Arguments=@()){$type.GetMethod($Name,$flags).Invoke($form,[object[]]$Arguments)}
function Assessment($Mode){
    $plan=Get-HyperWatchGatewaySetupPlan -GatewayMode $Mode -ExternalGatewayUrl $(if($Mode -eq 'External'){'https://guac.invalid/'}else{''})
    $value=[ordered]@{action='Install';ok=$plan.installationAllowed;gatewayPlan=$plan;checks=@([ordered]@{id='gateway-admission';name='Optional browser RDP gateway';state=$(if($plan.installationAllowed){'ready'}else{'blocking'});current=$plan.diagnostic.message;remediation=$plan.diagnostic.nextAction})}
    return ([Web.Script.Serialization.JavaScriptSerializer]::new().DeserializeObject(($value|ConvertTo-Json -Depth 8 -Compress)))
}
function ControlText($Control){$value=$Control.Text;foreach($child in $Control.Controls){$value+=' '+(ControlText $child)};return $value}
try{
    $program=$assembly.GetType('HyperWatch.Setup.Program',$true)
    $matchesPlatform=$program.GetMethod('MatchesSetupPlatform',[Reflection.BindingFlags]'NonPublic,Static')
    foreach($case in @(
        @{bits=$true;build=26100;type=3;expected=$true},
        @{bits=$true;build=26100;type=2;expected=$true},
        @{bits=$true;build=26100;type=1;expected=$false},
        @{bits=$true;build=20348;type=3;expected=$false},
        @{bits=$false;build=26100;type=3;expected=$false}
    )){
        $accepted=$matchesPlatform.Invoke($null,[object[]]@([bool]$case.bits,[uint32]10,[uint32]0,[uint32]$case.build,[byte]$case.type))
        Assert ($accepted -eq $case.expected) 'Setup admitted the wrong Windows platform'
    }
    $certificateSelection=$type.GetMethod('VerifyCertificatePackageSelection',[Reflection.BindingFlags]'NonPublic,Static')
    $snapshot=Join-Path (Split-Path -Parent $AssemblyPath) 'certificate-snapshot'
    $bundle=Join-Path $snapshot 'gateway-bundle'
    $null=New-Item -ItemType Directory -Path $bundle -Force
    $manifest=Join-Path $bundle 'MANAGED-GATEWAY-BUNDLE.json'
    function CheckCertificateSelection([string]$Mode,[string]$Digest) {
        $null=$certificateSelection.Invoke($null,[object[]]@($snapshot.PSObject.BaseObject,$Mode.PSObject.BaseObject,$Digest.PSObject.BaseObject))
    }
    try{
        [IO.File]::WriteAllText($manifest,'original manifest bytes')
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$digest=[BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($manifest))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
        foreach($mode in @('Preserve','CoreOnly','External')){
            CheckCertificateSelection $mode 'none'
            Assert $true 'Non-Managed mode required a Managed package'
        }
        CheckCertificateSelection 'LocalManagedWsl' $digest
        Assert $true 'Exact bound Managed bundle was refused'
        foreach($rejectedDigest in @('none',('0'*64))){
            $rejected=$false
            try{CheckCertificateSelection 'LocalManagedWsl' $rejectedDigest}
            catch{$rejected=$_.Exception.GetBaseException() -is [InvalidOperationException]}
            Assert $rejected 'Managed certificate preflight accepted a missing or incorrect build binding'
        }
        [IO.File]::AppendAllText($manifest,' changed')
        $rejected=$false
        try{CheckCertificateSelection 'LocalManagedWsl' $digest}
        catch{$rejected=$_.Exception.GetBaseException() -is [InvalidOperationException]}
        Assert $rejected 'Managed certificate preflight accepted changed manifest bytes'
    }finally{
        [IO.File]::Delete($manifest)
        [IO.Directory]::Delete($bundle)
        [IO.Directory]::Delete($snapshot)
    }
    $lastLine=$type.GetMethod('LastNonEmptyLine',[Reflection.BindingFlags]'NonPublic,Static')
    Assert (($lastLine.Invoke($null,@("first"+[Environment]::NewLine+"  "))) -ceq 'first') 'Whitespace hid an available helper diagnostic'
    Assert (($lastLine.Invoke($null,@('  '))) -like '*without returning diagnostic output*') 'Empty helper output still produced a blank failure'
    $action=Field 'action';$gateway=Field 'gatewayMode';$endpoint=Field 'externalGatewayUrl'
    $null=$action.Items.Add('Install');$action.SelectedIndex=0
    Assert ($gateway.Items.Count -eq 4 -and $gateway.SelectedIndex -eq 1) 'Three paths plus preservation choice missing'
    Assert ((Call 'GatewayModeForCurrentPlan') -eq 'CoreOnly') 'Fresh installer changed existing disabled-default behavior'
    SetField 'assessmentReady' $true
    $gateway.SelectedIndex=2
    Assert (-not (Field 'assessmentReady')) 'Mode change reused stale assessment'
    Assert ($endpoint.Enabled -and (Call 'GatewayModeForCurrentPlan') -eq 'External') 'External endpoint not available'
    $endpoint.Text='https://guac.invalid:8443/guacamole/'
    $arguments=Call 'BuildSetupArguments' @('OFFLINE_SNAPSHOT','0123456789abcdef0123456789abcdef')
    Assert ($arguments[$arguments.IndexOf('-GatewayMode')+1] -eq 'External') 'Execution lost selected mode'
    Assert ($arguments[$arguments.IndexOf('-ExternalGatewayUrl')+1] -ceq 'https://guac.invalid:8443/guacamole') 'Execution lost canonical endpoint'
    $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
    $externalAssessment=Assessment 'External'
    $externalAssessment['gatewayPlan']['externalGatewayUrl']='https://guac.invalid:8443/guacamole'
    $null=Call 'RenderAssessment' @($externalAssessment,$generation,$revision);$null=Call 'FinishAssessment' @($generation)
    Assert (Field 'assessmentReady') 'Valid external core plan did not admit continuation'
    Assert (-not $externalAssessment['gatewayPlan']['gatewayReady']) 'External admission became gateway readiness'
    $externalAssessment['gatewayPlan']['externalGatewayUrl']='https://changed.invalid'
    $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
    $null=Call 'RenderAssessment' @($externalAssessment,$generation,$revision);$null=Call 'FinishAssessment' @($generation)
    Assert (-not (Field 'assessmentReady')) 'Changed response endpoint authorized external plan'
    foreach($bad in @('http://guac.invalid','https://LEAK_ME:secret@guac.invalid','https://guac.invalid/?LEAK_ME','https://guac.invalid/#LEAK_ME','https://guac.invalid/%0aLEAK_ME')){
        $endpoint.Text=$bad;$rejected=$false
        try{$null=Call 'BuildSetupArguments' @('OFFLINE_SNAPSHOT','0123456789abcdef0123456789abcdef')}catch{
            $rejected=$true
            Assert ($_.Exception.InnerException.Message -notlike '*LEAK_ME*') 'Untrusted endpoint leaked into UI diagnostics'
        }
        Assert $rejected 'Invalid endpoint reached a process argument list'
    }
    SetField 'assessmentReady' $true
    $endpoint.Text='https://guac.invalid/'
    Assert (-not (Field 'assessmentReady')) 'Endpoint change reused stale assessment'
    $gateway.SelectedIndex=3
    Assert (-not $endpoint.Enabled -and $endpoint.Text -eq '') 'Stale endpoint survived local selection'
    Assert ((Call 'GatewayModeForCurrentPlan') -eq 'LocalManagedWsl') 'Local selection lost'
    $null=Call 'BuildReview'
    $localReview=(Field 'reviewBox').Text
    Assert ($localReview.Contains('provision the restricted Windows gateway account') -and $localReview.Contains('real guest require separate validation') -and -not $localReview.Contains('Runtime policy unchanged')) 'Fresh LocalManagedWsl review omitted the selected gateway installation'
    $null=$action.Items.Add('Repair');$action.SelectedIndex=1
    Assert ((Call 'GatewayModeForCurrentPlan') -eq 'Preserve') 'Repair substituted a new gateway plan'
    $null=$action.Items.Add('Uninstall');$action.SelectedIndex=2
    Assert ((Call 'GatewayModeForCurrentPlan') -eq 'Preserve') 'Uninstall substituted a new gateway plan'
    $null=$action.Items.Add('Resume');$action.SelectedIndex=3
    $ownedThumb='A'*40
    $plannedThumb='B'*40
    $iis=[Collections.Generic.Dictionary[string,object]]::new()
    $iis['allowUntrustedSelfSignedCertificate']=$false
    $iis['localSelfSignedThumbprint']=''
    $certType=$assembly.GetType('HyperWatch.Setup.CertificateItem',$true)
    $certs=Field 'certificate'
    foreach($thumb in @($ownedThumb,$plannedThumb)){
        # In-memory list entries for a planned certificate renewal. No store writes.
        $item=[Runtime.Serialization.FormatterServices]::GetUninitializedObject($certType)
        $certType.GetProperty('Thumbprint').GetSetMethod($true).Invoke($item,@($thumb))
        $certType.GetProperty('Subject').GetSetMethod($true).Invoke($item,@('portal.invalid'))
        $null=$certs.Items.Add($item)
    }
    $plan=[Collections.Generic.Dictionary[string,object]]::new()
    $plan['monitoringProfile']='Both'
    $plan['iisSitePath']='C:\Sites\ReviewedHyperWatch'
    $plan['certificateThumbprint']=$plannedThumb
    foreach($case in @(
        @('Install','LocalManagedWsl','provision the restricted Windows gateway account'),
        @('Install','CoreOnly','without provisioning a local gateway'),
        @('Install','External','Awaiting Admin pairing'),
        @('Modify','Preserve','Runtime policy unchanged')
    )){
        $originalAction,$originalMode,$reviewText=$case
        SetField 'pendingAction' $originalAction
        SetField 'recordedCertificateThumbprint' $ownedThumb
        $null=Call 'SelectCertificate' @($ownedThumb)
        $null=Call 'ConfigureLifecycleMonitoringChoices' @('Resume','Standalone')
        (Field 'bootstrapAdmin').Text='EXAMPLE\OtherAdministrator'
        $plan['gatewayMode']=$originalMode
        $plan['externalGatewayUrl']=if($originalMode -ceq 'External'){'https://recorded.invalid/guacamole'}else{''}
        $plan['bootstrapAdministrator']=if($originalAction -ceq 'Install'){'S-1-5-21-101-202-303-1001'}else{''}
        $null=Call 'ApplyResumePlan' @($plan,$iis)
        $arguments=Call 'BuildSetupArguments' @('OFFLINE_SNAPSHOT','0123456789abcdef0123456789abcdef')
        foreach($pair in @(@('-Action',$originalAction),@('-GatewayMode',$originalMode),@('-MonitoringProfile','Both'),
            @('-CertificateThumbprint',$plannedThumb),@('-IisSitePath',$plan['iisSitePath']))){
            Assert ($arguments.Contains($pair[0]) -and $arguments[$arguments.IndexOf($pair[0])+1] -ceq $pair[1]) ('Resume lost '+$pair[0])
        }
        $null=Call 'BuildReview'
        $review=(Field 'reviewBox').Text
        Assert ($review.Contains($reviewText) -and $review.Contains($plannedThumb) -and $review.Contains($plan['iisSitePath']) -and $review.Contains('Both')) 'Rendered review differs from resumed plan'
        Assert (-not $review.Contains($ownedThumb) -and -not $review.Contains('OtherAdministrator')) 'Rendered review substituted installed or current-session choices'
        if($originalAction -ceq 'Install'){
            Assert ($arguments.Contains('-BootstrapAdministrator') -and $arguments[$arguments.IndexOf('-BootstrapAdministrator')+1] -ceq $plan['bootstrapAdministrator']) 'Resume replaced the original bootstrap administrator'
            Assert ($review.Contains('Initial administrator') -and $review.Contains($plan['bootstrapAdministrator'])) 'Resumed Install review omitted original administrator'
        }else{
            Assert (-not $arguments.Contains('-BootstrapAdministrator') -and -not $review.Contains('Initial administrator')) 'Maintenance introduced initial administrator'
        }
        if($originalMode -ceq 'External'){
            Assert ($arguments[$arguments.IndexOf('-ExternalGatewayUrl')+1] -ceq $plan['externalGatewayUrl'] -and $review.Contains($plan['externalGatewayUrl'])) 'Resume lost External endpoint'
        }
        if($originalMode -ceq 'LocalManagedWsl'){
            Assert ($review.Contains('check native gateway startup') -and $review.Contains('real guest require separate validation') -and -not $review.Contains('Runtime policy unchanged')) 'Local managed review misstated the startup and guest checks'
        }
    }
    SetField 'pendingAction' 'Repair'
    $rejected=$false
    try{$null=Call 'ApplyResumePlan' @($plan,$iis)}catch{$rejected=$true}
    Assert $rejected 'The wizard offered a resume action for a Repair prerequisite restart'
    SetField 'pendingAction' 'Install'
    $plan['gatewayMode']='CoreOnly'
    $plan['bootstrapAdministrator']='S-1-5-21-101-202-303-1001'
    $iis['allowUntrustedSelfSignedCertificate']=$true
    $iis['localSelfSignedThumbprint']=$plannedThumb
    $null=Call 'ApplyResumePlan' @($plan,$iis)
    $arguments=Call 'BuildSetupArguments' @('OFFLINE_SNAPSHOT','0123456789abcdef0123456789abcdef')
    Assert ($arguments.Contains('-AllowUntrustedSelfSignedCertificate')) 'Resumed Install lost opt-in for the reviewed self-signed certificate'
    $iis['localSelfSignedThumbprint']=$ownedThumb
    $null=Call 'ApplyResumePlan' @($plan,$iis)
    $arguments=Call 'BuildSetupArguments' @('OFFLINE_SNAPSHOT','0123456789abcdef0123456789abcdef')
    Assert (-not $arguments.Contains('-AllowUntrustedSelfSignedCertificate')) 'Resumed Install transferred a self-signed exception to another certificate'
    foreach($key in @('gatewayMode','monitoringProfile','iisSitePath','certificateThumbprint','bootstrapAdministrator')){
        $incomplete=[Collections.Generic.Dictionary[string,object]]::new($plan)
        $null=$incomplete.Remove($key)
        $rejected=$false
        try{$null=Call 'ApplyResumePlan' @($incomplete,$iis)}catch{$rejected=$true}
        Assert $rejected ('Resume reconstructed missing reviewed '+$key)
    }
    $modifyIndex=$action.Items.Add('Modify')
    $action.SelectedIndex=$modifyIndex
    $warning='Clients must establish trust separately.'
    $iis['allowUntrustedSelfSignedCertificate']=$true
    $iis['localSelfSignedThumbprint']=$ownedThumb.ToLowerInvariant()
    $null=Call 'SelectRecordedCertificate' @($ownedThumb,$iis)
    foreach($choice in @($ownedThumb,$plannedThumb,$ownedThumb)){
        $null=Call 'SelectCertificate' @($choice)
        $null=Call 'BuildReview'
        $review=(Field 'reviewBox').Text
        $expected=$choice -ceq $ownedThumb
        Assert ($review.Contains($choice) -and $review.Contains($warning) -eq $expected -and (Field 'allowUntrustedSelfSigned').Checked -eq $expected) 'Modify trust notice did not follow the exact selected certificate'
        $arguments=Call 'BuildSetupArguments' @('OFFLINE_SNAPSHOT','0123456789abcdef0123456789abcdef')
        Assert (-not $arguments.Contains('-AllowUntrustedSelfSignedCertificate')) 'Modify requested a new certificate exception'
    }
    $action.SelectedItem='Repair'
    SetField 'recordedCertificateThumbprint' $plannedThumb
    $null=Call 'SelectRecordedCertificate' @($plannedThumb,$iis)
    $null=Call 'BuildReview'
    $arguments=Call 'BuildSetupArguments' @('OFFLINE_SNAPSHOT','0123456789abcdef0123456789abcdef')
    Assert (-not (Field 'allowUntrustedSelfSigned').Checked -and -not (Field 'reviewBox').Text.Contains($warning) -and -not $arguments.Contains('-AllowUntrustedSelfSignedCertificate')) 'Repair transferred an old certificate exception to the renewed certificate'
    $iis['allowUntrustedSelfSignedCertificate']=$false
    $null=Call 'SelectRecordedCertificate' @($ownedThumb,$iis)
    Assert (-not (Field 'allowUntrustedSelfSigned').Checked) 'Matching thumbprint without recorded consent enabled the exception'
    $action.SelectedIndex=0
    (Field 'allowUntrustedSelfSigned').Checked=$true
    $arguments=Call 'BuildSetupArguments' @('OFFLINE_SNAPSHOT','0123456789abcdef0123456789abcdef')
    Assert ($arguments.Contains('-AllowUntrustedSelfSignedCertificate')) 'Fresh Install lost the operator choice for the selected certificate'
    $null=Call 'SelectCertificate' @($plannedThumb)
    $arguments=Call 'BuildSetupArguments' @('OFFLINE_SNAPSHOT','0123456789abcdef0123456789abcdef')
    Assert (-not (Field 'allowUntrustedSelfSigned').Checked -and -not $arguments.Contains('-AllowUntrustedSelfSignedCertificate')) 'Fresh Install transferred an earlier choice to a different certificate'
    $gateway.SelectedIndex=1
    $null=Call 'RebuildPageOrder'
    SetField 'activePosition' 5
    $null=Call 'ShowPage' @(5)
    $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
    Assert (-not (Field 'cancelButton').Enabled -and (Field 'busy')) 'In-flight check must not allow closing its package process'
    $null=Call 'RenderAssessment' @((Assessment 'CoreOnly'),$generation,$revision)
    $null=Call 'FinishAssessment' @($generation)
    Assert ((Field 'assessmentReady') -and (Field 'nextButton').Text -eq 'Next') 'Core-only assessment did not enable Next'
    Assert ((ControlText (Field 'systemChecks')) -like '*without a gateway or local WSL*') 'Core and gateway status conflated'
    $gateway.SelectedIndex=3
    $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
    $null=Call 'RenderAssessment' @((Assessment 'LocalManagedWsl'),$generation,$revision)
    $null=Call 'FinishAssessment' @($generation)
    Assert (-not (Field 'assessmentReady') -and (Field 'nextButton').Text -eq 'Recheck') 'Blocked gateway enabled continuation'
    $text=ControlText (Field 'systemChecks')
    Assert ($text -like '*Windows account*' -and $text -notmatch 'WSL_E_|LOCAL_GATEWAY_|sha256|SID|manifest') 'Ordinary gateway status contains internal diagnostics'
    Assert ((Field 'cancelButton').Enabled) 'Blocked idle check cannot be cancelled'
    # Inert GUI binding fixture only. No snapshot, owner or gateway is
    # installed/qualified. JSON alone must not enable prepared local intent.
    $prepared=Assessment 'LocalManagedWsl'
    $prepared['ok']=$true;$prepared['gatewayPlan']['installationAllowed']=$true
    $prepared['gatewayPlan']['status']='Prepared';$prepared['gatewayPlan']['execution']='NativeManaged'
    $prepared['gatewayPlan']['diagnostic']['preparationStatus']='VerifiedPackageBytes'
    $prepared['checks'][0]['state']='ready'
    $prepared['gatewayPlan']['packageSelection']=[Collections.Generic.Dictionary[string,object]]::new()
    $selection=$prepared['gatewayPlan']['packageSelection']
    foreach($pair in @(@('sourceCommit',('a'*40)),@('sourceTree',('b'*40)),@('bundleManifestSha256',('c'*64)),@('publicOrigin','https://portal.invalid'),@('mode','LocalManagedWsl'))){$selection[$pair[0]]=$pair[1]}
    $selection['nativeQualified']=$false;$selection['installed']=$false
    $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
    $null=Call 'RenderAssessment' @($prepared,$generation,$revision);$null=Call 'FinishAssessment' @($generation)
    Assert (-not(Field 'assessmentReady')) 'Prepared JSON bypassed the private snapshot binding'
    $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
    $proofType=$type.GetNestedType('PackageGatewayProof',[Reflection.BindingFlags]::NonPublic)
    $proof=[Activator]::CreateInstance($proofType,[Reflection.BindingFlags]'Instance,NonPublic',$null,[object[]]@(('a'*40),('b'*40),('c'*64),'https://portal.invalid',[int]$generation,[int]$revision),[Globalization.CultureInfo]::InvariantCulture)
    $proofs=Field 'gatewayAssessmentProofs'
    $proofs.GetType().GetMethod('Add').Invoke($proofs,[object[]]@($prepared,$proof))|Out-Null
    $null=Call 'RenderAssessment' @($prepared,$generation,$revision);$null=Call 'FinishAssessment' @($generation)
    Assert (Field 'assessmentReady') 'Exact in-process prepared response binding failed'
    Assert (-not $selection['nativeQualified'] -and -not $selection['installed']) 'Prepared GUI state became native authority'
    $copy=[Web.Script.Serialization.JavaScriptSerializer]::new().DeserializeObject(([Web.Script.Serialization.JavaScriptSerializer]::new().Serialize($prepared)))
    $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
    $null=Call 'RenderAssessment' @($copy,$generation,$revision);$null=Call 'FinishAssessment' @($generation)
    Assert (-not(Field 'assessmentReady')) 'Serialized prepared response reused snapshot provenance'
    $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
    $null=Call 'RenderAssessment' @($prepared,$generation,$revision);$null=Call 'FinishAssessment' @($generation)
    Assert (-not(Field 'assessmentReady')) 'Earlier prepared response reused a later assessment generation'
    $gateway.SelectedIndex=1
    $old=Call 'BeginAssessment';$oldRevision=Field 'planRevision'
    $gateway.SelectedIndex=3
    $before=ControlText (Field 'systemChecks')
    $null=Call 'RenderAssessment' @((Assessment 'CoreOnly'),$old,$oldRevision)
    $null=Call 'RenderAssessmentError' @($old,$oldRevision)
    Assert (-not (Field 'assessmentReady') -and (Field 'assessmentJson') -eq '') 'Stale response restored cached readiness'
    Assert ((ControlText (Field 'systemChecks')) -ceq $before) 'Stale success/error replaced current presentation'
    $null=Call 'FinishAssessment' @($old)
    $gateway.SelectedIndex=1
    $old=Call 'BeginAssessment';$revision=Field 'planRevision'
    $fresh=Call 'BeginAssessment'
    $null=Call 'FinishAssessment' @($old)
    Assert (Field 'busy') 'Older finally re-enabled controls during newer check'
    $null=Call 'RenderAssessmentError' @($old,$revision)
    $null=Call 'RenderAssessment' @((Assessment 'CoreOnly'),$fresh,$revision)
    $null=Call 'FinishAssessment' @($fresh)
    Assert (Field 'assessmentReady') 'Retry result was lost to older work'
    foreach($fault in @('missing-plan','ready','action','boolean','checks','prepared')){
        $bad=Assessment 'CoreOnly'
        switch($fault){
            'missing-plan' {$null=$bad.Remove('gatewayPlan')}
            'ready' {$bad['gatewayPlan']['gatewayReady']=$true}
            'action' {$bad['action']='Repair'}
            'boolean' {$bad['ok']='true'}
            'checks' {$bad['checks']=@()}
            'prepared' {$bad['gatewayPlan']['diagnostic']['preparationStatus']='ResumeValidated'}
        }
        $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
        $null=Call 'RenderAssessment' @($bad,$generation,$revision)
        $null=Call 'FinishAssessment' @($generation)
        Assert (-not (Field 'assessmentReady') -and (Field 'assessmentJson') -eq '') 'Contradictory response authorized continuation'
    }
    $generation=Call 'BeginAssessment';$revision=Field 'planRevision'
    $null=Call 'RenderAssessmentError' @($generation,$revision)
    $null=Call 'FinishAssessment' @($generation)
    Assert ((ControlText (Field 'systemChecks')) -like '*Select Recheck*') 'Read-only error lacks safe retry action'
    # Success comes from the completed transaction, including when the wizard resumed it.
    $completion=[Collections.Generic.Dictionary[string,object]]::new()
    $completion['stage']='complete'
    $completion['state']='success'
    $url='HyperWatch URL: https://'+(Field 'hostName').Text.Trim()+'/'
    # Observe effective control visibility without showing Setup or starting discovery.
    $resultPage=(Field 'pages')[8]
    $resultParent=$resultPage.Parent
    $resultParent.Controls.Remove($resultPage)
    $launch=Field 'launchHyperWatch'
    $open=Field 'openHyperWatchLink'
    $progressPosition=(Field 'activePageOrder').IndexOf(7)
    foreach($case in @(
        @('Install','Monitoring installation completed and native gateway startup was observed. Gateway acceptance is still required.'),
        @('Modify','Monitoring installation completed. The external endpoint is recorded; Admin review, protected key pairing, saved gateway check and explicit Enable remain required. No external host or guest session was provisioned or verified.'),
        @('Repair','HyperWatch Repair preserved the verified managed gateway and the three stopped Windows services.'),
        @('Install','HyperWatch Setup completed successfully and the installed runtime, IIS boundary, and access ownership were proven.')
    )){
        $completedAction,$message=$case
        $completion['message']=$message
        $null=Call 'ShowPage' @($progressPosition)
        Assert (-not $resultPage.Visible) 'Result was visible before the terminal transition'
        $null=Call 'ShowSuccessfulResult' @($completedAction,$completion)
        Assert ($resultPage.Visible -and $open.Visible -and $launch.Visible -and -not $launch.Checked) "First completion did not show both launch choices for $completedAction"
        Assert ((Field 'resultText').Text -ceq ($message+[Environment]::NewLine+$url)) "Completion page lost the engine outcome for $completedAction"
    }
    $completion['message']='HyperWatch uninstall completed successfully.'
    $index=$action.Items.IndexOf('Uninstall')
    if($index -lt 0){$index=$action.Items.Add('Uninstall')}
    $action.SelectedIndex=$index
    $null=Call 'ShowPage' @((Field 'activePageOrder').IndexOf(7))
    $null=Call 'ShowSuccessfulResult' @('Uninstall',$completion)
    Assert ($resultPage.Visible -and -not $open.Visible -and -not $launch.Visible) 'Uninstall exposed a launch choice'
    $action.SelectedIndex=$action.Items.IndexOf('Install')
    Assert ((Field 'resultTitle').Text -ceq 'HyperWatch was uninstalled' -and (Field 'resultText').Text.Contains('application data was retained')) 'Uninstall lost its retention instructions'
    foreach($case in @(
        @('gateway-install','success','Native gateway startup completed.'),
        @('complete','failure','The action failed.'),
        @('complete','success','  '),
        @('complete','success',42)
    )){
        $completion['stage'],$completion['state'],$completion['message']=$case
        $refused=$false
        try{$null=Call 'ShowSuccessfulResult' @('Install',$completion)}catch{$refused=$_.Exception.GetBaseException().Message -ceq 'Setup exited without a successful completion record for this run.'}
        Assert $refused 'Nonterminal or malformed progress was displayed as successful completion'
    }
    $null=Call 'ShowResult' @($false,'Restart required','Windows prerequisites require a restart. Gateway setup remains unavailable.')
    Assert ((Field 'resultTitle').Text -eq 'Restart required') 'Core prerequisite reboot mislabeled completion'
    $null=Call 'ShowResult' @($false,'HyperWatch Setup did not complete','The action failed; check the setup log.')
    Assert ((Field 'resultTitle').Text -like '*did not complete*') 'Failure mislabeled completion'
    Assert ($resultPage.Visible -and -not $open.Visible -and -not $launch.Visible) 'Failure exposed a launch choice'
    $resultParent.Controls.Add($resultPage)
    SetField 'busy' $true;SetField 'activePosition' 7;$null=Call 'ShowPage' @(7)
    Assert (-not (Field 'cancelButton').Enabled -and -not (Field 'nextButton').Enabled) 'Progress allowed cancel or completion before terminal result'
    SetField 'busy' $false;SetField 'activePosition' 5;$null=Call 'ShowPage' @(5)
    Assert ((Field 'cancelButton').Enabled) 'Safe idle cancellation was not restored'
    $formatter=$type.GetMethod('UnattendedFailureJson',[Reflection.BindingFlags]'NonPublic,Static')
    try{$null=Assert-HyperWatchGatewaySetupAdmission -GatewayMode LocalManagedWsl}catch{$blocked=Get-HyperWatchGatewayBlockedResult $_.Exception}
    $diagnostic=$blocked|ConvertTo-Json -Depth 8 -Compress
    $formatted=[string]$formatter.Invoke($null,@("LEAK_ME raw detail`n"+$diagnostic+"`nLEAK_ME stderr"))
    $parsed=$formatted|ConvertFrom-Json
    Assert ($parsed.result -eq 'BLOCKED' -and $parsed.coreStatus -eq 'NotStarted' -and -not $parsed.gatewayReady) 'EXE formatter lost blocked outcome'
    Assert ($formatted -notlike '*LEAK_ME*' -and $formatted -notmatch '[\r\n]') 'EXE formatter leaked raw detail or extra output'
    $versionBlock='{"formatVersion":1,"kind":"SetupAdmissionDiagnostic","ok":false,"result":"BLOCKED","phase":"InstalledVersion","coreStatus":"NotStarted","gatewayStatus":"Unverified","gatewayReady":false,"installationChangesStarted":false,"restartRequired":false,"resumeAvailable":false,"message":"LEAK_ME"}'
    $formatted=[string]$formatter.Invoke($null,@($versionBlock));$parsed=$formatted|ConvertFrom-Json
    Assert ($parsed.phase -eq 'InstalledVersion' -and $parsed.result -eq 'BLOCKED' -and $parsed.coreStatus -eq 'NotStarted' -and
        $parsed.installationChangesStarted -eq $false -and $parsed.restartRequired -eq $false -and $formatted -notlike '*LEAK_ME*') 'EXE lost or leaked the version refusal'
    $cleanBlock=$versionBlock.Replace('"phase":"InstalledVersion"','"phase":"CleanInstall"')
    $formatted=[string]$formatter.Invoke($null,@("CLEAN_INSTALL_REFUSED: LEAK_ME path"+[Environment]::NewLine+$cleanBlock));$parsed=$formatted|ConvertFrom-Json
    Assert ($parsed.phase -eq 'CleanInstall' -and $parsed.result -eq 'BLOCKED' -and $parsed.installationChangesStarted -eq $false -and
        $parsed.message -like 'A clean Install needs absent or empty*' -and $parsed.nextAction -like 'Use Repair*' -and $formatted -notlike '*LEAK_ME*') 'EXE lost or leaked the clean-install refusal'
    Assert ($parsed.message -like '*Nothing was changed.') 'EXE lost the unchanged result'
    $formatted=[string]$formatter.Invoke($null,@($cleanBlock.Replace('"message"','"createdCertificateThumbprint":"'+('A'*40)+'","message"')));$parsed=$formatted|ConvertFrom-Json
    Assert ($parsed.message -like '*a local certificate was created.' -and $parsed.nextAction -like '*Remove the created certificate*' -and
        $parsed.createdCertificateThumbprint -ceq ('A'*40) -and $formatted -notlike '*Nothing was changed*') 'EXE hid a created certificate'
    $formatted=[string]$formatter.Invoke($null,@($cleanBlock.Replace('"message"','"createdCertificateThumbprint":"LEAK_ME","message"')))
    Assert ($formatted -like '*a local certificate was created.*' -and $formatted -notlike '*LEAK_ME*') 'EXE leaked an invalid certificate thumbprint'
    $roleBlock=$versionBlock.Replace('"phase":"InstalledVersion"','"phase":"ServerRole","serverRoles":"AD-Domain-Services, LEAK_ME"')
    $formatted=[string]$formatter.Invoke($null,@($roleBlock));$parsed=$formatted|ConvertFrom-Json
    Assert ($parsed.phase -eq 'ServerRole' -and $parsed.result -eq 'BLOCKED' -and $parsed.installationChangesStarted -eq $false -and
        $parsed.serverRoles -ceq 'AD-Domain-Services' -and $parsed.nextAction -like '*domain controller is not supported.' -and $formatted -notlike '*LEAK_ME*') 'EXE lost or leaked the server role refusal'
    $restartBlock=$versionBlock.Replace('"phase":"InstalledVersion"','"phase":"PendingRestart"').Replace('"restartRequired":false','"restartRequired":true')
    $formatted=[string]$formatter.Invoke($null,@($restartBlock));$parsed=$formatted|ConvertFrom-Json
    Assert ($parsed.phase -eq 'PendingRestart' -and $parsed.result -eq 'BLOCKED' -and $parsed.installationChangesStarted -eq $false -and
        $parsed.restartRequired -eq $true -and $parsed.nextAction -like 'Restart Windows*' -and $formatted -notlike '*LEAK_ME*') 'EXE lost or leaked the pending restart refusal'
    $contradictory=$versionBlock.Replace('"installationChangesStarted":false','"installationChangesStarted":true')
    $parsed=([string]$formatter.Invoke($null,@($contradictory)))|ConvertFrom-Json
    Assert ($parsed.phase -eq 'PackageOrProcess' -and $null -eq $parsed.installationChangesStarted) 'EXE accepted a contradictory version refusal'
    foreach($bad in @('LEAK_ME raw error','{"kind":"SetupAdmissionDiagnostic","ok":false,"gatewayReady":true,"result":"BLOCKED"}','{"kind":"SetupFailureDiagnostic","ok":false,"gatewayReady":false,"result":"FAILED","phase":"Lifecycle","secret":"LEAK_ME"}')){
        $formatted=[string]$formatter.Invoke($null,@($bad));$parsed=$formatted|ConvertFrom-Json
        Assert ($parsed.result -eq 'FAILED' -and $parsed.coreStatus -eq 'Unknown' -and -not $parsed.ok -and $formatted -notlike '*LEAK_ME*') 'Malformed receipt became success or leaked input'
    }
    $failed='{"formatVersion":1,"kind":"SetupFailureDiagnostic","ok":false,"gatewayReady":false,"gatewayStatus":"Unverified","result":"FAILED","phase":"Lifecycle","coreStatus":"Unknown","installationChangesStarted":null,"restartRequired":null,"resumeAvailable":null,"message":"LEAK_ME"}'
    $formatted=[string]$formatter.Invoke($null,@($failed));$parsed=$formatted|ConvertFrom-Json
    Assert ($parsed.phase -eq 'Lifecycle' -and $parsed.coreStatus -eq 'Unknown' -and $null -eq $parsed.installationChangesStarted -and $formatted -notlike '*LEAK_ME*') 'Post-mutation failure claimed no changes or echoed a payload'
    Assert (-not $form.Visible) 'Offline form was shown'
    @{verdict='PASS_OFFLINE_NATIVE_GATEWAY_CONTROLS';cases=$script:cases;formShown=$false;installationExecuted=$false;nativeVisualQualified=$false}|ConvertTo-Json -Compress
}finally{$form.Dispose()}
