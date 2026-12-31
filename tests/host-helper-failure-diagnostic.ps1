# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$file=Join-Path $PSScriptRoot '..\scripts\Start-HyperWatchHostHelper.ps1'
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'Production helper did not parse.'}
$functions=@($ast.FindAll({param($n)$n-is[Management.Automation.Language.FunctionDefinitionAst]-and$n.Name-ceq'Get-HyperWatchHostHelperFailureDiagnostic'},$true))
if($functions.Count-ne1){throw 'Production diagnostic function was not unique.'}
. ([scriptblock]::Create($functions[0].Extent.Text))
$cases=0
$secret='fixture-password request-body nonce private-key bearer-value C:\private\payload.json'
$inner=[ComponentModel.Win32Exception]::new(5,$secret)
$exception=[IO.IOException]::new($secret,$inner)
$record=[Management.Automation.ErrorRecord]::new($exception,'fixture-secret-id',[Management.Automation.ErrorCategory]::ReadError,$secret)
foreach($stage in @('cleanup','pipe-open','client-authorization','handshake','request-read','request-validation','dispatch','response-write')){
 $raw=Get-HyperWatchHostHelperFailureDiagnostic -Stage $stage -Failure $record
 $value=$raw|ConvertFrom-Json
 if($value.stage-cne$stage-or$value.component-cne'HyperWatchHostHelper'-or$value.category-cne'ReadError'-or$value.line-ne0){throw 'Diagnostic identity/category changed.'}
 if($raw.Length-gt1000-or$raw-match'fixture-|request-body|nonce|private-key|bearer-value|payload.json|TargetObject|InvocationInfo|Message|StackTrace'){throw 'Diagnostic exposed input or exceeded its bound.'}
 if(@($value.exceptions).Count-ne2-or$value.exceptions[0].type-cne'System.IO.IOException'-or$value.exceptions[1].type-cne'System.ComponentModel.Win32Exception'-or$value.exceptions[1].hresult-ne$inner.HResult){throw 'Original exception metadata was lost.'}
 $cases++
}
$deep=$inner
1..5|ForEach-Object {$deep=[Exception]::new($secret,$deep)}
$deepRecord=[Management.Automation.ErrorRecord]::new($deep,'secret',[Management.Automation.ErrorCategory]::NotSpecified,$null)
$bounded=(Get-HyperWatchHostHelperFailureDiagnostic -Stage handshake -Failure $deepRecord)|ConvertFrom-Json
if(@($bounded.exceptions).Count-ne3){throw 'Exception-chain bound changed.'};$cases++
try{throw [IO.InvalidDataException]::new($secret)}catch{$caught=$_}
# A preserved public wrapper must retain finite original metadata, never text.
$wrapped=[InvalidOperationException]::new('GW_HOST_IPC_REQUEST_FAILED',$exception)
$wrappedRecord=[Management.Automation.ErrorRecord]::new($wrapped,'private',[Management.Automation.ErrorCategory]::OperationStopped,$secret)
$wrappedRaw=Get-HyperWatchHostHelperFailureDiagnostic -Stage dispatch -Failure $wrappedRecord;$wrappedView=$wrappedRaw|ConvertFrom-Json
if($wrappedView.deepestException.type-cne'System.ComponentModel.Win32Exception'-or$wrappedView.deepestException.hresult-ne$inner.HResult-or$wrappedView.deepestException.chainTruncated-or$wrappedRaw-match'fixture-|request-body|nonce|private-key|bearer-value|payload.json|Message|StackTrace'){throw 'Finite original cause metadata was lost or leaked.'};$cases++
# The fixed GW_* code and operation name are logged; free text and untrusted operations are not.
$coded=(Get-HyperWatchHostHelperFailureDiagnostic -Stage dispatch -Failure $wrappedRecord -Operation 'GatewayTransportIssue')|ConvertFrom-Json
if($coded.code-cne'GW_HOST_IPC_REQUEST_FAILED'-or$coded.operation-cne'GatewayTransportIssue'){throw 'Gateway failure code or operation was not logged.'};$cases++
$plain=(Get-HyperWatchHostHelperFailureDiagnostic -Stage dispatch -Failure $record -Operation $secret)|ConvertFrom-Json
if($plain.code-cne''-or$plain.operation-cne''){throw 'Free text or an untrusted operation was logged.'};$cases++
$long=$inner;1..20|ForEach-Object {$long=[Exception]::new($secret,$long)};$longRecord=[Management.Automation.ErrorRecord]::new($long,'private',[Management.Automation.ErrorCategory]::NotSpecified,$null)
$longView=(Get-HyperWatchHostHelperFailureDiagnostic -Stage dispatch -Failure $longRecord)|ConvertFrom-Json
if(-not$longView.deepestException.chainTruncated-or$longView.deepestException.depth-ne16-or@($longView.exceptions).Count-ne3){throw 'Finite private metadata bound changed.'};$cases++
$caughtView=(Get-HyperWatchHostHelperFailureDiagnostic -Stage request-validation -Failure $caught)|ConvertFrom-Json
if($caughtView.line-le0-or$caughtView.exceptions[0].hresult-ne$caught.Exception.HResult){throw 'Actual caught PowerShell error position/result was lost.'};$cases++
$refused=$false;try{Get-HyperWatchHostHelperFailureDiagnostic -Stage $secret -Failure $record|Out-Null}catch{$refused=$true}
if(-not$refused){throw 'Untrusted diagnostic stage was accepted.'};$cases++
$text=[IO.File]::ReadAllText($file)
if($text-notmatch'\$requestFailure=\$_[\s\S]*Get-HyperWatchHostHelperFailureDiagnostic[\s\S]*catch\{\}[\s\S]*\$failure=\$requestFailure.Exception'){throw 'Logging failure can replace the original request error.'}
$cases++
[ordered]@{verdict='PASS';cases=$cases;productionFunctionExecuted=$true;noNativePipeOrEventLog=$true}|ConvertTo-Json -Compress
