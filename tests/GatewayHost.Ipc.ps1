# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

param([Parameter(Mandatory)][string]$ModulePath)
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
# This separate test process loads ONLY synthetic managed resources. The
# production native owner assembly/factory and all OS effects remain absent.
Add-Type -TypeDefinition @'
using System;
namespace HyperWatch.GatewayOwner {
 public sealed class GatewayHostRecoveryRequired:Exception {
  public object RetainedRuntime {get;private set;}
  public GatewayHostRecoveryRequired(object held):base("SYNTHETIC_PRIVATE_DO_NOT_EXPOSE"){RetainedRuntime=held;}
 }
}
public sealed class SyntheticGatewayOwner {
 public int Issues,Validations,Starts,Stops,Closes,Recovers,Budget,FailRecover,Delay,Removes;
 public bool FailIssue,Closed,Failed,RemovalAllowed;
 public string LastCertificate;
 public object IssueTransport(string user,string cluster,string vm,string target,string certificate,int ttl,bool copy,bool paste,bool print,bool drive,bool audio,bool microphone,int remaining) {
  Issues++;Budget=remaining;LastCertificate=certificate;if(Delay>0)System.Threading.Thread.Sleep(Delay);
  if(FailIssue)throw new Exception("SYNTHETIC_PRIVATE_DO_NOT_EXPOSE");
  return new {GrantId="33333333-3333-4333-8333-333333333333",InstallationId="44444444-4444-4444-8444-444444444444",
   SourceCommit=new string('a',40),SourceTree=new string('b',40),BundleSha256=new string('c',64),WorkerSession=new string('d',64),
   KeyGeneration="55555555-5555-4555-8555-555555555555",WebCertificateSha256=new string('e',64),WebAdmission=new string('f',64),
   EncryptedToken="SYNTHETIC_PRIVATE_TOKEN",UnexpectedSecret="MUST_NOT_SERIALIZE"};
 }
 public void ValidateTransport(string id,int remaining){Validations++;Budget=remaining;}
 public void Start(){Starts++;}public void Stop(){Stops++;}
 public void Remove(){if(!RemovalAllowed)throw new Exception("REMOVAL_SELECTION_REQUIRED");Removes++;Closed=true;}
 public void Dispose(){Closes++;Closed=true;}
 public void RecoverAndClose(){Recovers++;if(FailRecover-- >0)throw new Exception("SYNTHETIC_PRIVATE_DO_NOT_EXPOSE");Closed=true;}
 public object Status(){return new {State="synthetic",InstallationId="fixture",SourceCommit=new string('a',40),SourceTree=new string('b',40),
  PendingOperation="",PossiblyRunning=false,NativeQualified=true,LifecycleIntegrated=true,UnexpectedSecret="MUST_NOT_SERIALIZE"};}
}
public sealed class SyntheticIdentity {
 public string CoreNonce {get;set;} public string HelperEpoch {get;set;}
 public string SourceCommit {get{return new string('a',40);}} public string SourceTree {get{return new string('b',40);}}
}
public sealed class SyntheticGatewayDeadline {
 public System.Diagnostics.Stopwatch Age=System.Diagnostics.Stopwatch.StartNew();internal DateTimeOffset End;public int Limit;internal bool Used;
 public static SyntheticGatewayDeadline Begin(string operation,string deadline){
  var result=new SyntheticGatewayDeadline();int max;
  switch(operation){case "GatewayRuntimeInspect":case "GatewayRuntimeDescribe":max=5000;break;
   case "GatewayTransportIssue":case "GatewayTransportValidate":max=30000;break;
   case "GatewayRuntimeOpen":case "GatewayRuntimeInstall":case "GatewayRuntimeRemovalOpen":case "GatewayRuntimeRemove":case "GatewayRuntimeStart":case "GatewayRuntimeStop":case "GatewayRuntimeClose":case "GatewayRuntimeRecover":case "GatewayRuntimeReconcile":max=660000;break;default:throw new Exception("BAD_OPERATION");}
  DateTimeOffset parsed;if(!DateTimeOffset.TryParseExact(deadline,"yyyy-MM-ddTHH:mm:ss.fffZ",System.Globalization.CultureInfo.InvariantCulture,System.Globalization.DateTimeStyles.AssumeUniversal,out parsed))throw new Exception("BAD_DEADLINE");
  int left=(int)Math.Floor((parsed-DateTimeOffset.UtcNow).TotalMilliseconds);if(left<1 || left>max)throw new Exception("BAD_DEADLINE");result.End=parsed;result.Limit=left;return result;
 }
 public int Remaining(){int left=(int)Math.Min(Limit-Age.ElapsedMilliseconds,(End-DateTimeOffset.UtcNow).TotalMilliseconds);if(!Age.IsRunning || left<1)throw new Exception("SYNTHETIC_PRIVATE_DEADLINE");return left;}
 internal void Consume(){Remaining();if(Used)throw new Exception("USED");Used=true;}
}
public sealed class SyntheticGatewayRequest {
 internal SyntheticGatewayOwner Held;internal SyntheticGatewayDeadline Budget;internal string Operation;internal object Result;
 internal string User,Cluster,Vm,Target,Certificate,Grant;internal int Ttl;internal bool Copy,Paste,Print,Drive,Audio,Microphone;
 public SyntheticIdentity Owner {get;set;}public int Fails,Disposals,CloseFailures;public bool Closed,Completed,FailWrite;public IDisposable ReplyPipe;
 public void Execute(){
  Budget.Remaining();
  switch(Operation){
   case "GatewayRuntimeOpen":if(SyntheticGatewayFactory.FailOpen)throw new Exception("SYNTHETIC_PRIVATE_OPEN");Result=true;break;
   case "GatewayRuntimeInstall":Result=true;break;
   case "GatewayRuntimeRemovalOpen":Result=true;break;
   case "GatewayRuntimeRemove":Held.Remove();Result=true;break;
   case "GatewayRuntimeStart":Held.Start();Result=true;break;
   case "GatewayRuntimeStop":Held.Stop();Result=true;break;
   case "GatewayRuntimeInspect":Result=Held.Status();break;
   case "GatewayRuntimeClose":if(Held!=null)Held.Dispose();Result=true;break;
   case "GatewayRuntimeRecover":case "GatewayRuntimeReconcile":if(Held!=null)Held.RecoverAndClose();Result=true;break;
   case "GatewayTransportIssue":Result=Held.IssueTransport(User,Cluster,Vm,Target,Certificate,Ttl,Copy,Paste,Print,Drive,Audio,Microphone,Budget.Remaining());break;
   case "GatewayTransportValidate":Held.ValidateTransport(Grant,Budget.Remaining());Result=true;break;
   case "GatewayRuntimeDescribe":Result=true;break;
   default:throw new Exception("SYNTHETIC_OPERATION");
  }
  Budget.Remaining();
 }
 public object ProjectResult(){Budget.Remaining();return Result;}
 public void WriteResponse(byte[] bytes){if(FailWrite)throw new Exception("SYNTHETIC_PRIVATE_WRITE");Budget.Remaining();Completed=true;}
 public void Acknowledge(){Budget.Remaining();Completed=true;}
 public void FailResponse(){Fails++;if(!Completed || !Closed){if(Held!=null)Held.Failed=true;}}
 public void Dispose(){Disposals++;if(CloseFailures-->0)throw new Exception("SYNTHETIC_PRIVATE_CLOSE_UNKNOWN");if(!Completed)FailResponse();if(ReplyPipe!=null)ReplyPipe.Dispose();Closed=true;}
}
public static class SyntheticGatewayFactory {
 public static void ObserveCompletedCleanup(){} // Inert IPC fixture; native idle finalization is tested separately.
 public static SyntheticGatewayOwner Current;public static SyntheticIdentity Identity;public static SyntheticGatewayRequest Last;
 public static int Opens,Installs,Epoch;public static bool FailOpen;public static string LastDescribeCore;
 public static void AssertExpectedBuild(string commit,string tree){if(commit!=new string('a',40) || tree!=new string('b',40))throw new Exception("GW_HOST_EXPECTED_BUILD");}
 static SyntheticGatewayRequest Make(string operation,SyntheticGatewayDeadline deadline,string core,string helper,string commit,string tree,bool opening){
  deadline.Consume();AssertExpectedBuild(commit,tree);
  if(opening){if(Current!=null && !Current.Closed)throw new Exception("ACTIVE");Current=new SyntheticGatewayOwner();Identity=new SyntheticIdentity{CoreNonce=core,HelperEpoch=(++Epoch).ToString("x64")};}
  else if(operation!="GatewayRuntimeDescribe"){
   if(Identity==null || Identity.CoreNonce!=core || Identity.HelperEpoch!=helper)throw new Exception("EXACT_OWNER");
   if(operation=="GatewayRuntimeReconcile" && Current!=null && !Current.Failed && !Current.Closed)throw new Exception("HEALTHY");
   if(Current!=null && (Current.Failed || Current.Closed) && operation!="GatewayRuntimeRecover" && operation!="GatewayRuntimeReconcile" && operation!="GatewayRuntimeClose")throw new Exception("DENIED");
  }
  Last=new SyntheticGatewayRequest{Held=Current,Owner=Identity,Budget=deadline,Operation=operation};return Last;
 }
 public static SyntheticGatewayRequest PrepareOpen(string core,string commit,string tree,SyntheticGatewayDeadline age,object pipe){var call=Make("GatewayRuntimeOpen",age,core,null,commit,tree,true);Opens++;return call;}
 public static SyntheticGatewayRequest PrepareRemovalOpen(string core,string commit,string tree,SyntheticGatewayDeadline age,object pipe){var call=Make("GatewayRuntimeRemovalOpen",age,core,null,commit,tree,true);Current.RemovalAllowed=true;Opens++;return call;}
 public static SyntheticGatewayRequest PrepareInstall(string core,string commit,string tree,string manifest,SyntheticGatewayDeadline age,object pipe){var call=Make("GatewayRuntimeInstall",age,core,null,commit,tree,true);Installs++;return call;}
 public static SyntheticGatewayRequest PrepareExisting(string operation,string core,string helper,string commit,string tree,SyntheticGatewayDeadline age,object pipe){return Make(operation,age,core,helper,commit,tree,false);}
 public static SyntheticGatewayRequest PrepareDescribe(string core,string commit,string tree,SyntheticGatewayDeadline age,object pipe){LastDescribeCore=core;if(core!=null && Identity!=null && core!=Identity.CoreNonce)throw new Exception("EXACT_CORE");return Make("GatewayRuntimeDescribe",age,core,null,commit,tree,false);}
 public static SyntheticGatewayRequest PrepareAbsentReconcile(string commit,string tree,SyntheticGatewayDeadline age,object pipe){age.Consume();AssertExpectedBuild(commit,tree);if(Current!=null && !Current.Closed)throw new Exception("NOT_ABSENT");Last=new SyntheticGatewayRequest{Budget=age,Operation="GatewayRuntimeReconcile"};return Last;}
 public static SyntheticGatewayRequest PrepareValidation(string core,string helper,string commit,string tree,string grant,SyntheticGatewayDeadline age,object pipe){var call=Make("GatewayTransportValidate",age,core,helper,commit,tree,false);call.Grant=grant;return call;}
 public static SyntheticGatewayRequest PrepareIssue(string core,string helper,string commit,string tree,SyntheticGatewayDeadline age,object pipe,string user,string cluster,string vm,string target,string certificate,int ttl,bool copy,bool paste,bool print,bool drive,bool audio,bool microphone){
  var call=Make("GatewayTransportIssue",age,core,helper,commit,tree,false);call.User=user;call.Cluster=cluster;call.Vm=vm;call.Target=target;call.Certificate=certificate;call.Ttl=ttl;call.Copy=copy;call.Paste=paste;call.Print=print;call.Drive=drive;call.Audio=audio;call.Microphone=microphone;return call;
 }
}
'@
$module=Import-Module $ModulePath -PassThru -Force
& $module {
    $script:TypeResolutions=0
    function script:Get-HyperWatchGatewayHostType {$script:TypeResolutions++;return [SyntheticGatewayFactory]}
    function script:Get-HyperWatchGatewayDeadlineType {return [SyntheticGatewayDeadline]}
}
$script:Checks=0
function Check([bool]$Value){$script:Checks++;if(-not $Value){throw "SYNTHETIC_ASSERT_$script:Checks"}}
function Deadline([int]$Window=4500){return [DateTimeOffset]::UtcNow.AddMilliseconds($Window).ToString('yyyy-MM-ddTHH:mm:ss.fffZ',[Globalization.CultureInfo]::InvariantCulture)}
function Owner {return [pscustomobject]@{coreNonce=('c'*64);helperEpoch=if([SyntheticGatewayFactory]::Identity){[SyntheticGatewayFactory]::Identity.HelperEpoch}else{'d'*64};sourceCommit=('a'*40);sourceTree=('b'*40)}}
function Request([string]$Operation,$Payload=([pscustomobject]@{}),[int]$Window=4500){
    if($Payload -is [pscustomobject]){
        if(($Operation -cin @('GatewayRuntimeOpen','GatewayRuntimeRemovalOpen') -and @($Payload.PSObject.Properties).Count -eq 0) -or
           ($Operation -ceq 'GatewayRuntimeInstall' -and @($Payload.PSObject.Properties).Count -eq 1 -and @($Payload.PSObject.Properties.Name)[0] -ceq 'manifestSha256')){
            $Payload | Add-Member -NotePropertyName sourceCommit -NotePropertyValue ('a'*40)
            $Payload | Add-Member -NotePropertyName sourceTree -NotePropertyValue ('b'*40)
        }
        if($Operation -cin @('GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeRemovalOpen','GatewayRuntimeDescribe') -and @($Payload.PSObject.Properties | ForEach-Object {$_.Name}) -cnotcontains 'coreNonce'){$Payload | Add-Member -NotePropertyName coreNonce -NotePropertyValue ('c'*64)}
        if($Operation -cnotin @('GatewayRuntimeOpen','GatewayRuntimeInstall','GatewayRuntimeRemovalOpen','GatewayRuntimeDescribe') -and @($Payload.PSObject.Properties | ForEach-Object {$_.Name}) -cnotcontains 'owner'){$Payload | Add-Member -NotePropertyName owner -NotePropertyValue (Owner)}
        if($Operation -cin @('GatewayRuntimeClose','GatewayRuntimeRecover','GatewayRuntimeReconcile')){
            foreach($field in @('sourceCommit','sourceTree')){if(@($Payload.PSObject.Properties | ForEach-Object {$_.Name}) -cnotcontains $field){$Payload | Add-Member -NotePropertyName $field -NotePropertyValue $(if($field -ceq 'sourceCommit'){'a'*40}else{'b'*40})}}
        }
    }
    $context=$null
    try{
        $answer=Invoke-HyperWatchGatewayHostRequest -Operation $Operation -Payload $Payload -Deadline (Deadline $Window) -Context ([ref]$context) -Pipe $null
        $context.Acknowledge()
        if($Operation -ceq 'GatewayRuntimeDescribe'){return $answer}
        return $answer.result
    }finally{if($null -ne $context){try{Complete-HyperWatchGatewayHostRequest $context}catch{}}}
}
function Deny([scriptblock]$Body){$caught=$false;try{$null=& $Body}catch{$caught=$true;Check ($_.Exception.Message -notmatch 'SYNTHETIC_PRIVATE|MUST_NOT_SERIALIZE')};Check $caught}
function Reset {
    & $module {$script:GatewayRequests.Clear();$script:GatewayResponseResources.Clear();$script:TypeResolutions=0}
    [SyntheticGatewayFactory]::FailOpen=$false;[SyntheticGatewayFactory]::Current=$null;[SyntheticGatewayFactory]::Identity=$null
}
function Plan {return [pscustomobject]@{user='TEST\user';cluster='cluster';vm='vm';target='10.20.30.40';certificate='sha256:07:0e:15:1c:23:2a:31:38:3f:46:4d:54:5b:62:69:70:77:7e:85:8c:93:9a:a1:a8:af:b6:bd:c4:cb:d2:d9:e0';ttl=30;copy=$false;paste=$false;print=$false;drive=$false;audio=$false;microphone=$false}}
Reset
$unusedContext=$null
foreach($operation in @('gatewayruntimeopen','GatewayRuntimeOpen ','Unknown')){Deny {Request $operation}}
foreach($bad in @($null,@{},@(),[pscustomobject]@{unexpected='value'})){Deny {Request GatewayRuntimeOpen $bad}}
foreach($field in @('user','cluster','vm','target','certificate','ttl','copy','paste','print','drive','audio','microphone')){
    $bad=Plan;$bad.PSObject.Properties.Remove($field);Deny {Request GatewayTransportIssue $bad}
}
foreach($field in @('copy','paste','print','drive','audio','microphone')){
    foreach($value in @('false',0,1,$null)){$bad=Plan;$bad.$field=$value;Deny {Request GatewayTransportIssue $bad}}
}
foreach($value in @('30',30.5,$true,9,121,$null)){$bad=Plan;$bad.ttl=$value;Deny {Request GatewayTransportIssue $bad}}
foreach($value in @($null,3,$true,'','sha256:',(Plan).certificate.ToUpperInvariant(),(Plan).certificate.Substring(7),((Plan).certificate+':00'),('sha1:'+(Plan).certificate.Substring(7)),((Plan).certificate+','+(Plan).certificate),(' '+(Plan).certificate),((Plan).certificate+"`n"))){$bad=Plan;$bad.certificate=$value;Deny {Request GatewayTransportIssue $bad}}
foreach($field in @('user','cluster','vm','target')){
    foreach($value in @($null,$true,' bad','bad ',"bad`n",[string][char]0xD800)){$bad=Plan;$bad.$field=$value;Deny {Request GatewayTransportIssue $bad}}
}
foreach($id in @($null,3,'','33333333333343338333333333333333','33333333-3333-1333-8333-333333333333',"33333333-3333-4333-8333-333333333333`n")){
    Deny {Request GatewayTransportValidate ([pscustomobject]@{grantId=$id})}
}
foreach($digest in @(('a'*63),('A'*64),('g'*64),3,$null)){Deny {Request GatewayRuntimeInstall ([pscustomobject]@{manifestSha256=$digest})}}
foreach($deadline in @('','never',(Deadline -1000),(Deadline 40000))){Deny {Invoke-HyperWatchGatewayHostRequest -Operation GatewayTransportIssue -Payload (Plan) -Deadline $deadline -Context ([ref]$unusedContext) -Pipe $null}}
Check ((& $module {$script:TypeResolutions}) -eq 0)
Reset;$opened=Request GatewayRuntimeRemovalOpen;Check ($opened.retained -eq $true)
$held=[SyntheticGatewayFactory]::Current;$removed=Request GatewayRuntimeRemove;Check ($removed.removed -eq $true -and $held.Removes -eq 1 -and $held.Starts -eq 0)
Deny {Request GatewayRuntimeRemove};Check ($held.Removes -eq 1)
$null=Request GatewayRuntimeRecover
Reset;$null=Request GatewayRuntimeOpen;$held=[SyntheticGatewayFactory]::Current
Deny {Request GatewayRuntimeRemove};Check ($held.Removes -eq 0)
$null=Request GatewayRuntimeRecover
foreach($operation in @('GatewayRuntimeRemovalOpen','GatewayRuntimeRemove')){
    Reset;Deny {Request $operation ([pscustomobject]@{removalAuthorized=$true})}
    Check ($null -eq [SyntheticGatewayFactory]::Current)
}
Check ($null -eq ('HyperWatch.GatewayOwner.GatewayHostRuntime' -as [type]))
foreach($operation in @('GatewayRuntimeOpen','GatewayRuntimeInstall')){
    foreach($field in @('sourceCommit','sourceTree')){
        foreach($badValue in @($null,3,('a'*39),('A'*40),(('a'*40)+"`n"))){
            $bad=[pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40)}
            if($operation -ceq 'GatewayRuntimeInstall'){$bad | Add-Member -NotePropertyName manifestSha256 -NotePropertyValue ('c'*64)}
            $bad.$field=$badValue;Deny {Request $operation $bad}
        }
        $beforeOpen=[SyntheticGatewayFactory]::Opens;$beforeInstall=[SyntheticGatewayFactory]::Installs
        $bad=[pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40)}
        if($operation -ceq 'GatewayRuntimeInstall'){$bad | Add-Member -NotePropertyName manifestSha256 -NotePropertyValue ('c'*64)}
        $bad.$field='d'*40;Deny {Request $operation $bad}
        Check ([SyntheticGatewayFactory]::Opens -eq $beforeOpen -and [SyntheticGatewayFactory]::Installs -eq $beforeInstall)
        Check ($null -eq [SyntheticGatewayFactory]::Current)
    }
}

foreach($operation in @('GatewayRuntimeStart','GatewayRuntimeStop','GatewayRuntimeInspect','GatewayRuntimeClose','GatewayRuntimeRecover','GatewayRuntimeReconcile','GatewayTransportValidate','GatewayTransportIssue')){
    foreach($field in @('coreNonce','helperEpoch','sourceCommit','sourceTree')){
        foreach($value in @($null,3,'',('A'*64),(('a'*64)+"`n"))){
            $bad=if($operation -ceq 'GatewayTransportIssue'){Plan}elseif($operation -ceq 'GatewayTransportValidate'){[pscustomobject]@{grantId='33333333-3333-4333-8333-333333333333'}}else{[pscustomobject]@{}}
            $identity=Owner;$identity.$field=$value;$bad | Add-Member -NotePropertyName owner -NotePropertyValue $identity
            Deny {Request $operation $bad}
        }
    }
}
$null=Request GatewayRuntimeOpen
$held=[SyntheticGatewayFactory]::Current
$result=Request GatewayTransportIssue (Plan)
Check ($held.Issues -eq 1 -and $held.Budget -gt 0 -and $held.Budget -lt 4500 -and $held.LastCertificate -ceq (Plan).certificate)
Check ($result.Keys.Count -eq 10 -and $result.grantId -ceq '33333333-3333-4333-8333-333333333333')
Check (($result | ConvertTo-Json -Compress) -notmatch 'UnexpectedSecret|MUST_NOT_SERIALIZE')
$null=Request GatewayTransportValidate ([pscustomobject]@{grantId=$result.grantId})
Check ($held.Validations -eq 1 -and $held.Budget -gt 0 -and $held.Budget -lt 4500)
$view=Request GatewayRuntimeInspect
Check ($view.nativeQualified -eq $false -and $view.lifecycleIntegrated -eq $false)
Check (($view | ConvertTo-Json -Compress) -notmatch 'UnexpectedSecret|MUST_NOT_SERIALIZE')
$null=Request GatewayRuntimeStart;$null=Request GatewayRuntimeStop
Check ($held.Starts -eq 1 -and $held.Stops -eq 1)
Deny {Request GatewayRuntimeOpen};Check ([object]::ReferenceEquals($held,[SyntheticGatewayFactory]::Current))
$null=Request GatewayRuntimeClose
Check ($held.Closed -and [object]::ReferenceEquals($held,[SyntheticGatewayFactory]::Current))
Deny {Request GatewayTransportIssue (Plan)}
$null=Request GatewayRuntimeRecover;$null=Request GatewayRuntimeRecover
Check ($held.Recovers -eq 2)
$null=Request GatewayRuntimeOpen;Check (-not [object]::ReferenceEquals($held,[SyntheticGatewayFactory]::Current))

Reset;$null=Request GatewayRuntimeInstall ([pscustomobject]@{manifestSha256=('a'*64)})
Check ([SyntheticGatewayFactory]::Installs -eq 1)
$held=[SyntheticGatewayFactory]::Current;$held.FailIssue=$true
Deny {Request GatewayTransportIssue (Plan)};Deny {Request GatewayRuntimeStart};Deny {Request GatewayTransportIssue (Plan)}
Check ($held.Issues -eq 1 -and $held.Starts -eq 0)
$held.FailRecover=2
for($i=0;$i -lt 2;$i++){Deny {Request GatewayRuntimeRecover};Check ([object]::ReferenceEquals($held,[SyntheticGatewayFactory]::Current))}
$null=Request GatewayRuntimeRecover
Check ($held.Closed -and $held.Recovers -eq 3)

Reset;[SyntheticGatewayFactory]::FailOpen=$true
Deny {Request GatewayRuntimeOpen}
$held=[SyntheticGatewayFactory]::Current
Check ([object]::ReferenceEquals($held,[SyntheticGatewayFactory]::Current))
Deny {Request GatewayRuntimeOpen};$null=Request GatewayRuntimeRecover;Check $held.Closed

Reset;$null=Request GatewayRuntimeOpen;$held=[SyntheticGatewayFactory]::Current;$held.Delay=50
Deny {Request GatewayTransportIssue (Plan) 30}
Check ($held.Issues -eq 1 -and [object]::ReferenceEquals($held,[SyntheticGatewayFactory]::Current))
Deny {Request GatewayTransportIssue (Plan)};Check ($held.Issues -eq 1)
$null=Request GatewayRuntimeRecover;Check $held.Closed

$stopped=[SyntheticGatewayDeadline]::Begin('GatewayTransportIssue',(Deadline));$stopped.Age.Stop()
try{$null=$stopped.Remaining();throw 'STOPPED_CLOCK_ACCEPTED'}catch{Check ($_.Exception.Message -match 'SYNTHETIC_PRIVATE_DEADLINE')}
$stopped.Age.Start();$stopped.Limit=-1
try{$null=$stopped.Remaining();throw 'RENEWED_CLOCK_ACCEPTED'}catch{Check ($_.Exception.Message -match 'SYNTHETIC_PRIVATE_DEADLINE')}
Check ($null -eq ('HyperWatch.GatewayOwner.GatewayHostRuntime' -as [type]))

# Execute the ACTUAL outer helper catch after a failed one-use response.
Reset;$null=Request GatewayRuntimeOpen;$held=[SyntheticGatewayFactory]::Current
$context=$null;$payload=Plan;$payload | Add-Member -NotePropertyName owner -NotePropertyValue (Owner)
$privateResult=Invoke-HyperWatchGatewayHostRequest -Operation GatewayTransportIssue -Payload $payload -Deadline (Deadline) -Context ([ref]$context) -Pipe $null
Check ($held.Issues -eq 1 -and $null -ne $context)
$helperPath=Join-Path (Split-Path -Parent $ModulePath) 'Start-HyperWatchHostHelper.ps1'
$tokens=$null;$parseErrors=$null
$tree=[Management.Automation.Language.Parser]::ParseFile($helperPath,[ref]$tokens,[ref]$parseErrors)
Check ($parseErrors.Count -eq 0)
$loop=@($tree.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.WhileStatementAst]});Check ($loop.Count -eq 1)
$outerTry=@($loop[0].Body.Statements | Where-Object {$_ -is [Management.Automation.Language.TryStatementAst]});Check ($outerTry.Count -eq 1 -and $outerTry[0].CatchClauses.Count -eq 1)
$catchBody=$outerTry[0].CatchClauses[0].Body.Extent.Text
$replyFailure=[scriptblock]::Create('try { $gatewayContext.WriteResponse([byte[]]@(123,125,10)) } catch '+$catchBody)
$gatewayContext=$context;$context.FailWrite=$true;$writer=$null;$operation='GatewayTransportIssue';$identityJournal=$null;$requestId='fixture';$Version='1.3.9'
$script:UnexpectedResponse=0
function Write-HyperWatchServiceResponse {$script:UnexpectedResponse++;throw 'SECOND_FRAME_FORBIDDEN'}
& $replyFailure
Check ($context.Fails -gt 0 -and $held.Failed -and $script:UnexpectedResponse -eq 0)
Complete-HyperWatchGatewayHostRequest $context
Deny {Request GatewayRuntimeStart};Deny {Request GatewayTransportIssue (Plan)}
Deny {Request GatewayTransportValidate ([pscustomobject]@{grantId=$privateResult.result.grantId})}
Check ($held.Issues -eq 1 -and $held.Starts -eq 0 -and $held.Validations -eq 0)
$null=Request GatewayRuntimeRecover;Check $held.Closed
# Explicit null describes the exact existing owner, not an empty Core nonce.
Reset;$null=Request GatewayRuntimeOpen;$held=[SyntheticGatewayFactory]::Current;$context=$null
$all=Invoke-HyperWatchGatewayHostRequest -Operation GatewayRuntimeDescribe -Payload ([pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40);coreNonce=$null}) -Deadline (Deadline) -Context ([ref]$context) -Pipe $null
Check ($all.owner.coreNonce -ceq [SyntheticGatewayFactory]::Identity.CoreNonce -and $null -eq [SyntheticGatewayFactory]::LastDescribeCore)
$context.Acknowledge();Complete-HyperWatchGatewayHostRequest $context
Check (-not $held.Failed -and -not $held.Closed)
Deny {Request GatewayRuntimeDescribe ([pscustomobject]@{coreNonce=''})}
$null=Request GatewayRuntimeRecover;Check $held.Closed
# Hold exact metadata-only contexts and outer writer through unknown closure.
Reset;$context=$null
$answer=Invoke-HyperWatchGatewayHostRequest -Operation GatewayRuntimeDescribe -Payload ([pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40);coreNonce=$null}) -Deadline (Deadline) -Context ([ref]$context) -Pipe $null
Check ($null -eq $answer.owner -and $null -ne $context)
Check ($null -eq [SyntheticGatewayFactory]::LastDescribeCore)
$stream=[IO.MemoryStream]::new();$outer=[IO.StreamWriter]::new($stream);$outer.Write('BUFFER_MUST_NOT_FLUSH')
$context.CloseFailures=1
try{Complete-HyperWatchGatewayHostRequest -Context $context -Writer $outer;throw "CLOSE_FAULT_NOT_REJECTED"}catch{Check ($_.Exception.Message -match "SYNTHETIC_PRIVATE_CLOSE_UNKNOWN")}
Check ($stream.Length -eq 0 -and (& $module {$script:GatewayRequests.Count}) -eq 1 -and (& $module {$script:GatewayResponseResources.Count}) -eq 1)
Resume-HyperWatchGatewayRequestCleanup
Check ($context.Closed -and (& $module {$script:GatewayRequests.Count}) -eq 0 -and (& $module {$script:GatewayResponseResources.Count}) -eq 0)
Check ($null -eq ('HyperWatch.GatewayOwner.GatewayHostRuntime' -as [type]))
# Execute the actual helper dispatch with real connected pipe buffers. The
# inert native stand-in closes that exact pipe, as GatewayHostCall does. This
# catches capacity exhaustion that MemoryStream-only cleanup cannot reproduce.
$dispatchCommand=@($tree.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-HyperWatchGatewayHostRequest'},$true))
Check ($dispatchCommand.Count -eq 1)
$dispatchBody=$dispatchCommand[0].Parent
while($dispatchBody -isnot [Management.Automation.Language.StatementBlockAst]){$dispatchBody=$dispatchBody.Parent}
$dispatchText=$dispatchBody.Extent.Text
$dispatch=[scriptblock]::Create($dispatchText.Substring(1,$dispatchText.Length-2))
Reset
$cleanupFailures=0
for($iteration=0;$iteration -lt 72;$iteration++){
    $pipe=$null;$client=$null;$writer=$null;$reader=$null;$gatewayContext=$null
    try{
        $pipeName='HyperWatch-IpcCleanup-'+[guid]::NewGuid().ToString('N')
        $pipe=[IO.Pipes.NamedPipeServerStream]::new($pipeName,[IO.Pipes.PipeDirection]::InOut,1,[IO.Pipes.PipeTransmissionMode]::Byte,[IO.Pipes.PipeOptions]::Asynchronous,4096,4096)
        $waiting=$pipe.BeginWaitForConnection($null,$null)
        $client=[IO.Pipes.NamedPipeClientStream]::new('.',$pipeName,[IO.Pipes.PipeDirection]::InOut)
        $client.Connect(3000);$pipe.EndWaitForConnection($waiting);$waiting.AsyncWaitHandle.Dispose()
        $utf8=[Text.UTF8Encoding]::new($false,$true)
        $reader=[IO.StreamReader]::new($pipe,$utf8,$true,4096,$true)
        $writer=[IO.StreamWriter]::new($pipe,$utf8,4096,$true);$writer.AutoFlush=$true
        $writer.WriteLine('completed-authentication-handshake')
        $clientReader=[IO.StreamReader]::new($client,$utf8,$true,4096,$true)
        Check ($clientReader.ReadLine() -ceq 'completed-authentication-handshake');$clientReader.Dispose()
        $operation='GatewayRuntimeDescribe'
        $message=[pscustomobject]@{payload=[pscustomobject]@{sourceCommit=('a'*40);sourceTree=('b'*40);coreNonce=$null};deadline=(Deadline)}
        . $dispatch
        $gatewayContext.ReplyPipe=$pipe;$gatewayContext.Acknowledge()
        try{Complete-HyperWatchGatewayHostRequest -Context $gatewayContext -Writer $writer -Reader $reader -Pipe $pipe}catch{$cleanupFailures++}
        Check ($cleanupFailures -eq 0)
    }finally{if($client){$client.Dispose()};if($pipe){$pipe.Dispose()}}
}
Check ($cleanupFailures -eq 0)
Check ((& $module {$script:GatewayRequests.Count}) -eq 0 -and (& $module {$script:GatewayResponseResources.Count}) -eq 0)
# Failure to close the handshake buffer must precede native preparation.
$beforeLast=[SyntheticGatewayFactory]::Last;$gatewayContext=$null
$closedStream=[IO.MemoryStream]::new();$writer=[IO.StreamWriter]::new($closedStream,$utf8,4096,$true)
$reader=[IO.StreamReader]::new([IO.MemoryStream]::new());$writer.Write('unflushed-handshake');$closedStream.Dispose()
$closeRejected=$false
try{. $dispatch}catch{$closeRejected=$true}finally{if($reader){$reader.Dispose()}}
Check ($closeRejected -and $null -eq $gatewayContext -and [object]::ReferenceEquals($beforeLast,[SyntheticGatewayFactory]::Last))
Check ((& $module {$script:GatewayRequests.Count}) -eq 0)
[ordered]@{verdict='PASS_OFFLINE_GATEWAY_HOST_IPC';checks=$script:Checks;realPipeCleanupRequests=72;nativeAssemblyLoaded=$false;nativeFactoryInvoked=$false;nativeStateMutationsPerformed=$false} | ConvertTo-Json -Compress
