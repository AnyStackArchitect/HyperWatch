# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

# Runs the role decision of the IIS sign-in bridge against this computer's own
# groups and accounts. It only reads them.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$source=(Resolve-Path (Join-Path $PSScriptRoot '..\iis\HyperWatch.WindowsAuthBridge.cs')).Path
Add-Type -Path $source -ReferencedAssemblies System.Web,System.Configuration,System.Xml,System.DirectoryServices.Protocols
$type=[HyperWatch.Iis.WindowsAuthBridgeModule]
$flags=[Reflection.BindingFlags]'NonPublic,Static'
function Invoke-Bridge([string]$name,[object[]]$arguments){
    try{return $type.GetMethod($name,$flags).Invoke($null,$arguments)}catch{throw $_.Exception.GetBaseException()}
}
function New-Sid([string]$value){[Security.Principal.SecurityIdentifier]::new($value)}
$cases=0;$skipped=0
function Assert-Case([string]$name,$actual,$expected){
    if($actual -cne $expected){throw "$name. Expected '$expected', got '$actual'."}
    $script:cases++
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$principal=[Security.Principal.WindowsPrincipal]::new($identity)
$users=New-Sid 'S-1-5-32-545'
$none=New-Sid 'S-1-5-32-547'
$unknown=New-Sid 'S-1-5-21-1-2-3-4000'
$everyone=New-Sid 'S-1-1-0'
$authenticated=New-Sid 'S-1-5-11'

# The members come from the group itself, as Windows reports them now.
$listed=@(Get-LocalGroupMember -SID $users|ForEach-Object{$_.SID.Value}|Sort-Object)
$read=@(Invoke-Bridge 'ReadMembers' @($users)|Sort-Object)
Assert-Case 'Current group members' ($read -join ',') ($listed -join ',')
Assert-Case 'Unknown group has no members' @(Invoke-Bridge 'ReadMembers' @($unknown)).Count 0

# A role needs a current member that is the user or one of the user's groups.
Assert-Case 'Member through a group' (Invoke-Bridge 'CurrentRole' @($identity,$unknown,$users,$none)) 'Operator'
Assert-Case 'Admin takes precedence' (Invoke-Bridge 'CurrentRole' @($identity,$users,$users,$users)) 'Admin'

# These groups are in the token, but no local group lists the user as a member.
# A token from before a removal looks the same, and must not keep the role.
foreach($sid in $everyone,$authenticated){
    if(-not $principal.IsInRole($sid)){throw 'The token does not hold the expected group.'}
    Assert-Case "Token group alone ($sid)" ([string](Invoke-Bridge 'CurrentRole' @($identity,$sid,$sid,$sid))) ''
}

# A disabled local account loses access. Every Windows installation has one.
$disabled=@(Get-LocalUser|Where-Object{-not $_.Enabled})[0]
if(-not $disabled){throw 'This computer has no disabled local account to test with.'}
Assert-Case 'Disabled local account' (Invoke-Bridge 'ReadAccountActive' @($disabled.SID)) $false
Assert-Case 'Signed-in account' (Invoke-Bridge 'ReadAccountActive' @($identity.User)) $true
$missing=New-Sid "$($disabled.SID.AccountDomainSid.Value)-4294967294"
Assert-Case 'Deleted local account' (Invoke-Bridge 'ReadAccountActive' @($missing)) $false
Assert-Case 'An account of this computer is local' (Invoke-Bridge 'IsLocalAccount' @($disabled.SID)) $true
Assert-Case 'An account of a domain is not local' (Invoke-Bridge 'IsLocalAccount' @((New-Sid 'S-1-5-21-1-2-3-1001'))) $false

# Windows cannot name a deleted account that is still signed in.
Add-Type -TypeDefinition @'
using System;
public sealed class BridgeTestIdentity : System.Security.Principal.IIdentity {
    public string Value; public Exception Failure; public bool SignedIn = true;
    public string AuthenticationType { get { return "Test"; } }
    public bool IsAuthenticated { get { return SignedIn; } }
    public string Name { get { if (Failure != null) throw Failure; return Value; } }
}
'@
function Get-NameRefusal($signedIn){Invoke-Bridge 'ReadSignedInName' @($signedIn,$null)}
Assert-Case 'Signed-in name' (Get-NameRefusal $identity) 0
Assert-Case 'Deleted account that is still signed in' (Get-NameRefusal ([BridgeTestIdentity]@{Failure=[Security.Principal.IdentityNotMappedException]::new('fixture')})) 403
Assert-Case 'A name that cannot be read' (Get-NameRefusal ([BridgeTestIdentity]@{Failure=[InvalidOperationException]::new('fixture')})) 500
Assert-Case 'Not signed in' (Get-NameRefusal ([BridgeTestIdentity]@{Value='x';SignedIn=$false})) 401
Assert-Case 'No name' (Get-NameRefusal ([BridgeTestIdentity]@{Value=' '})) 401
Assert-Case 'No identity' (Get-NameRefusal $null) 401
Assert-Case 'Name with a line break' (Get-NameRefusal ([BridgeTestIdentity]@{Value="a`nb"})) 500

# A reading is reused for a few seconds and then read again.
$instance=[Reflection.BindingFlags]'Public,Instance'
function Get-Role{[string](Invoke-Bridge 'CurrentRole' @($identity,$unknown,$users,$none))}
$readings=$type.GetField('MemberReadings',$flags).GetValue($null)
$held=$readings[$users.Value]
$held.GetType().GetField('Value',$instance).SetValue($held,[string[]]@())
$held.GetType().GetField('At',$instance).SetValue($held,[Environment]::TickCount)
Assert-Case 'Reading is reused' (Get-Role) ''
$held.GetType().GetField('At',$instance).SetValue($held,[int]([Environment]::TickCount-5000))
Assert-Case 'Reading expires after five seconds' (Get-Role) 'Operator'

# The user's domain answers only for its own groups, and it can only take a group
# away. Other groups, and all of them without an answer, come from the sign-in.
$domain='S-1-5-21-1-2-3';$user=New-Sid "$domain-1001"
$signedIn=[Security.Principal.IdentityReferenceCollection]::new()
foreach($sid in "$domain-1105","$domain-1106",'S-1-5-21-4-5-6-1105','S-1-5-32-545','S-1-5-11'){$signedIn.Add((New-Sid $sid))}
function New-Groups([string[]]$Sids){$groups=[Collections.Generic.Dictionary[string,bool]]::new();foreach($sid in $Sids){$groups[$sid]=$true};return ,$groups}
function Get-Held($Current){@((Invoke-Bridge 'HeldGroups' @($user,$signedIn,$Current)).Keys|Sort-Object) -join ','}
$others=@('S-1-5-21-4-5-6-1105','S-1-5-32-545','S-1-5-11',$user.Value)
Assert-Case 'Groups the domain still lists' (Get-Held (New-Groups @("$domain-1106","$domain-1999"))) (@($others+"$domain-1106"|Sort-Object) -join ',')
Assert-Case 'No groups left in the domain' (Get-Held (New-Groups @())) (@($others|Sort-Object) -join ',')
Assert-Case 'No answer from the domain' (Get-Held $null) (@($others+"$domain-1105"+"$domain-1106"|Sort-Object) -join ',')

# The signed-in user stands in for a domain user, with stored domain answers.
$machineField=$type.GetField('machineSid',$flags);$machineField.SetValue($null,(New-Sid $domain))
$accountType=$type.GetNestedType('DomainAccount',[Reflection.BindingFlags]'NonPublic')
$accounts=$type.GetField('DomainAccounts',$flags).GetValue($null)
function New-Answer([hashtable]$Values){
    $answer=[Activator]::CreateInstance($accountType,$true)
    foreach($set in @{Checked=$true;CheckedAt=[Environment]::TickCount},$Values){foreach($name in $set.Keys){$accountType.GetField($name,$instance).SetValue($answer,$set[$name])}}
    $accounts.Clear();$accounts.Add($identity.User.Value,$answer);$answer
}
function New-Proof([int]$Age=0){@{Found=$true;Groups=(New-Groups @());Proven=$true;ProvenAt=[int]([Environment]::TickCount-$Age)}}
function Get-AdminRole{[string](Invoke-Bridge 'CurrentRole' @($identity,$users,$unknown,$none))}
$null=New-Answer (New-Proof);Assert-Case 'Active domain operator' (Get-Role) 'Operator'
Assert-Case 'Active domain administrator' (Get-AdminRole) 'Admin'
$null=New-Answer @{Found=$true;Active=$false};Assert-Case 'Disabled domain account' (Get-Role) ''
$null=New-Answer ((New-Proof)+@{Active=$false});Assert-Case 'Disabled domain administrator' (Get-AdminRole) ''

# Without the domain's own recent and complete answer, Admin and Operator become
# Reader: monitoring stays, and nothing can be changed.
$null=New-Answer @{};Assert-Case 'Operator before any answer' (Get-Role) 'Reader'
Assert-Case 'Administrator before any answer' (Get-AdminRole) 'Reader'
$null=New-Answer ((New-Proof 30000)+@{Checking=$true;Checked=$true});Assert-Case 'Expired evidence' (Get-AdminRole) 'Reader'
$null=New-Answer ((New-Proof 20000)+@{Checking=$true});Assert-Case 'Recent evidence during a check' (Get-AdminRole) 'Admin'
$answer=New-Answer (New-Proof 29000)
$null=Invoke-Bridge 'RefreshDomainAccount' @($answer,$identity.User,'hw-no-such-domain.invalid\user')
Assert-Case 'A failed check ends Admin at once' (Get-AdminRole) 'Reader'
Assert-Case 'A failed check ends Operator at once' (Get-Role) 'Reader'
Assert-Case 'The groups last known are kept' ($accountType.GetField('Groups',$instance).GetValue($answer) -ne $null) $true

# The domain's answers, as a domain controller sends them.
$entryType=[DirectoryServices.Protocols.SearchResultEntry];$any=[Reflection.BindingFlags]'NonPublic,Public,Instance'
function New-Entry($Control,[string[]]$TokenGroups,$Expires=0){
    $entry=$entryType.GetConstructor($any,$null,[type[]]@([string]),$null).Invoke(@('CN=user'))
    $add=[DirectoryServices.Protocols.SearchResultAttributeCollection].GetMethod('Add',$any)
    if($null -ne $Control){$null=$add.Invoke($entry.Attributes,@('userAccountControl',[DirectoryServices.Protocols.DirectoryAttribute]::new('userAccountControl',[string]$Control)))}
    if($null -ne $Expires){$null=$add.Invoke($entry.Attributes,@('accountExpires',[DirectoryServices.Protocols.DirectoryAttribute]::new('accountExpires',[string]$Expires)))}
    if($null -ne $TokenGroups){
        $attribute=[DirectoryServices.Protocols.DirectoryAttribute]::new();$attribute.Name='tokenGroups'
        foreach($value in $TokenGroups){$sid=New-Sid $value;$bytes=[byte[]]::new($sid.BinaryLength);$sid.GetBinaryForm($bytes,0);$null=$attribute.Add($bytes)}
        $null=$add.Invoke($entry.Attributes,@('tokenGroups',$attribute))
    }
    $entry
}
function Send-Answer($Account,$Entry,[int]$Age=0){$null=Invoke-Bridge 'RememberDomainAnswer' @($Account,$identity.User,$Entry,$false,[int]([Environment]::TickCount-$Age))}
$answer=New-Answer @{}
Send-Answer $answer (New-Entry 512 @("$domain-513"));Assert-Case 'Directory recovery restores Admin' (Get-AdminRole) 'Admin'
Send-Answer $answer (New-Entry 512 $null);Assert-Case 'An answer without tokenGroups' (Get-AdminRole) 'Reader'
Send-Answer $answer (New-Entry $null @("$domain-513"));Assert-Case 'An answer without the account state' (Get-AdminRole) 'Reader'
Send-Answer $answer (New-Entry 'x' @("$domain-513"));Assert-Case 'An answer that cannot be read' (Get-AdminRole) 'Reader'
Send-Answer $answer (New-Entry 512 @("$domain-513")) 30000;Assert-Case 'An answer that took too long' (Get-AdminRole) 'Reader'
Send-Answer $answer (New-Entry 514 @("$domain-513"));Assert-Case 'An answer that says disabled' (Get-AdminRole) ''
Send-Answer $answer $null;Assert-Case 'Still disabled when the domain stops answering' (Get-AdminRole) ''
Send-Answer $answer (New-Entry 512 @("$domain-513"));Assert-Case 'Enabled again' (Get-AdminRole) 'Admin'
foreach($never in 0,[long]::MaxValue){Send-Answer $answer (New-Entry 512 @("$domain-513") $never);Assert-Case "An account that never expires ($never)" (Get-AdminRole) 'Admin'}
Send-Answer $answer (New-Entry 512 @("$domain-513") ([DateTime]::UtcNow.AddHours(1).ToFileTimeUtc()));Assert-Case 'An account that expires later' (Get-AdminRole) 'Admin'
Send-Answer $answer (New-Entry 512 @("$domain-513") ([DateTime]::UtcNow.AddHours(-1).ToFileTimeUtc()));Assert-Case 'An account that has expired' (Get-AdminRole) ''
Send-Answer $answer (New-Entry 512 @("$domain-513") $null);Assert-Case 'An answer without the expiry' (Get-AdminRole) 'Reader'
Send-Answer $answer (New-Entry 512 @("$domain-513") ([DateTime]::UtcNow.AddHours(-1).ToFileTimeUtc()))
Send-Answer $answer (New-Entry 512 @("$domain-513") 'x');Assert-Case 'An expiry that cannot be read keeps the refusal' (Get-AdminRole) ''
Send-Answer $answer (New-Entry 512 @("$domain-513"));Assert-Case 'An extended account' (Get-AdminRole) 'Admin'

# A slow domain controller. The next check starts by the age of the evidence, and a
# request whose evidence has just run out waits for the check that is under way.
$answer=New-Answer ((New-Proof 10000))
$null=Invoke-Bridge 'CurrentDomainAccount' @($identity.User,'hw-no-such-domain.invalid\user')
Assert-Case 'Evidence of ten seconds is renewed' ($accountType.GetField('StartedAt',$instance).GetValue($answer) -ne 0) $true
$answer=New-Answer ((New-Proof 30000)+@{Checking=$true;StartedAt=[Environment]::TickCount})
$late=[PowerShell]::Create().AddScript({param($method,$account,$sid,$entry)
    Start-Sleep -Milliseconds 700;$null=$method.Invoke($null,@($account,$sid,$entry,$false,[Environment]::TickCount))
}).AddArgument($type.GetMethod('RememberDomainAnswer',$flags)).AddArgument($answer).AddArgument($identity.User).AddArgument((New-Entry 512 @("$domain-513")))
$pending=$late.BeginInvoke()
Assert-Case 'A slow answer keeps Admin' (Get-AdminRole) 'Admin'
$null=$late.EndInvoke($pending);$late.Dispose()

# Admin and Operator need a group the domain lists now, or one of Windows' own. A
# group of another domain is known only from the sign-in.
$held=New-Groups @("$domain-1105","$domain-1106",'S-1-5-21-4-5-6-1105','S-1-5-21-4-5-6-1106','S-1-5-11',$user.Value)
$proven=(Invoke-Bridge 'ConfirmedGroups' @($user,$held,(New-Groups @("$domain-1105",'S-1-5-21-4-5-6-1106')))).Keys|Sort-Object
Assert-Case 'Groups that can carry Admin' ($proven -join ',') (@("$domain-1105",'S-1-5-21-4-5-6-1106','S-1-5-11',$user.Value|Sort-Object) -join ',')

# The same through the whole decision: a group of another domain, known only from
# the sign-in, is the one member of the role group.
$guest=[Security.Principal.WindowsIdentity]::GetCurrent();$null=$guest.Groups
[Security.Principal.WindowsIdentity].GetField('m_groups',[Reflection.BindingFlags]'NonPublic,Instance').GetValue($guest).Add((New-Sid 'S-1-5-21-4-5-6-1105'))
$readingType=$readings.GetType().GetGenericArguments()[1]
$reading=[Activator]::CreateInstance($readingType,$true)
$readingType.GetField('At',$instance).SetValue($reading,[Environment]::TickCount);$readingType.GetField('Value',$instance).SetValue($reading,[string[]]@('S-1-5-21-4-5-6-1105'))
$foreign=New-Sid 'S-1-5-32-546';$readings[$foreign.Value]=$reading
foreach($case in @{groups=@();admin='Reader';operator='Reader'},@{groups=@('S-1-5-21-4-5-6-1105');admin='Admin';operator='Operator'}){
    $null=New-Answer @{Found=$true;Groups=(New-Groups $case.groups);Proven=$true;ProvenAt=[Environment]::TickCount}
    Assert-Case 'Admin through a group of another domain' ([string](Invoke-Bridge 'CurrentRole' @($guest,$foreign,$unknown,$none))) $case.admin
    Assert-Case 'Operator through a group of another domain' ([string](Invoke-Bridge 'CurrentRole' @($guest,$unknown,$foreign,$none))) $case.operator
}

# On a domain controller Windows lists the domain's accounts as the server's own.
foreach($product in @{WinNT=$false;ServerNT=$false;LanmanNT=$true}.GetEnumerator()){Assert-Case "Product type $($product.Key)" (Invoke-Bridge 'IsDomainController' @($product.Key)) $product.Value}
Assert-Case 'An unknown product type is not trusted' (Invoke-Bridge 'IsDomainController' @([string]$null)) $true
$controller=$type.GetField('domainController',$flags);$machineField.SetValue($null,$null);$controller.SetValue($null,$true)
Assert-Case 'A domain controller has no local accounts' (Invoke-Bridge 'IsLocalAccount' @($disabled.SID)) $false
$controller.SetValue($null,$false)
Assert-Case 'Another server has local accounts' (Invoke-Bridge 'IsLocalAccount' @($disabled.SID)) $true

# An account of this computer needs no domain.
$machineField.SetValue($null,$null);$accounts.Clear()
if((Invoke-Bridge 'IsLocalAccount' @($identity.User))){
    Assert-Case 'Local administrator without a domain' (Get-AdminRole) 'Admin'
    Assert-Case 'Local operator without a domain' (Get-Role) 'Operator'
    Assert-Case 'No domain was asked' $accounts.Count 0
}else{$skipped=3}
$machineField.SetValue($null,(New-Sid $domain))

# An account found disabled stays refused while no domain controller answers.
$answer=New-Answer @{Found=$true;Active=$false;CheckedAt=[int]([Environment]::TickCount-60000);Checking=$true}
$null=Invoke-Bridge 'RefreshDomainAccount' @($answer,$identity.User,'hw-no-such-domain.invalid\user')
Assert-Case 'The failed check is finished' $accountType.GetField('Checking',$instance).GetValue($answer) $false
Assert-Case 'Refused during a domain outage' (Get-Role) ''

# After a pause the last answer can be hours old. The next request waits for the
# check it starts, for five seconds at most. Requests during that check do not.
$pause=@{Found=$true;CheckedAt=[int]([Environment]::TickCount-60000)}
$answer=New-Answer $pause
$watch=[Diagnostics.Stopwatch]::StartNew()
$null=Invoke-Bridge 'CurrentDomainAccount' @($identity.User,'hw-no-such-domain.invalid\user')
$age=[Environment]::TickCount-$accountType.GetField('CheckedAt',$instance).GetValue($answer)
Assert-Case 'An old answer is not used without asking again' ($watch.ElapsedMilliseconds -ge 4900 -or $age -lt 30000) $true
$null=New-Answer ($pause+@{Checking=$true});$watch.Restart()
$null=Invoke-Bridge 'CurrentDomainAccount' @($identity.User,'hw-no-such-domain.invalid\user')
Assert-Case 'A long check does not hold up other requests' ($watch.ElapsedMilliseconds -lt 1500) $true

# "No such object" is the answer for a deleted account and for one this server may
# not read. An account seen before is deleted. Otherwise Windows is asked for its
# name, which it finds for the signed-in user and not for the made-up account.
function Get-ActiveAfterMissing([hashtable]$Values,$Sid){
    $answer=New-Answer $Values
    $null=Invoke-Bridge 'RememberDomainAnswer' @($answer,$Sid,$null,$true,[Environment]::TickCount)
    $accountType.GetField('Active',$instance).GetValue($answer)
}
Assert-Case 'An account seen before was deleted' (Get-ActiveAfterMissing @{Found=$true} $identity.User) $false
Assert-Case 'A deleted account not seen before' (Get-ActiveAfterMissing @{} $unknown) $false
Assert-Case 'An account the directory hides' (Get-ActiveAfterMissing @{} $identity.User) $true
Assert-Case 'A hidden account whose name is found again' (Get-ActiveAfterMissing @{Active=$false} $identity.User) $true
$answer=New-Answer @{Found=$true;Active=$false}

# Making room for more users does not forget who was refused.
$other=[Activator]::CreateInstance($accountType,$true);$accounts.Add("$domain-1002",$other)
Invoke-Bridge 'ForgetActiveAccounts' @()
Assert-Case 'Active accounts are forgotten' $accounts.ContainsKey("$domain-1002") $false
Assert-Case 'Still refused after making room' (Get-Role) ''

# The same holds for a user who lost a group, whose account is still active. It is
# known from the sign-in that still holds the group, or from two domain answers.
$stays={param($name)$null=Invoke-Bridge 'ForgetActiveAccounts' @();$accounts.ContainsKey($name)}
$own=@($identity.Groups|Where-Object{$_.AccountDomainSid -and $_.AccountDomainSid.Equals($identity.User.AccountDomainSid)}|ForEach-Object Value)
if(-not $own.Count){throw 'The token holds no group of its own domain.'}
$machineField.SetValue($null,(New-Sid $domain))
$null=New-Answer @{Found=$true;Groups=(New-Groups $own)};$null=Get-Role
Assert-Case 'A user with all groups is forgotten' (& $stays $identity.User.Value) $false
$null=New-Answer @{Found=$true;Groups=(New-Groups @())};$null=Get-Role
Assert-Case 'A user who lost a group is kept' (& $stays $identity.User.Value) $true
$answer=New-Answer @{Found=$true;Groups=(New-Groups @("$domain-1105","$domain-1106"))}
Invoke-Bridge 'RememberGroups' @($answer,(New-Groups @("$domain-1105","$domain-1106","$domain-1107")))
Assert-Case 'An added group changes nothing' (& $stays $identity.User.Value) $false
$answer=New-Answer @{Found=$true;Groups=(New-Groups @("$domain-1105","$domain-1106"))}
Invoke-Bridge 'RememberGroups' @($answer,(New-Groups @("$domain-1105")))
Assert-Case 'A group missing from a later answer is kept' (& $stays $identity.User.Value) $true

[ordered]@{verdict='PASS';cases=$cases;skipped=$skipped}|ConvertTo-Json -Compress
