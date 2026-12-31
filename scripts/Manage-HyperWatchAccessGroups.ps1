# Copyright (c) 2026 Eric Black
# SPDX-License-Identifier: AGPL-3.0-only

[CmdletBinding()]
param(
    [ValidateSet('Ensure','Status','RecoverAdmin','RemoveOwned','StatusMembers','Resolve','AddMember','RemoveMember')]
    [string]$Mode='Status',
    [string]$StatePath='',
    [string]$BootstrapPrincipal='',
    [string]$Principal='',
    [string]$AdminMembersJson='[]',
    [string]$OperatorMembersJson='[]',
    [string]$ReaderMembersJson='[]',
    [string]$RequestJsonBase64=''
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if([string]::IsNullOrWhiteSpace($RequestJsonBase64) -and $env:HYPERWATCH_ACCESS_REQUEST_B64){
    $RequestJsonBase64=[string]$env:HYPERWATCH_ACCESS_REQUEST_B64
    # The Host Helper reads this output as UTF-8. This hidden console starts with the OEM code page.
    [Console]::OutputEncoding=[System.Text.UTF8Encoding]::new($false)
}

if(-not(Get-Command Get-LocalGroup -ErrorAction SilentlyContinue) -or
   -not(Get-Command New-LocalGroup -ErrorAction SilentlyContinue) -or
   -not(Get-Command Add-LocalGroupMember -ErrorAction SilentlyContinue)){
    throw 'HyperWatch local access-group management requires the Windows LocalAccounts PowerShell module.'
}
if(-not $StatePath){
    $StatePath=Join-Path (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'HyperWatch-Setup') 'access-groups.json'
}
$StatePath=[IO.Path]::GetFullPath($StatePath)
$StateRoot=Split-Path -Parent $StatePath
if(-not $StateRoot){throw 'Access-group state path must have a parent directory.'}
Import-Module (Join-Path $PSScriptRoot 'HyperWatch.ProtectedState.psm1') -ErrorAction Stop

$Definitions=@(
    [pscustomobject]@{role='Admin';name='HyperWatch Administrators';description='HyperWatch application administrators.'},
    [pscustomobject]@{role='Operator';name='HyperWatch Operators';description='HyperWatch application operators.'},
    [pscustomobject]@{role='Reader';name='HyperWatch Readers';description='HyperWatch read-only users.'}
)

function Assert-NoReparsePath([string]$Path,[string]$Label){
    $full=[IO.Path]::GetFullPath($Path)
    $root=[IO.Path]::GetPathRoot($full)
    $current=$root
    $relative=$full.Substring($root.Length)
    foreach($segment in @($relative -split '[\\/]' | Where-Object {$_})){
        $current=Join-Path $current $segment
        if(-not(Test-Path -LiteralPath $current)){continue}
        $item=Get-Item -LiteralPath $current -Force -ErrorAction Stop
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
            throw "$Label cannot traverse a reparse point or junction: $current"
        }
    }
}

function Protect-StatePath([string]$Path,[switch]$Directory){
    $system=[System.Security.Principal.SecurityIdentifier]'S-1-5-18'
    $admins=[System.Security.Principal.SecurityIdentifier]'S-1-5-32-544'
    $acl=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.GetAccessRules($true,$false,[System.Security.Principal.SecurityIdentifier]))){
        [void]$acl.RemoveAccessRuleSpecific($rule)
    }
    $acl.SetOwner($admins)
    $inheritance=if($Directory){
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    }else{
        [System.Security.AccessControl.InheritanceFlags]::None
    }
    foreach($sid in @($system,$admins)){
        $rule=[System.Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inheritance,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow
        )
        [void]$acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl -ErrorAction Stop
}

function Resolve-Principal([string]$Value,[string]$Label){
    $text=([string]$Value).Trim()
    if(-not $text -or $text.Length -gt 256 -or $text -match '[\r\n\0]'){throw "$Label is invalid."}
    try{
        if($text -match '^S-\d-'){
            $sid=[System.Security.Principal.SecurityIdentifier]::new($text)
            $account=$sid.Translate([System.Security.Principal.NTAccount])
        }else{
            $account=[System.Security.Principal.NTAccount]::new($text)
            $sid=$account.Translate([System.Security.Principal.SecurityIdentifier])
            $account=$sid.Translate([System.Security.Principal.NTAccount])
        }
    }catch{
        throw "$Label could not be resolved to one Windows SID: $($_.Exception.Message)"
    }
    [pscustomobject]@{account=[string]$account.Value;sid=[string]$sid.Value}
}

function Read-State {
    Assert-NoReparsePath $StatePath 'HyperWatch access-group state'
    if(Test-Path -LiteralPath $StateRoot){Assert-HyperWatchStateObject $StateRoot}
    if(-not(Test-Path -LiteralPath $StatePath -PathType Leaf)){return $null}
    Assert-HyperWatchStateObject $StatePath
    $item=Get-Item -LiteralPath $StatePath -Force -ErrorAction Stop
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $item.Length -le 0 -or $item.Length -gt 65536){
        throw 'HyperWatch access-group state file is invalid.'
    }
    try{$state=Get-Content -LiteralPath $StatePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop}
    catch{throw "HyperWatch access-group state is unreadable: $($_.Exception.Message)"}
    if([int]$state.formatVersion -ne 1 -or @($state.groups).Count -ne 3){throw 'HyperWatch access-group state format is invalid.'}
    return $state
}

function Get-LedgerRecords($State){
    $records=@()
    foreach($definition in $Definitions){
        $matches=@($State.groups | Where-Object {$_.role -eq $definition.role})
        if($matches.Count -ne 1){
            throw "HyperWatch access-group state must contain exactly one $($definition.role) group identity."
        }
        $record=$matches[0]
        if([string]$record.name -ne $definition.name -or [string]::IsNullOrWhiteSpace([string]$record.sid)){
            throw "HyperWatch access-group state is missing the locked $($definition.role) group identity."
        }
        try{$sid=[System.Security.Principal.SecurityIdentifier]::new(([string]$record.sid).Trim())}
        catch{throw "HyperWatch access-group state contains an invalid $($definition.role) group SID."}
        if($sid.Value -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$'){
            throw 'HyperWatch ownership ledger cannot adopt built-in or system groups.'
        }
        if(@($records | Where-Object {$_.sid -eq $sid.Value}).Count){throw 'HyperWatch role groups must have distinct SIDs.'}
        $records += [pscustomobject]@{role=$definition.role;lockedName=$definition.name;sid=[string]$sid.Value}
    }
    return @($records)
}

function Get-RemovedRoles($State){
    $removed=@()
    $property=$State.PSObject.Properties['removedRoles']
    if($null -ne $property -and $null -ne $property.Value){
        foreach($value in @($property.Value)){
            $role=([string]$value).Trim()
            if($role -notin @('Admin','Operator','Reader')){throw "HyperWatch access-group state contains an invalid removed role: $role"}
            if($removed -notcontains $role){$removed += $role}
        }
    }
    return @($removed)
}

function Get-LocalGroupBySid([string]$Sid){
    $sidObject=[System.Security.Principal.SecurityIdentifier]::new($Sid)
    return Get-LocalGroup -SID $sidObject -ErrorAction SilentlyContinue
}

function Get-VerifiedGroups($State,[switch]$AllowRemoved){
    $result=@()
    $removed=@(Get-RemovedRoles $State)
    foreach($record in @(Get-LedgerRecords $State)){
        if($removed -contains $record.role){
            if(-not $AllowRemoved){throw "HyperWatch access-group removal is incomplete for role $($record.role)."}
            if(Get-LocalGroupBySid $record.sid){
                throw "HyperWatch access-group state marks $($record.role) removed but its original SID still exists."
            }
            continue
        }

        $group=Get-LocalGroupBySid $record.sid
        if(-not $group){
            $sameName=Get-LocalGroup -Name $record.lockedName -ErrorAction SilentlyContinue
            if($sameName -and [string]$sameName.SID.Value -ne $record.sid){
                throw "HyperWatch local role group SID changed for '$($record.lockedName)'; refusing same-name replacement."
            }
            throw "HyperWatch local role group SID is missing for '$($record.lockedName)'."
        }

        $result += [pscustomobject]@{
            role=$record.role
            name=[string]$group.Name
            lockedName=$record.lockedName
            sid=[string]$group.SID.Value
        }
    }
    return @($result)
}

function Write-State([object[]]$Groups,$Bootstrap,[string[]]$RemovedRoles=@(),[string]$CreatedAt=''){
    Assert-NoReparsePath $StateRoot 'HyperWatch access-group state directory'
    Initialize-HyperWatchStateDirectory $StateRoot
    if(Test-Path -LiteralPath $StatePath){Assert-HyperWatchStateObject $StatePath}
    Assert-NoReparsePath $StateRoot 'HyperWatch access-group state directory'
    Protect-StatePath $StateRoot -Directory
    $payload=[ordered]@{
        formatVersion=1
        createdAt=if($CreatedAt){$CreatedAt}else{(Get-Date).ToUniversalTime().ToString('o')}
        groups=@($Groups)
        removedRoles=@($RemovedRoles | Select-Object -Unique)
        bootstrapPrincipal=if($Bootstrap){[ordered]@{account=$Bootstrap.account;sid=$Bootstrap.sid}}else{$null}
    }
    $temp=$StatePath+'.'+[guid]::NewGuid().ToString('N')+'.tmp'
    try{
        $payload | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $temp -Encoding UTF8
        Protect-StatePath $temp
        if(Test-Path -LiteralPath $StatePath){
            $backup=$StatePath+'.'+[guid]::NewGuid().ToString('N')+'.bak'
            try{
                [IO.File]::Replace($temp,$StatePath,$backup,$true)
            }finally{
                Remove-Item -LiteralPath $backup -Force -ErrorAction SilentlyContinue
            }
        }else{
            Move-Item -LiteralPath $temp -Destination $StatePath -Force
        }
        Protect-StatePath $StatePath
    }finally{
        Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue
    }
}

function Add-VerifiedMember([string]$GroupName,$Resolved){
    $existing=@(Get-LocalGroupMember -Group $GroupName -ErrorAction Stop | Where-Object {
        $_.SID -and [string]$_.SID.Value -eq [string]$Resolved.sid
    })
    if($existing.Count -gt 1){throw "Windows returned duplicate membership records for principal SID $($Resolved.sid) in '$GroupName'."}
    if($existing.Count -eq 0){
        Add-LocalGroupMember -Group $GroupName -Member $Resolved.account -ErrorAction Stop
    }
    $member=@(Get-LocalGroupMember -Group $GroupName -ErrorAction Stop | Where-Object {
        $_.SID -and [string]$_.SID.Value -eq [string]$Resolved.sid
    })
    if($member.Count -ne 1){throw "Windows did not confirm principal SID $($Resolved.sid) in '$GroupName'."}
}

function Read-AccessRequest {
    if([string]::IsNullOrWhiteSpace($RequestJsonBase64)){return $null}
    if($RequestJsonBase64.Length -gt 16384 -or $RequestJsonBase64 -notmatch '^[A-Za-z0-9+/=]+$'){
        throw 'Access request payload is invalid.'
    }
    try{
        $bytes=[Convert]::FromBase64String($RequestJsonBase64)
        if($bytes.Length -gt 8192){throw 'Access request payload is too large.'}
        $json=[Text.Encoding]::UTF8.GetString($bytes)
        $request=$json | ConvertFrom-Json -ErrorAction Stop
        if($null -eq $request -or $request.GetType() -ne [System.Management.Automation.PSCustomObject]){throw 'Access request must be a JSON object.'}
        # CLI recovery callers need not supply an authenticated web actor. Keep
        # the optional field safe under StrictMode without changing supplied SIDs
        # or the existing last-admin and self-removal checks below.
        if($null -eq $request.PSObject.Properties['actorSid']){
            $request|Add-Member -NotePropertyName actorSid -NotePropertyValue ''
        }
        return $request
    }catch{
        throw "Access request payload could not be decoded: $($_.Exception.Message)"
    }
}

function Assert-AccessRole([string]$Role){
    if($Role -notin @('Admin','Operator','Reader')){throw 'Access role must be Admin, Operator, or Reader.'}
    return $Role
}

function Get-DirectMembers([string]$GroupName){
    $members=@()
    try{$raw=@(Get-LocalGroupMember -Group $GroupName -ErrorAction Stop)}
    catch{throw "HyperWatch could not enumerate direct members of '$GroupName': $($_.Exception.Message)"}
    if($raw.Count -gt 1024){throw "HyperWatch role group '$GroupName' exceeds the supported direct-member limit."}
    foreach($member in $raw){
        $sid=''
        try{if($member.SID){$sid=[string]$member.SID.Value}}catch{}
        if(-not $sid){continue}
        $account=''
        $resolved=$false
        try{
            $sidObject=[System.Security.Principal.SecurityIdentifier]::new($sid)
            $account=[string]$sidObject.Translate([System.Security.Principal.NTAccount]).Value
            $resolved=$true
        }catch{
            try{$account=[string]$member.Name}catch{$account=''}
        }
        $objectClass=''
        $principalSource=''
        try{$objectClass=[string]$member.ObjectClass}catch{}
        try{$principalSource=[string]$member.PrincipalSource}catch{}
        $members += [pscustomobject]@{
            sid=$sid
            account=$account
            resolved=$resolved
            objectClass=$objectClass
            principalSource=$principalSource
        }
    }
    return @($members | Sort-Object sid -Unique)
}

function Get-RoleGroup([object[]]$Groups,[string]$Role){
    $roleName=Assert-AccessRole $Role
    $matches=@($Groups | Where-Object {$_.role -eq $roleName})
    if($matches.Count -ne 1){throw "Owned HyperWatch role group is unavailable: $roleName"}
    return $matches[0]
}

function Remove-VerifiedMember([string]$GroupName,[string]$MemberSid){
    try{$sid=[System.Security.Principal.SecurityIdentifier]::new($MemberSid)}
    catch{throw 'Member SID is invalid.'}
    $before=@(Get-LocalGroupMember -Group $GroupName -ErrorAction Stop | Where-Object {$_.SID -and $_.SID.Value -eq $sid.Value})
    if($before.Count -eq 0){return $false}
    if($before.Count -ne 1){throw 'Windows returned duplicate direct-member SID records.'}
    # LocalAccounts accepts LocalPrincipal, not SecurityIdentifier. Preserve the
    # exact SID-selected native principal rather than resolving a name again.
    Remove-LocalGroupMember -Group $GroupName -Member $before[0] -ErrorAction Stop
    $after=@(Get-LocalGroupMember -Group $GroupName -ErrorAction Stop | Where-Object {$_.SID -and $_.SID.Value -eq $sid.Value})
    if($after.Count -ne 0){throw 'Windows did not confirm direct-member removal.'}
    return $true
}

function ConvertFrom-HyperWatchMemberJson([string]$Json,[string]$Role){
    try{$value=$Json | ConvertFrom-Json -ErrorAction Stop}
    catch{throw "$Role legacy access mapping JSON is invalid."}
    $items=@($value)
    if($items.Count -gt 64){throw "$Role legacy access mapping exceeds 64 principals."}
    $resolved=@()
    $seen=@{}
    foreach($item in $items){
        if($item -isnot [string]){throw "$Role legacy access mapping must contain only Windows principal names or SIDs."}
        $principal=Resolve-Principal ([string]$item) "$Role legacy access principal"
        if(-not $seen.ContainsKey($principal.sid)){
            $seen[$principal.sid]=$true
            $resolved += $principal
        }
    }
    return @($resolved)
}

function Add-HyperWatchMappedMembers([object[]]$Groups){
    $map=@{
        Admin=@(ConvertFrom-HyperWatchMemberJson $AdminMembersJson 'Admin')
        Operator=@(ConvertFrom-HyperWatchMemberJson $OperatorMembersJson 'Operator')
        Reader=@(ConvertFrom-HyperWatchMemberJson $ReaderMembersJson 'Reader')
    }
    $result=@()
    foreach($role in @('Admin','Operator','Reader')){
        $group=@($Groups | Where-Object {$_.role -eq $role})[0]
        if(-not $group){throw "HyperWatch role group is unavailable while applying $role legacy mappings."}
        foreach($principal in @($map[$role])){
            Add-VerifiedMember $group.name $principal
            $result += [pscustomobject]@{role=$role;group=$group.name;groupSid=$group.sid;principal=$principal.account;principalSid=$principal.sid}
        }
    }
    return @($result)
}

$accessRequest=Read-AccessRequest

if($Mode -in @('StatusMembers','Resolve','AddMember','RemoveMember')){
    $state=Read-State
    if(-not $state){throw 'HyperWatch access-group ownership state is missing.'}
    $groups=Get-VerifiedGroups $state

    if($Mode -eq 'StatusMembers'){
        $result=@()
        foreach($group in $groups){
            $result += [pscustomobject]@{
                role=$group.role
                name=$group.name
                sid=$group.sid
                members=@(Get-DirectMembers $group.name)
            }
        }
        [pscustomobject]@{ok=$true;groups=$result;bootstrapPrincipal=$state.bootstrapPrincipal} |
            ConvertTo-Json -Depth 6 -Compress
        exit 0
    }

    if($null -eq $accessRequest){throw 'Access request payload is required.'}

    if($Mode -eq 'Resolve'){
        $principal=[string]$accessRequest.principal
        $resolved=Resolve-Principal $principal 'Access principal'
        [pscustomobject]@{ok=$true;account=$resolved.account;sid=$resolved.sid} |
            ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $role=Assert-AccessRole ([string]$accessRequest.role)
    $group=Get-RoleGroup $groups $role

    if($Mode -eq 'AddMember'){
        $principal=[string]$accessRequest.principal
        $resolved=Resolve-Principal $principal 'Access principal'
        $before=@(Get-DirectMembers $group.name | Where-Object {$_.sid -eq $resolved.sid})
        Add-VerifiedMember $group.name $resolved
        [pscustomobject]@{
            ok=$true
            changed=($before.Count -eq 0)
            role=$role
            group=$group.name
            groupSid=$group.sid
            principal=$resolved.account
            principalSid=$resolved.sid
        } | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $memberSid=[string]$accessRequest.memberSid
    $actorSid=[string]$accessRequest.actorSid
    try{$member=[System.Security.Principal.SecurityIdentifier]::new($memberSid)}
    catch{throw 'Member SID is invalid.'}
    if($actorSid){
        try{$actor=[System.Security.Principal.SecurityIdentifier]::new($actorSid)}
        catch{throw 'Authenticated actor SID is invalid.'}
        if($role -eq 'Admin' -and $actor.Value -eq $member.Value){
            throw 'The signed-in administrator cannot remove its own direct Admin membership. Another HyperWatch Admin must perform this handoff.'
        }
    }
    if($role -eq 'Admin'){
        $admins=@(Get-DirectMembers $group.name)
        $exists=@($admins | Where-Object {$_.sid -eq $member.Value})
        if($exists.Count -gt 0){
            $remaining=@($admins | Where-Object {$_.sid -ne $member.Value})
            $resolvedRemaining=@($remaining | Where-Object {$_.resolved -eq $true})
            if($resolvedRemaining.Count -lt 1){
                throw 'HyperWatch Administrators must retain at least one resolved direct member.'
            }
        }
    }
    $changed=Remove-VerifiedMember $group.name $member.Value
    [pscustomobject]@{
        ok=$true
        changed=$changed
        role=$role
        group=$group.name
        groupSid=$group.sid
        principalSid=$member.Value
    } | ConvertTo-Json -Depth 4 -Compress
    exit 0
}

if($Mode -eq 'Status'){
    $state=Read-State
    if(-not $state){
        [pscustomobject]@{ok=$false;configured=$false;groups=@()} | ConvertTo-Json -Depth 5 -Compress
        exit 0
    }
    $removed=@(Get-RemovedRoles $state)
    $groups=Get-VerifiedGroups $state -AllowRemoved
    [pscustomobject]@{
        ok=($removed.Count -eq 0)
        configured=$true
        removalInProgress=($removed.Count -gt 0)
        removedRoles=$removed
        groups=$groups
        bootstrapPrincipal=$state.bootstrapPrincipal
    } | ConvertTo-Json -Depth 5 -Compress
    exit 0
}

if($Mode -eq 'RecoverAdmin'){
    $state=Read-State
    if(-not $state){throw 'HyperWatch access-group state is missing; recovery cannot prove the owned Admin group SID.'}
    $removed=@(Get-RemovedRoles $state)
    if($removed -contains 'Admin'){throw 'HyperWatch Administrators has already been removed; Admin recovery cannot use this ownership ledger.'}
    $groups=Get-VerifiedGroups $state -AllowRemoved
    $admin=@($groups | Where-Object {$_.role -eq 'Admin'})[0]
    if(-not $admin){throw 'HyperWatch Administrators SID is unavailable for recovery.'}
    $resolved=Resolve-Principal $Principal 'Recovery principal'
    Add-VerifiedMember $admin.name $resolved
    [pscustomobject]@{ok=$true;role='Admin';group=$admin.name;groupSid=$admin.sid;principal=$resolved.account;principalSid=$resolved.sid} |
        ConvertTo-Json -Depth 4 -Compress
    exit 0
}

if($Mode -eq 'RemoveOwned'){
    $state=Read-State
    if(-not $state){
        [pscustomobject]@{ok=$true;removed=$false;groups=@()} | ConvertTo-Json -Depth 4 -Compress
        exit 0
    }

    $records=@(Get-LedgerRecords $state)
    $removed=@(Get-RemovedRoles $state)
    $removedThisRun=@()
    # Remove Admin last so a partially completed uninstall preserves the
    # browser/local recovery path for as long as possible.
    foreach($role in @('Reader','Operator','Admin')){
        $record=@($records | Where-Object {$_.role -eq $role})[0]
        if(-not $record){throw "HyperWatch access-group ledger is missing role $role."}

        $current=Get-LocalGroupBySid $record.sid
        if($removed -contains $role){
            if($current){throw "HyperWatch access-group state marks $role removed but its original SID still exists."}
            continue
        }

        if($current){
            $currentName=[string]$current.Name
            Remove-LocalGroup -Name $currentName -ErrorAction Stop
            if(Get-LocalGroupBySid $record.sid){
                throw "HyperWatch local role group could not be removed by SID: $role"
            }
            $removedThisRun += [pscustomobject]@{role=$role;name=$currentName;sid=$record.sid}
        }

        # If a prior attempt deleted the group but failed before persisting the
        # marker, the original SID is now absent. Record that fact and continue.
        $removed += $role
        Write-State @($state.groups) $state.bootstrapPrincipal -RemovedRoles $removed -CreatedAt ([string]$state.createdAt)
        $state=Read-State
    }

    Remove-Item -LiteralPath $StatePath -Force -ErrorAction Stop
    if(Test-Path -LiteralPath $StatePath){throw 'HyperWatch access-group ownership ledger could not be removed.'}
    [pscustomobject]@{ok=$true;removed=$true;groups=$removedThisRun;removedRoles=@('Reader','Operator','Admin')} |
        ConvertTo-Json -Depth 5 -Compress
    exit 0
}

$bootstrap=Resolve-Principal $BootstrapPrincipal 'Bootstrap administrator'
$existingState=Read-State
if($existingState){
    $removed=@(Get-RemovedRoles $existingState)
    if($removed.Count){
        throw 'HyperWatch access-group removal is in progress. Complete or repair that removal before Ensure can run.'
    }
    $groups=Get-VerifiedGroups $existingState
    $admin=@($groups | Where-Object {$_.role -eq 'Admin'})[0]
    Add-VerifiedMember $admin.name $bootstrap
    $mapped=@(Add-HyperWatchMappedMembers $groups)
    [pscustomobject]@{ok=$true;created=$false;groups=$groups;bootstrapPrincipal=$bootstrap;migratedMembers=$mapped} |
        ConvertTo-Json -Depth 6 -Compress
    exit 0
}

# Clean install must never silently adopt a same-named local group without the
# HyperWatch SID ledger that proves ownership.
$collisions=@($Definitions | Where-Object {Get-LocalGroup -Name $_.name -ErrorAction SilentlyContinue})
if($collisions.Count){
    throw ('HyperWatch local role group name already exists without an ownership ledger: '+(($collisions | ForEach-Object {$_.name}) -join ', '))
}

$created=@()
try{
    foreach($definition in $Definitions){
        $group=New-LocalGroup -Name $definition.name -Description $definition.description -ErrorAction Stop
        $created += [pscustomobject]@{role=$definition.role;name=$definition.name;sid=[string]$group.SID.Value}
    }
    $admin=@($created | Where-Object {$_.role -eq 'Admin'})[0]
    Add-VerifiedMember $admin.name $bootstrap
    $mapped=@(Add-HyperWatchMappedMembers $created)
    Write-State $created $bootstrap -RemovedRoles @()
    $verified=Get-VerifiedGroups (Read-State)
    [pscustomobject]@{ok=$true;created=$true;groups=$verified;bootstrapPrincipal=$bootstrap;migratedMembers=$mapped} |
        ConvertTo-Json -Depth 6 -Compress
}catch{
    $failure=$_.Exception
    $rollbackFailures=@()
    foreach($role in @('Reader','Operator','Admin')){
        $record=@($created | Where-Object {$_.role -eq $role})[0]
        if(-not $record){continue}
        try{
            $current=Get-LocalGroupBySid ([string]$record.sid)
            if($current){Remove-LocalGroup -Name ([string]$current.Name) -ErrorAction Stop}
        }catch{$rollbackFailures += "$($record.name): $($_.Exception.Message)"}
    }
    if(Test-Path -LiteralPath $StatePath){Remove-Item -LiteralPath $StatePath -Force -ErrorAction SilentlyContinue}
    if($rollbackFailures.Count){
        throw "HyperWatch access-group creation failed and rollback was incomplete: $($rollbackFailures -join '; '). Original: $($failure.Message)"
    }
    throw $failure
}
