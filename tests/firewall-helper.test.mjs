// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {windowsPowerShellEnvironment} from './helpers/windows-powershell-env.mjs';

// The firewall commands are replaced, so no rule of this computer is read or changed.
// Their parameter names come from Windows, because a wrong one fails only at run time.
const harness=String.raw`
$ErrorActionPreference='Stop'
$commands='Get-NetFirewallRule','Set-NetFirewallRule','New-NetFirewallRule','Set-NetFirewallAddressFilter','Set-NetFirewallPortFilter'
$known=@{};foreach($name in $commands){$known[$name]=@((Get-Command $name).Parameters.Keys)}
Remove-Module NetSecurity
$rules=@{};$steps=@()
function Invoke-FirewallCommand([string]$Name,[object[]]$Values){
    $bound=@{}
    for($i=0;$i -lt $Values.Count;$i+=2){
        $key=([string]$Values[$i]).Trim('-',':')
        if($known[$Name] -notcontains $key){throw "$Name has no parameter '$key'."}
        $bound[$key]=[string]$Values[$i+1]
    }
    if($Name -eq 'Get-NetFirewallRule'){if($rules.ContainsKey($bound.DisplayName)){return [pscustomobject]@{DisplayName=$bound.DisplayName}};return}
    if($Name -eq 'New-NetFirewallRule'){$rules[$bound.DisplayName]=$bound;return}
    foreach($key in $bound.Keys){$rules[$bound.DisplayName][$key]=$bound[$key]}
}
foreach($name in $commands){Set-Item "function:$name" ([scriptblock]::Create("Invoke-FirewallCommand '$name' " + '$args'))}
function Invoke-Helper([hashtable]$Parameters){
    $failure=$null
    try{& '.\scripts\Enable-HyperWatchFirewall.ps1' @Parameters 6>$null}catch{$failure=$_.Exception.Message}
    $script:steps+=[pscustomobject]@{failure=$failure;rules=@($rules.Values|ForEach-Object{[pscustomobject]$_.Clone()})}
}
Invoke-Helper @{}
Invoke-Helper @{AllowDirectListener=$true}
Invoke-Helper @{AllowDirectListener=$true;RemoteAddress='10.20.30.40';Profile='Private'}
Invoke-Helper @{AllowDirectListener=$true;RemoteAddress='10.20.30.41';Port=9443}
ConvertTo-Json -InputObject $steps -Depth 5 -Compress
`;

test('the firewall helper narrows a rule it created earlier',{
  skip:process.platform!=='win32'?'Requires native Windows PowerShell':false,timeout:40000,
},()=>{
  const executable=process.env.SystemRoot+'\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
  const result=spawnSync(executable,['-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-EncodedCommand',Buffer.from(harness,'utf16le').toString('base64')],{
    encoding:'utf8',timeout:35000,windowsHide:true,env:windowsPowerShellEnvironment(process.env,executable),
  });
  assert.equal(result.status,0,result.stderr);
  const [refused,created,narrowed,second]=JSON.parse(result.stdout.trim());
  assert.match(refused.failure,/Re-run with -AllowDirectListener only when/);assert.deepEqual(refused.rules,[]);
  const rule={DisplayName:'HyperWatch TCP 8787',Enabled:'True',Direction:'Inbound',Action:'Allow',Profile:'Domain',Protocol:'TCP',LocalPort:'8787',RemoteAddress:'LocalSubnet'};
  assert.deepEqual(created,{failure:null,rules:[rule]});
  assert.deepEqual(narrowed,{failure:null,rules:[{...rule,Profile:'Private',RemoteAddress:'10.20.30.40'}]});
  assert.equal(second.failure,null);assert.deepEqual(second.rules.map(value=>[value.LocalPort,value.RemoteAddress]).sort(),[['8787','10.20.30.40'],['9443','10.20.30.41']]);
});
