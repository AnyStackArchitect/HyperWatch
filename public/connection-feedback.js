// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export function connectionFailureDetails(result,{password=''}={}){
  const clean=value=>{
    let text=String(value??'').replace(/[\r\n\0]+/g,' ').trim();
    if(password)text=text.split(password).join('[redacted]');
    return text.slice(0,1200);
  };
  const details=[result?.collectionError,
    ...(result?.collectionAlerts||[]).map(alert=>[alert.title,alert.message].filter(Boolean).join(': ')),
    ...(result?.diagnostics?.checks||[]).filter(check=>check.ok===false||['failed','error','warning'].includes(check.status))
      .map(check=>[check.label||check.name||check.id,check.detail||check.message||check.error].filter(Boolean).join(': '))
  ].map(clean).filter(Boolean);
  return [...new Set(details)].slice(0,12);
}

export function connectionFailureKind(details){
  const text=details.join(' ');
  if(/timed?\s*out|timeout|deadline/i.test(text))return 'Connection test timed out';
  if(/Stored-credential WinRM requires HTTPS/i.test(text))return 'A stored credential needs WinRM over HTTPS on this host';
  if(/logon failure|authentication failed|credential.*(invalid|reject)|user name or password|0x8007052e/i.test(text))return 'Windows authentication failed';
  if(/stable.*identity|UUID|identity.*(missing|mismatch|consisten)/i.test(text))return 'Stable host identity could not be confirmed';
  if(/access.*denied|permission|not authorized/i.test(text))return 'Required monitoring permissions were denied';
  if(/CIM|WMI|virtualization.v2/i.test(text))return 'Hyper-V CIM/WMI collection failed';
  if(/WinRM|WSMan|network|connection.*(refused|fail)|unreachable|resolve.*name/i.test(text))return 'Remote connection failed';
  return 'Required monitoring evidence is incomplete';
}
