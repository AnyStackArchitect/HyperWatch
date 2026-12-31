// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Package-relative publication only. The document URL, Host, session response,
// browser storage and caller options cannot select a different application base.
export function resolveManagedDesktopApplicationPath(moduleUrl,relative){
  if(typeof relative!=='string' || !relative || relative.startsWith('/') || relative.includes('\\') || /[\r\n\0]/.test(relative))throw new Error('Managed desktop publication unavailable.');
  if(relative.split(/[/?#]/).some(part=>['.','..'].includes(decodeURIComponent(part))))throw new Error('Managed desktop publication unavailable.');
  const base=new URL('.',moduleUrl),target=new URL(relative,base);
  if(target.origin!==base.origin || !target.pathname.startsWith(base.pathname) || !['http:','https:','file:'].includes(base.protocol))throw new Error('Managed desktop publication unavailable.');
  return target.pathname+target.search+target.hash;
}
export const managedDesktopApplicationPath=relative=>resolveManagedDesktopApplicationPath(import.meta.url,relative);
