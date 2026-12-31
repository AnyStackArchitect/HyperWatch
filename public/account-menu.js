// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// A browser-view sign-off, not a replacement for IIS Windows authentication.
export function createAccountSession(storageProvider){
  const key='hyperwatch.signedOff';let controller=new AbortController();
  const saved=()=>{try{return storageProvider()?.getItem(key)==='1';}catch{return false;}};
  let off=false,ignoreStoredMarker=false;
  // Recheck storage when an older document resumes from the back-forward cache.
  const signedOff=()=>off||(!ignoreStoredMarker&&saved());
  const stale=()=>new DOMException('The HyperWatch view is signed off.','AbortError');
  return {
    signedOff,
    capture(){if(signedOff())throw stale();return controller;},
    assert(owner){if(signedOff()||owner!==controller||owner.signal.aborted)throw stale();},
    signOff(){off=true;controller.abort();try{storageProvider()?.setItem(key,'1');}catch{}},
    signIn(){controller.abort();controller=new AbortController();off=false;try{storageProvider()?.removeItem(key);ignoreStoredMarker=false;}catch{ignoreStoredMarker=true;}}
  };
}

export function accountMenuMarkup(user,esc){
  const svg=body=>`<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">${body}</svg>`;
  return `<div class="account-menu" data-account-menu>
    <button class="user-chip" type="button" data-account-toggle aria-label="Account menu" aria-haspopup="menu" aria-expanded="false" aria-controls="account-options" title="${esc(user.authentication||'Authenticated')}">
      <span class="account-identity"><strong>${esc(user.name)}</strong><span class="account-role">${esc(user.role)}</span></span>${svg('<path d="m8 10 4 4 4-4"/>')}
    </button>
    <div id="account-options" class="account-options" role="menu" aria-label="Account" hidden>
      <button type="button" class="account-item" role="menuitem" data-account-appearance aria-expanded="false" aria-controls="appearance-options">${svg('<circle cx="12" cy="12" r="8"/><path d="M12 4a8 8 0 0 1 0 16Z"/>')}<span>Appearance</span>${svg('<path d="m9 10 3 3 3-3"/>')}</button>
      <div id="appearance-options" class="appearance-options" role="group" aria-label="Appearance" hidden>
        <button type="button" role="menuitemradio" aria-checked="false" data-appearance="light">Light<span aria-hidden="true">✓</span></button>
        <button type="button" role="menuitemradio" aria-checked="false" data-appearance="dark">Dark<span aria-hidden="true">✓</span></button>
      </div>
      <button type="button" class="account-item account-signoff" role="menuitem" data-account-signoff>${svg('<path d="M9 4H5v16h4M13 8l4 4-4 4M9 12h12"/>')}<span>Sign off</span></button>
    </div>
  </div>`;
}

export function bindAccountMenu(root,{appearance,onSignOff,view}){
  if(!root)return ()=>{};
  const toggle=root.querySelector('[data-account-toggle]'),panel=root.querySelector('#account-options');
  const appearanceToggle=root.querySelector('[data-account-appearance]'),options=root.querySelector('#appearance-options');
  const sync=()=>{panel.hidden=!view.open;toggle.setAttribute('aria-expanded',String(view.open));options.hidden=!view.appearance;appearanceToggle.setAttribute('aria-expanded',String(view.appearance));};
  const close=(focus=false)=>{view.open=false;view.appearance=false;sync();if(focus)toggle.focus();};
  const visible=()=>[...panel.querySelectorAll('button')].filter(button=>!button.closest('[hidden]'));
  const click=event=>{
    const button=event.target.closest('button');if(!button)return;
    if(button===toggle){view.open=!view.open;if(!view.open)view.appearance=false;sync();}
    else if(button===appearanceToggle){view.appearance=!view.appearance;sync();if(view.appearance)options.querySelector('[aria-checked="true"]')?.focus();}
    else if(button.hasAttribute('data-appearance')){appearance?.set(button.dataset.appearance);}
    else if(button.hasAttribute('data-account-signoff')){close();onSignOff();}
  };
  const keydown=event=>{
    if(event.key==='Escape'&&view.open){event.preventDefault();close(true);return;}
    if(event.key==='Tab'&&view.open){close(true);return;}
    if(!['ArrowDown','ArrowUp','Home','End'].includes(event.key))return;
    event.preventDefault();view.open=true;sync();const buttons=visible();
    let index=buttons.indexOf(document.activeElement);
    index=event.key==='Home'?0:event.key==='End'?buttons.length-1:event.key==='ArrowDown'?(index+1)%buttons.length:(index<0?buttons.length-1:(index-1+buttons.length)%buttons.length);
    buttons[index]?.focus();
  };
  const outside=event=>{if(!root.contains(event.target))close();};
  const focusout=event=>{if(!root.contains(event.relatedTarget))close();};
  root.addEventListener('click',click);root.addEventListener('keydown',keydown);root.addEventListener('focusout',focusout);document.addEventListener('pointerdown',outside);
  root.querySelectorAll('[data-appearance]').forEach(button=>button.setAttribute('aria-checked',String(button.dataset.appearance===appearance?.get())));
  sync();
  return ()=>{root.removeEventListener('click',click);root.removeEventListener('keydown',keydown);root.removeEventListener('focusout',focusout);document.removeEventListener('pointerdown',outside);};
}
