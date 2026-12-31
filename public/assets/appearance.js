// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

/* Only a nonsecret appearance preference is stored. Runs before styles paint. */
(()=>{
  const key='hyperwatch.appearance';
  const normalize=value=>value==='dark'?'dark':'light';
  let selected='light';
  try{selected=normalize(localStorage.getItem(key));}catch{}
  const apply=value=>{
    selected=normalize(value);
    document.documentElement.dataset.theme=selected;
    document.documentElement.style.colorScheme=selected;
    document.querySelector('meta[name="theme-color"]')?.setAttribute('content',selected==='dark'?'#101820':'#f4f6f8');
    document.querySelectorAll('[data-appearance]').forEach(control=>{
      if(control.tagName==='BUTTON')control.setAttribute('aria-checked',String(control.dataset.appearance===selected));
      else control.value=selected;
    });
  };
  globalThis.HyperWatchAppearance=Object.freeze({
    get:()=>selected,
    set:value=>{apply(value);try{localStorage.setItem(key,selected);}catch{}}
  });
  apply(selected);
  globalThis.addEventListener('storage',event=>{if(event.key===key)apply(event.newValue);});
})();
