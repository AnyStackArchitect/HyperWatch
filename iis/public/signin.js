// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

(() => {
  'use strict';

  const link=document.getElementById('sign-in-link');
  if (!link || !window.location.search) return;

  // Forward only the supported HyperWatch environment deep-link keys. Prefer
  // Step 2's neutral target key while retaining the legacy cluster key.
  const source=new URLSearchParams(window.location.search);
  const key=source.has('target') ? 'target' : source.has('cluster') ? 'cluster' : '';
  const value=key ? source.get(key) : '';
  if (!value) return;

  const target=new URLSearchParams();
  target.set(key,value);
  link.setAttribute('href','/app/?' + target.toString());
})();
