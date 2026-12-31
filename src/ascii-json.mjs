// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Windows PowerShell decodes text from another program with the console code page.
// With ASCII escapes every letter of a path, name or password arrives unchanged.
export const asciiJson=value=>JSON.stringify(value).replace(/[\u0080-\uffff]/g,unit=>'\\u'+unit.charCodeAt(0).toString(16).padStart(4,'0'));
