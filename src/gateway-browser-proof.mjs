// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

// Relayed data passes only while the browser's last authenticated request, the last
// check of the session's access and the last answer of the gateway are all less than
// this old.
export const confirmationMilliseconds=10000;
// A computer that is asleep or too busy sends no request for a while. Its sessions
// pause then: nothing passes in either direction, and they go on once everything is
// confirmed again. A pause starts a little early, so that no data is on its way when
// the last confirmation runs out.
export const pauseMilliseconds=9000;
// A session that stays unconfirmed for this long is closed.
export const silenceMilliseconds=30000;

// Calls expire once left() refuses. The time of a paused session stands still, so
// that can be later than left() said at first. Returns a function that cancels it.
export const expiryTimer=(left,expire)=>{
  const check=()=>{let rest;try{rest=left();}catch{expire();return;}timer=setTimeout(check,rest);};
  let timer=setTimeout(check,left());return()=>clearTimeout(timer);
};
