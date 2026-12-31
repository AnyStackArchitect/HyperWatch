// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {log} from './log.mjs';

// Fixed operational stages only: no request, session identifier, target,
// credential, native grant, browser token, exception text or URL is logged.
const stages=new Set(['browser-input-capacity','browser-input-forward','browser-input-deadline','browser-input-queued-deadline','browser-input-authorize-deadline','browser-input-forward-deadline','browser-input-format','browser-write',
  'upstream-capacity','upstream-forward','upstream-deadline','upstream-input-format','upstream-write','session-validation','session-validation-capacity',
  'native-validation-budget','native-validation-policy','native-validation-ipc','native-validation-deadline',
  'owner-channel-live','owner-ipc-capacity','owner-ipc-call','owner-ipc-reply','owner-identity-reply',
  'current-state-binding','current-state-principal','current-state-inventory','current-state-eligibility','current-state-target','current-state-final',
  'session-policy-current','session-policy-fingerprint','session-policy-revoked',
  // Every remaining transport teardown reason (HW-22): fixed labels only.
  'browser-socket-error','browser-socket-closed','browser-ws-error','browser-input-budget','browser-resume','browser-output-promote','browser-output-wait',
  'browser-output','browser-open','browser-close-requested','upstream-socket-error','upstream-socket-closed','upstream-ws-error','upstream-input-budget',
  'upstream-result-deadline','upstream-resume','upstream-open','upstream-handshake','upstream-ping','upstream-send-deadline','upstream-send','upstream-close-requested',
  'session-end-requested','browser-signoff','browser-proof-stale','browser-lifetime','native-validation-ipc-slow',
  // HW-22 data-path session checks and remaining registry/bridge teardowns.
  'native-validation-stale','owner-ipc-budget-short','session-check-stale','session-window-stale','session-paused','session-launch','session-launch-busy','session-describe','session-renew','session-renew-deferred','session-renew-overdue','session-tunnel-revoked',
  'session-upstream-failure','session-upstream-create','bridge-connect','bridge-http-read','bridge-http-write','bridge-send',
  ...['browser','upstream'].flatMap(side=>[1000,1001,1005,1006,1008,1009,1011].map(code=>`${side}-closed-${code}`).concat(`${side}-closed-other`))]);
const timings=new Map();
// Slow-but-successful stages are rate limited: one line per stage per 10 s.
export function recordGatewayTransportTiming(stage,milliseconds,at=Date.now()){
  if(!stages.has(stage) || !Number.isFinite(milliseconds) || milliseconds<1000)return;
  const last=timings.get(stage);if(last!==undefined && at-last<10000)return;timings.set(stage,at);
  try{log.warn('GW_TRANSPORT_SLOW',stage,Math.round(milliseconds));}catch{}
}
export function recordGatewayTransportFailure(stage){
  if(!stages.has(stage))return;
  try{log.warn('GW_TRANSPORT_FAILURE',stage);}catch{} // Observation grants no authority.
}
