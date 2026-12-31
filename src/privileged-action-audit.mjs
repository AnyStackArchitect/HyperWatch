// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import {randomUUID} from 'node:crypto';

const objectDetails = value => value && typeof value === 'object' && !Array.isArray(value) ? value : {};
const validStatusCode = value => value != null && Number.isInteger(Number(value)) ? Number(value) : undefined;
const lifecycleDetails = (metadata,details) => ({...metadata,...objectDetails(details),...metadata});

export function createPrivilegedActionAudit(options = {}) {
  const {audit,completeAudit} = options;
  if (typeof audit !== 'function' || typeof completeAudit !== 'function') {
    throw new Error('Privileged action auditing requires persistence callbacks.');
  }
  const now = typeof options.now === 'function' ? options.now : () => new Date().toISOString();
  const operationId = String(options.operationId || randomUUID());
  const startedAt = String(now());
  const base = Object.freeze({
    actor:options.actor,
    role:options.role,
    authType:options.authType,
    action:options.action,
    method:options.method,
    path:options.path,
    remoteAddress:options.remoteAddress
  });
  const recordId = audit({
    ...base,
    eventType:'privileged.action',
    occurredAt:startedAt,
    outcome:'attempted',
    details:{operationId,phase:'attempt',startedAt}
  });
  let completed = false;
  let transportRecorded = false;

  const complete = ({outcome,statusCode,details} = {}) => {
    if (completed) return false;
    if (!['success','failed','indeterminate'].includes(outcome)) {
      throw new Error('Privileged action completion requires a supported outcome.');
    }
    completed = true;
    const completedAt = String(now());
    const normalizedStatus = validStatusCode(statusCode);
    const metadata={operationId,phase:'complete',startedAt,completedAt};
    const completion = {
      outcome,
      ...(normalizedStatus === undefined ? {} : {statusCode:normalizedStatus}),
      details:lifecycleDetails(metadata,details)
    };
    if (recordId != null && completeAudit(recordId,completion)) return true;
    audit({...base,eventType:'privileged.action',occurredAt:completedAt,...completion});
    return true;
  };

  const transportClosed = ({statusCode} = {}) => {
    if (transportRecorded) return false;
    transportRecorded = true;
    const disconnectedAt = String(now());
    const normalizedStatus = validStatusCode(statusCode);
    audit({
      ...base,
      eventType:'privileged.action.transport',
      occurredAt:disconnectedAt,
      outcome:'disconnected',
      ...(normalizedStatus === undefined ? {} : {statusCode:normalizedStatus}),
      details:{operationId,phase:'transport',startedAt,disconnectedAt}
    });
    return true;
  };

  return Object.freeze({operationId,complete,transportClosed});
}
