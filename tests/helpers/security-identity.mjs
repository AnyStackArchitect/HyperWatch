// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

export {normalizeCollectionIdentityRequest} from '../../src/collection-identity.mjs';
export const handlers={};
export const getCollectionIdentityStatus=(...args)=>handlers.status(...args);
export const applyCollectionIdentity=(...args)=>handlers.apply(...args);
export const restartCollectionIdentityRuntime=(...args)=>handlers.restart(...args);
export const validateCollectionIdentity=(...args)=>handlers.validate(...args);
