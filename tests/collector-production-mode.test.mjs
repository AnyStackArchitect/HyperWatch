// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import {collectTarget} from '../src/collector.mjs';

test('production collector refuses mock mode before returning telemetry', async()=>{
  const priorNodeEnv=process.env.NODE_ENV;
  const priorMode=process.env.HYPERWATCH_COLLECTOR_MODE;
  try{
    process.env.NODE_ENV='production';
    process.env.HYPERWATCH_COLLECTOR_MODE='mock';
    await assert.rejects(
      ()=>collectTarget({targetType:'standalone',endpoint:'fixture-host'},{}),
      /Mock collector mode is unavailable in production/
    );
  }finally{
    if(priorNodeEnv===undefined)delete process.env.NODE_ENV;
    else process.env.NODE_ENV=priorNodeEnv;
    if(priorMode===undefined)delete process.env.HYPERWATCH_COLLECTOR_MODE;
    else process.env.HYPERWATCH_COLLECTOR_MODE=priorMode;
  }
});
