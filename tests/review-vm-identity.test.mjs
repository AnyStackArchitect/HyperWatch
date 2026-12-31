// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';import assert from 'node:assert/strict';
import {normalizeVmInventoryMetadata as normalize} from '../src/collector.mjs';
test('HW-04 matching counts cannot substitute for stable VM identity equality',()=>{
 const metadata={complete:true,identityVerified:true,expectedCount:1,collectedCount:1,expectedIds:['A'],observedIds:['a']};
 assert.equal(normalize(metadata,1,['wrong']).complete,false);
 assert.equal(normalize(metadata,1,['a']).complete,true);
 assert.equal(normalize({...metadata,identityVerified:false},1,['a']).complete,false);
 assert.equal(normalize({...metadata,observedIds:['wrong']},1,['a']).complete,false);
 assert.equal(normalize({...metadata,expectedCount:2,collectedCount:2,expectedIds:['a','a'],observedIds:['a','a']},2,['a','a']).complete,false);
});
