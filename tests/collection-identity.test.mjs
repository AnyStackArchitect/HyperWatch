// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {readFile} from 'node:fs/promises';
import {applyCollectionIdentity, getCollectionIdentityStatus, normalizeCollectionIdentityRequest} from '../src/collection-identity.mjs';

const identitySource=await readFile('src/collection-identity.mjs','utf8');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const closeServer = server => new Promise(resolve => server.close(resolve));
const listenServer = (server, path) => new Promise((resolve, reject) => {
  const onError = error => {
    server.off('listening', onListening);
    reject(error);
  };
  const onListening = () => {
    server.off('error', onError);
    resolve();
  };
  server.once('error', onError);
  server.once('listening', onListening);
  server.listen(path);
});

async function withRealPipe(name, fn) {
  const previousName = process.env.HYPERWATCH_IDENTITY_PIPE_NAME;
  const previousTestMode = process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE;
  const previousRealPipeTestMode = process.env.HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE;
  process.env.HYPERWATCH_IDENTITY_PIPE_NAME = name;
  delete process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE;
  delete process.env.HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE;
  try {
    return await fn(`\\\\.\\pipe\\${name}`);
  } finally {
    if (previousName == null) delete process.env.HYPERWATCH_IDENTITY_PIPE_NAME;
    else process.env.HYPERWATCH_IDENTITY_PIPE_NAME = previousName;
    if (previousTestMode == null) delete process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE;
    else process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE = previousTestMode;
    if (previousRealPipeTestMode == null) delete process.env.HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE;
    else process.env.HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE = previousRealPipeTestMode;
  }
}

test('collection identity accepts a gMSA without a password', () => {
  assert.deepEqual(
    normalizeCollectionIdentityRequest({kind:'gmsa',account:'CONTOSO\\svc-hyperwatch$'}),
    {kind:'gmsa',account:'CONTOSO\\svc-hyperwatch$',password:'',previousPassword:''}
  );
});

test('collection identity accepts a conventional service account', () => {
  assert.deepEqual(
    normalizeCollectionIdentityRequest({kind:'service-account',account:'CONTOSO\\svc-hyperwatch',password:'one-time-value'}, {requirePassword:true}),
    {kind:'service-account',account:'CONTOSO\\svc-hyperwatch',password:'one-time-value',previousPassword:''}
  );
});

test('service-account apply requires a one-time password', () => {
  assert.throws(
    () => normalizeCollectionIdentityRequest({kind:'service-account',account:'CONTOSO\\svc-hyperwatch'}, {requirePassword:true}),
    /one-time service-account password/
  );
});

test('gMSA configuration rejects passwords and non-gMSA account names', () => {
  assert.throws(
    () => normalizeCollectionIdentityRequest({kind:'gmsa',account:'CONTOSO\\svc-hyperwatch$',password:'must-not-exist'}),
    /must not include a password/
  );
  assert.throws(
    () => normalizeCollectionIdentityRequest({kind:'gmsa',account:'CONTOSO\\svc-hyperwatch'}),
    /must end with \$/
  );
});

test('service-account type rejects gMSA-shaped account names and malformed identities', () => {
  assert.throws(
    () => normalizeCollectionIdentityRequest({kind:'service-account',account:'CONTOSO\\svc-hyperwatch$'}),
    /identity type gmsa/
  );
  assert.throws(
    () => normalizeCollectionIdentityRequest({kind:'service-account',account:'bad account'}),
    /DOMAIN\\account or account@domain/
  );
  assert.throws(
    () => normalizeCollectionIdentityRequest({kind:'unknown',account:'CONTOSO\\svc-hyperwatch'}),
    /must be gmsa or service-account/
  );
});


test('Windows identity pipe treats a busy single-instance helper as transient before request send', () => {
  assert.match(identitySource,/\['ENOENT','ECONNREFUSED','EBUSY'\]\.includes\(code\)/);
  assert.match(identitySource,/readOnlyReplaySafe = mode === 'Status' \|\| mode === 'Validate'/);
  assert.match(identitySource,/readOnlyReplaySafe && requestSent && response\.length === 0/);
});

test('real-pipe test override requires the guarded collection identity test mode', () => {
  const previousNodeEnv = process.env.NODE_ENV;
  const previousTestMode = process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE;
  const previousRealPipeTestMode = process.env.HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE;
  process.env.NODE_ENV = 'test';
  delete process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE;
  process.env.HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE = 'true';
  try {
    assert.throws(
      () => getCollectionIdentityStatus(),
      /real-pipe test mode requires HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE=true/
    );
  } finally {
    if (previousNodeEnv == null) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = previousNodeEnv;
    if (previousTestMode == null) delete process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE;
    else process.env.HYPERWATCH_COLLECTION_IDENTITY_TEST_MODE = previousTestMode;
    if (previousRealPipeTestMode == null) delete process.env.HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE;
    else process.env.HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE = previousRealPipeTestMode;
  }
});

test('real-pipe test override keeps simulation disabled only inside explicit test mode', () => {
  assert.match(identitySource,/HYPERWATCH_COLLECTION_IDENTITY_REAL_PIPE_TEST_MODE/);
  assert.match(identitySource,/\(explicitTestMode \|\| explicitRealPipeTestMode\) && process\.env\.NODE_ENV !== 'test'/);
  assert.match(identitySource,/explicitRealPipeTestMode && !explicitTestMode/);
  assert.match(identitySource,/explicitTestMode && !explicitRealPipeTestMode/);
});

test('Windows identity pipe retries transient pre-connect absence', {skip: process.platform !== 'win32'}, async () => {
  const pipeName = `HyperWatchRetry-${process.pid}-${Date.now()}`;
  await withRealPipe(pipeName, async pipePath => {
    let requestCount = 0;
    let server = null;
    const pending = getCollectionIdentityStatus();
    try {
      await delay(1500);
      server = net.createServer(socket => {
        socket.setEncoding('utf8');
        let request = '';
        socket.on('data', chunk => {
          request += chunk;
          if (!request.includes('\n')) return;
          requestCount += 1;
          socket.end(JSON.stringify({
            ok:true,
            preferredKind:'gmsa',
            profile:{id:'primary',name:'Primary collection identity'},
            status:{
              taskName:'HyperWatch',
              taskConfigured:false,
              configuredAccount:'',
              configuredKind:'unknown',
              logonType:'',
              runLevel:''
            }
          }) + '\n');
        });
      });
      await listenServer(server, pipePath);
      const result = await pending;
      assert.equal(result.ok, true);
      assert.equal(requestCount, 1);
    } finally {
      if (server?.listening) await closeServer(server);
    }
  });
});

test('Windows identity pipe retries empty EOF after a read-only Status request', {skip: process.platform !== 'win32'}, async () => {
  const pipeName = `HyperWatchReadOnlyReplay-${process.pid}-${Date.now()}`;
  await withRealPipe(pipeName, async pipePath => {
    let connections = 0;
    let requests = 0;
    const server = net.createServer(socket => {
      connections += 1;
      socket.setEncoding('utf8');
      let request = '';
      socket.on('data', chunk => {
        request += chunk;
        if (!request.includes('\n')) return;
        requests += 1;
        if (requests === 1) {
          socket.end();
          return;
        }
        socket.end(JSON.stringify({
          ok:true,
          preferredKind:'gmsa',
          profile:{id:'primary',name:'Primary collection identity'},
          status:{
            taskName:'HyperWatch',
            taskConfigured:false,
            configuredAccount:'',
            configuredKind:'unknown',
            logonType:'',
            runLevel:''
          }
        }) + '\n');
      });
    });
    try {
      await listenServer(server, pipePath);
      const result = await getCollectionIdentityStatus();
      assert.equal(result.ok, true);
      assert.equal(connections, 2);
      assert.equal(requests, 2);
    } finally {
      if (server.listening) await closeServer(server);
    }
  });
});

test('collection identity helper timeout keeps a bounded 30-second production ceiling', () => {
  assert.match(identitySource,/Math\.min\(30000, Number\(process\.env\.HYPERWATCH_IDENTITY_HELPER_TIMEOUT_MS\) \|\| 30000\)/);
});

test('Windows identity pipe does not retry after a mutating request is sent', {skip: process.platform !== 'win32'}, async () => {
  const pipeName = `HyperWatchNoReplay-${process.pid}-${Date.now()}`;
  await withRealPipe(pipeName, async pipePath => {
    let connections = 0;
    let requests = 0;
    const server = net.createServer(socket => {
      connections += 1;
      socket.once('data', () => {
        requests += 1;
        socket.destroy();
      });
    });
    try {
      await listenServer(server, pipePath);
      await assert.rejects(
        () => applyCollectionIdentity({
          kind:'service-account',
          account:'CONTOSO\\svc-hyperwatch',
          password:'one-time-value'
        }),
        error => {
          assert.match(error.message,/Collection identity helper/);
          assert.match(error.message,/outcome is indeterminate/i);
          assert.equal(error.code,'HYPERWATCH_IDENTITY_MUTATION_INDETERMINATE');
          return true;
        }
      );
      await delay(300);
      assert.equal(connections, 1);
      assert.equal(requests, 1);
    } finally {
      if (server.listening) await closeServer(server);
    }
  });
});


test('Windows identity pipe requires explicit ok=true from the privileged helper', {skip: process.platform !== 'win32'}, async () => {
  const pipeName = `HyperWatchExplicitSuccess-${process.pid}-${Date.now()}`;
  await withRealPipe(pipeName, async pipePath => {
    const server = net.createServer(socket => {
      socket.once('data', () => {
        socket.end(JSON.stringify({
          status:{taskName:'HyperWatch',taskConfigured:false}
        }) + '\n');
      });
    });
    try {
      await listenServer(server, pipePath);
      await assert.rejects(
        () => getCollectionIdentityStatus(),
        /without explicit ok=true/
      );
    } finally {
      if (server.listening) await closeServer(server);
    }
  });
});

test('identity pipe source fails closed unless helper returns explicit success', () => {
  assert.match(identitySource,/value\?\.ok !== true/);
  assert.match(identitySource,/without explicit ok=true/);
});
