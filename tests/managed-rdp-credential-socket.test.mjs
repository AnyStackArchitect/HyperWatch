// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import {once} from 'node:events';
import {readFile} from 'node:fs/promises';
import {setTimeout as delay} from 'node:timers/promises';
import vm from 'node:vm';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {join} from 'node:path';

// Local source diagnostic. The real viewer, tunnel, pinned Guacamole protocol
// implementation and vendored WS leg are under test. IIS, native authorization,
// TLS and the upstream Guacamole/RDP guest are outside this fixture.
const source = fileURLToPath(new URL('../',import.meta.url));
const load = name => import(pathToFileURL(join(source, name)));
const {createManagedRdpViewer} = await load('public/managed-rdp-viewer.js');
const {createManagedRdpTunnel} = await load('public/managed-rdp-tunnel.js');
const {createGatewayBrowserWebSocket} = await load('src/gateway-browser-websocket.mjs');
const {WebSocket} = await load('src/vendor/ws/wrapper.mjs');
const pinnedClient = await readFile(join(source, 'public/vendor/guacamole/guacamole-common-1.6.0.min.js'), 'utf8');
const sessionId = '33333333-3333-4333-8333-333333333333';
const channelId = '55555555-5555-4555-8555-555555555555';
const names = ['username', 'password', 'domain'];
const proposedValues = Object.freeze({
  username: 'FIXTURE\\visitor',
  password: 'synthetic-passphrase',
  domain: ''
});

function deferred() {
  let resolve;
  const promise = new Promise(done => { resolve = done; });
  return {promise, resolve};
}

function loadPinnedGuacamole() {
  const window = {setTimeout, clearTimeout, btoa};
  const context = vm.createContext({window, navigator: {}});
  vm.runInContext(pinnedClient, context, {timeout: 1000});
  // Pixel rendering is irrelevant here. Keep the real Client, parser, tunnel,
  // stream, StringWriter and ArrayBufferWriter, including their normal timers.
  context.Guacamole.Display = class {
    flush(callback) { callback(); }
  };
  return context.Guacamole;
}

function collectCredentials(Guacamole, received) {
  const streams = new Map();
  const parsed = new Guacamole.Parser();
  parsed.oninstruction = (opcode, args) => {
    if (opcode === 'argv') {
      assert.equal(args[1], 'text/plain');
      assert.ok(names.includes(args[2]));
      assert.ok(!streams.has(args[0]));
      streams.set(args[0], {name: args[2], chunks: []});
    } else if (opcode === 'blob') {
      assert.ok(streams.has(args[0]));
      streams.get(args[0]).chunks.push(Buffer.from(args[1], 'base64'));
    } else if (opcode === 'end') {
      assert.ok(streams.has(args[0]));
      const stream = streams.get(args[0]);
      streams.delete(args[0]);
      assert.ok(!received.has(stream.name));
      received.set(stream.name, Buffer.concat(stream.chunks).toString('utf8'));
    }
  };
  return message => parsed.receive(message);
}

async function setup(t, authDelay, coalescedWrite, values=proposedValues) {
  const Guacamole = loadPinnedGuacamole();
  const prompt = deferred(), result = deferred(), synced = deferred();
  const rawSockets = new Set(), received = new Map();
  const consume = collectCredentials(Guacamole, received);
  let client, leg, viewer, startup, armed = false, outboundFrames = 0, inboundFrames = 0;
  let endCount = 0, failureCount = 0;
  const server = http.createServer((req, res) => res.writeHead(404).end());
  server.on('connection', socket => {
    rawSockets.add(socket);
    socket.once('close', () => rawSockets.delete(socket));
  });
  server.on('upgrade', (request, socket, head) => {
    startup = (async () => {
      assert.ok(!leg);
      leg = createGatewayBrowserWebSocket({
        request, socket, head,
        async authorize() { if (armed && authDelay) await delay(authDelay); },
        assertForward() {},
        assertFresh() {},
        pausedMilliseconds: () => 0,
        async onMessage(text, left) {
          left();
          if (text === '4.sync,1.1;') synced.resolve();
          if (armed) inboundFrames++;
          consume(text);
          if (received.size === names.length) result.resolve('received');
        },
        onFailure() {
          failureCount++;
          result.resolve('server closed');
        }
      });
      await leg.send(Guacamole.Parser.toInstruction(['', sessionId]), () => {});
      await leg.accept();
      await leg.send(Guacamole.Parser.toInstruction(['sync', '1']), () => {});
      await leg.send(Guacamole.Parser.toInstruction(['required', ...names]), () => {});
    })();
    startup.catch(() => result.resolve('server startup failed'));
  });
  server.listen({host: '127.0.0.1', port: 0});
  t.after(async () => {
    try {
      await viewer?.close();
      client?.terminate();
      await Promise.allSettled([startup]);
      await leg?.close();
    } finally {
      for (const socket of rawSockets) socket.destroy();
      if (server.listening) await new Promise(resolve => server.close(resolve));
    }
  });
  await once(server, 'listening');

  // Translate the browser's fixed synthetic origin to the fixture's real
  // ephemeral loopback socket. No production URL or external DNS is used.
  class LocalSocket extends WebSocket {
    constructor(url, protocol) {
      const requested = new URL(url);
      assert.equal(requested.origin, 'wss://hyperwatch.fixture.invalid');
      assert.ok(requested.pathname.endsWith('/sessions/' + sessionId + '/websocket'));
      assert.equal(protocol, 'guacamole');
      super('ws://127.0.0.1:' + server.address().port + requested.pathname, protocol,
        {perMessageDeflate: false, handshakeTimeout: 1500});
      client = this;
    }
    send(...args) {
      if (armed) outboundFrames++;
      return super.send(...args);
    }
  }

  const fetchRequest = async path => {
    let value;
    if (path.endsWith('/heartbeat')) value = {refreshed: true, sessions: [{id: sessionId, paused: false}]};
    else if (path.endsWith('/view')) value = {
      id: sessionId, clusterId: 'fixture', vmId: 'fixture', state: 'ACTIVE',
      vmName: 'Fixture', clusterName: 'Fixture', renewAfterMilliseconds: 15000
    };
    else if (path.endsWith('/end')) {
      endCount++;
      value = {closed: true};
    } else assert.fail('Unexpected loopback fixture HTTP route or HTTP fallback');
    return new Response(JSON.stringify(value), {status: 200});
  };
  viewer = createManagedRdpViewer({
    sessionId, Guacamole, fetchRequest,
    tunnelFactory: options => createManagedRdpTunnel({
      ...options, WebSocketType: LocalSocket, origin: 'https://hyperwatch.fixture.invalid',
      randomUUID: () => channelId
    }),
    view: {
      status() {}, display() {}, clearCredentials() {},
      credentials(requested) { prompt.resolve(Array.from(requested)); },
      closed() { result.resolve('viewer closed'); }
    }
  });
  await viewer.start();
  let timer;
  try {
    const deadline = new Promise(resolve => { timer = setTimeout(() => resolve('fixture timeout'), 2200); });
    const ready = await Promise.race([
      Promise.all([prompt.promise, synced.promise]).then(([requested]) => requested),
      result.promise, deadline
    ]);
    assert.deepEqual(ready, names);
    assert.equal(viewer.state, 'OPEN');
    assert.equal(leg.state, 'OPEN');
    armed = true;
    const supplied = {...values};
    // The second case deliberately coalesces the same real WS frames into a
    // single TCP write. Coalescing changes packet boundaries, not credentials.
    const tcp = coalescedWrite ? client._socket : null;
    if (tcp) tcp.cork();
    try { viewer.submitCredentials(supplied); }
    finally { if (tcp) tcp.uncork(); }
    assert.ok(Object.values(supplied).every(value => value === ''));
    const outcome = await Promise.race([result.promise, deadline]);
    const observed = {
      outcome, outboundFrames, inboundFrames, completedStreams: received.size,
      serverFailure: failureCount, viewerState: viewer.state, websocketState: leg.state
    };
    t.diagnostic(JSON.stringify(observed));
    assert.equal(outcome, 'received', 'Expected the real WebSocket to deliver all requested credential streams');
    assert.ok(names.every(name => received.get(name) === values[name]));
    assert.equal(viewer.state, 'OPEN');
    assert.equal(leg.state, 'OPEN');
    await viewer.close();
    assert.equal(endCount, 1);
  } finally {
    clearTimeout(timer);
  }
}

test('real browser WebSocket leg forwards one full pinned Guacamole credential submission',
  {timeout: 7000}, t => setup(t, 0, false));

test('real browser WebSocket leg forwards the same credential burst under finite native-proof latency',
  {timeout: 7000}, t => setup(t, 65, true));

test('maximum accepted Unicode guest fields remain one bounded browser submission',
  {timeout: 7000}, t => setup(t,65,true,Object.fromEntries(names.map(name=>[name,'€'.repeat(2048)]))));
