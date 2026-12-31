// Copyright (c) 2026 Eric Black
// SPDX-License-Identifier: AGPL-3.0-only

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import https from 'node:https';
import {tlsFixture} from '../tls-fixture.mjs';

// Component fixture for existing smoke/standalone launch tests. Exercise the
// production HTTPS pairing exchange; never a native guest/broker acceptance.
export async function pairingGateway(secretHex) {
  const fixture = tlsFixture();
  let posts = 0, revocations = 0;
  const token = 'b'.repeat(64);
  const server = https.createServer(fixture.options, (req, res) => {
    if (req.method === 'DELETE' && req.url === '/guacamole/api/tokens/' + token) {
      revocations++; res.writeHead(204); res.end(); return;
    }
    if (req.method !== 'POST' || req.url !== '/guacamole/api/tokens') {
      res.writeHead(404); res.end(); return;
    }
    let body = '';
    req.on('data', chunk => { body += chunk; if (body.length > 16384) req.destroy(); });
    req.on('end', () => {
      try {
        const key = Buffer.from(secretHex, 'hex');
        const decipher = crypto.createDecipheriv('aes-128-cbc', key, Buffer.alloc(16));
        const clear = Buffer.concat([decipher.update(Buffer.from(new URLSearchParams(body).get('data'), 'base64')), decipher.final()]);
        const payload = clear.subarray(32);
        assert.ok(crypto.timingSafeEqual(clear.subarray(0,32), crypto.createHmac('sha256', key).update(payload).digest()));
        const challenge = JSON.parse(payload.toString('utf8'));
        assert.match(challenge.username, /^hyperwatch-health-[0-9a-f]{32}$/);
        assert.deepEqual(challenge.connections, {});
        assert.ok(challenge.expires > Date.now());
        posts++;
        res.writeHead(200, {'content-type':'application/json'});
        res.end(JSON.stringify({username:challenge.username, dataSource:'json', authToken:token}));
      } catch { res.writeHead(400); res.end(); }
    });
  });
  server.on('tlsClientError', () => {});
  try { await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); }); }
  catch (error) { fixture.close(); throw error; }
  return {
    baseUrl:'https://127.0.0.1:' + server.address().port + '/guacamole',
    ca:fixture.options.cert,
    counts:() => ({posts, revocations}),
    async close() { server.closeAllConnections(); await new Promise(resolve => server.close(resolve)); fixture.close(); }
  };
}
