/**
 * Minimal test suite — no test framework dependency, just Node's assert.
 * Run with: npm test (server must NOT already be running on PORT).
 */
const assert = require('assert');
const { spawn } = require('child_process');
const path = require('path');
const { isLoopbackAddress, localOnly } = require('../checks/localAccess');

const PORT = 5099;
const BASE = `http://localhost:${PORT}`;

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitForServer(server) {
  const deadline = Date.now() + 15000;
  let lastError;

  while (Date.now() < deadline) {
    if (server.exitCode !== null) {
      throw new Error(`Test server exited with code ${server.exitCode}`);
    }

    try {
      const response = await fetch(`${BASE}/api/health`);
      if (response.ok) return;
      lastError = new Error(`Health endpoint returned ${response.status}`);
    } catch (err) {
      lastError = err;
    }

    await wait(100);
  }

  throw new Error(`Test server did not become ready: ${lastError.message}`);
}

async function post(body) {
  const res = await fetch(`${BASE}/api/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  return { status: res.status, json: await res.json() };
}

async function run() {
  const server = spawn('node', [path.join(__dirname, '..', 'server.js')], {
    env: { ...process.env, PORT: String(PORT), ALLOWED_ORIGINS: '' },
    stdio: 'pipe'
  });
  // Surface child-process errors so CI failures are diagnosable.
  server.stderr.on('data', (d) => process.stderr.write(`[server] ${d}`));

  let passed = 0;
  let failed = 0;
  const check = (name, fn) => {
    try {
      fn();
      console.log(`  ok - ${name}`);
      passed++;
    } catch (err) {
      console.log(`  FAIL - ${name}: ${err.message}`);
      failed++;
    }
  };

  try {
    await waitForServer(server);

    // Health check
    const health = await fetch(`${BASE}/api/health`).then((r) => r.json());
    check('health endpoint responds ok', () => assert.strictEqual(health.ok, true));

    check('admin access allows loopback and blocks remote addresses', () => {
      assert.strictEqual(isLoopbackAddress('::1'), true);
      assert.strictEqual(isLoopbackAddress('127.0.0.1'), true);
      assert.strictEqual(isLoopbackAddress('::ffff:127.0.0.1'), true);
      assert.strictEqual(isLoopbackAddress('192.168.1.20'), false);

      let nextCalled = false;
      const response = {
        statusCode: null,
        body: null,
        status(code) {
          this.statusCode = code;
          return this;
        },
        json(body) {
          this.body = body;
          return this;
        }
      };
      localOnly({ socket: { remoteAddress: '192.168.1.20' } }, response, () => {
        nextCalled = true;
      });
      assert.strictEqual(nextCalled, false);
      assert.strictEqual(response.statusCode, 403);
    });

    check('admin guard blocks proxied remote client even when socket is loopback', () => {
      let nextCalled = false;
      const response = {
        statusCode: null,
        status(code) { this.statusCode = code; return this; },
        json() { return this; }
      };
      // Vercel/Render reverse proxy: socket is loopback, but forwarded client is public
      localOnly({
        socket: { remoteAddress: '127.0.0.1' },
        headers: { 'x-forwarded-for': '203.0.113.42' }
      }, response, () => { nextCalled = true; });
      assert.strictEqual(nextCalled, false);
      assert.strictEqual(response.statusCode, 403);
    });

    // Frontend pages are served by the backend.
    const homePage = await fetch(BASE);
    const homeHtml = await homePage.text();
    check('root serves the main frontend', () => {
      assert.strictEqual(homePage.status, 200);
      assert.ok(homeHtml.includes('<title>iShield by Frank Enterprises'));
    });

    const adminPage = await fetch(`${BASE}/admin`);
    const adminHtml = await adminPage.text();
    check('admin route serves the admin frontend', () => {
      assert.strictEqual(adminPage.status, 200);
      assert.ok(adminHtml.includes('<title>iShield Admin</title>'));
      assert.ok(!adminHtml.includes('tokenInput'));
    });

    const icon = await fetch(`${BASE}/assets/shield-icon.jpg`);
    check('frontend icon asset is served', () => {
      assert.strictEqual(icon.status, 200);
      assert.match(icon.headers.get('content-type'), /^image\/jpeg/);
    });

    const favicon = await fetch(`${BASE}/favicon.ico`);
    check('favicon route serves the iShield icon', () => {
      assert.strictEqual(favicon.status, 200);
      assert.match(favicon.headers.get('content-type'), /^image\/jpeg/);
    });

    // CORS: no allow-origin header when ALLOWED_ORIGINS is empty
    const corsCheck = await fetch(`${BASE}/api/health`, {
      headers: { Origin: 'https://evil.example.com' }
    });
    check('cross-origin request gets no Access-Control-Allow-Origin', () =>
      assert.strictEqual(corsCheck.headers.get('access-control-allow-origin'), null)
    );

    // Missing consent is rejected
    const noConsent = await post({ url: 'github.com' });
    check('scan without consent returns 403', () => assert.strictEqual(noConsent.status, 403));

    // Missing url is rejected
    const noUrl = await post({ confirmedOwnership: true });
    check('scan without url returns 400', () => assert.strictEqual(noUrl.status, 400));

    // SSRF guard: localhost blocked
    const localhost = await post({ url: 'localhost', confirmedOwnership: true });
    check('scan of localhost is refused', () => assert.strictEqual(localhost.status, 400));

    // SSRF guard: raw IP rejected before DNS even runs
    const rawIp = await post({ url: '169.254.169.254', confirmedOwnership: true });
    check('scan of a raw IP literal is refused', () => assert.strictEqual(rawIp.status, 400));

    // Malformed input rejected cleanly, not a 500
    const garbage = await post({ url: '!!!not a url!!!', confirmedOwnership: true });
    check('malformed input returns 400, not 500', () => assert.strictEqual(garbage.status, 400));


    // Secret-leak detection (ported from vibescan)
    const { findSecrets } = require('../checks/secrets');
    check('secret scanner detects and redacts an exposed key', () => {
      const fake = 'const key = "sk_live_51H8xYzAbCdEfGhIjKlMnOp";';
      const hits = findSecrets(fake, 'app.js');
      assert.ok(hits.length >= 1);
      assert.strictEqual(hits[0].severity, 'critical');
      assert.ok(!hits[0].context.includes('51H8xYzAbCdEfGhIjKlMnOp'));
      assert.ok(hits[0].context.includes('[REDACTED]') || hits[0].context.includes('...'));
      assert.ok(hits[0].solution && hits[0].solution.length > 10);
    });

    // Local-first mode restrictions
    const localRemote = await fetch(`${BASE}/api/scan-local`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'github.com' })
    });
    check('local scan refuses a public URL', () => assert.strictEqual(localRemote.status, 400));

    // A real, authorized scan against a reachable public host succeeds
    const real = await post({ url: 'github.com', confirmedOwnership: true });
    check('authorized scan of a public host returns 200', () => assert.strictEqual(real.status, 200));
    check('response has findings array', () => assert.ok(Array.isArray(real.json.findings)));
    check('response has a summary object', () => assert.ok(real.json.summary && typeof real.json.summary.high === 'number'));
  } finally {
    server.kill('SIGTERM');
    await wait(300);
  }

  console.log(`\n${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

run();
