require('dotenv').config();
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');

const { toUrl, toLocalUrl } = require('./checks/util');
const { assertPublicHost, ScanRefusedError } = require('./checks/ssrfGuard');
const { localOnly } = require('./checks/localAccess');
const { runScan } = require('./scanner');
const { db, mode } = require('./firebase');

const app = express();
const PORT = process.env.PORT || 5000;
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

app.disable('x-powered-by');
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      "script-src": ["'self'", "'unsafe-inline'"]
    }
  }
}));
app.use(express.json({ limit: '10kb' }));
app.use(
  cors({
    // Deny cross-origin browser calls by default. Only exact origins listed in
    // ALLOWED_ORIGINS (comma-separated) are permitted. Same-origin requests —
    // the normal UI served by this backend — are unaffected.
    origin: ALLOWED_ORIGINS.length ? ALLOWED_ORIGINS : false
  })
);

// Lightweight structured request logging (no extra dependency).
app.use((req, res, next) => {
  const start = Date.now();
  res.on('finish', () => {
    console.log(
      JSON.stringify({
        ts: new Date().toISOString(),
        method: req.method,
        path: req.path,
        status: res.statusCode,
        ms: Date.now() - start,
        ip: req.ip
      })
    );
  });
  next();
});

// Scans are the expensive, abuse-prone operation — rate-limit that route
// specifically rather than the whole API.
const scanLimiter = rateLimit({
  windowMs: 10 * 60 * 1000,
  max: 5,
  standardHeaders: true,
  legacyHeaders: false,
  skipFailedRequests: true,
  message: { error: 'Too many scans from this IP. Please wait and try again.' }
});

app.get('/api/health', (req, res) => {
  res.json({ ok: true, service: 'ishield-scanner', storage: mode, time: new Date().toISOString() });
});

/**
 * POST /api/scan — public website scan (the SaaS flow).
 * body: { url: string, confirmedOwnership: boolean, secrets?: boolean }
 *
 * Authorization gate + SSRF guard protect the public endpoint.
 */
app.post('/api/scan', scanLimiter, async (req, res) => {
  const { url, confirmedOwnership, secrets } = req.body || {};

  if (confirmedOwnership !== true) {
    return res.status(403).json({
      error:
        'Authorization required. The user must confirm, via an active checkbox, that they own this site or have explicit permission to test it.'
    });
  }

  let targetUrl;
  try {
    targetUrl = toUrl(url);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  try {
    await assertPublicHost(targetUrl);
  } catch (err) {
    if (err instanceof ScanRefusedError) {
      return res.status(400).json({ error: err.message });
    }
    return res.status(400).json({ error: 'Could not verify that address is a public website.' });
  }

  try {
    const result = await runScan(targetUrl, { secrets: secrets !== false });
    await db.collection('scans').add({
      target: result.target,
      scannedAt: result.scannedAt,
      statusCode: result.statusCode,
      summary: result.summary,
      findings: result.findings
    });
    res.json(result);
  } catch (err) {
    console.error('Scan failed:', err);
    res.status(500).json({ error: 'The scan could not be completed. Please try again.' });
  }
});

/**
 * POST /api/scan-local — local-first developer scan (from vibescan).
 * Restricted to requests from this machine; allows loopback targets that the
 * public SSRF guard intentionally blocks. No consent checkbox needed because
 * only the person on this computer can call it.
 */
app.post('/api/scan-local', localOnly, async (req, res) => {
  const { url, secrets } = req.body || {};
  let targetUrl;
  try {
    targetUrl = toLocalUrl(url);
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }
  try {
    const result = await runScan(targetUrl, { secrets: secrets !== false });
    res.json(result);
  } catch (err) {
    console.error('Local scan failed:', err);
    res.status(500).json({ error: 'The local scan could not be completed.' });
  }
});

/**
 * GET /api/admin — returns recent scans with findings and solutions.
 * Restricted to requests originating from this machine.
 */
app.get('/api/admin', localOnly, async (req, res) => {
  try {
    const snap = await db.collection('scans').orderBy('scannedAt', 'desc').limit(50).get();
    const records = snap.docs.map((d) => ({ id: d.id, ...d.data() }));
    res.json({ records, counts: { total: records.length } });
  } catch (err) {
    console.error('Failed to fetch scans:', err);
    res.status(500).json({ error: 'Failed to load scans.' });
  }
});

// Resolve frontend from either layout: sibling folder (dev) or subfolder (deploy).
const fs = require('fs');
const FRONTEND_DIR = [path.join(__dirname, 'frontend'), path.join(__dirname, '..', 'frontend')]
  .find((d) => fs.existsSync(path.join(d, 'index.html'))) || path.join(__dirname, '..', 'frontend');
app.get('/favicon.ico', (req, res) => {
  res.sendFile(path.join(FRONTEND_DIR, 'assets', 'shield-icon.jpg'));
});
app.get('/', (req, res) => {
  res.sendFile(path.join(FRONTEND_DIR, 'index.html'));
});
app.get('/admin', localOnly, (req, res) => {
  res.sendFile(path.join(FRONTEND_DIR, 'admin.html'));
});
app.get('/admin.html', localOnly, (req, res) => {
  res.sendFile(path.join(FRONTEND_DIR, 'admin.html'));
});
app.use(express.static(FRONTEND_DIR));

// Catch-all error handler — never leak stack traces to the client.
app.use((err, req, res, next) => {
  console.error('Unhandled error:', err);
  res.status(500).json({ error: 'Something went wrong on our end.' });
});

// Export the app for serverless hosts (Vercel). Only bind a port when run directly.
module.exports = app;

if (require.main === module) {
  const server = app.listen(PORT, () => {
    console.log(`iShield scanner API listening on port ${PORT} (storage: ${mode})`);
  });
  process.on('SIGTERM', () => server.close(() => process.exit(0)));
  process.on('SIGINT', () => server.close(() => process.exit(0)));
}

module.exports = app;
